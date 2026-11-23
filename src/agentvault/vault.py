"""The AgentVault home: master key, encrypted registry, per-project keys and agent grants.

Key hierarchy
-------------
::

    owner secret (OS keyring | passphrase | 0600 file)      recovery key (shown once)
                 \\                                            /
                  `---------> master key MK (256-bit) <------'
                                   |
                          registry.avf  (AES-256-GCM under MK)
                            - projects: {pid: project key PK, root, name}
                            - agents:   {name: agent KEK, scopes, projects}
                                   |
          per project:  PK (random 256-bit) encrypts projects/<pid>/*.avf
                                   |
    agent token (random 256-bit) --HKDF--> agent KEK --wraps--> PK for granted projects only
                                           (agents/<name>.grant.json)

An agent therefore never needs the master key: it can decrypt exactly the projects it was
granted. Revoking an agent deletes its grant; ``--rotate`` additionally re-encrypts the
affected projects under fresh keys so previously-copied key material becomes useless.
"""

from __future__ import annotations

import json
import os
import secrets
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import crypto
from .audit import AuditLog
from .errors import (AuthError, ConfirmationRequired, NotInstalledError, ProjectNotFoundError,
                     VaultCorruptError)
from .keystore import Keystore
from .locking import FileLock
from .paths import (default_home, find_git_root, is_within, keep_previous, os_name, secure_mkdir,
                    secure_write_bytes)

SCOPES = ("read", "write")
AGENT_NAME_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-_.")
MARKER_NAME = "agentvault.id"


def _now() -> float:
    return round(time.time(), 3)


def _check_agent_name(name: str) -> str:
    n = name.strip().lower()
    if not n or not set(n) <= AGENT_NAME_CHARS or n in {"owner", "."} or len(n) > 64:
        raise ValueError(f"invalid agent name {name!r} (use lowercase letters, digits, - _ .)")
    return n


class Vault:
    def __init__(self, home: Path | None = None):
        self.home = Path(home) if home else default_home()
        self.config_path = self.home / "config.json"
        self.registry_path = self.home / "registry.avf"
        self.keystore = Keystore(self.home)
        self.audit = AuditLog(self.home)
        self.projects_dir = self.home / "projects"
        self.agents_dir = self.home / "agents"
        self.paths_dir = self.home / "paths"
        self.locks_dir = self.home / "locks"

    # ------------------------------------------------------------------ lifecycle
    def installed(self) -> bool:
        return self.config_path.exists() and self.keystore.exists()

    def config(self) -> dict:
        if not self.config_path.exists():
            raise NotInstalledError(f"AgentVault is not installed at {self.home}; run `agentvault install`")
        try:
            return json.loads(self.config_path.read_text())
        except ValueError as exc:
            raise VaultCorruptError(f"config.json is corrupted: {exc}") from None

    def save_config(self, cfg: dict) -> None:
        secure_write_bytes(self.config_path, json.dumps(cfg, indent=2, sort_keys=True).encode())

    def initialize(self, backend: str, passphrase: str | None = None,
                   scrypt_params: dict | None = None) -> str:
        """Create the vault. Returns the recovery key (display once, never stored)."""
        if self.installed():
            raise AuthError(f"a vault already exists at {self.home}")
        cwd_root = find_git_root(Path.cwd())
        for d in (self.home, self.projects_dir, self.agents_dir, self.paths_dir, self.locks_dir,
                  self.home / "backups", self.home / "keys"):
            secure_mkdir(d)
        install_id = secrets.token_hex(16)
        mk, rk = self.keystore.create(backend, install_id, passphrase, scrypt_params)
        self.save_config({
            "version": 1,
            "install_id": install_id,
            "os": os_name(),
            "created": _now(),
            "settings": {"context_budget_tokens": 1200, "min_confidence": 0.3},
            "adapters": [],
        })
        self._save_registry(mk, {"version": 1, "projects": {}, "agents": {}})
        self.audit.record("owner", "install", backend=backend)
        if cwd_root and is_within(self.home, cwd_root):  # pragma: no cover - guarded in CLI too
            raise AuthError("refusing to place the vault inside a git repository")
        return rk

    @property
    def install_id(self) -> str:
        return self.config()["install_id"]

    # ------------------------------------------------------------------ registry (owner only)
    def _registry_lock(self) -> FileLock:
        return FileLock(self.locks_dir / "registry.lock")

    def load_registry(self, mk: bytes) -> dict:
        if not self.registry_path.exists():
            raise VaultCorruptError(f"registry missing at {self.registry_path}; restore from backup")
        return crypto.open_json(mk, self.registry_path.read_bytes(), "registry")

    def _save_registry(self, mk: bytes, reg: dict) -> None:
        keep_previous(self.registry_path)
        secure_write_bytes(self.registry_path, crypto.seal_json(mk, reg, "registry"))

    # ------------------------------------------------------------------ sessions
    def owner_session(self, passphrase: str | None = None) -> "Session":
        self.config()
        mk = self.keystore.unlock(passphrase)
        return Session(self, "owner", mk=mk)

    def agent_session(self, agent: str, token: str | None = None) -> "Session":
        self.config()
        name = _check_agent_name(agent)
        token = token or os.environ.get("AGENTVAULT_TOKEN") or self._read_token_file(name)
        grant_path = self.agents_dir / f"{name}.grant.json"
        if not token or not grant_path.exists():
            self.audit.record(f"agent:{name}", "auth", ok=False, reason="no grant or token")
            raise AuthError(f"agent '{name}' is not authorised (run `agentvault authorize {name}`)")
        try:
            grant = json.loads(grant_path.read_text())
            secret = crypto.b64d(token.removeprefix("avt_"))
        except (ValueError, OSError):
            self.audit.record(f"agent:{name}", "auth", ok=False, reason="malformed")
            raise AuthError("malformed agent token or grant") from None
        kek = crypto.hkdf(secret, "agentvault/agent-kek", crypto.b64d(grant["salt"]))
        if not crypto.consteq(crypto.hmac_hex(kek, b"verify"), grant["verifier"]):
            self.audit.record(f"agent:{name}", "auth", ok=False, reason="bad token")
            raise AuthError(f"invalid token for agent '{name}'")
        return Session(self, f"agent:{name}", agent=name, agent_kek=kek, grant=grant)

    def session(self, agent: str | None = None, passphrase: str | None = None) -> "Session":
        agent = agent or os.environ.get("AGENTVAULT_AGENT")
        return self.agent_session(agent) if agent else self.owner_session(passphrase)

    def _read_token_file(self, name: str) -> str | None:
        p = self.agents_dir / f"{name}.avtoken"
        return p.read_text().strip() if p.exists() else None

    # ------------------------------------------------------------------ project resolution
    def _path_key(self, root: Path) -> str:
        norm = str(root.resolve())
        if os_name() in ("windows", "macos"):
            norm = norm.lower()
        return crypto.sha256_hex(f"{self.install_id}|{norm}".encode())[:32]

    def resolve_project(self, start: Path | None = None) -> str | None:
        """Find the project id for ``start`` (default cwd) without needing any key."""
        cur = Path(start or Path.cwd()).resolve()
        for p in [cur, *cur.parents]:
            marker = p / ".git" / MARKER_NAME
            if marker.is_file():
                pid = marker.read_text().strip()
                if (self.projects_dir / pid).is_dir():
                    return pid
            link = self.paths_dir / self._path_key(p)
            if link.is_file():
                pid = link.read_text().strip()
                if (self.projects_dir / pid).is_dir():
                    return pid
        return None

    def project_root_guess(self, start: Path | None = None) -> Path:
        start = Path(start or Path.cwd()).resolve()
        return find_git_root(start) or start


@dataclass
class Session:
    vault: Vault
    actor: str
    mk: bytes | None = None
    agent: str | None = None
    agent_kek: bytes | None = None
    grant: dict = field(default_factory=dict)

    @property
    def is_owner(self) -> bool:
        return self.mk is not None

    def require_owner(self, action: str) -> None:
        if not self.is_owner:
            self.vault.audit.record(self.actor, action, ok=False, reason="owner required")
            raise AuthError(f"'{action}' requires the vault owner; agents may not perform it")

    def log(self, action: str, project: str | None = None, ok: bool = True, **detail) -> None:
        self.vault.audit.record(self.actor, action, project, ok, **detail)

    # ------------------------------------------------------------------ access control
    def scopes_for(self, pid: str) -> set[str]:
        if self.is_owner:
            return {"read", "write", "admin"}
        if pid in self.grant.get("projects", {}):
            return set(self.grant.get("scopes", []))
        return set()

    def project_key(self, pid: str, scope: str = "read") -> bytes:
        if scope not in self.scopes_for(pid):
            self.log("access", pid, ok=False, scope=scope)
            raise AuthError(f"{self.actor} is not authorised for '{scope}' on project {pid}")
        if self.is_owner:
            reg = self.vault.load_registry(self.mk)  # type: ignore[arg-type]
            proj = reg["projects"].get(pid)
            if not proj:
                raise ProjectNotFoundError(f"unknown project {pid}")
            return crypto.b64d(proj["key"])
        entry = self.grant["projects"][pid]
        label = _grant_label(self.agent or "", pid, self.grant.get("scopes", []))
        try:
            return crypto.unwrap_key(self.agent_kek, entry["wrapped"], label)  # type: ignore[arg-type]
        except VaultCorruptError:
            self.log("access", pid, ok=False, reason="grant tampered")
            raise AuthError("agent grant failed integrity check (tampered or stale)") from None

    def store(self, pid: str, scope: str = "read"):
        from .store import ProjectStore

        key = self.project_key(pid, scope)
        return ProjectStore(self.vault.projects_dir / pid, pid, key, writable="write" in self.scopes_for(pid),
                            can_heal=self.is_owner)

    def project_name(self, pid: str) -> str:
        if self.is_owner:
            return self.vault.load_registry(self.mk)["projects"].get(pid, {}).get("name", pid)  # type: ignore
        return self.grant.get("projects", {}).get(pid, {}).get("name", pid)

    def require_project(self, start: Path | None = None, explicit: str | None = None) -> str:
        if explicit:
            pid = self._lookup_explicit(explicit)
        else:
            pid = self.vault.resolve_project(start)
        if not pid:
            raise ProjectNotFoundError(
                "this directory is not an AgentVault project; the owner can run `agentvault init`"
            )
        return pid

    def _lookup_explicit(self, ref: str) -> str | None:
        if (self.vault.projects_dir / ref).is_dir():
            return ref
        projects = self.list_projects()
        for pid, meta in projects.items():
            if meta.get("name") == ref:
                return pid
        return None

    def list_projects(self) -> dict:
        if self.is_owner:
            reg = self.vault.load_registry(self.mk)  # type: ignore[arg-type]
            return {pid: {"name": p["name"], "root": p.get("root")} for pid, p in reg["projects"].items()}
        return {pid: {"name": p.get("name")} for pid, p in self.grant.get("projects", {}).items()}

    # ------------------------------------------------------------------ owner operations
    def register_project(self, root: Path, name: str | None = None) -> tuple[str, bool]:
        self.require_owner("init")
        v = self.vault
        root = Path(root).resolve()
        if is_within(v.home, root):
            raise AuthError(f"refusing to register {root}: the vault ({v.home}) is inside it")
        existing = v.resolve_project(root)
        if existing:
            return existing, False
        with v._registry_lock():
            reg = v.load_registry(self.mk)  # type: ignore[arg-type]
            pid = secrets.token_hex(8)
            pk = crypto.new_key()
            reg["projects"][pid] = {"name": name or root.name, "root": str(root), "created": _now(),
                                    "key": crypto.b64e(pk)}
            secure_mkdir(v.projects_dir / pid)
            secure_write_bytes(v.paths_dir / v._path_key(root), pid.encode())
            if (root / ".git").is_dir():
                try:
                    (root / ".git" / MARKER_NAME).write_text(pid)
                except OSError:
                    pass
            for agent, a in reg["agents"].items():
                if a.get("all_projects"):
                    a.setdefault("projects", [])
                    if pid not in a["projects"]:
                        a["projects"].append(pid)
                    self._write_grant(agent, a, reg)
            v._save_registry(self.mk, reg)  # type: ignore[arg-type]
        from .store import ProjectStore

        ProjectStore(v.projects_dir / pid, pid, pk).init_empty(name or root.name)
        self.log("init", pid, root_hash=v._path_key(root))
        return pid, True

    def remove_project(self, pid: str, confirm: bool, force: bool = False) -> None:
        self.require_owner("project-remove")
        if not confirm:
            raise ConfirmationRequired("removing a project's knowledge is destructive; pass --yes")
        import shutil

        v = self.vault
        if not (v.projects_dir / pid).is_dir():
            raise ProjectNotFoundError(pid)
        from . import locker

        proj_root = Path(v.load_registry(self.mk)["projects"].get(pid, {}).get("root", ""))
        risk = locker.at_risk(proj_root, self.store(pid)) if proj_root else list(
            self.store(pid).load("locker").get("files", {}))
        if risk and not force:
            raise ConfirmationRequired(
                f"project {pid} has {len(risk)} AES-encrypted file(s) with no plaintext copy; removing it DELETES the "
                "key and makes them permanently undecryptable. Run `agentvault unlock` first, or pass --force.")
        with v._registry_lock():
            reg = v.load_registry(self.mk)  # type: ignore[arg-type]
            proj = reg["projects"].pop(pid, None)
            if not proj:
                raise ProjectNotFoundError(pid)
            for agent, a in reg["agents"].items():
                if pid in a.get("projects", []):
                    a["projects"].remove(pid)
                    self._write_grant(agent, a, reg)
            v._save_registry(self.mk, reg)  # type: ignore[arg-type]
        shutil.rmtree(v.projects_dir / pid, ignore_errors=True)
        marker = Path(proj.get("root", "")) / ".git" / MARKER_NAME
        if proj.get("root") and marker.is_file():
            marker.unlink()
        for link in v.paths_dir.iterdir():
            if link.read_text().strip() == pid:
                link.unlink()
        self.log("project-remove", pid)

    def authorize(self, agent: str, projects: list[str] | None, scopes: list[str],
                  all_projects: bool = False) -> str:
        """Create or replace an agent grant. Returns the new token (also saved 0600)."""
        self.require_owner("authorize")
        name = _check_agent_name(agent)
        bad = set(scopes) - set(SCOPES)
        if bad or not scopes:
            raise ValueError(f"invalid scopes {sorted(bad) or scopes}; choose from {SCOPES}")
        v = self.vault
        with v._registry_lock():
            reg = v.load_registry(self.mk)  # type: ignore[arg-type]
            pids = list(reg["projects"]) if all_projects else []
            for ref in projects or []:
                pid = ref if ref in reg["projects"] else next(
                    (p for p, m in reg["projects"].items() if m["name"] == ref), None)
                if not pid:
                    raise ProjectNotFoundError(f"unknown project {ref!r}")
                if pid not in pids:
                    pids.append(pid)
            secret = secrets.token_bytes(32)
            salt = os.urandom(16)
            kek = crypto.hkdf(secret, "agentvault/agent-kek", salt)
            a = {"kek": crypto.b64e(kek), "salt": crypto.b64e(salt), "scopes": sorted(set(scopes)),
                 "projects": pids, "all_projects": all_projects, "created": _now()}
            reg["agents"][name] = a
            self._write_grant(name, a, reg)
            v._save_registry(self.mk, reg)  # type: ignore[arg-type]
        token = "avt_" + crypto.b64e(secret)
        secure_write_bytes(v.agents_dir / f"{name}.avtoken", token.encode())
        cfg = v.config()
        if name in cfg.get("revoked_agents", []):
            cfg["revoked_agents"].remove(name)
            v.save_config(cfg)
        self.log("authorize", agent=name, scopes=a["scopes"], projects=len(pids), all_projects=all_projects)
        return token

    def _write_grant(self, name: str, a: dict, reg: dict) -> None:
        kek = crypto.b64d(a["kek"])
        projects = {}
        for pid in a.get("projects", []):
            p = reg["projects"].get(pid)
            if not p:
                continue
            projects[pid] = {"name": p["name"], "wrapped": crypto.wrap_key(
                kek, crypto.b64d(p["key"]), _grant_label(name, pid, a["scopes"]))}
        grant = {"agent": name, "salt": a["salt"], "verifier": crypto.hmac_hex(kek, b"verify"),
                 "scopes": a["scopes"], "all_projects": a.get("all_projects", False),
                 "projects": projects, "updated": _now()}
        secure_write_bytes(self.vault.agents_dir / f"{name}.grant.json",
                           json.dumps(grant, indent=2, sort_keys=True).encode())

    def revoke(self, agent: str, project: str | None = None, rotate: bool = False,
               confirm: bool = False) -> list[str]:
        """Revoke an agent entirely, or only for one project. Returns rotated project ids."""
        self.require_owner("revoke")
        name = _check_agent_name(agent)
        if rotate and not confirm:
            raise ConfirmationRequired("--rotate re-encrypts project data; pass --yes to confirm")
        v = self.vault
        rotated: list[str] = []
        from contextlib import ExitStack

        from .store import ProjectStore

        with v._registry_lock(), ExitStack() as stack:
            reg = v.load_registry(self.mk)  # type: ignore[arg-type]
            a = reg["agents"].get(name)
            if not a:
                raise AuthError(f"agent '{name}' is not authorised")
            if project:
                affected = [project] if project in a.get("projects", []) else []
                a["projects"] = [p for p in a.get("projects", []) if p != project]
                a["all_projects"] = False
            else:
                affected = list(a.get("projects", []))
                del reg["agents"][name]
            # Phase 1: stage re-encrypted copies; nothing existing is touched yet. This includes any
            # encrypted working-tree files (*.avenc), so rotation can never orphan locked source.
            from . import locker

            staged: list[tuple[ProjectStore, bytes]] = []
            locked_staged: list[list] = []
            if rotate:
                try:
                    for pid in affected:
                        old = crypto.b64d(reg["projects"][pid]["key"])
                        st = ProjectStore(v.projects_dir / pid, pid, old, can_heal=True)
                        stack.enter_context(st.lock)
                        st.finish_pending_rekey()
                        new = crypto.new_key()
                        st.prepare_rekey(new)
                        staged.append((st, new))
                        root = Path(reg["projects"][pid].get("root", ""))
                        files = st.load("locker").get("files", {})
                        locked_staged.append(locker.rekey_prepare(root, files, pid, old, new))
                except BaseException:
                    for st, _ in staged:
                        st.abort_rekey()
                    for ls in locked_staged:
                        locker.rekey_abort(ls)
                    raise
                for st, new in staged:
                    reg["projects"][st.pid]["key"] = crypto.b64e(new)
                    reg["projects"][st.pid]["rotated"] = _now()
                    rotated.append(st.pid)
            # Phase 2 (commit point): the registry references the new keys.
            v._save_registry(self.mk, reg)  # type: ignore[arg-type]
            if not project:  # the revoked agent loses its key material before any data moves
                for suffix in (".grant.json", ".avtoken"):
                    (v.agents_dir / f"{name}{suffix}").unlink(missing_ok=True)
            # Grants are derived from the registry, after it is saved (re-derivable by verify --repair).
            if project:
                self._write_grant(name, a, reg)
            for other, oa in reg["agents"].items():
                if set(oa.get("projects", [])) & set(rotated):
                    self._write_grant(other, oa, reg)
            # Phase 3: move staged files into place (only the owner can finish/roll back later).
            for st, new in staged:
                st.commit_rekey(new)
            for ls in locked_staged:
                locker.rekey_commit(ls)
            if not project:
                cfg = v.config()
                cfg["revoked_agents"] = sorted(set(cfg.get("revoked_agents", [])) | {name})
                v.save_config(cfg)
        self.log("revoke", project, agent=name, rotated=len(rotated))
        return rotated

    def rewrite_grants(self) -> int:
        """Re-derive every agent grant from the registry (repairs interrupted rotations)."""
        self.require_owner("repair")
        with self.vault._registry_lock():
            reg = self.vault.load_registry(self.mk)  # type: ignore[arg-type]
            for name, a in reg["agents"].items():
                self._write_grant(name, a, reg)
        return len(reg["agents"])

    def agents(self) -> dict:
        self.require_owner("agents")
        reg = self.vault.load_registry(self.mk)  # type: ignore[arg-type]
        return {n: {"scopes": a["scopes"], "projects": a.get("projects", []),
                    "all_projects": a.get("all_projects", False), "created": a.get("created")}
                for n, a in reg["agents"].items()}


def _grant_label(agent: str, pid: str, scopes) -> str:
    return f"agent-pk:{agent}:{pid}:{','.join(sorted(scopes))}"
