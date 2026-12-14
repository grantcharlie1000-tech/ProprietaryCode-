"""OS-aware private vault paths (always outside Git), project registry, and atomic file I/O."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import time
from pathlib import Path

from .errors import UnsafePathError

IGNORE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", "target",
    ".mypy_cache", ".pytest_cache", ".tox", ".idea", ".vscode", ".next", "coverage", ".gradle",
    "vendor", ".agentvault", ".eggs",
}

SECRET_NAMES = {
    ".env", ".env.local", ".env.production", ".env.development", ".env.staging",
    "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json", "secrets.json", "secrets.yaml",
    "secrets.yml", ".npmrc", ".pypirc", ".netrc",
}
SECRET_EXTS = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".kdbx"}


def os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    return platform.system().lower() or sys.platform


def vault_home() -> Path:
    """Private local directory for AgentVault master documents and snapshots (always outside Git)."""
    env = os.environ.get("AGENTVAULT_HOME")
    if env:
        return Path(env).expanduser().resolve()
    osn = os_name()
    if osn == "windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(base) / "AgentVault").resolve()
    if osn == "macos":
        return (Path.home() / "Library" / "Application Support" / "AgentVault").resolve()
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(base) / "agentvault").resolve()


def user_home() -> Path:
    """User home directory for global agent config/skills (overridable in tests)."""
    env = os.environ.get("AGENTVAULT_USER_HOME")
    return Path(env).expanduser().resolve() if env else Path.home().resolve()


def find_git_root(start: Path) -> Path | None:
    cur = start.resolve()
    for p in (cur, *cur.parents):
        if (p / ".git").exists():
            return p
    return None


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def is_secret_file(rel: str) -> bool:
    name = os.path.basename(rel).lower()
    ext = os.path.splitext(name)[1]
    return name in SECRET_NAMES or name.startswith(".env.") or ext in SECRET_EXTS


def project_id(root: Path) -> str:
    """Stable, filesystem-safe identifier derived from the canonical project root."""
    canon = str(root.resolve())
    norm = canon.lower() if os_name() == "windows" else canon
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", root.resolve().name).strip("-")[:32] or "project"
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:10]
    return f"{slug}-{digest}"


def project_vault_dir(root: Path, home: Path | None = None) -> Path:
    """Return the private vault directory for ``root`` and verify it is strictly outside the repo."""
    vh = (home or vault_home()).resolve()
    r = root.resolve()
    git_root = find_git_root(r)
    # Ignore a dotfiles repo at Path.home() since OS app-data dirs live under Path.home()
    if git_root is not None and git_root == Path.home().resolve() and r != git_root:
        git_root = None
    guard_root = git_root or r
    if is_within(vh, guard_root):
        raise UnsafePathError(
            f"refusing to store private master documents inside repository {guard_root}; "
            f"set AGENTVAULT_HOME outside the repo"
        )
    return vh / "projects" / project_id(r)


def secure_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os_name() != "windows":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def replace_file(src: Path, dst: Path, attempts: int = 40) -> None:
    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1 or os_name() != "windows":
                raise
            time.sleep(0.025 * (i + 1))


def atomic_write_bytes(path: Path, data: bytes, *, private: bool = True) -> None:
    if not path.parent.exists():
        secure_mkdir(path.parent) if private else path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    mode = 0o600 if private else 0o644
    fd = os.open(str(tmp), flags, mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        replace_file(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    if private and os_name() != "windows":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def atomic_write_text(path: Path, text: str, *, private: bool = True) -> None:
    atomic_write_bytes(path, text.encode("utf-8"), private=private)


def registry_path(home: Path | None = None) -> Path:
    return (home or vault_home()).resolve() / "registry.json"


def load_registry(home: Path | None = None) -> dict:
    p = registry_path(home)
    if not p.exists():
        return {"version": 1, "projects": {}}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("projects"), dict):
            return data
    except (OSError, ValueError):
        pass
    return {"version": 1, "projects": {}}


def save_registry(reg: dict, home: Path | None = None) -> None:
    atomic_write_text(registry_path(home), json.dumps(reg, indent=2, sort_keys=True) + "\n", private=True)


def register_project(root: Path, vault_dir: Path, *, target: Path | None = None, home: Path | None = None) -> str:
    reg = load_registry(home)
    pid = project_id(root)
    reg["projects"][pid] = {
        "name": root.resolve().name,
        "root": str(root.resolve()),
        "target": str((target or root).resolve()),
        "vault_dir": str(vault_dir.resolve()),
        "master_doc": str((vault_dir / "MASTER.md").resolve()),
        "updated": time.time(),
    }
    save_registry(reg, home)
    return pid


def unregister_project(root: Path, home: Path | None = None) -> None:
    reg = load_registry(home)
    pid = project_id(root)
    if pid in reg["projects"]:
        del reg["projects"][pid]
        save_registry(reg, home)


def lookup_project(cwd: Path, home: Path | None = None) -> dict | None:
    """Find the registered protected project containing ``cwd`` (either root or target)."""
    reg = load_registry(home)
    cur = cwd.resolve()
    best: tuple[int, dict] | None = None
    for pid, meta in reg.get("projects", {}).items():
        for key in ("target", "root"):
            raw = meta.get(key)
            if not raw:
                continue
            p = Path(raw).resolve()
            if is_within(cur, p):
                depth = len(p.parts)
                if best is None or depth > best[0]:
                    best = (depth, {"id": pid, **meta})
    return best[1] if best else None


def git_clean(root: Path) -> bool:
    if not (root / ".git").exists():
        return False
    r = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True)
    return r.returncode == 0 and not r.stdout.strip()


def git_tracked_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None
    r = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
    if r.returncode != 0:
        return None
    return [f for f in r.stdout.decode("utf-8", "replace").split("\0") if f]


def git_ignored(root: Path, path: Path) -> bool:
    if not (root / ".git").exists():
        return False
    r = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", str(path)], capture_output=True)
    return r.returncode == 0
