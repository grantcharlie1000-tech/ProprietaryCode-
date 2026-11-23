"""Per-project encrypted document store.

Each project directory holds independent AES-256-GCM files encrypted with that project's
key. Writes are atomic (temp file + rename) and the previous generation is kept as
``*.avf.prev`` so a torn or corrupted write can be recovered without a full backup.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from . import crypto
from .errors import AuthError, VaultCorruptError
from .locking import FileLock
from .paths import keep_previous, replace_file, secure_mkdir, secure_write_bytes

DOCS = ("knowledge", "index", "protect", "locker")
ROTATION_MARKER = "rotation.json"


def key_check(key: bytes) -> str:
    return crypto.hmac_hex(key, b"agentvault-project-key-check")[:32]


class ProjectStore:
    def __init__(self, path: Path, pid: str, key: bytes, writable: bool = True, can_heal: bool = False):
        self.path = Path(path)
        self.pid = pid
        self.key = key
        self.writable = writable
        self.can_heal = can_heal  # only sessions holding the *registry* key may finish a rotation
        self.lock = FileLock(self.path / ".lock")

    # ------------------------------------------------------------------ helpers
    def _file(self, name: str) -> Path:
        return self.path / f"{name}.avf"

    def _ctx(self, name: str) -> str:
        return f"{self.pid}:{name}"

    def exists(self) -> bool:
        return self._file("knowledge").exists()

    def init_empty(self, name: str) -> None:
        secure_mkdir(self.path)
        secure_mkdir(self.path / "snapshots")
        if not self.exists():
            self.save("knowledge", {"schema": 1, "project": {"id": self.pid, "name": name,
                                                             "created": time.time()}, "entries": {}})
            self.save("index", {"schema": 1, "files": {}, "commands": {}, "updated": None})
            self.save("protect", {"schema": 1, "runs": []})

    # ------------------------------------------------------------------ documents
    def load(self, name: str) -> dict:
        f = self._file(name)
        if not f.exists():
            if not self.path.exists():
                raise VaultCorruptError(f"project store {self.pid} is missing; restore from backup")
            if name == "knowledge":
                raise VaultCorruptError(f"knowledge file for project {self.pid} is missing; "
                                        "run `agentvault verify` / restore from backup")
            return {"index": {"schema": 1, "files": {}, "commands": {}},
                    "locker": {"schema": 1, "files": {}}}.get(name, {"schema": 1, "runs": []})
        try:
            return crypto.open_json(self.key, f.read_bytes(), self._ctx(name))
        except VaultCorruptError as exc:
            if self._pending() or (self.path / ROTATION_MARKER).exists():
                if not self.can_heal:
                    raise VaultCorruptError(
                        f"project {self.pid} is in the middle of a key rotation; retry shortly "
                        "(if it persists the owner should run `agentvault verify --repair`)") from None
                with self.lock:  # waits for a rotation still in progress, then heals if needed
                    self.finish_pending_rekey()
                return crypto.open_json(self.key, f.read_bytes(), self._ctx(name))
            raise VaultCorruptError(
                f"{f.name} of project {self.pid} failed integrity check ({exc}). The file was NOT "
                f"modified. Run `agentvault verify --repair` to fall back to the previous "
                f"generation, or restore a backup."
            ) from None

    def save(self, name: str, doc: dict) -> None:
        if not self.writable:
            raise AuthError("this session has read-only access to the project")
        f = self._file(name)
        keep_previous(f)
        secure_write_bytes(f, crypto.seal_json(self.key, doc, self._ctx(name)))

    def update(self, name: str, fn):
        """Locked read-modify-write. ``fn(doc)`` mutates in place and may return a value."""
        with self.lock:
            doc = self.load(name)
            result = fn(doc)
            self.save(name, doc)
            return result

    # ------------------------------------------------------------------ snapshots
    def save_snapshot(self, snap_id: str, files: dict) -> None:
        secure_mkdir(self.path / "snapshots")
        secure_write_bytes(self.path / "snapshots" / f"{snap_id}.avf",
                           crypto.seal_json(self.key, files, self._ctx(f"snapshot:{snap_id}")))

    def load_snapshot(self, snap_id: str) -> dict:
        p = self.path / "snapshots" / f"{snap_id}.avf"
        if not p.exists():
            raise VaultCorruptError(f"canonical snapshot {snap_id} is missing")
        return crypto.open_json(self.key, p.read_bytes(), self._ctx(f"snapshot:{snap_id}"))

    def snapshot_ids(self) -> list[str]:
        d = self.path / "snapshots"
        return sorted(p.stem for p in d.glob("*.avf")) if d.exists() else []

    # ------------------------------------------------------------------ maintenance
    def _all_encrypted(self):
        for name in DOCS:
            for suffix in (".avf", ".avf.prev"):
                p = self.path / f"{name}{suffix}"
                if p.exists():
                    yield p, self._ctx(name)
        for sid in self.snapshot_ids():
            yield self.path / "snapshots" / f"{sid}.avf", self._ctx(f"snapshot:{sid}")

    def verify(self) -> list[str]:
        problems = []
        if self._pending():
            problems.append("interrupted key rotation pending (run `agentvault verify --repair`)")
        if not self.exists():
            problems.append("knowledge.avf missing")
        for p, ctx in self._all_encrypted():
            try:
                crypto.open_sealed(self.key, p.read_bytes(), ctx)
            except VaultCorruptError as exc:
                problems.append(f"{p.relative_to(self.path)}: {exc}")
        return problems

    def repair(self) -> list[str]:
        """Finish an interrupted key rotation, then replace corrupt current files with their
        previous generation if that is intact."""
        fixed = ["key-rotation"] if self.finish_pending_rekey() else []
        for name in DOCS:
            cur, prev = self._file(name), self.path / f"{name}.avf.prev"
            try:
                if cur.exists():
                    crypto.open_sealed(self.key, cur.read_bytes(), self._ctx(name))
                    continue
            except VaultCorruptError:
                pass
            if prev.exists():
                crypto.open_sealed(self.key, prev.read_bytes(), self._ctx(name))  # raises if also bad
                if cur.exists():
                    os.replace(cur, cur.with_suffix(".avf.corrupt"))
                os.replace(prev, cur)
                fixed.append(name)
        return fixed

    # ---- crash-safe key rotation: prepare (*.rekey) -> commit point (registry) -> rename
    def prepare_rekey(self, new_key: bytes) -> list[str]:
        """Write every encrypted file re-encrypted under ``new_key`` as ``*.rekey``.
        Nothing existing is modified. Returns notes (e.g. unreadable previous generations
        that will be dropped). Raises before writing anything if a current file is unreadable.
        Caller must hold ``self.lock``."""
        notes: list[str] = []
        staged: list[tuple[Path, bytes]] = []
        for p, ctx in self._all_encrypted():
            try:
                plain = crypto.open_sealed(self.key, p.read_bytes(), ctx)
            except VaultCorruptError:
                if p.name.endswith(".prev"):
                    notes.append(f"dropping unreadable previous generation {p.name}")
                    staged.append((p, b""))
                    continue
                raise
            staged.append((p, crypto.seal(new_key, plain, ctx)))
        try:
            # The marker records which key the staged files belong to; the registry decides.
            secure_write_bytes(self.path / ROTATION_MARKER,
                               json.dumps({"new": key_check(new_key), "old": key_check(self.key)}).encode())
            for p, blob in staged:
                if blob:
                    secure_write_bytes(p.with_name(p.name + ".rekey"), blob)
                else:
                    secure_write_bytes(p.with_name(p.name + ".rekey"), b"DROP")
        except BaseException:
            self.abort_rekey()
            raise
        return notes

    def _pending(self) -> list[Path]:
        return sorted(list(self.path.glob("*.rekey")) + list((self.path / "snapshots").glob("*.rekey")))

    def abort_rekey(self) -> None:
        for p in self._pending():
            p.unlink(missing_ok=True)
        (self.path / ROTATION_MARKER).unlink(missing_ok=True)

    def commit_rekey(self, new_key: bytes) -> None:
        """Move staged files into place. Safe to repeat after a crash."""
        for staged in self._pending():
            target = staged.with_name(staged.name[: -len(".rekey")])
            if staged.read_bytes() == b"DROP":
                target.unlink(missing_ok=True)
                staged.unlink()
            else:
                replace_file(staged, target)
        (self.path / ROTATION_MARKER).unlink(missing_ok=True)
        self.key = new_key

    def finish_pending_rekey(self) -> bool:
        """Complete or roll back an interrupted rotation. Must be called with the
        authoritative (registry) key while holding ``self.lock``. The decision comes from the
        marker: if the registry key is the rotation's *new* key, the commit point was reached
        and staged files are moved into place; if it is the *old* key, they are discarded."""
        marker = self.path / ROTATION_MARKER
        if not marker.exists():
            if self._pending():  # staged files without a marker: rotation never committed
                self.abort_rekey()
                return True
            return False
        try:
            info = json.loads(marker.read_text())
        except (OSError, ValueError):
            info = {}
        mine = key_check(self.key)
        if info.get("new") == mine:
            self.commit_rekey(self.key)
        elif info.get("old") == mine:
            self.abort_rekey()
        else:
            raise VaultCorruptError(f"project {self.pid}: rotation marker does not match the registry key; "
                                    "restore from backup")
        return True
