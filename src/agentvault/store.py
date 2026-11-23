"""Per-project encrypted document store.

Each project directory holds independent AES-256-GCM files encrypted with that project's
key. Writes are atomic (temp file + rename) and the previous generation is kept as
``*.avf.prev`` so a torn or corrupted write can be recovered without a full backup.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

from . import crypto
from .errors import AuthError, VaultCorruptError
from .locking import FileLock
from .paths import secure_mkdir, secure_write_bytes

DOCS = ("knowledge", "index", "protect")


class ProjectStore:
    def __init__(self, path: Path, pid: str, key: bytes, writable: bool = True):
        self.path = Path(path)
        self.pid = pid
        self.key = key
        self.writable = writable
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
            return {"schema": 1, "files": {}, "commands": {}} if name == "index" else {"schema": 1, "runs": []}
        try:
            return crypto.open_json(self.key, f.read_bytes(), self._ctx(name))
        except VaultCorruptError as exc:
            raise VaultCorruptError(
                f"{f.name} of project {self.pid} failed integrity check ({exc}). The file was NOT "
                f"modified. Run `agentvault verify --repair` to fall back to the previous "
                f"generation, or restore a backup."
            ) from None

    def save(self, name: str, doc: dict) -> None:
        if not self.writable:
            raise AuthError("this session has read-only access to the project")
        f = self._file(name)
        if f.exists():
            os.replace(f, f.with_suffix(".avf.prev"))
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
        if not self.exists():
            problems.append("knowledge.avf missing")
        for p, ctx in self._all_encrypted():
            try:
                crypto.open_sealed(self.key, p.read_bytes(), ctx)
            except VaultCorruptError as exc:
                problems.append(f"{p.relative_to(self.path)}: {exc}")
        return problems

    def repair(self) -> list[str]:
        """Replace corrupt current files with their previous generation if that is intact."""
        fixed = []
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

    def rekey(self, new_key: bytes) -> None:
        with self.lock:
            items = [(p, ctx, crypto.open_sealed(self.key, p.read_bytes(), ctx))
                     for p, ctx in self._all_encrypted()]
            for p, ctx, plain in items:
                secure_write_bytes(p, crypto.seal(new_key, plain, ctx))
            self.key = new_key
