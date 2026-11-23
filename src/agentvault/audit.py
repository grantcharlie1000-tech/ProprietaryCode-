"""Local, append-only, hash-chained audit log.

Each line is a JSON object containing the SHA-256 of the previous line, so deleting or
editing entries in the middle is detectable with ``agentvault audit --verify``. The log
never contains secrets or knowledge content — only who did what, to which project, when.

Limitation (documented): an attacker with write access to the file can truncate it or
rewrite the whole chain. The chain detects accidental damage and naive tampering only.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .crypto import sha256_hex
from .locking import FileLock

GENESIS = "0" * 64


class AuditLog:
    def __init__(self, home: Path):
        self.path = Path(home) / "audit.log"
        self.lock = Path(home) / "locks" / "audit.lock"

    def _last_hash(self) -> str:
        if not self.path.exists():
            return GENESIS
        with open(self.path, "rb") as fh:
            try:
                fh.seek(-4096, os.SEEK_END)
            except OSError:
                fh.seek(0)
            lines = fh.read().splitlines()
        for line in reversed(lines):
            if line.strip():
                return sha256_hex(line.strip())
        return GENESIS

    def record(self, actor: str, action: str, project: str | None = None, ok: bool = True,
               **detail) -> None:
        with FileLock(self.lock, timeout=10):
            entry = {
                "t": round(time.time(), 3),
                "actor": actor,
                "action": action,
                "project": project,
                "ok": ok,
                "pid": os.getpid(),
                "prev": self._last_hash(),
            }
            if detail:
                entry["detail"] = {k: v for k, v in detail.items() if v is not None}
            line = json.dumps(entry, sort_keys=True, separators=(",", ":"))
            fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    def read(self, limit: int | None = None) -> list[dict]:
        if not self.path.exists():
            return []
        out = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    out.append(json.loads(line))
                except ValueError:
                    out.append({"corrupt": line[:80]})
        return out[-limit:] if limit else out

    def verify(self) -> tuple[bool, str]:
        if not self.path.exists():
            return True, "no audit log yet"
        prev = GENESIS
        n = 0
        for i, raw in enumerate(self.path.read_bytes().splitlines(), 1):
            line = raw.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except ValueError:
                return False, f"line {i}: not valid JSON"
            if entry.get("prev") != prev:
                return False, f"line {i}: hash chain broken (entry modified, inserted or removed)"
            prev = sha256_hex(line)
            n += 1
        return True, f"{n} entries, chain intact"
