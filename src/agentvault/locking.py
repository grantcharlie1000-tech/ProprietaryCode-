"""Portable inter-process lock based on exclusive file creation.

Works identically on Windows, macOS and Linux without fcntl/msvcrt differences. Stale
locks (holder process no longer running) are broken safely; live holders never are.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from .errors import LockTimeout


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "nt":  # pragma: no cover - exercised on Windows CI
        import ctypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = ctypes.windll.kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            ctypes.windll.kernel32.CloseHandle(handle)
            return True
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class FileLock:
    def __init__(self, path: Path, timeout: float = 60.0):
        self.path = Path(path)
        self.timeout = timeout
        self._held = False
        self._depth = 0
        self._token = ""

    def acquire(self) -> None:
        if self._held:  # re-entrant for the same FileLock instance
            self._depth += 1
            return
        deadline = time.monotonic() + self.timeout
        self.path.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                self._token = os.urandom(8).hex()
                with os.fdopen(fd, "w") as fh:
                    json.dump({"pid": os.getpid(), "t": time.time(), "token": self._token}, fh)
                self._held = True
                return
            except FileExistsError:
                stale = self._stale_token()
                if stale is not None:
                    # Re-check that the lock is still the same stale one before breaking it,
                    # so two waiters cannot both break (and one steal) a fresh lock.
                    if stale == "__unreadable__" or self._read_token() == stale:
                        try:
                            self.path.unlink()
                        except FileNotFoundError:
                            pass
                    continue
                if time.monotonic() > deadline:
                    raise LockTimeout(f"timed out waiting for lock {self.path}")
                time.sleep(0.05)

    def _read_token(self) -> str | None:
        try:
            return json.loads(self.path.read_text()).get("token", "")
        except (OSError, ValueError):
            return None

    def _stale_token(self) -> str | None:
        """Return the lock's token if it is stale (holder process gone), else None.
        A live holder is never considered stale, however long it runs."""
        try:
            info = json.loads(self.path.read_text())
        except (OSError, ValueError):
            try:  # unreadable/partially written lock: stale only if old
                if time.time() - self.path.stat().st_mtime > 5:
                    return "__unreadable__"
            except OSError:
                pass
            return None
        if not _pid_alive(int(info.get("pid", -1))):
            return info.get("token", "")
        return None

    def release(self) -> None:
        if self._held and self._depth:
            self._depth -= 1
            return
        if self._held:
            if self._read_token() == self._token:  # never delete someone else's lock
                try:
                    self.path.unlink()
                except FileNotFoundError:
                    pass
            self._held = False

    def __enter__(self) -> "FileLock":
        self.acquire()
        return self

    def __exit__(self, *exc) -> None:
        self.release()
