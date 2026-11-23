"""Portable inter-process lock based on exclusive file creation.

Works identically on Windows, macOS and Linux without fcntl/msvcrt differences. Stale
locks (holder process gone, or older than ``stale_after`` seconds) are broken safely.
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
    def __init__(self, path: Path, timeout: float = 30.0, stale_after: float = 600.0):
        self.path = Path(path)
        self.timeout = timeout
        self.stale_after = stale_after
        self._held = False

    def acquire(self) -> None:
        deadline = time.monotonic() + self.timeout
        self.path.parent.mkdir(parents=True, exist_ok=True)
        while True:
            try:
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as fh:
                    json.dump({"pid": os.getpid(), "t": time.time()}, fh)
                self._held = True
                return
            except FileExistsError:
                if self._is_stale():
                    try:
                        self.path.unlink()
                    except FileNotFoundError:
                        pass
                    continue
                if time.monotonic() > deadline:
                    raise LockTimeout(f"timed out waiting for lock {self.path}")
                time.sleep(0.05)

    def _is_stale(self) -> bool:
        try:
            info = json.loads(self.path.read_text())
            if not _pid_alive(int(info.get("pid", -1))):
                return True
            return time.time() - float(info.get("t", 0)) > self.stale_after
        except (OSError, ValueError):
            # Unreadable/partially written lock: stale only if old.
            try:
                return time.time() - self.path.stat().st_mtime > 5
            except OSError:
                return False

    def release(self) -> None:
        if self._held:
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
