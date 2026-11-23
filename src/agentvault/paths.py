"""Platform detection and the location of AgentVault's local application directory.

The vault is *always* stored outside any project repository. The default location is
per-OS and per-user; it can be overridden with ``AGENTVAULT_HOME`` (used by tests and by
people who keep data on an encrypted volume).
"""

from __future__ import annotations

import os
import platform
import sys
from pathlib import Path


def os_name() -> str:
    """Return one of ``linux``, ``macos``, ``windows`` (or the raw platform name)."""
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    if sys.platform.startswith("linux"):
        return "linux"
    return platform.system().lower() or sys.platform


def default_home() -> Path:
    env = os.environ.get("AGENTVAULT_HOME")
    if env:
        return Path(env).expanduser().resolve()
    osn = os_name()
    if osn == "windows":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "AgentVault"
    if osn == "macos":
        return Path.home() / "Library" / "Application Support" / "AgentVault"
    base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "agentvault"


def user_home() -> Path:
    """Home directory used for agent configuration (overridable for tests)."""
    env = os.environ.get("AGENTVAULT_USER_HOME")
    return Path(env).expanduser() if env else Path.home()


def find_git_root(start: Path) -> Path | None:
    cur = start.resolve()
    for p in [cur, *cur.parents]:
        if (p / ".git").exists():
            return p
    return None


def is_within(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def secure_mkdir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    if os_name() != "windows":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def replace_file(src: Path, dst: Path, attempts: int = 40) -> None:
    """``os.replace`` with retries: on Windows a concurrent reader holding the target open
    makes the rename fail transiently with PermissionError."""
    import time

    for i in range(attempts):
        try:
            os.replace(src, dst)
            return
        except PermissionError:
            if i == attempts - 1 or os_name() != "windows":
                raise
            time.sleep(0.025 * (i + 1))


def secure_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write ``data`` with owner-only permissions (0600 on POSIX).

    On Windows the file inherits the per-user ACL of %LOCALAPPDATA%, which is only
    readable by the user, SYSTEM and administrators.
    """
    if not path.parent.exists():
        secure_mkdir(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0)
    fd = os.open(str(tmp), flags, 0o600)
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
    if os_name() != "windows":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def keep_previous(path: Path) -> None:
    """Snapshot ``path`` to ``<path>.prev`` atomically while leaving ``path`` in place, so
    concurrent readers never observe a missing file during a write."""
    if not path.exists():
        return
    prev = path.with_name(path.name + ".prev")
    tmp = path.with_name(f".{path.name}.prev.{os.getpid()}.tmp")
    import shutil

    shutil.copyfile(path, tmp)
    if os_name() != "windows":
        os.chmod(tmp, 0o600)
    replace_file(tmp, prev)
