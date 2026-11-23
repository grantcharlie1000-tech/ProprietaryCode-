"""Encrypted, integrity-checked backups and recovery.

Backup file layout (``.avbak``)::

    b"AVBK1\\n" | u32 header length | header JSON | AES-256-GCM sealed tar.gz

The header is plaintext but contains only the install id, the key-check value and the
*recovery slot* (master key wrapped by the recovery key). The archive is encrypted with
a key derived from the master key, so a backup can be restored on a fresh machine with
just the recovery key, or on the same machine with the normal owner unlock.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import tarfile
import time
from pathlib import Path

from . import crypto
from .errors import AuthError, ConfirmationRequired, VaultCorruptError
from .keystore import Keystore, kcv
from .paths import secure_mkdir, secure_write_bytes

MAGIC = b"AVBK1\n"
EXCLUDE_DIRS = {"backups", "locks"}
EXCLUDE_FILES = {"master.key"}


def _members(home: Path):
    for dp, dns, fns in os.walk(home):
        rel_dir = Path(dp).relative_to(home)
        if rel_dir.parts and rel_dir.parts[0] in EXCLUDE_DIRS:
            dns[:] = []
            continue
        dns[:] = [d for d in dns if not (not rel_dir.parts and d in EXCLUDE_DIRS)]
        for fn in fns:
            if fn in EXCLUDE_FILES or fn.endswith(".tmp") or fn == ".lock":
                continue
            yield (rel_dir / fn).as_posix()


def create(vault, mk: bytes, out: Path | None = None) -> Path:
    with vault._registry_lock():  # registry changes (authorize/revoke/init) can't tear the backup
        return _create(vault, mk, out)


def _create(vault, mk: bytes, out: Path | None) -> Path:
    home = vault.home
    meta = vault.keystore.load_meta()
    files = sorted(_members(home))
    manifest = {}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for rel in files:
            data = (home / rel).read_bytes()
            manifest[rel] = crypto.sha256_hex(data)
            info = tarfile.TarInfo(rel)
            info.size, info.mtime, info.mode = len(data), int(time.time()), 0o600
            tar.addfile(info, io.BytesIO(data))
        mbytes = json.dumps(manifest, sort_keys=True).encode()
        info = tarfile.TarInfo(".manifest.json")
        info.size = len(mbytes)
        tar.addfile(info, io.BytesIO(mbytes))
    created = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    header = {"version": 1, "install_id": meta["install_id"], "kcv": meta["kcv"], "created": created,
              "files": len(files), "recovery": meta["slots"]["recovery"], "backend": meta["backend"]}
    bkey = crypto.hkdf(mk, "agentvault/backup", meta["install_id"].encode())
    sealed = crypto.seal(bkey, buf.getvalue(), f"backup:{meta['install_id']}:{created}", compress=False)
    hb = json.dumps(header, sort_keys=True).encode()
    out = Path(out) if out else home / "backups" / f"agentvault-{created}.avbak"
    if out.is_dir():
        out = out / f"agentvault-{created}.avbak"
    secure_write_bytes(out, MAGIC + struct.pack(">I", len(hb)) + hb + sealed)
    vault.audit.record("owner", "backup", files=len(files), out=str(out))
    return out


def read_header(path: Path) -> tuple[dict, bytes]:
    raw = Path(path).read_bytes()
    if not raw.startswith(MAGIC) or len(raw) < len(MAGIC) + 4:
        raise VaultCorruptError(f"{path} is not an AgentVault backup")
    (hl,) = struct.unpack(">I", raw[len(MAGIC):len(MAGIC) + 4])
    try:
        header = json.loads(raw[len(MAGIC) + 4:len(MAGIC) + 4 + hl])
    except ValueError:
        raise VaultCorruptError("backup header is corrupted") from None
    return header, raw[len(MAGIC) + 4 + hl:]


def _master_from_header(header: dict, recovery_key: str | None, mk: bytes | None) -> bytes:
    if mk is not None and crypto.consteq(kcv(mk), header["kcv"]):
        return mk
    if not recovery_key:
        raise AuthError("this backup belongs to a different vault key; supply --recovery-key")
    slot = header["recovery"]
    rkek = crypto.hkdf(crypto.normalize_recovery_key(recovery_key).encode(), "agentvault/recovery",
                       crypto.b64d(slot["salt"]))
    try:
        key = crypto.unwrap_key(rkek, slot["wrapped"], "recovery")
    except VaultCorruptError:
        raise AuthError("invalid recovery key for this backup") from None
    if not crypto.consteq(kcv(key), header["kcv"]):
        raise AuthError("recovery key does not match this backup")
    return key


def open_archive(path: Path, recovery_key: str | None = None, mk: bytes | None = None) -> tuple[dict, dict, bytes]:
    header, sealed = read_header(path)
    master = _master_from_header(header, recovery_key, mk)
    bkey = crypto.hkdf(master, "agentvault/backup", header["install_id"].encode())
    tgz = crypto.open_sealed(bkey, sealed, f"backup:{header['install_id']}:{header['created']}")
    contents: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(tgz), mode="r:gz") as tar:
        for m in tar.getmembers():
            if not m.isfile() or m.name.startswith("/") or ".." in Path(m.name).parts:
                raise VaultCorruptError(f"unsafe path in backup: {m.name}")
            contents[m.name] = tar.extractfile(m).read()  # type: ignore[union-attr]
    manifest = json.loads(contents.pop(".manifest.json"))
    for rel, digest in manifest.items():
        if rel not in contents or crypto.sha256_hex(contents[rel]) != digest:
            raise VaultCorruptError(f"backup content check failed for {rel}")
    return header, contents, master


def verify(path: Path, recovery_key: str | None = None, mk: bytes | None = None) -> dict:
    header, contents, _ = open_archive(path, recovery_key, mk)
    return {"created": header["created"], "files": len(contents), "install_id": header["install_id"]}


def restore(vault, path: Path, recovery_key: str | None = None, mk: bytes | None = None,
            backend: str | None = None, passphrase: str | None = None, force: bool = False,
            confirm: bool = False) -> dict:
    header, contents, master = open_archive(path, recovery_key, mk)
    home = vault.home
    moved = None
    if home.exists() and any(home.iterdir()):
        if not (force and confirm):
            raise ConfirmationRequired(f"{home} already contains a vault; pass --force --yes to replace it "
                                       "(the existing vault is moved aside, not deleted)")
        moved = home.with_name(home.name + f".pre-restore-{int(time.time())}")
        shutil.move(str(home), str(moved))
    secure_mkdir(home)
    for rel, data in contents.items():
        secure_write_bytes(home / rel, data)
    for d in ("locks", "backups", "projects", "agents", "paths"):
        secure_mkdir(home / d)
    ks = Keystore(home)
    ks.set_backend(master, backend or ("file" if header["backend"] == "file" else header["backend"]), passphrase)
    vault.audit.record("owner", "backup-restore", files=len(contents), moved_aside=str(moved) if moved else None)
    return {"files": len(contents), "moved_aside": str(moved) if moved else None, "created": header["created"]}
