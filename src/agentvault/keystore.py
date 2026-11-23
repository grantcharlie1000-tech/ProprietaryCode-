"""Owner key storage: how the human owner's master key is protected at rest.

Backends (chosen at install time, changeable later):

``keyring``     OS-native credential store via the optional ``keyring`` package
                (macOS Keychain, Windows Credential Manager, Linux Secret Service/KWallet).
``passphrase``  master key wrapped with an scrypt-derived key; the passphrase is prompted
                for (or read from ``AGENTVAULT_PASSPHRASE`` for automation).
``file``        master key in an owner-only (0600) file. Weakest option; only protects
                against other OS users and accidental commits. Used when nothing else is
                available (e.g. headless Linux without Secret Service).

Independently of the backend, a *recovery slot* wraps the master key with a one-time
recovery key shown at install. That is what makes backups restorable on a new machine.
"""

from __future__ import annotations

import getpass
import json
import os
import sys
from pathlib import Path

from . import crypto
from .errors import AuthError, NotInstalledError, VaultCorruptError
from .paths import secure_write_bytes

KEYRING_SERVICE = "agentvault"
BACKENDS = ("keyring", "passphrase", "file")


def keyring_available() -> bool:
    """True only if an OS keyring is importable *and* a probe round-trip succeeds
    (headless Linux often has a Secret Service backend that fails at use time)."""
    if os.environ.get("AGENTVAULT_DISABLE_KEYRING"):
        return False
    try:
        import keyring  # type: ignore
        from keyring.backends import fail  # type: ignore
    except Exception:
        return False
    try:
        if isinstance(keyring.get_keyring(), fail.Keyring):
            return False
        probe = "probe-" + os.urandom(4).hex()
        keyring.set_password(KEYRING_SERVICE, probe, "ok")
        ok = keyring.get_password(KEYRING_SERVICE, probe) == "ok"
        keyring.delete_password(KEYRING_SERVICE, probe)
        return ok
    except Exception:
        return False


def choose_default_backend() -> str:
    if keyring_available():
        return "keyring"
    if os.environ.get("AGENTVAULT_PASSPHRASE"):
        return "passphrase"
    return "file"


def interactive() -> bool:
    return sys.stdin.isatty() and not os.environ.get("AGENTVAULT_NONINTERACTIVE")


def kcv(master_key: bytes) -> str:
    """Key check value: lets us detect a wrong key without exposing anything useful."""
    return crypto.hmac_hex(master_key, b"agentvault-key-check")[:32]


class Keystore:
    def __init__(self, home: Path):
        self.home = Path(home)
        self.dir = self.home / "keys"
        self.meta_path = self.dir / "keystore.json"
        self.file_key_path = self.dir / "master.key"

    # -- metadata ------------------------------------------------------------------------
    def exists(self) -> bool:
        return self.meta_path.exists()

    def load_meta(self) -> dict:
        if not self.meta_path.exists():
            raise NotInstalledError(
                f"no AgentVault keystore at {self.meta_path}; run `agentvault install` first"
            )
        try:
            return json.loads(self.meta_path.read_text())
        except ValueError as exc:
            raise VaultCorruptError(f"keystore metadata is corrupted: {exc}") from None

    def save_meta(self, meta: dict) -> None:
        secure_write_bytes(self.meta_path, json.dumps(meta, indent=2, sort_keys=True).encode())

    # -- creation ------------------------------------------------------------------------
    def create(self, backend: str, install_id: str, passphrase: str | None = None,
               scrypt_params: dict | None = None) -> tuple[bytes, str]:
        """Create a new master key. Returns ``(master_key, recovery_key)``."""
        if backend not in BACKENDS:
            raise ValueError(f"unknown keystore backend {backend!r}")
        mk = crypto.new_key()
        rk = crypto.new_recovery_key()
        rsalt = os.urandom(16)
        rkek = crypto.hkdf(crypto.normalize_recovery_key(rk).encode(), "agentvault/recovery", rsalt)
        meta = {
            "version": 1,
            "install_id": install_id,
            "backend": backend,
            "kcv": kcv(mk),
            "slots": {
                "recovery": {"salt": crypto.b64e(rsalt), "wrapped": crypto.wrap_key(rkek, mk, "recovery")}
            },
        }
        self._store_owner(meta, mk, backend, passphrase, scrypt_params)
        self.save_meta(meta)
        return mk, rk

    def _store_owner(self, meta: dict, mk: bytes, backend: str, passphrase: str | None,
                     scrypt_params: dict | None) -> None:
        meta["backend"] = backend
        meta["slots"].pop("passphrase", None)
        if backend == "keyring":
            import keyring  # type: ignore

            keyring.set_password(KEYRING_SERVICE, f"master:{meta['install_id']}", crypto.b64e(mk))
        elif backend == "passphrase":
            pw = passphrase or self._prompt_new_passphrase()
            salt = os.urandom(16)
            params = scrypt_params or self._scrypt_params()
            kek = crypto.scrypt_kdf(pw, salt, params)
            meta["slots"]["passphrase"] = {
                "salt": crypto.b64e(salt),
                "params": params,
                "wrapped": crypto.wrap_key(kek, mk, "passphrase"),
            }
        elif backend == "file":
            secure_write_bytes(self.file_key_path, crypto.b64e(mk).encode())
        # Only after the new backend holds the key is the old key file removed.
        if backend != "file" and self.file_key_path.exists():
            self.file_key_path.unlink()

    @staticmethod
    def _scrypt_params() -> dict:
        # Tests may lower the cost; production default is n=2**15 (~100ms, 32 MiB).
        n = int(os.environ.get("AGENTVAULT_SCRYPT_N", crypto.DEFAULT_SCRYPT["n"]))
        return {"n": n, "r": 8, "p": 1}

    @staticmethod
    def _prompt_new_passphrase() -> str:
        env = os.environ.get("AGENTVAULT_PASSPHRASE")
        if env:
            return env
        if not interactive():
            raise AuthError("passphrase backend needs AGENTVAULT_PASSPHRASE or an interactive terminal")
        while True:
            a = getpass.getpass("New AgentVault passphrase: ")
            if len(a) < 10:
                print("Use at least 10 characters.", file=sys.stderr)
                continue
            if a == getpass.getpass("Repeat passphrase: "):
                return a
            print("Passphrases did not match.", file=sys.stderr)

    # -- unlock --------------------------------------------------------------------------
    def unlock(self, passphrase: str | None = None) -> bytes:
        meta = self.load_meta()
        backend = meta.get("backend")
        mk: bytes | None = None
        if backend == "keyring":
            try:
                import keyring  # type: ignore

                val = keyring.get_password(KEYRING_SERVICE, f"master:{meta['install_id']}")
            except Exception as exc:
                raise AuthError(f"OS keyring unavailable: {exc}") from None
            if not val:
                raise AuthError("master key not found in OS keyring; use `agentvault recover`")
            mk = crypto.b64d(val)
        elif backend == "file":
            if not self.file_key_path.exists():
                raise AuthError("master key file missing; use `agentvault recover`")
            mk = crypto.b64d(self.file_key_path.read_text().strip())
        elif backend == "passphrase":
            pw = passphrase or os.environ.get("AGENTVAULT_PASSPHRASE")
            if not pw:
                if not interactive():
                    raise AuthError("vault is locked: set AGENTVAULT_PASSPHRASE or run interactively")
                pw = getpass.getpass("AgentVault passphrase: ")
            slot = meta["slots"]["passphrase"]
            kek = crypto.scrypt_kdf(pw, crypto.b64d(slot["salt"]), slot["params"])
            try:
                mk = crypto.unwrap_key(kek, slot["wrapped"], "passphrase")
            except VaultCorruptError:
                raise AuthError("wrong passphrase") from None
        else:
            raise VaultCorruptError(f"unknown keystore backend {backend!r}")
        if not crypto.consteq(kcv(mk), meta["kcv"]):
            raise AuthError("master key check failed (wrong key for this vault)")
        return mk

    def unlock_with_recovery(self, recovery_key: str) -> bytes:
        meta = self.load_meta()
        slot = meta["slots"]["recovery"]
        rkek = crypto.hkdf(crypto.normalize_recovery_key(recovery_key).encode(), "agentvault/recovery",
                           crypto.b64d(slot["salt"]))
        try:
            mk = crypto.unwrap_key(rkek, slot["wrapped"], "recovery")
        except VaultCorruptError:
            raise AuthError("invalid recovery key") from None
        if not crypto.consteq(kcv(mk), meta["kcv"]):
            raise AuthError("recovery key does not match this vault")
        return mk

    def set_backend(self, mk: bytes, backend: str, passphrase: str | None = None,
                    scrypt_params: dict | None = None) -> None:
        meta = self.load_meta()
        old = meta.get("backend")
        self._store_owner(meta, mk, backend, passphrase, scrypt_params)
        self.save_meta(meta)
        if old == "keyring" and backend != "keyring":
            self._delete_keyring(meta["install_id"])

    def destroy(self) -> None:
        try:
            meta = self.load_meta()
            if meta.get("backend") == "keyring":
                self._delete_keyring(meta["install_id"])
        except Exception:
            pass

    @staticmethod
    def _delete_keyring(install_id: str) -> None:
        try:
            import keyring  # type: ignore

            keyring.delete_password(KEYRING_SERVICE, f"master:{install_id}")
        except Exception:
            pass
