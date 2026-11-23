"""Cryptographic primitives.

* AES-256-GCM authenticated encryption for every file at rest (``seal`` / ``open_sealed``).
* A context string is bound into the associated data so ciphertext cannot be swapped
  between projects or between file roles without detection.
* scrypt for passphrase-derived keys, HKDF-SHA256 for high-entropy secrets (tokens,
  recovery keys, per-purpose subkeys).

All primitives come from the audited ``cryptography`` package; nothing is hand-rolled.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import zlib
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .errors import VaultCorruptError

MAGIC = b"AVF1"
VERSION = 1
NONCE_LEN = 12
KEY_LEN = 32

DEFAULT_SCRYPT = {"n": 2**15, "r": 8, "p": 1}


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s.encode("ascii"))


def new_key() -> bytes:
    return secrets.token_bytes(KEY_LEN)


def hkdf(secret: bytes, info: str, salt: bytes | None = None, length: int = KEY_LEN) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info.encode()).derive(secret)


def scrypt_kdf(passphrase: str, salt: bytes, params: dict | None = None) -> bytes:
    p = params or DEFAULT_SCRYPT
    return Scrypt(salt=salt, length=KEY_LEN, n=int(p["n"]), r=int(p["r"]), p=int(p["p"])).derive(
        passphrase.encode("utf-8")
    )


def seal(key: bytes, plaintext: bytes, context: str, compress: bool = True) -> bytes:
    """Encrypt ``plaintext`` into the AVF1 envelope."""
    flags = 1 if compress else 0
    body = zlib.compress(plaintext, 6) if compress else plaintext
    header = MAGIC + bytes([VERSION, flags])
    nonce = os.urandom(NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, body, header + context.encode())
    return header + nonce + ct


def open_sealed(key: bytes, blob: bytes, context: str) -> bytes:
    if len(blob) < 6 + NONCE_LEN + 16 or blob[:4] != MAGIC:
        raise VaultCorruptError("not an AgentVault encrypted file (bad magic or truncated)")
    if blob[4] != VERSION:
        raise VaultCorruptError(f"unsupported vault file version {blob[4]}")
    header, nonce, ct = blob[:6], blob[6 : 6 + NONCE_LEN], blob[6 + NONCE_LEN :]
    try:
        body = AESGCM(key).decrypt(nonce, ct, header + context.encode())
    except InvalidTag:
        raise VaultCorruptError(
            "authentication failed: the file is corrupted, was tampered with, or the key is wrong"
        ) from None
    if header[5] & 1:
        try:
            return zlib.decompress(body)
        except zlib.error as exc:  # pragma: no cover - would require a forged valid tag
            raise VaultCorruptError(f"decompression failed: {exc}") from None
    return body


def seal_json(key: bytes, obj: Any, context: str) -> bytes:
    return seal(key, json.dumps(obj, separators=(",", ":"), sort_keys=True).encode(), context)


def open_json(key: bytes, blob: bytes, context: str) -> Any:
    raw = open_sealed(key, blob, context)
    try:
        return json.loads(raw)
    except ValueError as exc:  # pragma: no cover
        raise VaultCorruptError(f"decrypted payload is not valid JSON: {exc}") from None


def wrap_key(kek: bytes, key: bytes, label: str) -> dict:
    nonce = os.urandom(NONCE_LEN)
    return {"nonce": b64e(nonce), "ct": b64e(AESGCM(kek).encrypt(nonce, key, label.encode()))}


def unwrap_key(kek: bytes, wrapped: dict, label: str) -> bytes:
    try:
        return AESGCM(kek).decrypt(b64d(wrapped["nonce"]), b64d(wrapped["ct"]), label.encode())
    except (InvalidTag, KeyError, ValueError):
        raise VaultCorruptError(f"could not unwrap key '{label}' (wrong secret or corrupted slot)") from None


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def hmac_hex(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def consteq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# --- Human-friendly recovery keys -------------------------------------------------------

_RK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # no 0/O/1/I


def new_recovery_key() -> str:
    """40 characters from a 32-symbol alphabet = 200 bits, grouped for transcription."""
    chars = "".join(secrets.choice(_RK_ALPHABET) for _ in range(40))
    return "-".join(chars[i : i + 5] for i in range(0, 40, 5))


def normalize_recovery_key(rk: str) -> str:
    return "".join(c for c in rk.upper() if c in _RK_ALPHABET)
