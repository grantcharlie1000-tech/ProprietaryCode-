import pytest

from agentvault import crypto
from agentvault.errors import VaultCorruptError
from agentvault.secrets_scan import redact


def test_seal_roundtrip_and_tamper_detection():
    k = crypto.new_key()
    blob = crypto.seal(k, b"hello world" * 100, "ctx")
    assert crypto.open_sealed(k, blob, "ctx") == b"hello world" * 100
    assert b"hello" not in blob
    bad = bytearray(blob)
    bad[-5] ^= 1
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(k, bytes(bad), "ctx")
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(k, blob, "other-ctx")
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(crypto.new_key(), blob, "ctx")
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(k, blob[:10], "ctx")


def test_nonces_are_unique():
    k = crypto.new_key()
    nonces = {crypto.seal(k, b"x", "c")[6:18] for _ in range(200)}
    assert len(nonces) == 200


def test_wrap_unwrap_label_binding():
    kek, key = crypto.new_key(), crypto.new_key()
    w = crypto.wrap_key(kek, key, "label-a")
    assert crypto.unwrap_key(kek, w, "label-a") == key
    with pytest.raises(VaultCorruptError):
        crypto.unwrap_key(kek, w, "label-b")


def test_recovery_key_format_and_normalisation():
    rk = crypto.new_recovery_key()
    assert len(rk) == 47 and rk.count("-") == 7
    assert crypto.normalize_recovery_key(rk.lower().replace("-", " ")) == rk.replace("-", "")


def test_scrypt_deterministic():
    salt = b"s" * 16
    p = {"n": 1024, "r": 8, "p": 1}
    assert crypto.scrypt_kdf("pw", salt, p) == crypto.scrypt_kdf("pw", salt, p) != crypto.scrypt_kdf("pw2", salt, p)


@pytest.mark.parametrize("text,kind", [
    ("key AKIAIOSFODNN7EXAMPLE here", "aws-access-key"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "private-key"),
    ("sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123", "anthropic-key"),
    ("postgres://admin:hunter2pass@db:5432/x", "url-credentials"),
    ("SECRET_TOKEN = 'q8Zr2LpX9vT4mN'", "assigned-secret"),
])
def test_redaction(text, kind):
    red, found = redact(text)
    assert kind in found and "[REDACTED" in red


def test_redaction_leaves_normal_text():
    text = "password = os.environ['DB_PASSWORD']; token handling lives in auth.py"
    red, found = redact(text)
    assert red == text and not found
