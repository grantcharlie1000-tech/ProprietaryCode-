import subprocess

import pytest

from agentvault import crypto
from agentvault.errors import VaultCorruptError


def _git(root, *a):
    return subprocess.run(["git", "-C", str(root), *a], capture_output=True, text=True)


def test_lock_encrypts_and_unlock_restores_exactly(installed, cli):
    project = installed["project"]
    before = {p.relative_to(project).as_posix(): p.read_bytes()
              for p in project.rglob("*.py") if ".git" not in p.parts}
    r = cli("lock", "calc/core.py", "calc/cli.py")
    assert "encrypted 2" in r.stdout
    # plaintext gone, ciphertext present and unreadable as source
    assert not (project / "calc" / "core.py").exists()
    enc = (project / "calc" / "core.py.avenc").read_bytes()
    assert b"def " not in enc and b"mean" not in enc and enc[:4] == b"AVF1"
    # it is git-ignored and the ciphertext is what git tracks
    assert "calc/core.py" in (project / ".gitignore").read_text()
    assert _git(project, "check-ignore", "calc/core.py").returncode == 0
    st = cli.json("locked")
    assert st["locked"] == 2 and st["ciphertext_present"] == 2
    # unlock brings back byte-identical plaintext
    cli("unlock")
    assert (project / "calc" / "core.py").read_bytes() == before["calc/core.py"]
    assert (project / "calc" / "cli.py").read_bytes() == before["calc/cli.py"]


def test_locked_code_is_undecipherable_without_key(installed, cli):
    project = installed["project"]
    cli("lock", "calc/core.py")
    blob = (project / "calc" / "core.py.avenc").read_bytes()
    # wrong key cannot decrypt
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(crypto.new_key(), blob, "x:lock:calc/core.py")
    # a flipped byte is detected, never silently mis-decrypted
    tampered = bytearray(blob)
    tampered[-3] ^= 1
    (project / "calc" / "core.py.avenc").write_bytes(bytes(tampered))
    r = cli("unlock", check=False)
    assert r.returncode == 4


def test_lock_refuses_secret_files(installed, cli):
    (installed["project"] / ".env").write_text("TOKEN=abc123\n")
    r = cli("lock", "--all")
    assert ".env" not in cli.json("locked")["files"]
    assert (installed["project"] / ".env").exists()  # never encrypted/removed


def test_unlock_wrong_agent_rejected(installed, cli):
    cli("lock", "calc/core.py")
    cli("revoke", "codex")
    r = cli("--agent", "codex", "unlock", check=False)
    assert r.returncode == 3


def test_lock_survives_restart_and_verify(installed, cli):
    cli("lock", "calc/core.py", "calc/cli.py")
    assert cli("verify").returncode == 0  # fresh process re-decrypts and checks hashes
    # corrupt a ciphertext -> verify reports it
    enc = installed["project"] / "calc" / "core.py.avenc"
    b = bytearray(enc.read_bytes())
    b[20] ^= 0xFF
    enc.write_bytes(bytes(b))
    assert cli("verify", check=False).returncode == 8


def test_unlock_permanently_stops_encrypting(installed, cli):
    project = installed["project"]
    cli("lock", "calc/core.py")
    cli("unlock", "--permanently")
    assert (project / "calc" / "core.py").exists()
    assert not (project / "calc" / "core.py.avenc").exists()
    assert cli.json("locked")["locked"] == 0
    assert "calc/core.py" not in (project / ".gitignore").read_text()


def test_lock_warns_about_plaintext_already_in_history(installed, cli):
    r = cli("lock", "calc/core.py")  # the fixture committed calc/core.py in plaintext
    assert "already committed in plaintext" in r.stdout
