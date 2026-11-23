import json
import shutil

import pytest


def test_backup_and_restore_on_fresh_machine(installed, cli, env):
    cli("record", "--kind", "decision", "--title", "Chose SQLite", "--body", "embedded, zero-ops", "--verified")
    bdir = env["tmp"] / "offsite"
    bdir.mkdir()
    r = cli("backup", "create", "--out", bdir)
    bfile = next(bdir.glob("*.avbak"))
    assert b"Chose SQLite" not in bfile.read_bytes()
    assert "backup OK" in cli("backup", "verify", bfile).stdout
    # simulate total loss of the machine's vault and keystore
    shutil.rmtree(env["home"])
    r = cli("status", check=False)
    assert r.returncode == 2
    r = cli("backup", "restore", bfile, check=False)
    assert r.returncode == 3  # no key available without the recovery key
    r = cli("backup", "restore", bfile, "--recovery-key", "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-AAAAA",
            check=False)
    assert r.returncode == 3 and "invalid recovery key" in r.stderr
    cli("backup", "restore", bfile, "--recovery-key", installed["recovery_key"])
    assert "Chose SQLite" in cli("search", "sqlite").stdout
    assert "Chose SQLite" in cli("--agent", "codex", "search", "sqlite").stdout  # grants & tokens restored
    assert cli("verify").returncode == 0


def test_restore_refuses_to_overwrite_without_confirmation(installed, cli, env):
    bfile = env["tmp"] / "b.avbak"
    cli("backup", "create", "--out", bfile)
    r = cli("backup", "restore", bfile, check=False)
    assert r.returncode == 5
    cli("backup", "restore", bfile, "--force", "--yes")
    assert list(env["tmp"].glob("vault.pre-restore-*"))


def test_corrupted_backup_rejected(installed, cli, env):
    bfile = env["tmp"] / "b.avbak"
    cli("backup", "create", "--out", bfile)
    data = bytearray(bfile.read_bytes())
    data[-40] ^= 0xFF
    bfile.write_bytes(bytes(data))
    r = cli("backup", "verify", bfile, check=False)
    assert r.returncode == 4
    bfile.write_bytes(b"garbage")
    assert cli("backup", "verify", bfile, check=False).returncode == 4


def test_recover_owner_access_with_recovery_key(installed, cli, env):
    (env["home"] / "keys" / "master.key").unlink()  # keystore lost
    r = cli("status", check=False)
    assert r.returncode == 3 and "recover" in r.stderr
    cli("recover", "--recovery-key", installed["recovery_key"])
    assert cli("status").returncode == 0


def test_corrupted_knowledge_fails_safely_and_repairs(installed, cli, env):
    cli("record", "--kind", "note", "--title", "first", "--body", "one")
    cli("record", "--kind", "note", "--title", "second", "--body", "two")
    pid = cli.json("status")["project"]
    kf = env["home"] / "projects" / pid / "knowledge.avf"
    corrupt = bytearray(kf.read_bytes())
    corrupt[30] ^= 0xFF
    kf.write_bytes(bytes(corrupt))
    r = cli("context", "anything", check=False)
    assert r.returncode == 4 and "integrity" in r.stderr and "NOT" in r.stderr
    assert kf.read_bytes() == bytes(corrupt)  # never overwritten by a failed read
    r = cli("record", "--kind", "note", "--title", "third", "--body", "x", check=False)
    assert r.returncode == 4 and kf.read_bytes() == bytes(corrupt)
    assert cli("verify", check=False).returncode == 8
    r = cli("verify", "--repair")
    assert "repaired knowledge" in r.stdout
    assert "first" in cli("search", "first").stdout


def test_missing_vault_pieces_fail_safely(installed, cli, env):
    pid = cli.json("status")["project"]
    (env["home"] / "projects" / pid / "knowledge.avf").unlink()
    (env["home"] / "projects" / pid / "knowledge.avf.prev").unlink(missing_ok=True)
    r = cli("context", "x", check=False)
    assert r.returncode == 4 and "missing" in r.stderr
    (env["home"] / "registry.avf").unlink()
    r = cli("verify", check=False)
    assert r.returncode == 4 and "registry" in r.stderr


def test_not_a_project_is_reported(installed, cli, env):
    elsewhere = env["tmp"] / "elsewhere"
    elsewhere.mkdir()
    r = cli("context", "x", cwd=elsewhere, check=False)
    assert r.returncode == 2 and "agentvault init" in r.stderr


def test_concurrent_agents_do_not_lose_writes(installed, env):
    import subprocess, sys, os
    from conftest import SRC

    procs = []
    for i in range(6):
        agent = ["claude-code", "codex", "cursor"][i % 3]
        procs.append(subprocess.Popen(
            [sys.executable, "-m", "agentvault", "--agent", agent, "record", "--kind", "discovery",
             "--title", f"parallel finding {i}", "--body", f"body {i}"],
            cwd=installed["project"], env={**os.environ, "PYTHONPATH": str(SRC)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    for p in procs:
        assert p.wait(timeout=120) == 0, p.stderr.read()
    from agentvault.vault import Vault

    v = Vault(env["home"])
    s = v.owner_session()
    doc = s.store(v.resolve_project(installed["project"])).load("knowledge")
    titles = {e["title"] for e in doc["entries"].values()}
    assert {f"parallel finding {i}" for i in range(6)} <= titles
