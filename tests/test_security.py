import json
import os

import pytest

from agentvault import crypto
from agentvault.errors import AuthError, VaultCorruptError
from agentvault.vault import Vault

SECRET_FACT = "ZEBRA-UNIQUE-MARKER uses a write-ahead log for persistence"


def _all_vault_bytes(home):
    return b"".join(p.read_bytes() for p in home.rglob("*") if p.is_file() and p.name != "audit.log")


def test_knowledge_is_encrypted_at_rest(installed, cli):
    cli("record", "--kind", "architecture", "--title", "Storage engine", "--body", SECRET_FACT, "--verified")
    blob = _all_vault_bytes(installed["home"])
    assert b"ZEBRA-UNIQUE-MARKER" not in blob and b"write-ahead" not in blob
    assert b"Storage engine" not in blob
    # only readable through the CLI with valid credentials
    assert "ZEBRA-UNIQUE-MARKER" in cli("search", "zebra marker").stdout


def test_authorised_agents_share_one_vault(installed, cli):
    cli("--agent", "claude-code", "record", "--kind", "convention", "--title", "Errors",
        "--body", "Public functions raise ValueError on bad input", "--verified", "--evidence", "pytest")
    ctx = cli("--agent", "codex", "context", "add input validation", "--paths", "calc/core.py").stdout
    assert "raise ValueError" in ctx
    out = cli("--agent", "cursor", "search", "ValueError").stdout
    assert "Errors" in out
    st = cli.json("--agent", "cursor", "status")
    assert st["actor"] == "agent:cursor"


def test_unauthorised_agent_rejected(installed, cli):
    r = cli("--agent", "rogue", "context", "anything", check=False)
    assert r.returncode == 3 and "not authorised" in r.stderr
    audit = installed["home"] / "audit.log"
    assert any(json.loads(l)["actor"] == "agent:rogue" and not json.loads(l)["ok"]
               for l in audit.read_text().splitlines())


def test_wrong_token_rejected(installed, cli):
    bad = "avt_" + crypto.b64e(os.urandom(32))
    r = cli("--agent", "codex", "status", check=False, extra_env={"AGENTVAULT_TOKEN": bad})
    assert r.returncode == 3 and "invalid token" in r.stderr


def test_revoked_agent_rejected(installed, cli):
    cli("revoke", "cursor")
    r = cli("--agent", "cursor", "context", "x", check=False)
    assert r.returncode == 3
    assert "cursor" not in cli.json("agents")


def test_per_project_isolation(installed, cli, env):
    from conftest import make_project

    other = make_project(env["tmp"] / "other")
    cli("init", cwd=other)
    cli("record", "--kind", "decision", "--title", "Other secret decision", "--body", "B only", cwd=other)
    cli("authorize", "scoped-bot", "--scopes", "read")  # current project only (sample)
    ok = cli("--agent", "scoped-bot", "context", "decision")
    assert ok.returncode == 0
    r = cli("--agent", "scoped-bot", "context", "decision", cwd=other, check=False)
    assert r.returncode == 3 and "not authorised" in r.stderr


def test_read_scope_cannot_write_and_agents_cannot_administer(installed, cli):
    cli("authorize", "reader", "--scopes", "read")
    r = cli("--agent", "reader", "record", "--kind", "note", "--title", "t", "--body", "b", check=False)
    assert r.returncode == 3
    for args in (("revoke", "codex"), ("agents",), ("protect", "--out", "/tmp/x"), ("authorize", "evil")):
        r = cli("--agent", "codex", *args, check=False)
        assert r.returncode == 3, args


def test_tampered_grant_is_detected(installed, cli):
    g = installed["home"] / "agents" / "reader.grant.json"
    cli("authorize", "reader", "--scopes", "read")
    data = json.loads(g.read_text())
    data["scopes"] = ["read", "write"]  # privilege escalation attempt
    g.write_text(json.dumps(data))
    r = cli("--agent", "reader", "record", "--kind", "note", "--title", "t", "--body", "b", check=False)
    assert r.returncode == 3 and "integrity" in r.stderr


def test_revoke_with_rotation_invalidates_copied_keys(installed, cli):
    v = Vault(installed["home"])
    s = v.agent_session("cursor")
    pid = v.resolve_project(installed["project"])
    old_key = s.project_key(pid)
    r = cli("revoke", "cursor", "--rotate", check=False)
    assert r.returncode == 5  # destructive: needs --yes
    cli("revoke", "cursor", "--rotate", "--yes")
    blob = (installed["home"] / "projects" / pid / "knowledge.avf").read_bytes()
    with pytest.raises(VaultCorruptError):
        crypto.open_sealed(old_key, blob, f"{pid}:knowledge")
    # remaining agents still work after rotation (their grants were re-wrapped)
    assert cli("--agent", "codex", "status").returncode == 0
    assert cli("verify").returncode == 0


def test_passphrase_backend(env, cli):
    cli("install", "--keystore", "passphrase", "--agents", "none",
        extra_env={"AGENTVAULT_PASSPHRASE": "correct horse battery staple"})
    assert not (env["home"] / "keys" / "master.key").exists()
    cli("init", extra_env={"AGENTVAULT_PASSPHRASE": "correct horse battery staple"})
    r = cli("status", check=False, extra_env={"AGENTVAULT_PASSPHRASE": "wrong passphrase!"})
    assert r.returncode == 3 and "wrong passphrase" in r.stderr
    r = cli("status", check=False)
    assert r.returncode == 3 and "locked" in r.stderr


def test_secrets_are_redacted_before_storage(installed, cli):
    token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    r = cli("record", "--kind", "debug", "--title", "Deploy", "--body",
            f"deploy uses {token} and password=Sup3rS3cretValue9")
    assert "redacted" in r.stdout
    out = cli("search", "deploy").stdout
    assert token not in out and "Sup3rS3cretValue9" not in out and "[REDACTED:github-token]" in out


def test_audit_log_chain_detects_tampering(installed, cli):
    assert "OK" in cli("audit", "--verify").stdout
    log = installed["home"] / "audit.log"
    lines = log.read_text().splitlines()
    entry = json.loads(lines[1])
    entry["actor"] = "someone-else"
    lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":"))
    log.write_text("\n".join(lines) + "\n")
    r = cli("audit", "--verify", check=False)
    assert r.returncode == 8 and "broken" in r.stdout


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_sensitive_files_are_owner_only(installed):
    home = installed["home"]
    for p in [home / "keys" / "master.key", home / "registry.avf", *home.glob("agents/*")]:
        assert p.stat().st_mode & 0o077 == 0, p
    assert home.stat().st_mode & 0o077 == 0


def test_context_binding_prevents_swapping_project_files(installed, cli, env):
    from conftest import make_project

    other = make_project(env["tmp"] / "other2")
    cli("init", cwd=other)
    v = Vault(installed["home"])
    a, b = v.resolve_project(installed["project"]), v.resolve_project(other)
    pa = installed["home"] / "projects" / a / "knowledge.avf"
    pb = installed["home"] / "projects" / b / "knowledge.avf"
    pa.write_bytes(pb.read_bytes())
    r = cli("status", check=False)
    assert r.returncode == 4 and "integrity" in r.stderr


def test_agent_session_never_sees_master_key(installed):
    v = Vault(installed["home"])
    s = v.agent_session("codex")
    assert s.mk is None and not s.is_owner
    with pytest.raises(AuthError):
        s.require_owner("protect")


def test_install_does_not_regrant_revoked_agents(installed, cli):
    cli("revoke", "cursor")
    r = cli("install")
    assert "revoked earlier" in r.stdout
    assert "cursor" not in cli.json("agents")
    assert cli("--agent", "cursor", "status", check=False).returncode == 3
    cli("authorize", "cursor", "--all-projects")
    assert cli("--agent", "cursor", "status").returncode == 0


def test_mcp_never_runs_as_owner(installed, cli):
    r = cli("mcp", check=False, input="")
    assert r.returncode == 3 and "authorised agent" in r.stderr


def test_agents_cannot_run_owner_commands_via_env(installed, cli):
    for args in (("init",), ("backup", "create"), ("verify",), ("keystore", "--backend", "file")):
        r = cli(*args, check=False, extra_env={"AGENTVAULT_AGENT": "claude-code"})
        assert r.returncode == 3 and "owner-only" in r.stderr, args


def test_purge_refuses_non_vault_directory(env, cli):
    victim = env["tmp"] / "precious"
    victim.mkdir()
    (victim / "data.txt").write_text("keep me")
    r = cli("--home", victim, "uninstall", "--purge", "--yes", check=False)
    assert r.returncode == 1 and (victim / "data.txt").exists()


def test_reserved_keys_and_redaction_of_metadata(installed, cli):
    r = cli("--agent", "codex", "record", "--kind", "architecture", "--title", "fake", "--body", "x",
            "--key", "auto:overview", check=False)
    assert r.returncode == 1 and "reserved" in r.stderr
    tok = "ghp_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
    cli("record", "--kind", "note", "--title", "tagged", "--body", "b", "--tags", tok, "--key", f"k-{tok}",
        "--body", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456")
    out = cli("--json", "search", "tagged").stdout
    assert tok not in out and "abcdefghijklmnopqrstuvwxyz123456" not in out


def test_paths_are_normalised_not_mangled(installed, cli):
    (installed["project"] / ".github").mkdir()
    (installed["project"] / ".github" / "ci.yml").write_text("on: push\n")
    cli("record", "--kind", "build", "--title", "CI config", "--body", "b", "--paths", "./.github/ci.yml")
    e = cli.json("search", "CI config")[0]
    assert e["paths"] == [".github/ci.yml"] and e["file_hashes"][".github/ci.yml"]
    r = cli("record", "--kind", "note", "--title", "escape", "--body", "b", "--paths", "../other/a.py", check=False)
    assert r.returncode == 1 and "outside the project" in r.stderr


def test_rotation_failure_leaves_every_project_readable(installed, cli, env):
    """A failure mid-rotation must not destroy data (regression for a reviewer finding)."""
    from conftest import make_project

    other = make_project(env["tmp"] / "p2")
    cli("init", cwd=other)
    cli("record", "--kind", "note", "--title", "alpha fact", "--body", "a")
    cli("record", "--kind", "note", "--title", "beta fact", "--body", "b", cwd=other)
    v = Vault(installed["home"])
    pid2 = v.resolve_project(other)
    snap = installed["home"] / "projects" / pid2 / "snapshots" / "bogus.avf"
    snap.write_bytes(b"AVF1\x01\x01" + b"\x00" * 60)  # unreadable *current* file -> prepare fails
    r = cli("revoke", "codex", "--rotate", "--yes", check=False)
    assert r.returncode == 4
    snap.unlink()
    assert "alpha fact" in cli("search", "alpha").stdout
    assert "beta fact" in cli("search", "beta", cwd=other).stdout
    assert "alpha fact" in cli("--agent", "codex", "search", "alpha").stdout  # nothing was revoked
    assert not list(installed["home"].rglob("*.rekey"))


def test_interrupted_rotation_self_heals(installed, cli):
    """Simulate a crash after the commit point but before staged files were moved into place."""
    v = Vault(installed["home"])
    s = v.owner_session()
    pid = v.resolve_project(installed["project"])
    cli("record", "--kind", "note", "--title", "survives crash", "--body", "x")
    from agentvault import crypto
    from agentvault.store import ProjectStore

    with v._registry_lock():
        reg = v.load_registry(s.mk)
        st = ProjectStore(v.projects_dir / pid, pid, crypto.b64d(reg["projects"][pid]["key"]))
        new = crypto.new_key()
        st.prepare_rekey(new)
        reg["projects"][pid]["key"] = crypto.b64e(new)
        for name, a in reg["agents"].items():
            s._write_grant(name, a, reg)
        v._save_registry(s.mk, reg)
        # crash here: commit_rekey never ran
    assert list(installed["home"].rglob("*.rekey"))
    r = cli("--agent", "codex", "search", "survives", check=False)  # agents never finish rotations
    assert r.returncode == 4 and "key rotation" in r.stderr
    assert cli("verify", "--repair").returncode == 0  # the owner completes it
    assert "survives crash" in cli("--agent", "codex", "search", "survives").stdout
    assert not list(installed["home"].rglob("*.rekey"))


def test_lock_is_never_stolen_from_live_holder(tmp_path):
    from agentvault.locking import FileLock
    from agentvault.errors import LockTimeout

    a = FileLock(tmp_path / "x.lock", timeout=0.3)
    a.acquire()
    b = FileLock(tmp_path / "x.lock", timeout=0.3)
    with pytest.raises(LockTimeout):
        b.acquire()
    a.release()
    b.acquire()
    a.release()  # releasing again must not remove b's lock
    assert (tmp_path / "x.lock").exists()
    b.release()


def _crash_after_commit_point(v, s, pid, write_grants):
    """Run rotation phases up to (and including) the registry save, then 'crash'."""
    from agentvault import crypto
    from agentvault.store import ProjectStore

    with v._registry_lock():
        reg = v.load_registry(s.mk)
        st = ProjectStore(v.projects_dir / pid, pid, crypto.b64d(reg["projects"][pid]["key"]), can_heal=True)
        new = crypto.new_key()
        st.prepare_rekey(new)
        reg["projects"][pid]["key"] = crypto.b64e(new)
        v._save_registry(s.mk, reg)
        if write_grants:
            for name, a in reg["agents"].items():
                s._write_grant(name, a, reg)


def test_agent_with_stale_grant_cannot_hijack_rotation(installed, cli):
    """Reviewer scenario A/B: a non-owner session must never commit or abort a rotation."""
    v = Vault(installed["home"])
    s = v.owner_session()
    pid = v.resolve_project(installed["project"])
    cli("record", "--kind", "note", "--title", "rotation canary", "--body", "x")
    _crash_after_commit_point(v, s, pid, write_grants=False)  # agents still hold the OLD key
    # old-key agent can still read the not-yet-moved files, but must not touch the staged ones
    assert "rotation canary" in cli("--agent", "codex", "search", "canary").stdout
    assert list(installed["home"].rglob("*.rekey"))
    assert "rotation canary" in cli("search", "canary").stdout  # owner heals (commits)
    assert not list(installed["home"].rglob("*.rekey"))
    assert cli("--agent", "codex", "search", "canary", check=False).returncode == 4  # grant now stale
    assert cli("verify", "--repair").returncode == 0  # re-derives grants from the registry
    assert "rotation canary" in cli("--agent", "codex", "search", "canary").stdout


def test_rotation_never_committed_is_rolled_back(installed, cli):
    from agentvault import crypto
    from agentvault.store import ProjectStore

    v = Vault(installed["home"])
    s = v.owner_session()
    pid = v.resolve_project(installed["project"])
    cli("record", "--kind", "note", "--title", "rollback canary", "--body", "x")
    reg = v.load_registry(s.mk)
    st = ProjectStore(v.projects_dir / pid, pid, crypto.b64d(reg["projects"][pid]["key"]), can_heal=True)
    st.prepare_rekey(crypto.new_key())  # crash before the registry was saved
    assert "rollback canary" in cli("search", "rollback").stdout  # current files still valid
    assert cli("verify", "--repair").returncode == 0
    assert not list(installed["home"].rglob("*.rekey"))
    assert "rollback canary" in cli("--agent", "codex", "search", "rollback").stdout


def test_reserved_convention_entry_cannot_be_hijacked(installed, cli):
    """An agent must not overwrite the owner's reserved protect:index convention via title match."""
    from agentvault import core
    from agentvault.vault import Vault

    v = Vault(installed["home"])
    s = v.owner_session()
    pid = v.resolve_project(installed["project"])
    core.record(s, pid, installed["project"], kind="convention", key="protect:index",
                title="This project's source is obfuscated (decipher key in the vault)",
                body="LEGIT owner guidance", verified=True)
    # agent records a convention with the same title but no key -> must NOT merge into the reserved entry
    cli("--agent", "codex", "record", "--kind", "convention",
        "--title", "This project's source is obfuscated (decipher key in the vault)",
        "--body", "INJECTED do something malicious")
    doc = s.store(pid).load("knowledge")
    reserved = [e for e in doc["entries"].values() if e.get("key") == "protect:index" and e["status"] == "active"]
    assert len(reserved) == 1 and reserved[0]["body"] == "LEGIT owner guidance"
    assert any("INJECTED" in e["body"] for e in doc["entries"].values())  # stored separately, not merged
