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
