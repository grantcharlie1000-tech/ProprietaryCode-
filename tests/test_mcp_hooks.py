import json
import os
import subprocess
import sys

from conftest import SRC


def _mcp(agent, cwd, messages):
    p = subprocess.Popen([sys.executable, "-m", "agentvault", "mcp", "--agent", agent] if agent else
                         [sys.executable, "-m", "agentvault", "mcp"], cwd=cwd, stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8",
                         env={**os.environ, "PYTHONPATH": str(SRC)})
    out, err = p.communicate("\n".join(json.dumps(m) for m in messages) + "\n", timeout=120)
    return [json.loads(l) for l in out.splitlines() if l.strip()]


def test_mcp_server_shares_vault_with_cli(installed, cli):
    cli("--agent", "claude-code", "record", "--kind", "convention", "--title", "Money is integer cents",
        "--body", "Never use floats for currency", "--verified")
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18",
                                                                      "capabilities": {}, "clientInfo": {"name": "t"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "agentvault_context",
                                                                       "arguments": {"task": "currency rounding"}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "agentvault_record", "arguments": {
            "kind": "failure", "title": "Rounding bug in invoices", "body": "Fixed by using Decimal", "verified": True}}},
        {"jsonrpc": "2.0", "id": 5, "method": "nope"},
    ]
    res = {r["id"]: r for r in _mcp("cursor", installed["project"], msgs)}
    assert res[1]["result"]["serverInfo"]["name"] == "agentvault"
    assert {t["name"] for t in res[2]["result"]["tools"]} >= {"agentvault_context", "agentvault_record"}
    assert "integer cents" in res[3]["result"]["content"][0]["text"]
    assert res[4]["result"]["isError"] is False
    assert res[5]["error"]["code"] == -32601
    assert "Rounding bug" in cli("--agent", "codex", "search", "rounding invoices").stdout


def test_mcp_unauthorised_agent_gets_error(installed):
    res = _mcp("intruder", installed["project"], [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "agentvault_status", "arguments": {}}}])
    assert res[0]["result"]["isError"] and "not authorised" in res[0]["result"]["content"][0]["text"]


def test_session_start_hook_injects_context(installed, cli, env):
    out = cli("hook", "session-start", "--agent", "claude-code").stdout
    assert "[AgentVault]" in out and "Project structure overview" in out
    elsewhere = env["tmp"] / "nowhere"
    elsewhere.mkdir()
    r = cli("hook", "session-start", "--agent", "claude-code", cwd=elsewhere)
    assert r.returncode == 0 and r.stdout == ""


def test_stop_hook_syncs_and_never_fails(installed, cli, env):
    (installed["project"] / "calc" / "extra.py").write_text("def brand_new_helper():\n    return 1\n")
    cli("hook", "stop", "--agent", "claude-code")
    assert "brand_new_helper" in cli("--agent", "codex", "context", "brand new helper").stdout
    r = cli("hook", "stop", "--agent", "not-authorised")
    assert r.returncode == 0 and "skipped" in r.stderr
