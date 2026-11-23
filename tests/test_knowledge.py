import time

from agentvault import knowledge


def _doc():
    return {"entries": {}}


def test_dedup_identical_and_same_title():
    d = _doc()
    a = knowledge.record(d, kind="convention", title="Use snake_case", body="All modules", actor="x")
    b = knowledge.record(d, kind="convention", title="Use snake_case", body="All modules", actor="y")
    assert a["id"] == b["id"] and b["action"] == "unchanged"
    c = knowledge.record(d, kind="convention", title="use   SNAKE_case", body="All modules and tests", actor="y")
    assert c["id"] == a["id"] and c["action"] == "updated"
    e = d["entries"][a["id"]]
    assert e["revision"] == 2 and e["history"][0]["body"] == "All modules"
    assert len(d["entries"]) == 1


def test_stable_key_updates_instead_of_duplicating():
    d = _doc()
    a = knowledge.record(d, kind="build", title="Build v1", body="make", actor="x", key="build:main")
    b = knowledge.record(d, kind="build", title="Build v2", body="ninja", actor="x", key="build:main")
    assert a["id"] == b["id"] and d["entries"][a["id"]]["body"] == "ninja"


def test_provenance_and_confidence():
    d = _doc()
    r = knowledge.record(d, kind="discovery", title="Cache is LRU", body="b", actor="agent:codex")
    e = d["entries"][r["id"]]
    assert e["confidence"] == 0.6 and not e["verified"]
    knowledge.record(d, kind="discovery", title="Cache is LRU", body="b", actor="agent:cursor", verified=True,
                     evidence="pytest")
    assert e["verified"] and e["confidence"] == 0.9
    assert [p["actor"] for p in e["provenance"]] == ["agent:codex", "agent:cursor"]


def test_staleness_detection(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n")
    d = _doc()
    r = knowledge.record(d, kind="symbol", title="x is one", body="b", actor="x", root=tmp_path, paths=["a.py"])
    assert knowledge.mark_stale(d, tmp_path) == []
    (tmp_path / "a.py").write_text("x = 2\n")
    assert knowledge.mark_stale(d, tmp_path) == [r["id"]]
    assert "STALE" in knowledge.render_entry(d["entries"][r["id"]])
    knowledge.record(d, kind="symbol", title="x is one", body="b2", actor="x", root=tmp_path, paths=["a.py"],
                     verified=True)
    assert not d["entries"][r["id"]]["stale"]


def test_search_ranks_relevant_and_respects_paths():
    d = _doc()
    knowledge.record(d, kind="failure", title="Login timeout under load", body="Session pool exhausted; raise pool size",
                     actor="x", paths=["auth/session.py"], verified=True)
    knowledge.record(d, kind="note", title="Colour palette", body="Brand colours live in theme.css", actor="x")
    knowledge.record(d, kind="decision", title="Use Postgres", body="Chosen for JSONB support", actor="x")
    hits = knowledge.search(d, "fix login session timeout", paths=["auth/session.py"])
    assert hits[0][1]["title"] == "Login timeout under load"
    assert all(h[1]["title"] != "Colour palette" for h in hits)


def test_low_confidence_hidden_and_forget():
    d = _doc()
    r = knowledge.record(d, kind="note", title="maybe flaky", body="guess", actor="x", confidence=0.1)
    assert knowledge.search(d, "flaky") == []
    r2 = knowledge.record(d, kind="note", title="definitely flaky test", body="seen", actor="x", verified=True)
    assert knowledge.forget(d, r2["id"], "owner")
    assert knowledge.search(d, "flaky", min_confidence=0) and all(
        h[1]["id"] != r2["id"] for h in knowledge.search(d, "flaky", min_confidence=0))


def test_tokenizer_splits_identifiers():
    t = knowledge.tokens("parseHTTPResponse load_config")
    assert {"parse", "http", "response", "load", "config"} <= set(t)


def test_context_budget_and_persistence_across_restarts(installed, cli):
    for i in range(3):
        cli("record", "--kind", "discovery", "--title", f"Finding {i} about mean computation",
            "--body", "mean() divides the running total by len(values). " * 5, "--paths", "calc/core.py")
    # write the rest in-process for speed, then read back from fresh processes ("agent restart")
    from agentvault.vault import Vault
    from agentvault import core

    v = Vault(installed["home"])
    s = v.agent_session("claude-code")
    pid = v.resolve_project(installed["project"])
    for i in range(3, 40):
        core.record(s, pid, installed["project"], kind="discovery", title=f"Finding {i} about mean computation",
                    body="mean() divides the running total by len(values). " * 5, paths=["calc/core.py"])
    out = cli("--agent", "codex", "context", "change mean computation", "--budget", "300").stdout
    assert knowledge.approx_tokens(out) <= 330
    assert "more matching entries omitted" in out
    assert cli.json("--agent", "cursor", "status")["entries"] >= 40


def test_knowledge_updated_after_modification_via_sync(installed, cli):
    p = installed["project"]
    cli("--agent", "claude-code", "record", "--kind", "symbol", "--title", "add() returns a+b",
        "--body", "simple", "--paths", "calc/core.py", "--verified")
    core_py = p / "calc" / "core.py"
    core_py.write_text(core_py.read_text() + "\n\ndef subtract(a, b):\n    return a - b\n")
    res = cli.json("--agent", "claude-code", "sync")
    assert "calc/core.py" in res["changed"] and len(res["stale"]) == 1
    ctx = cli("--agent", "codex", "context", "subtract numbers", "--paths", "calc/core.py").stdout
    assert "subtract" in ctx  # new symbol indexed
    assert "STALE" in cli("search", "add returns").stdout
