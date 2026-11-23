import time

from agentvault import indexer


def test_python_symbols_imports_graph(project):
    idx = {}
    res = indexer.sync(project, idx)
    assert res["scanned"] >= 6
    core = idx["files"]["calc/core.py"]
    names = {s["name"]: s for s in core["symbols"]}
    assert names["stats"]["calls"] and "mean" in names["stats"]["calls"]
    assert names["add"]["sig"] == "(a, b)"
    deps = idx["graph"]["deps"]
    assert "calc/core.py" in deps["calc/cli.py"]
    assert "calc/cli.py" in idx["graph"]["entrypoints"]
    assert "calc/cli.py" in indexer.reverse_deps(idx, "calc/core.py")
    paths = indexer.call_paths(idx, "stats")
    assert any("mean" in line for line in paths)


def test_js_regex_extraction(project):
    idx = {}
    indexer.sync(project, idx)
    js = idx["files"]["web/util.js"]
    assert any(s["name"] == "shout" for s in js["symbols"]) and js["approximate"]


def test_incremental_sync_only_reparses_changed(project):
    idx = {}
    indexer.sync(project, idx)
    res = indexer.sync(project, idx)
    assert res["changed"] == []
    time.sleep(0.01)
    (project / "calc" / "cli.py").write_text((project / "calc" / "cli.py").read_text() + "\n# touched\n")
    res = indexer.sync(project, idx)
    assert res["changed"] == ["calc/cli.py"]
    (project / "bench.py").unlink()
    res = indexer.sync(project, idx)
    assert res["removed"] == ["bench.py"]


def test_secret_files_are_never_indexed(project):
    (project / ".env").write_text("API_KEY=abc\n")
    (project / "server.pem").write_text("-----BEGIN PRIVATE KEY-----\n")
    idx = {}
    indexer.sync(project, idx)
    assert ".env" not in idx["files"] and "server.pem" not in idx["files"]


def test_commands_detected(project):
    (project / "pyproject.toml").write_text("[build-system]\nrequires=['hatchling']\n[tool.pytest.ini_options]\n")
    cmds = indexer.detect_commands(project)
    assert cmds["test"]["cmd"] == "python -m pytest"


def test_other_languages(tmp_path):
    src = {
        "main.go": 'package main\nimport "fmt"\nfunc main() { fmt.Println(1) }\ntype Server struct{}\n',
        "lib.rs": "pub fn compute(x: i32) -> i32 { x }\npub struct Engine;\n",
        "App.java": "public class App {\n  public static void main(String[] args) {\n  }\n}\n",
    }
    for k, v in src.items():
        (tmp_path / k).write_text(v)
    idx = {}
    indexer.sync(tmp_path, idx)
    assert {s["name"] for s in idx["files"]["main.go"]["symbols"]} == {"main", "Server"}
    assert {s["name"] for s in idx["files"]["lib.rs"]["symbols"]} == {"compute", "Engine"}
    assert "App" in {s["name"] for s in idx["files"]["App.java"]["symbols"]}
