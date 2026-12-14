import subprocess
import sys
import textwrap

from agentvault.obfuscate import engine


def test_restructure_relocates_internal_modules_and_shards_public_functions(env, project):
    res = engine.protect(project, home=env["home"], seed=101)
    assert res["stats"]["relocated_modules"] >= 1
    assert res["stats"]["sharded_functions"] >= 3
    assert res["stats"]["labyrinth_files"] >= 3

    # Purely internal module `billing/internal_rates.py` was moved into the labyrinth!
    assert not (project / "billing" / "internal_rates.py").exists()
    # Public module `billing/engine.py` remains as a cryptic facade importing from labyrinth shards
    engine_src = (project / "billing" / "engine.py").read_text(encoding="utf-8")
    assert "def add(" not in engine_src
    assert "def mean(" not in engine_src
    assert "import " in engine_src and " as add" in engine_src

    # Tests pass against the restructured maze
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=project, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr

    # Restore brings back `billing/internal_rates.py` byte-exact and removes labyrinth files cleanly
    rep = engine.restore(project, home=env["home"])
    assert (project / "billing" / "internal_rates.py").exists()
    assert rep["removed_labyrinth"]
    assert not any(p.name.startswith("_l") for p in (project / "billing").iterdir())
    assert subprocess.run(["git", "-C", str(project), "status", "--porcelain"], capture_output=True, text=True).stdout.strip() == ""


def test_restructure_respects_dunder_file_and_monkeypatch(env, tmp_path):
    repo = tmp_path / "mp_repo"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "app" / "__init__.py").write_text("from .loader import load_data\n", encoding="utf-8")
    (repo / "app" / "data.txt").write_text("hello-world\n", encoding="utf-8")
    (repo / "app" / "loader.py").write_text(textwrap.dedent("""\
        from pathlib import Path
        def read_raw():
            return (Path(__file__).parent / "data.txt").read_text(encoding="utf-8").strip()
        def load_data():
            return read_raw().upper()
    """), encoding="utf-8")
    (repo / "tests" / "test_loader.py").write_text(textwrap.dedent("""\
        from app import loader
        def test_real():
            assert loader.load_data() == "HELLO-WORLD"
        def test_monkeypatched(monkeypatch):
            monkeypatch.setattr(loader, "read_raw", lambda: "patched")
            assert loader.load_data() == "PATCHED"
    """), encoding="utf-8")
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-qm", "init"],
        check=True,
    )

    res = engine.protect(repo, home=env["home"], seed=55)
    assert res["verification"]["tests"]["status"] == "passed"
    assert (repo / "app" / "loader.py").exists()
    r = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=repo, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
