import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agentvault.obfuscate import engine


def test_cli_exposes_strictly_two_user_facing_commands(env, cli):
    help_txt = cli("--help").stdout
    assert "protect" in help_txt and "restore" in help_txt
    # Obsolete commands must NOT exist
    for removed in ("lock", "unlock", "init", "install", "uninstall", "context", "record", "mcp", "backup", "keystore", "authorize", "revoke"):
        r = cli(removed, check=False)
        assert r.returncode == 2, f"expected '{removed}' to be rejected as invalid subcommand, got {r.returncode}"


def test_protect_and_restore_in_place_end_to_end(env, cli, project):
    orig_engine = (project / "billing" / "engine.py").read_text(encoding="utf-8")
    orig_rates = (project / "billing" / "internal_rates.py").read_text(encoding="utf-8")

    r = cli("protect", "--bench-cmd", f'"{sys.executable}" bench.py', "--perf-tolerance", "0.35", "--bench-runs", "2")
    assert "AgentVault protection complete" in r.stdout
    assert "tests verified      : PASSED" in r.stdout
    assert "benchmark verified" in r.stdout
    assert "Private Master Map" in r.stdout

    # Public code is transformed (comments/docstrings gone, labyrinth created, no encryption)
    assert not list(project.rglob("*.avenc"))
    assert "Convention:" not in (project / "billing" / "engine.py").read_text(encoding="utf-8")
    assert not (project / "billing" / "internal_rates.py").exists()

    # Double-protecting in-place is refused cleanly
    r2 = cli("protect", "--allow-dirty", check=False)
    assert r2.returncode == 7 and "already protected" in r2.stderr

    # Restore brings back exact canonical source and clean git working tree
    rr = cli("restore")
    assert "byte-exact files" in rr.stdout
    assert (project / "billing" / "engine.py").read_text(encoding="utf-8") == orig_engine
    assert (project / "billing" / "internal_rates.py").read_text(encoding="utf-8") == orig_rates
    assert not (project / "CLAUDE.local.md").exists()
    assert subprocess.run(["git", "-C", str(project), "status", "--porcelain"], capture_output=True, text=True).stdout.strip() == ""


def test_protect_out_dir_leaves_repo_untouched_and_clean(env, cli, project):
    before = {p: p.read_bytes() for p in project.rglob("*") if p.is_file() and ".git" not in p.parts}
    out = env["tmp"] / "public_out"
    cli("protect", "--out", str(out))
    after = {p: p.read_bytes() for p in project.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert before == after
    # No local agent pointers in exported public `--out` directory
    assert not (out / "CLAUDE.local.md").exists()
    assert not (out / ".cursor").exists()
    # Exported maze passes all original tests
    t = subprocess.run([sys.executable, "-m", "pytest", "-q"], cwd=out, capture_output=True, text=True)
    assert t.returncode == 0, t.stdout + t.stderr


def test_post_protection_edits_preserved_on_restore(env, cli, project):
    cli("protect", "--level", "standard", "--seed", "123")
    js_path = project / "web" / "util.js"
    js_obf_src = js_path.read_text(encoding="utf-8")
    js_path.write_text(js_obf_src + "\nconst EXTRA_MARKER = 999;\n", encoding="utf-8")

    rep = cli.json("restore")
    assert "web/util.js" in rep["deobfuscated"]
    restored_js = js_path.read_text(encoding="utf-8")
    assert "EXTRA_MARKER = 999" in restored_js and "subtotal" in restored_js

    # --force-snapshot discards post-protection edits
    # Re-protect & test --force-snapshot
    subprocess.run(["git", "-C", str(project), "checkout", "--", "."], check=True)
    cli("protect", "--seed", "123")
    (project / "web" / "util.js").write_text("// edited\n", encoding="utf-8")
    cli("restore", "--force-snapshot")
    assert "computeTotal" in (project / "web" / "util.js").read_text(encoding="utf-8")


def test_failing_tests_refuse_and_leave_repo_untouched(env, cli, project):
    before = (project / "billing" / "engine.py").read_text(encoding="utf-8")
    r = cli("protect", "--test-cmd", f'"{sys.executable}" -c "raise SystemExit(1)"', check=False)
    assert r.returncode == 8
    assert (project / "billing" / "engine.py").read_text(encoding="utf-8") == before


def test_runtime_performance_zero_regression_and_cff_auto_backoff(env, project, monkeypatch):
    # 1. Real wall-clock benchmark on compute-heavy workload: aggressive maze stays fast!
    res = engine.protect(
        project,
        out=env["tmp"] / "perf_out",
        home=env["home"],
        bench_cmd=f'"{sys.executable}" bench.py',
        perf_tolerance=0.25,
        bench_runs=3,
    )
    assert res["verification"]["benchmark"]["passed"] is True

    # 2. Simulated CFF regression triggers automatic CFF backoff & still succeeds cleanly!
    call_seq = iter([0.20, 0.50, 0.20, 0.21])  # 1st attempt regresses, backoff succeeds
    monkeypatch.setattr(engine, "_bench_cmd", lambda *a, **k: next(call_seq))
    res2 = engine.protect(
        project,
        out=env["tmp"] / "perf_backoff",
        home=env["home"],
        bench_cmd="fake-bench",
        perf_tolerance=0.10,
    )
    assert res2["verification"].get("cff_auto_backoff") is True
    assert res2["stats"]["cff_functions"] == 0


def test_dogfood_protect_agentvault_itself_passes_unit_tests(env, tmp_path):
    """Dogfood: aggressively obfuscate AgentVault's own source tree and run its obfuscator tests against it."""
    repo = Path(__file__).resolve().parents[1]
    copy_repo = tmp_path / "av_copy"
    shutil.copytree(repo / "src", copy_repo / "src")
    shutil.copy2(repo / "SKILL.md", copy_repo / "SKILL.md")
    shutil.copy2(repo / "pyproject.toml", copy_repo / "pyproject.toml")

    res = engine.protect(
        copy_repo,
        home=env["home"],
        skip_tests=True,
        allow_dirty=True,
        seed=2026,
        wire_agents=False,
    )
    assert res["stats"]["files_transformed"] >= 8
    assert res["stats"]["identifiers_renamed"] >= 50
    assert res["stats"]["cff_functions"] >= 1

    # Import obfuscated agentvault and run Python + JS obfuscator test suites against it!
    e = {**os.environ, "PYTHONPATH": str(copy_repo / "src")}
    which = subprocess.run(
        [sys.executable, "-c", "import agentvault.obfuscate.python_obf as m; print(m.__file__)"],
        env=e,
        capture_output=True,
        text=True,
    )
    assert which.returncode == 0, which.stderr
    assert str(copy_repo) in which.stdout

    r = subprocess.run(
        [
            sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
            str(repo / "tests" / "test_python_obf.py"),
            str(repo / "tests" / "test_js_obf.py"),
        ],
        cwd=tmp_path,
        env=e,
        capture_output=True,
        text=True,
    )
    assert r.returncode == 0, r.stdout[-2500:] + r.stderr[-1500:]
