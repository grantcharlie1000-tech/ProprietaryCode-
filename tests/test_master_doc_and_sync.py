import json
import os
import subprocess
import sys
from pathlib import Path

from agentvault import master_doc
from agentvault.obfuscate import engine
from agentvault.paths import is_within


def test_master_doc_comprehensive_and_strictly_outside_git(env, project):
    res = engine.protect(project, home=env["home"], seed=77)
    vault_dir = Path(res["vault_dir"])
    master_p = Path(res["master_doc"])

    assert master_p.exists()
    assert not is_within(vault_dir, project)
    assert not list(project.rglob("MASTER.md"))
    assert not list(project.rglob("manifest.json"))

    txt = master_p.read_text(encoding="utf-8")
    # Architecture, restructuring map, shard table, identifiers, CFF states, original comments & docstrings
    assert "AgentVault Private Master Map" in txt
    assert "billing/internal_rates.py" in txt
    assert "Cross-File Function Shard Ledger" in txt
    assert "tier_discount" in txt and "invoice_total" in txt
    assert "VIP customers above 500 get 15% off" in txt
    assert "Convention: all public functions validate empty inputs" in txt
    assert "Control-Flow Flattening" in txt or "CFF" in txt

    # Per-file deep sheets exist with original annotated source
    files_dir = vault_dir / "files"
    sheets = list(files_dir.glob("*.md"))
    assert len(sheets) >= 4
    combined_sheets = "\n".join(p.read_text(encoding="utf-8") for p in sheets)
    assert "def invoice_total(prices, tax_rate=0.08):" in combined_sheets
    assert "Original Annotated Source" in combined_sheets

    # Local agent pointers exist but are COMPLETELY invisible to git status (via .git/info/exclude)
    assert (project / "CLAUDE.local.md").exists()
    assert (project / ".cursor" / "rules" / "agentvault.mdc").exists()
    porcelain = subprocess.run(["git", "-C", str(project), "status", "--porcelain"], capture_output=True, text=True).stdout
    assert "CLAUDE.local.md" not in porcelain
    assert "agentvault.mdc" not in porcelain


def test_refuses_vault_inside_git_repository(env, project, cli):
    r = cli("protect", "--home", str(project / ".agentvault"), check=False)
    assert r.returncode == 3 and "inside repository" in r.stderr


def test_auto_sync_detects_agent_edits_and_comment_leaks(env, project):
    res = engine.protect(project, home=env["home"], seed=88)
    vault_dir = Path(res["vault_dir"])
    master_p = Path(res["master_doc"])

    # Simulate an agent editing an obfuscated file and accidentally adding a comment
    target_file = project / "billing" / "engine.py"
    target_file.write_text(
        target_file.read_text(encoding="utf-8") + "\n# leaked explanation comment\ndef _v99():\n    return 1\n",
        encoding="utf-8",
    )

    # Run the exact same hook command Claude Code / Codex runs automatically
    src_dir = Path(__file__).resolve().parents[1] / "src"
    e = {**os.environ, "PYTHONPATH": str(src_dir)}
    r = subprocess.run(
        [sys.executable, "-m", "agentvault._auto", "hook-sync", "--note", "added _v99 helper"],
        cwd=project,
        capture_output=True,
        text=True,
        env=e,
    )
    assert r.returncode == 0
    assert "Auto-synced MASTER.md" in r.stdout
    assert "WARNING" in r.stdout and "comment" in r.stdout.lower()

    updated_master = master_p.read_text(encoding="utf-8")
    assert "billing/engine.py" in updated_master
    assert "added _v99 helper" in updated_master
    assert "leaked explanation comment" in updated_master
    assert "_v99" in updated_master
