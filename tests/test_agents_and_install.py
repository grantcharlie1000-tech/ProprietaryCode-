import json
import os
import subprocess
import sys
from pathlib import Path

from agentvault import agents
from agentvault.obfuscate import engine


def test_global_agent_setup_is_idempotent_and_preserves_user_config(env):
    user = env["user"]
    (user / ".claude" / "settings.json").write_text(
        json.dumps({"model": "custom", "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "echo mine"}]}]}}),
        encoding="utf-8",
    )
    (user / ".codex" / "AGENTS.md").write_text("# My personal rules\nkeep clean\n", encoding="utf-8")

    agents.ensure_global_agents()
    agents.ensure_global_agents()  # idempotent!

    # Canonical SKILL.md installed across all detected agents
    skills = [
        user / ".claude" / "skills" / "agentvault" / "SKILL.md",
        user / ".codex" / "skills" / "agentvault" / "SKILL.md",
        user / ".cursor" / "skills" / "agentvault" / "SKILL.md",
        user / ".agents" / "skills" / "agentvault" / "SKILL.md",
    ]
    contents = {p.read_text(encoding="utf-8") for p in skills}
    assert len(contents) == 1
    assert "name: agentvault" in contents.pop()

    # Claude hooks wired cleanly (SessionStart, PostToolUse, Stop) without duplicating or clobbering user hooks
    settings = json.loads((user / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings["model"] == "custom"
    assert len(settings["hooks"]["SessionStart"]) == 1
    assert len(settings["hooks"]["PostToolUse"]) == 1
    assert len(settings["hooks"]["Stop"]) == 2  # user's hook + AgentVault's hook
    assert "agentvault._auto hook-session-start" in settings["hooks"]["SessionStart"][0]["hooks"][0]["command"]

    # Clean removal leaves user's own config intact
    agents.remove_global_agents()
    settings_after = json.loads((user / ".claude" / "settings.json").read_text(encoding="utf-8"))
    assert settings_after["model"] == "custom"
    assert "SessionStart" not in settings_after.get("hooks", {})
    assert len(settings_after["hooks"]["Stop"]) == 1
    assert settings_after["hooks"]["Stop"][0]["hooks"][0]["command"] == "echo mine"
    assert (user / ".codex" / "AGENTS.md").read_text(encoding="utf-8").strip() == "# My personal rules\nkeep clean"
    assert not (user / ".claude" / "skills" / "agentvault").exists()


def test_session_start_hook_announces_master_doc_path(env, project):
    res = engine.protect(project, home=env["home"], seed=31)
    src_dir = Path(__file__).resolve().parents[1] / "src"
    e = {**os.environ, "PYTHONPATH": str(src_dir)}
    r = subprocess.run(
        [sys.executable, "-m", "agentvault._auto", "hook-session-start"],
        cwd=project,
        capture_output=True,
        text=True,
        env=e,
    )
    assert r.returncode == 0
    assert res["master_doc"] in r.stdout
    assert "obfuscated" in r.stdout.lower()
