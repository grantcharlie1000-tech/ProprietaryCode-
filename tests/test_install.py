import json
import subprocess

from agentvault.paths import is_within


def test_install_creates_vault_outside_repo_and_configures_agents(env, cli, project):
    r = cli("install")
    assert "RECOVERY KEY" in r.stdout
    home, user = env["home"], env["user"]
    assert (home / "config.json").exists() and (home / "registry.avf").exists()
    assert not is_within(home, project)
    # one canonical skill, installed for every agent
    skills = [user / ".claude/skills/agentvault/SKILL.md", user / ".codex/skills/agentvault/SKILL.md",
              user / ".cursor/skills/agentvault/SKILL.md"]
    texts = {p.read_text() for p in skills}
    assert len(texts) == 1 and "name: agentvault" in texts.pop()
    settings = json.loads((user / ".claude/settings.json").read_text())
    assert any("hook session-start" in h["command"] for g in settings["hooks"]["SessionStart"] for h in g["hooks"])
    assert settings["env"]["AGENTVAULT_AGENT"] == "claude-code"
    assert "[mcp_servers.agentvault]" in (user / ".codex/config.toml").read_text()
    assert "agentvault" in json.loads((user / ".cursor/mcp.json").read_text())["mcpServers"]
    agents = cli.json("agents")
    assert set(agents) == {"claude-code", "codex", "cursor"}


def test_init_registers_project_and_knowledge_lives_outside_repo(installed, cli, project):
    st = cli.json("status")
    assert st["indexed_files"] >= 5 and st["entries"] >= 1
    pdir = installed["home"] / "projects" / st["project"]
    assert (pdir / "knowledge.avf").exists()
    tracked = subprocess.run(["git", "-C", str(project), "status", "--porcelain"], capture_output=True, text=True).stdout
    assert tracked.strip() == ""  # init left the repository clean (cursor rule is git-excluded)
    assert not list(project.rglob("*.avf"))


def test_refuses_vault_inside_repository(env, cli, project, monkeypatch):
    r = cli("install", extra_env={"AGENTVAULT_HOME": str(project / ".agentvault")}, check=False)
    assert r.returncode == 3 and "inside git repository" in r.stderr


def test_uninstall_removes_only_our_changes(env, cli):
    user = env["user"]
    (user / ".claude/settings.json").write_text(json.dumps({"model": "x", "hooks": {"Stop": [
        {"hooks": [{"type": "command", "command": "echo mine"}]}]}}))
    (user / ".codex/AGENTS.md").write_text("# My rules\nbe nice\n")
    cli("install")
    cli("uninstall")
    s = json.loads((user / ".claude/settings.json").read_text())
    assert s["model"] == "x" and s["hooks"]["Stop"][0]["hooks"][0]["command"] == "echo mine"
    assert "SessionStart" not in s.get("hooks", {}) and "env" not in s
    assert (user / ".codex/AGENTS.md").read_text().strip() == "# My rules\nbe nice"
    assert not (user / ".codex/skills/agentvault").exists()
    assert "agentvault" not in json.loads((user / ".cursor/mcp.json").read_text())["mcpServers"]
    assert (env["home"] / "config.json").exists()  # data kept without --purge


def test_purge_requires_explicit_confirmation(env, cli):
    cli("install")
    r = cli("uninstall", "--purge", check=False)
    assert r.returncode == 5 and env["home"].exists()
    cli("uninstall", "--purge", "--yes")
    assert not env["home"].exists()


def test_reinstall_is_idempotent(env, cli):
    cli("install")
    cli("install")
    s = json.loads((env["user"] / ".claude/settings.json").read_text())
    assert len(s["hooks"]["SessionStart"]) == 1
    assert (env["user"] / ".codex/config.toml").read_text().count("[mcp_servers.agentvault]") == 1


def test_status_when_not_installed(env, cli):
    r = cli("status", check=False)
    assert r.returncode == 2 and "not installed" in r.stdout


def test_new_project_with_git(installed, cli, env):
    target = env["tmp"] / "fresh"
    cli("new", "fresh", "--directory", target, "--git", cwd=env["tmp"])
    assert (target / ".git").is_dir()
    assert cli.json("status", cwd=target)["name"] == "fresh"


def test_slash_commands_installed_and_removed(env, cli):
    cli("install")
    cmds = env["user"] / ".claude" / "commands"
    for name in ("agentvault-protect", "agentvault-encrypt", "agentvault-unlock"):
        assert (cmds / f"{name}.md").exists()
    assert "decipher key" in (cmds / "agentvault-protect.md").read_text().lower()
    assert (env["user"] / ".codex" / "prompts" / "agentvault-protect.md").exists()
    cli("uninstall")
    assert not (cmds / "agentvault-protect.md").exists()
    assert not (env["user"] / ".codex" / "prompts" / "agentvault-protect.md").exists()
