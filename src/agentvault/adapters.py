"""Agent adapters: wire the single canonical SKILL.md and the shared vault into each agent.

All adapters point at the *same* vault and the same CLI/MCP interface. They only differ
in where each agent looks for skills, instructions and MCP servers. Every file we touch
is either created by us or edited inside clearly delimited marker blocks, and a one-time
``.agentvault-bak`` copy is kept, so ``agentvault uninstall`` can remove exactly what was
added and nothing else.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from .paths import user_home

BEGIN, END = "agentvault:begin", "agentvault:end"
ADAPTERS = ("claude-code", "codex", "cursor")


def skill_source() -> Path:
    here = Path(__file__).resolve().parent
    for cand in (here / "SKILL.md", here.parents[1] / "SKILL.md"):
        if cand.exists():
            return cand
    raise FileNotFoundError("canonical SKILL.md not found in the installation")


def commands_source() -> Path | None:
    here = Path(__file__).resolve().parent
    for cand in (here / "commands", here.parents[1] / "src" / "agentvault" / "commands"):
        if cand.is_dir():
            return cand
    return None


COMMAND_NAMES = ("agentvault-protect", "agentvault-encrypt", "agentvault-unlock")


def _install_commands(dest_dir: Path) -> list[str]:
    src = commands_source()
    if not src:
        return []
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = []
    for name in COMMAND_NAMES:
        f = src / f"{name}.md"
        if f.exists():
            dst = dest_dir / f"{name}.md"
            _backup_once(dst)  # preserve a user's own same-named command, once
            shutil.copyfile(f, dst)
            out.append(str(dst))
    return out


def _uninstall_commands(dest_dir: Path) -> None:
    for name in COMMAND_NAMES:
        dst = dest_dir / f"{name}.md"
        try:
            # only remove a file that is ours (restore the user's backup if we made one)
            if dst.exists() and "agentvault" in dst.read_text(encoding="utf-8", errors="replace").lower():
                dst.unlink()
            bak = dst.with_name(dst.name + ".agentvault-bak")
            if bak.exists():
                bak.replace(dst)
        except OSError:
            pass


def cli_command() -> list[str]:
    """Absolute command agents should run: the entry point installed next to this Python
    (so hooks keep working regardless of PATH), else one on PATH, else ``python -m``."""
    if not os.environ.get("AGENTVAULT_FORCE_MODULE_CMD"):
        bindir = Path(sys.executable).parent
        for name in ("agentvault.exe", "agentvault"):
            if (bindir / name).exists():
                return [str(bindir / name)]
        exe = shutil.which("agentvault")
        if exe:
            return [exe]
    return [sys.executable, "-m", "agentvault"]


def _shell_join(parts: list[str]) -> str:
    return " ".join(f'"{p}"' if (" " in p or "\\" in p) else p for p in parts)


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.agentvault.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _backup_once(p: Path) -> None:
    b = p.with_name(p.name + ".agentvault-bak")
    if p.exists() and not b.exists():
        shutil.copy2(p, b)


def detect() -> list[str]:
    h = user_home()
    found = []
    if (h / ".claude").exists() or shutil.which("claude"):
        found.append("claude-code")
    if (h / ".codex").exists() or shutil.which("codex"):
        found.append("codex")
    if (h / ".cursor").exists() or shutil.which("cursor"):
        found.append("cursor")
    return found


def _copy_skill(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "SKILL.md"
    shutil.copyfile(skill_source(), dest)
    return dest


def _remove_marked(text: str, comment: str) -> str:
    if comment == "#":
        pat = re.compile(rf"\n?# {BEGIN}\n.*?# {END}\n?", re.S)
    else:
        pat = re.compile(rf"\n?<!-- {BEGIN} -->\n.*?<!-- {END} -->\n?", re.S)
    return pat.sub("\n", text).rstrip() + ("\n" if text.strip() else "")


def _upsert_marked(path: Path, block: str, comment: str) -> None:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    _backup_once(path)
    text = _remove_marked(text, comment)
    if comment == "#":
        wrapped = f"# {BEGIN}\n{block.rstrip()}\n# {END}\n"
    else:
        wrapped = f"<!-- {BEGIN} -->\n{block.rstrip()}\n<!-- {END} -->\n"
    _write_atomic(path, (text.rstrip() + "\n\n" if text.strip() else "") + wrapped)


def _strip_marked_file(path: Path, comment: str) -> None:
    if path.exists():
        new = _remove_marked(path.read_text(encoding="utf-8"), comment)
        if new.strip():
            _write_atomic(path, new)
        else:
            path.unlink()


AGENTS_BLOCK = """## AgentVault (private project knowledge)
This machine uses AgentVault, a private encrypted knowledge vault for your projects.
Skill: {skill}
- Before substantial edits: `{cmd} --agent {agent} context "<task summary>" --paths <files>`
- After verified work: `{cmd} --agent {agent} record --kind <kind> --title "..." --body "..." --verified --evidence "<test command>"` then `{cmd} --agent {agent} sync`
- Never copy vault content into the repository, commits or PR text.
"""


# ----------------------------------------------------------------------------- claude code

def _claude_settings() -> Path:
    return user_home() / ".claude" / "settings.json"


def install_claude() -> list[str]:
    h = user_home()
    skill = _copy_skill(h / ".claude" / "skills" / "agentvault")
    commands = _install_commands(h / ".claude" / "commands")
    settings = _claude_settings()
    data = {}
    if settings.exists():
        try:
            data = json.loads(settings.read_text(encoding="utf-8") or "{}")
        except ValueError:
            raise RuntimeError(f"{settings} is not valid JSON; fix it or skip the claude-code adapter")
    _backup_once(settings)
    cmd = _shell_join(cli_command())
    hooks = data.setdefault("hooks", {})
    for event, sub, matcher in (("SessionStart", "session-start", "startup|resume|clear|compact"),
                                ("Stop", "stop", None)):
        lst = [g for g in hooks.get(event, []) if not _is_ours(g)]
        group = {"hooks": [{"type": "command", "command": f"{cmd} hook {sub} --agent claude-code", "timeout": 30}]}
        if matcher:
            group["matcher"] = matcher
        lst.append(group)
        hooks[event] = lst
    data.setdefault("env", {})["AGENTVAULT_AGENT"] = "claude-code"
    settings.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(settings, json.dumps(data, indent=2) + "\n")
    return [str(skill), str(settings)]


def _is_ours(group: dict) -> bool:
    return any("agentvault" in h.get("command", "") and " hook " in h.get("command", "")
               for h in group.get("hooks", []))


def uninstall_claude() -> None:
    h = user_home()
    shutil.rmtree(h / ".claude" / "skills" / "agentvault", ignore_errors=True)
    _uninstall_commands(h / ".claude" / "commands")
    settings = _claude_settings()
    if settings.exists():
        try:
            data = json.loads(settings.read_text(encoding="utf-8") or "{}")
        except ValueError:
            return
        for event in list(data.get("hooks", {})):
            data["hooks"][event] = [g for g in data["hooks"][event] if not _is_ours(g)]
            if not data["hooks"][event]:
                del data["hooks"][event]
        if not data.get("hooks"):
            data.pop("hooks", None)
        if data.get("env", {}).get("AGENTVAULT_AGENT") == "claude-code":
            del data["env"]["AGENTVAULT_AGENT"]
            if not data["env"]:
                del data["env"]
        _write_atomic(settings, json.dumps(data, indent=2) + "\n")


# ----------------------------------------------------------------------------- codex

def install_codex() -> list[str]:
    h = user_home() / ".codex"
    skill = _copy_skill(h / "skills" / "agentvault")
    cmd = cli_command()
    commands = _install_commands(h / "prompts")
    _upsert_marked(h / "AGENTS.md", AGENTS_BLOCK.format(skill=skill, cmd=_shell_join(cmd), agent="codex"), "html")
    toml_args = ", ".join(json.dumps(a) for a in cmd[1:] + ["mcp", "--agent", "codex"])
    config = h / "config.toml"
    existing = config.read_text(encoding="utf-8") if config.exists() else ""
    if "[mcp_servers.agentvault]" in _remove_marked(existing, "#"):
        return [str(skill), str(h / "AGENTS.md"), *commands]  # user configured the server themselves
    _upsert_marked(config, f"[mcp_servers.agentvault]\ncommand = {json.dumps(cmd[0])}\nargs = [{toml_args}]\n", "#")
    return [str(skill), str(h / "AGENTS.md"), str(config), *commands]


def uninstall_codex() -> None:
    h = user_home() / ".codex"
    shutil.rmtree(h / "skills" / "agentvault", ignore_errors=True)
    _uninstall_commands(h / "prompts")
    _strip_marked_file(h / "AGENTS.md", "html")
    _strip_marked_file(h / "config.toml", "#")


# ----------------------------------------------------------------------------- cursor

def install_cursor() -> list[str]:
    h = user_home() / ".cursor"
    skill = _copy_skill(h / "skills" / "agentvault")
    mcp = h / "mcp.json"
    data = {}
    if mcp.exists():
        try:
            data = json.loads(mcp.read_text(encoding="utf-8") or "{}")
        except ValueError:
            raise RuntimeError(f"{mcp} is not valid JSON; fix it or skip the cursor adapter")
    _backup_once(mcp)
    cmd = cli_command()
    data.setdefault("mcpServers", {})["agentvault"] = {"command": cmd[0], "args": cmd[1:] + ["mcp", "--agent", "cursor"]}
    mcp.parent.mkdir(parents=True, exist_ok=True)
    _write_atomic(mcp, json.dumps(data, indent=2) + "\n")
    return [str(skill), str(mcp)]


def uninstall_cursor() -> None:
    h = user_home() / ".cursor"
    shutil.rmtree(h / "skills" / "agentvault", ignore_errors=True)
    mcp = h / "mcp.json"
    if mcp.exists():
        try:
            data = json.loads(mcp.read_text(encoding="utf-8") or "{}")
        except ValueError:
            return
        data.get("mcpServers", {}).pop("agentvault", None)
        _write_atomic(mcp, json.dumps(data, indent=2) + "\n")


def cursor_project_rule(root: Path) -> Path | None:
    """Per-project Cursor rule, kept out of version control via .git/info/exclude."""
    if not (root / ".git").is_dir():
        return None
    rule = root / ".cursor" / "rules" / "agentvault.mdc"
    rule.parent.mkdir(parents=True, exist_ok=True)
    rule.write_text(
        "---\ndescription: AgentVault private project knowledge\nalwaysApply: true\n---\n"
        "Use the `agentvault` MCP tools: call `agentvault_context` before substantial edits and "
        "`agentvault_record` + `agentvault_sync` after verified work. Full instructions: "
        f"{user_home() / '.cursor' / 'skills' / 'agentvault' / 'SKILL.md'}\n", encoding="utf-8")
    exclude = root / ".git" / "info" / "exclude"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    text = exclude.read_text(encoding="utf-8") if exclude.exists() else ""
    if ".cursor/rules/agentvault.mdc" not in text:
        exclude.write_text(text.rstrip("\n") + ("\n" if text else "") + ".cursor/rules/agentvault.mdc\n",
                           encoding="utf-8")
    return rule


INSTALLERS = {"claude-code": (install_claude, uninstall_claude),
              "codex": (install_codex, uninstall_codex),
              "cursor": (install_cursor, uninstall_cursor)}


def mcp_config_snippet(agent: str = "my-agent") -> str:
    cmd = cli_command()
    return json.dumps({"mcpServers": {"agentvault": {"command": cmd[0], "args": cmd[1:] + ["mcp", "--agent", agent]}}},
                      indent=2)
