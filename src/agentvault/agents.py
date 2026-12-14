"""Automatic AI agent wiring: global SKILL.md, lifecycle hooks, and git-excluded local repo pointers.

Zero manual agent setup required:
- Installs the canonical `SKILL.md` into Claude Code, Codex, Cursor, and `~/.agents/skills/agentvault/`.
- Wires Claude Code `SessionStart`, `PostToolUse` (Edit/Write), and `Stop` hooks to run
  `python -m agentvault._auto ...`, so agents automatically load `MASTER.md` and keep it synced.
- Wires a marker-delimited block in `~/.codex/AGENTS.md` pointing Codex to the local registry & sync.
- On in-place git repositories, writes git-excluded local pointers (`CLAUDE.local.md` and
  `.cursor/rules/agentvault.mdc`, listed ONLY in `.git/info/exclude` — never `.gitignore`, never
  committed) that point straight to the private local `MASTER.md` outside Git. Removed cleanly
  on `agentvault restore`.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path

from .paths import atomic_write_text, user_home

BEGIN, END = "agentvault:begin", "agentvault:end"


def skill_source() -> Path:
    here = Path(__file__).resolve().parent
    for cand in (here / "SKILL.md", here.parents[1] / "SKILL.md"):
        if cand.exists():
            return cand
    raise FileNotFoundError("canonical SKILL.md not found in the AgentVault installation")


def protect_command_source() -> Path | None:
    here = Path(__file__).resolve().parent
    for cand in (here / "commands" / "agentvault-protect.md", here.parents[1] / "src" / "agentvault" / "commands" / "agentvault-protect.md"):
        if cand.exists():
            return cand
    return None


def auto_command() -> str:
    """Shell-safe command invoking internal automation (`python -m agentvault._auto`)."""
    py = sys.executable
    if " " in py or "\\" in py:
        py = f'"{py}"'
    return f"{py} -m agentvault._auto"


def _backup_once(p: Path) -> None:
    bak = p.with_name(p.name + ".agentvault-bak")
    if p.exists() and not bak.exists():
        shutil.copy2(p, bak)


def _remove_marked(text: str) -> str:
    pat = re.compile(rf"\n?<!-- {BEGIN} -->\n.*?<!-- {END} -->\n?", re.S)
    return pat.sub("\n", text).rstrip() + ("\n" if text.strip() else "")


def _upsert_marked(path: Path, block: str) -> None:
    text = path.read_text(encoding="utf-8") if path.exists() else ""
    _backup_once(path)
    text = _remove_marked(text)
    wrapped = f"<!-- {BEGIN} -->\n{block.rstrip()}\n<!-- {END} -->\n"
    atomic_write_text(path, (text.rstrip() + "\n\n" if text.strip() else "") + wrapped, private=False)


def _strip_marked_file(path: Path) -> None:
    if not path.exists():
        return
    new = _remove_marked(path.read_text(encoding="utf-8"))
    if new.strip():
        atomic_write_text(path, new, private=False)
    else:
        path.unlink()


def _copy_skill(dest_dir: Path) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / "SKILL.md"
    shutil.copyfile(skill_source(), dest)
    return dest


def _is_our_hook(group: dict) -> bool:
    return any(
        "agentvault._auto" in h.get("command", "") or ("agentvault" in h.get("command", "") and " hook " in h.get("command", ""))
        for h in group.get("hooks", [])
    )


def _install_claude(h: Path) -> list[str]:
    touched: list[str] = []
    touched.append(str(_copy_skill(h / ".claude" / "skills" / "agentvault")))
    cmd_src = protect_command_source()
    if cmd_src:
        cmd_dir = h / ".claude" / "commands"
        cmd_dir.mkdir(parents=True, exist_ok=True)
        dst = cmd_dir / "agentvault-protect.md"
        _backup_once(dst)
        shutil.copyfile(cmd_src, dst)
        touched.append(str(dst))

    settings = h / ".claude" / "settings.json"
    data: dict = {}
    if settings.exists():
        try:
            data = json.loads(settings.read_text(encoding="utf-8") or "{}")
        except ValueError:
            return touched
    _backup_once(settings)
    base = auto_command()
    hooks = data.setdefault("hooks", {})
    specs = (
        ("SessionStart", "hook-session-start", "startup|resume|clear|compact"),
        ("PostToolUse", "hook-post-edit", "Edit|Write|MultiEdit"),
        ("Stop", "hook-sync", None),
    )
    for event, sub, matcher in specs:
        lst = [g for g in hooks.get(event, []) if not _is_our_hook(g)]
        group: dict = {"hooks": [{"type": "command", "command": f"{base} {sub}", "timeout": 20}]}
        if matcher:
            group["matcher"] = matcher
        lst.append(group)
        hooks[event] = lst
    # Clean legacy env key from old AgentVault versions if present
    if data.get("env", {}).get("AGENTVAULT_AGENT") == "claude-code":
        del data["env"]["AGENTVAULT_AGENT"]
        if not data["env"]:
            del data["env"]
    settings.parent.mkdir(parents=True, exist_ok=True)
    atomic_write_text(settings, json.dumps(data, indent=2) + "\n", private=False)
    touched.append(str(settings))
    return touched


def _install_codex(h: Path) -> list[str]:
    touched: list[str] = []
    skill = _copy_skill(h / ".codex" / "skills" / "agentvault")
    touched.append(str(skill))
    cmd_src = protect_command_source()
    if cmd_src:
        pdir = h / ".codex" / "prompts"
        pdir.mkdir(parents=True, exist_ok=True)
        dst = pdir / "agentvault-protect.md"
        _backup_once(dst)
        shutil.copyfile(cmd_src, dst)
        touched.append(str(dst))
    block = (
        "## AgentVault (Private Master Map for Obfuscated Codebases)\n"
        f"Skill: `{skill}`\n"
        f"- Before reading or editing an obfuscated repository, run `{auto_command()} hook-session-start` "
        "to locate its private `MASTER.md` outside Git, then read `MASTER.md` and the relevant `files/*.md` sheet.\n"
        "- Preserve obfuscated identifiers/structure in public code (never add comments or revert names).\n"
        f"- After modifying files, run `{auto_command()} hook-sync` and update the Living Change Log in `MASTER.md`.\n"
        "- NEVER copy `MASTER.md` content, original names, or comments into the repository, commits, or PRs.\n"
    )
    agents_md = h / ".codex" / "AGENTS.md"
    _upsert_marked(agents_md, block)
    touched.append(str(agents_md))
    return touched


def _install_cursor(h: Path) -> list[str]:
    skill = _copy_skill(h / ".cursor" / "skills" / "agentvault")
    return [str(skill)]


def _install_universal(h: Path) -> list[str]:
    skill = _copy_skill(h / ".agents" / "skills" / "agentvault")
    return [str(skill)]


def ensure_global_agents(*, force_all: bool = False) -> list[str]:
    """Install `SKILL.md` and automatic hooks for detected AI coding agents."""
    h = user_home()
    installed: list[str] = []
    if force_all or (h / ".claude").exists() or shutil.which("claude"):
        installed.extend(_install_claude(h))
    if force_all or (h / ".codex").exists() or shutil.which("codex"):
        installed.extend(_install_codex(h))
    if force_all or (h / ".cursor").exists() or shutil.which("cursor"):
        installed.extend(_install_cursor(h))
    if force_all or (h / ".agents").exists():
        installed.extend(_install_universal(h))
    return installed


def remove_global_agents() -> None:
    """Cleanly remove AgentVault skills, hooks, and marked blocks from agent configs."""
    h = user_home()
    for d in (
        h / ".claude" / "skills" / "agentvault",
        h / ".codex" / "skills" / "agentvault",
        h / ".cursor" / "skills" / "agentvault",
        h / ".agents" / "skills" / "agentvault",
    ):
        shutil.rmtree(d, ignore_errors=True)

    for cmd_file in (
        h / ".claude" / "commands" / "agentvault-protect.md",
        h / ".codex" / "prompts" / "agentvault-protect.md",
    ):
        if cmd_file.exists():
            cmd_file.unlink()
        bak = cmd_file.with_name(cmd_file.name + ".agentvault-bak")
        if bak.exists():
            bak.replace(cmd_file)

    settings = h / ".claude" / "settings.json"
    if settings.exists():
        try:
            data = json.loads(settings.read_text(encoding="utf-8") or "{}")
            for event in list(data.get("hooks", {})):
                data["hooks"][event] = [g for g in data["hooks"][event] if not _is_our_hook(g)]
                if not data["hooks"][event]:
                    del data["hooks"][event]
            if not data.get("hooks"):
                data.pop("hooks", None)
            atomic_write_text(settings, json.dumps(data, indent=2) + "\n", private=False)
        except (OSError, ValueError):
            pass

    _strip_marked_file(h / ".codex" / "AGENTS.md")


# ----------------------------------------------------------------------------- per-repo git-excluded pointers

_EXCLUDE_ENTRIES = (
    "CLAUDE.local.md",
    ".cursor/rules/agentvault.mdc",
)


def _update_git_exclude(root: Path, *, add: bool) -> None:
    git_dir = root / ".git"
    if not git_dir.is_dir():
        return
    exclude = git_dir / "info" / "exclude"
    exclude.parent.mkdir(parents=True, exist_ok=True)
    text = exclude.read_text(encoding="utf-8") if exclude.exists() else ""
    lines = [ln for ln in text.splitlines() if ln.strip() not in _EXCLUDE_ENTRIES]
    if add:
        lines.extend(_EXCLUDE_ENTRIES)
    atomic_write_text(exclude, ("\n".join(lines).rstrip() + "\n") if lines else "", private=False)


def install_repo_pointers(root: Path, master_doc: Path) -> list[str]:
    """Write git-excluded local agent pointers inside a git repo (invisible to git status/commit)."""
    if not (root / ".git").is_dir():
        return []
    _update_git_exclude(root, add=True)
    sync_cmd = f"{auto_command()} hook-sync"
    master_posix = str(master_doc.resolve())
    created: list[str] = []

    # 1. CLAUDE.local.md (auto-loaded by Claude Code, ignored by git via .git/info/exclude)
    claude_local = root / "CLAUDE.local.md"
    claude_block = (
        "# AgentVault Protected Codebase\n\n"
        f"This repository is obfuscated. Your private local Master Map lives **outside Git** at:\n\n"
        f"- `{master_posix}`\n\n"
        "Mandatory rules:\n"
        "1. Read `MASTER.md` (and the relevant `files/*.md` sheet) BEFORE reading or editing obfuscated files.\n"
        "2. Keep obfuscated identifiers/structure intact; never add comments or docstrings to public code.\n"
        f"3. After editing any file, update `MASTER.md` (and run `{sync_cmd}` if hooks did not run).\n"
        "4. Never copy `MASTER.md` contents, original names, or comments into the repo, commits, or PRs.\n"
    )
    _upsert_marked(claude_local, claude_block)
    created.append(str(claude_local))

    # 2. .cursor/rules/agentvault.mdc (auto-loaded by Cursor, excluded via .git/info/exclude)
    cursor_rule = root / ".cursor" / "rules" / "agentvault.mdc"
    cursor_rule.parent.mkdir(parents=True, exist_ok=True)
    cursor_txt = (
        "---\n"
        "description: AgentVault private Master Map for this obfuscated repository\n"
        "alwaysApply: true\n"
        "---\n"
        f"This repository is obfuscated. Read the private Master Map outside Git at `{master_posix}` "
        "(and its linked `files/*.md` sheets) BEFORE editing code. Preserve obfuscated identifiers and "
        f"never add comments to public files. After editing, update `MASTER.md` and run `{sync_cmd}`. "
        "Never copy anything from `MASTER.md` into Git.\n"
    )
    atomic_write_text(cursor_rule, cursor_txt, private=False)
    created.append(str(cursor_rule))
    return created


def remove_repo_pointers(root: Path) -> None:
    """Cleanly remove AgentVault's git-excluded local repo pointers on restore."""
    claude_local = root / "CLAUDE.local.md"
    if claude_local.exists():
        _strip_marked_file(claude_local)
    cursor_rule = root / ".cursor" / "rules" / "agentvault.mdc"
    if cursor_rule.exists():
        cursor_rule.unlink()
        for parent in (root / ".cursor" / "rules", root / ".cursor"):
            try:
                parent.rmdir()
            except OSError:
                break
    _update_git_exclude(root, add=False)
