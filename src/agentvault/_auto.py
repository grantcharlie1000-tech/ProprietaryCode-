"""Internal automation entrypoint invoked by agent hooks and install/uninstall scripts.

Not a user-facing CLI command — the user-facing CLI exposes strictly:
  - `agentvault protect`
  - `agentvault restore`

Usage (internal only):
  python -m agentvault._auto setup-agents [--all]
  python -m agentvault._auto remove-agents
  python -m agentvault._auto hook-session-start
  python -m agentvault._auto hook-post-edit
  python -m agentvault._auto hook-sync [--note TEXT]
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import agents, master_doc
from .paths import lookup_project


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return 0
    action = args[0]

    try:
        if action == "setup-agents":
            force_all = "--all" in args[1:]
            files = agents.ensure_global_agents(force_all=force_all)
            if files:
                print(f"Configured AI agent integrations ({len(files)} file(s)).")
            else:
                # Always ensure universal ~/.agents/skills/agentvault/SKILL.md so any agent finds it
                files = agents.ensure_global_agents(force_all=False)
                print("AgentVault skill ready (no specific agent directories detected yet).")
            return 0

        if action == "remove-agents":
            agents.remove_global_agents()
            print("Removed AgentVault agent integrations.")
            return 0

        if action == "hook-session-start":
            proj = lookup_project(Path.cwd())
            if not proj:
                return 0
            vault_dir = Path(proj["vault_dir"])
            master_p = Path(proj["master_doc"])
            manifest_p = vault_dir / "manifest.json"
            if not master_p.exists() or not manifest_p.exists():
                return 0
            m = json.loads(manifest_p.read_text(encoding="utf-8"))
            if m.get("status") != "active":
                return 0
            print(
                f"[AgentVault] This codebase ('{proj['name']}') is obfuscated. "
                f"Read its private Master Map outside Git BEFORE reading or editing files:\n"
                f"  MASTER.md: {master_p}\n"
                f"  Per-file sheets: {vault_dir / 'files'}\n"
                f"Rules: preserve obfuscated identifiers & structure; do not add comments to public code; "
                f"update MASTER.md after edits; never copy vault contents into Git."
            )
            return 0

        if action in ("hook-post-edit", "hook-sync", "sync"):
            proj = lookup_project(Path.cwd())
            if not proj:
                return 0
            note = None
            if "--note" in args[1:]:
                i = args.index("--note")
                if i + 1 < len(args):
                    note = args[i + 1]
            res = master_doc.sync_after_edit(Path(proj["vault_dir"]), Path(proj["root"]), note=note)
            if res.get("synced") and (res.get("modified") or res.get("added") or res.get("comment_warnings")):
                msg = f"[AgentVault] Auto-synced MASTER.md ({len(res['modified'])} modified, {len(res['added'])} added)."
                if res.get("comment_warnings"):
                    msg += (
                        f" WARNING: {len(res['comment_warnings'])} comment(s) detected in public obfuscated code "
                        f"— strip them from public files and document rationale in {res['master_doc']}."
                    )
                print(msg)
            return 0
    except Exception as exc:
        # Hooks must never crash an agent session
        print(f"[AgentVault] auto hook note: {exc}", file=sys.stderr)
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
