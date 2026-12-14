---
name: agentvault
description: Protect proprietary codebases by transforming public source into an aggressively obfuscated maze (`agentvault protect`) while maintaining a comprehensive private local Master Map (`MASTER.md`) outside Git so authorised AI coding agents navigate and edit it at near-normal productivity. Reversible via `agentvault restore`. Use when: (1) entering or modifying a repository that contains obfuscated identifiers, hex state-machine control flow, or `_l*` labyrinth shard directories, (2) the user asks to protect, obfuscate, or make a codebase hard to read, or (3) the user asks to restore an obfuscated codebase to clean source.
---

# AgentVault

**The public code is the maze; the private local `MASTER.md` outside Git is the map.**

AgentVault exposes strictly two user-facing commands:

- `agentvault protect [PATH]` — transforms a codebase into a verified, zero-regression obfuscated maze and generates its private Master Map outside Git.
- `agentvault restore [PATH]` — restores clean, readable canonical source (byte-exact for untouched files; preserves and de-obfuscates post-protection edits).

Everything else — locating `MASTER.md`, consulting it before edits, and keeping it synced after edits — runs automatically.

## Working in an Obfuscated Repository (Automatic Workflow)

Follow these steps automatically whenever you work in a protected repository (do not wait to be reminded):

### 1. Locate and Read the Private Master Map FIRST

Before reading or editing obfuscated files, locate the private `MASTER.md` outside Git:

1. Check if the session hook or local git-excluded pointer (`CLAUDE.local.md` / `.cursor/rules/agentvault.mdc`) already gave you the exact path to `MASTER.md`.
2. Otherwise run:
   ```bash
   python -m agentvault._auto hook-session-start
   ```
   Or check the local registry at:
   - Linux: `~/.local/share/agentvault/registry.json`
   - macOS: `~/Library/Application Support/AgentVault/registry.json`
   - Windows: `%LOCALAPPDATA%\AgentVault\registry.json`
   - Custom: `$AGENTVAULT_HOME/registry.json`

Read `MASTER.md` first for architecture, restructuring/shard locations, symbol mappings, CFF state tables, and preserved comments. Before editing a specific module, open its linked deep reference sheet under `files/<slug>.md` to see the exact original annotated source and every local/state mapping.

### 2. Edit the Maze Cleanly Without Breaking Obfuscation

- **Preserve obfuscated style in public files:**
  - Keep existing cryptic identifiers (`_v...`, `_i...`, `_g...`, `_f...`), import aliases, labyrinth shards (`_l.../_s...`), and hex state dispatchers intact.
  - Never "clean up", rename back to readable names, or un-flatten obfuscated files by hand.
  - Never add explanatory comments or docstrings to public obfuscated files.
  - Use short opaque names (e.g. `_v8k`, `_f3m`) for new local variables or internal helpers you introduce.
- **Follow the CFF state map:** When modifying a Control-Flow Flattened function, consult its `State ID -> Original Logical Step` table in `MASTER.md` / `files/<slug>.md` to jump directly to the exact state block (`0x...`) instead of tracing the dispatcher manually.
- **Verify changes** using the project's real test command recorded in Section 2 of `MASTER.md`.

### 3. Keep `MASTER.md` Automatically Updated After Every Edit

After modifying any protected file (or adding a new source file):

1. Trigger automatic sync (Claude Code hooks run this automatically on Edit/Write/Stop; other agents run it directly):
   ```bash
   python -m agentvault._auto hook-sync --note "<concise summary of what changed>"
   ```
2. If you added new opaque symbols, states, or non-obvious logic, append a short entry in `MASTER.md` (and/or the file's `files/<slug>.md` sheet) mapping your new opaque names to their real semantic meaning and rationale.
3. If the sync warns about comments detected in public obfuscated files, strip them from the public file and move the explanation into `MASTER.md`.

## Protecting or Restoring a Codebase on Request

- **Protect / obfuscate:**
  Ensure the git working tree is clean (`git status --short`), then run:
  ```bash
  agentvault protect
  ```
  Useful optional flags: `--out DIR` (write obfuscated copy without modifying the repo), `--test-cmd CMD` (override auto-detected tests), `--bench-cmd CMD` (enforce runtime performance threshold), `--allow-dirty`, `--dry-run`.
  If tests or benchmarks fail, nothing is applied — report the error and stop.
- **Restore readable source:**
  Only run when the user asks:
  ```bash
  agentvault restore
  ```
  Unmodified files restore byte-for-byte from private snapshots; post-protection edits are preserved and de-obfuscated. Pass `--force-snapshot` only if the user explicitly wants to discard post-protection edits.

## Non-Negotiable Rules

- **Never** copy anything from `MASTER.md`, `files/*.md`, `manifest.json`, or `snapshots/` into the repository, commit messages, PR descriptions, issues, or public logs.
- **Never** encrypt source files or introduce runtime locks/traps — public code must remain runnable standard source with zero performance regression.
- **Never** commit `CLAUDE.local.md` or `.cursor/rules/agentvault.mdc` (they stay strictly git-excluded via `.git/info/exclude`).
