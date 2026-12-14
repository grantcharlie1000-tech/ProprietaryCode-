---
description: Transform this codebase into an aggressively obfuscated maze and build its private local Master Map outside Git
argument-hint: "[--out DIR] [--test-cmd CMD] [--bench-cmd CMD]"
allowed-tools: Bash(agentvault:*), Bash(git status:*)
---

Run AgentVault's one-command codebase obfuscation workflow.

Arguments: `$ARGUMENTS`

Steps:
1. Check `git status --short`. If there are uncommitted changes and the user did not pass `--out` or `--allow-dirty`, stop and ask the user to commit or stash first.
2. Run:
   ```bash
   agentvault protect $ARGUMENTS
   ```
   - `agentvault protect` automatically detects tests, runs aggressive obfuscation (cryptic identifiers, import aliases, AST rewrites, compile-time constant encoding, control-flow flattening, architectural labyrinth sharding, comment/docstring stripping), verifies tests and runtime performance, saves byte-exact snapshots + the comprehensive private `MASTER.md` outside Git, and wires local git-excluded agent pointers.
   - If verification fails, nothing is modified; report the exact failure and stop.
3. Summarize concisely for the user:
   - files obfuscated, identifiers renamed, functions control-flow flattened, labyrinth shards created,
   - test & benchmark verification status,
   - the private `MASTER.md` path (outside Git) and that `agentvault restore` reverses it anytime.
