---
description: Make this codebase proprietary and hard to read (reversible), and build a decipher key for your agents
argument-hint: "[paths or globs] [--strip-docstrings] [--out DIR]"
allowed-tools: Bash(agentvault:*), Bash(git status:*), Bash(git add:*), Bash(git commit:*)
---

You are running the AgentVault **obfuscation** workflow. Goal: transform the visible source of
this project so it is **hard to read** — meaningless local identifiers, no comments, minified —
while staying fully runnable, and record a **decipher key** (identifier mappings + canonical
source + a semantic index) in the private vault so authorised agents can still understand it.

Important: this must **never** make the code impossible to read for someone with the vault — only
hard for someone without it. It is reversible. Do not hand-edit files to obfuscate them; use the
`agentvault` CLI, which verifies behaviour and keeps a byte-exact canonical copy.

Arguments: `$ARGUMENTS` (optional file paths/globs to scope it, and flags like `--strip-docstrings`).

Steps:

1. Run `agentvault status`. If it says the directory is not a registered project, run
   `agentvault init` first. Note the detected build/test command (look under the `build` entries of
   `agentvault context "run the tests"` if unsure).
2. In-place obfuscation needs a clean git working tree. Run `git status --short`. If there are
   uncommitted changes, STOP and ask the user to commit or stash them first (do not commit on their
   behalf unless they ask). Remind them that files already committed in plaintext stay readable in
   git history; to publish only obfuscated code they should use a fresh repository.
3. Obfuscate with verification, as the owner:

   ```
   agentvault --owner protect --in-place --yes --test-cmd "<the project's test command>" $ARGUMENTS
   ```

   - Add `--strip-docstrings` only if the user asked and the project does not rely on docstrings at
     runtime (CLIs/argparse/click/FastAPI often do).
   - If the user wants a separate obfuscated copy instead of changing the repo, use
     `--out <dir>` in place of `--in-place --yes`.
   - If `protect` reports that tests fail or a file is unsafe, report that and stop; nothing was changed.
4. Read back the brief that `protect` printed.
5. Give the user a short brief of exactly what changed:
   - number of files transformed and languages,
   - how many identifiers were renamed, that comments were stripped and the source minified,
   - that runtime behaviour is unchanged and the tests passed,
   - that the code is now hard to read but still runs.
6. Tell the user **where the detailed breakdown for agents lives** (the decipher key, stored
   encrypted in the vault, never in the repo):
   - `agentvault reveal <file>` — view any obfuscated file with its original names and comments,
   - `agentvault context "<task>"` — the knowledge an agent loads before editing,
   - `agentvault search decipher-key` — the recorded breakdown of this obfuscation,
   - `agentvault restore --yes` — restore the original, readable source at any time.

Keep the final brief concise and factual.
