# AgentVault

**Private, encrypted, persistent knowledge of your codebases for the AI coding agents you authorise. One skill for Claude Code, Codex, Cursor and any MCP client.**

Coding agents forget your project every session. They re-read the same files, re-learn the same
conventions and repeat the same mistakes. AgentVault gives them a shared long-term memory per
project: architecture, symbols and dependency graphs, conventions, decisions, build/debug
instructions, known failure modes and verified discoveries. The memory is **encrypted at rest and
stored outside the repository**, so it never lands in a commit, a fork or a PR.

- **One canonical skill.** [`SKILL.md`](SKILL.md) is installed for every supported agent. All agents
  share one local vault through one CLI/MCP interface and one permission model.
- **Local-first.** No cloud account, API key, subscription or hosted backend. Python 3.10+ and the
  `cryptography` package are all it needs.
- **Encrypted per project.** AES-256-GCM, a random key per project, and per-agent grants that unwrap only
  the projects an agent was authorised for. OS keychain, passphrase or file key storage. Recovery key,
  encrypted backups, tamper-evident audit log.
- **Accurate, not chatty.** Knowledge is deduplicated, carries provenance and confidence, is flagged
  stale when the code it describes changes, and is retrieved as a ranked, token-budgeted digest.
- **Optional source protection.** Explicit opt-in, verified, reversible transformations
  (identifier renaming, comment/docstring stripping, minification). The mappings and a byte-exact canonical
  copy stay in the vault. Your tests must pass before anything is applied.

> **Honest limitation:** any program running as *your* OS user can, in principle, read what you
> can, including the vault's key material when the OS keychain or key file is unlocked for you.
> AgentVault's agent permissions stop honest agents from overreaching, give you revocation and an
> audit trail, and keep knowledge out of repositories and backups in plaintext. They are **not** a
> sandbox against a malicious process or an administrator. See [docs/SECURITY.md](docs/SECURITY.md).

---

## Install

Requires Python 3.10+ and git. Node.js is optional; it adds verification for JavaScript protection.

**Linux / macOS**

```bash
git clone https://github.com/grantcharlie1000-tech/ProprietaryCode-.git AgentVault
```

```bash
sh AgentVault/scripts/install.sh
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/grantcharlie1000-tech/ProprietaryCode-.git AgentVault
powershell -ExecutionPolicy Bypass -File AgentVault\scripts\install.ps1
```

The installer:

1. creates a private Python environment (`~/.local/share/agentvault-app`, or `%LOCALAPPDATA%\AgentVault-app` on Windows) and links the `agentvault` command,
2. detects the OS and creates the vault in the per-user data directory: `~/.local/share/agentvault`, `~/Library/Application Support/AgentVault` or `%LOCALAPPDATA%\AgentVault`,
3. generates the master key and stores it in the OS keychain when available. Otherwise it uses an owner-only key file. `--keystore passphrase` is also available,
4. prints a **one-time recovery key**. Store it offline,
5. detects Claude Code, Codex and Cursor, installs the skill and integration for each one, and authorises them.

Options are passed through, e.g. `sh scripts/install.sh --agents claude-code,codex --keystore passphrase`.
Alternative: `pip install "agentvault[keyring] @ git+https://github.com/grantcharlie1000-tech/ProprietaryCode-.git"` then `agentvault install`.

**Uninstall**

```bash
sh scripts/uninstall.sh
```

This removes the integrations and the program but keeps your vault. To delete the vault too, run `sh scripts/uninstall.sh --purge --yes`. Windows: `scripts\uninstall.ps1`.

## Quick start

```bash
cd ~/code/my-project
agentvault init                         # register + index the project (repo is not modified)
agentvault status
```

That's it. Your agents now follow the skill on their own:

```bash
# what an agent runs before a substantial edit
agentvault context "add rate limiting to the login endpoint" --paths api/auth.py
# ...and after verified work
agentvault record --kind failure --title "Login 500 when Redis is down" \
  --body "auth.limiter must fall back to in-memory buckets; see api/auth.py:limiter()" \
  --paths api/auth.py --verified --evidence "pytest tests/test_auth.py: 14 passed"
agentvault sync
```

Claude Code also gets a `SessionStart` hook that injects a short project brief, and a `Stop` hook that
incrementally re-indexes. Codex and Cursor get the skill plus the MCP server.

## Commands

| Command | What it does |
|---|---|
| `agentvault install` / `uninstall` | Machine setup: vault, keystore, agent adapters. Uninstall keeps data unless `--purge --yes`. |
| `agentvault init [PATH]` | Register an existing project, then index it. Knowledge stays outside the repo. |
| `agentvault new NAME [--git] [--github [--private]]` | Scaffold a new project. Optionally runs `git init`, and creates a GitHub repo through `gh` only when you pass `--github`. |
| `agentvault status` | Vault, keystore, adapters, project knowledge and index summary. |
| `agentvault sync [--full]` | Incremental index: symbols, imports, dependency/call graph, build commands. Flags stale knowledge. |
| `agentvault context TASK [--paths ...] [--budget N]` | Ranked, token-budgeted knowledge + relevant code + dependencies. |
| `agentvault record --kind K --title T --body B [--verified --evidence E] [--key K]` | Record knowledge. Deduplicated, versioned, secrets redacted. |
| `agentvault search QUERY` / `show [ID]` / `forget ID` | Query, inspect and retire knowledge. |
| `agentvault graph SYMBOL` / `graph --file PATH` | Approximate execution paths / file imports and importers. |
| `agentvault protect --out DIR` / `--in-place --yes` | **Opt-in** reversible source protection, verified with `--test-cmd` and `--bench-cmd`. |
| `agentvault restore [--run ID] [--to DIR] --yes` | Restore canonical source: byte-exact, and edits made after protection are kept. |
| `agentvault reveal FILE` | Show a protected file with its original names and comments. |
| `agentvault verify [--repair]` | Check every encrypted file, snapshot, agent grant and the audit chain. |
| `agentvault backup create\|verify\|restore` | Encrypted, integrity-checked backups. Restore on a new machine with the recovery key. |
| `agentvault recover --recovery-key K` | Regain owner access if the keychain or key file is lost. |
| `agentvault keystore --backend keyring\|passphrase\|file` | Change how the master key is protected. |
| `agentvault authorize NAME [--projects ...\|--all-projects] [--scopes read,write]` | Grant an agent access. |
| `agentvault revoke NAME [--project P] [--rotate --yes]` | Revoke an agent. `--rotate` re-encrypts the affected projects. |
| `agentvault agents` / `audit [--verify]` / `projects` | Inspect grants, audit log, projects. |
| `agentvault mcp --agent NAME` / `mcp-config NAME` | MCP stdio server for any MCP client / config snippet. |

Global options: `--agent NAME` (act as an authorised agent), `--project NAME|ID`, `--home DIR`, `--json`.
Exit codes: 2 not installed/not a project, 3 unauthorised, 4 corrupt/tampered, 5 confirmation required,
7 transform refused, 8 verification failed.

## Agents

| Agent | Integration installed by `agentvault install` |
|---|---|
| Claude Code | `~/.claude/skills/agentvault/SKILL.md`; `SessionStart` and `Stop` hooks plus `AGENTVAULT_AGENT=claude-code` in `~/.claude/settings.json` |
| OpenAI Codex | `~/.codex/skills/agentvault/SKILL.md`; marked block in `~/.codex/AGENTS.md`; `[mcp_servers.agentvault]` in `~/.codex/config.toml` |
| Cursor | `~/.cursor/skills/agentvault/SKILL.md`; `agentvault` server in `~/.cursor/mcp.json`; per-project `.cursor/rules/agentvault.mdc` that is git-excluded and never committed |
| Anything else | `agentvault mcp --agent NAME` (MCP stdio) or the CLI with `--agent NAME`. See [docs/AGENTS.md](docs/AGENTS.md) |

Every edit to an agent's config is marker-delimited and backed up once (`*.agentvault-bak`). `uninstall`
removes exactly what was added.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): components, data model, key hierarchy, retrieval
- [docs/SECURITY.md](docs/SECURITY.md): threat model, guarantees and non-guarantees, operational advice
- [docs/PROTECTION.md](docs/PROTECTION.md): source-protection techniques, safety rules, reversibility
- [docs/AGENTS.md](docs/AGENTS.md): adapters, MCP, adding other agents
- [examples/](examples/): end-to-end walkthroughs

## Development

```bash
python -m venv .venv && . .venv/bin/activate
```

```bash
pip install -e ".[dev]" && python -m pytest -q
```

The test suite is mostly real integration tests. The CLI runs in separate processes against real
encrypted vaults, real git repositories, real `pytest` runs and Node.js. CI runs it on Linux,
macOS and Windows with Python 3.10, 3.12 and 3.13, builds the wheel and exercises the install scripts.

## Licence

MIT. See [LICENSE](LICENSE).
