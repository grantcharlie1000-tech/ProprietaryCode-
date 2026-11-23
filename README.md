# AgentVault

**Make your source code proprietary — encrypt it or obfuscate it — and give the AI coding agents you authorise private, persistent knowledge of it. One skill for Claude Code, Codex, Cursor and any MCP client.**

AgentVault protects your code two ways and keeps a private, encrypted knowledge vault **outside the
repository** so your agents still understand it:

- **🔒 Encrypt — `agentvault lock`.** Replaces files with AES-256-GCM ciphertext (`*.avenc`) and removes
  the plaintext. Without the key the code is **undecipherable** — safe to commit, push, fork or back up.
  `agentvault unlock` restores it exactly. This is the strongest protection.
- **🫥 Obfuscate — `agentvault protect`** (or the `/agentvault-protect` slash command). Renames local
  identifiers, strips comments and minifies, so the visible source is **hard to read but still runs**.
  A private **decipher key** (identifier mappings + a byte-exact canonical copy) stays in the vault for
  your authorised agents, so it is *never impossible to read with the vault — only hard without it*.
  Behaviour-preserving, verified against your tests, and fully reversible with `agentvault restore`.
- **🧠 Private agent knowledge.** Architecture, symbols and dependency graphs, conventions, decisions,
  build/debug commands, known failure modes and verified discoveries — encrypted, deduplicated, provenance-
  and confidence-tracked, flagged stale when code changes, and served to agents as a ranked, token-budgeted
  digest. It is what keeps obfuscated code understandable to the agents you trust.

Other properties:

- **One canonical skill.** [`SKILL.md`](SKILL.md) plus slash commands are installed for every supported
  agent. All agents share one local vault through one CLI/MCP interface and one permission model.
- **Local-first.** No cloud account, API key, subscription or hosted backend. Python 3.10+ and the
  `cryptography` package are all it needs.
- **Per-project keys and per-agent grants.** A random key per project; each agent unwraps only the projects
  it was authorised for. OS keychain, passphrase or file key storage. One-time recovery key, encrypted
  backups, tamper-evident audit log.

> **Honest limitations.** Encryption makes code undecipherable *without the key* — but to edit or run it
> you unlock with the key, and any program running as *your* OS user can read what you can while the
> keystore is unlocked. Obfuscation raises the cost of reading code; it is not DRM and the running
> behaviour stays observable. AgentVault's agent permissions stop honest agents from overreaching, give
> you revocation and an audit trail, and keep code and knowledge out of repositories and backups in
> plaintext. They are **not** a sandbox against a malicious process or an administrator.
> See [docs/SECURITY.md](docs/SECURITY.md).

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

## Slash commands (Claude Code, Codex)

`agentvault install` also installs ready-made commands so you can protect a codebase in one step:

- **`/agentvault-protect`** — walk the codebase, make it proprietary and hard to read (reversible
  obfuscation), build the decipher key for your agents, then brief you on what changed.
- **`/agentvault-encrypt`** — encrypt chosen files so they cannot be read without your key.
- **`/agentvault-unlock`** — decrypt locked files back to editable source.

(For Codex these are installed as prompts in `~/.codex/prompts/`.)

## Commands

| Command | What it does |
|---|---|
| `agentvault install` / `uninstall` | Machine setup: vault, keystore, agent adapters. Uninstall keeps data unless `--purge --yes`. |
| `agentvault init [PATH]` | Register an existing project, then index it. Knowledge stays outside the repo. |
| `agentvault new NAME [--git] [--github [--private]]` | Scaffold a new project. Optionally runs `git init`, and creates a GitHub repo through `gh` only when you pass `--github`. |
| `agentvault status` | Vault, keystore, adapters, project knowledge and index summary. |
| `agentvault lock [paths] [--all]` | **Encrypt** source files (AES-256-GCM) to `*.avenc`; removes and git-ignores the plaintext. Unreadable without the key. |
| `agentvault unlock [paths] [--permanently]` | **Decrypt** locked files back to editable source (authenticated). |
| `agentvault locked` | List encrypted files and whether any plaintext is currently exposed. |
| `agentvault sync [--full]` | Incremental index: symbols, imports, dependency/call graph, build commands. Flags stale knowledge. |
| `agentvault context TASK [--paths ...] [--budget N]` | Ranked, token-budgeted knowledge + relevant code + dependencies. |
| `agentvault record --kind K --title T --body B [--verified --evidence E] [--key K]` | Record knowledge. Deduplicated, versioned, secrets redacted. |
| `agentvault search QUERY` / `show [ID]` / `forget ID` | Query, inspect and retire knowledge. |
| `agentvault graph SYMBOL` / `graph --file PATH` | Approximate execution paths / file imports and importers. |
| `agentvault protect --out DIR` / `--in-place --yes` | **Opt-in** reversible source protection, verified with `--test-cmd` and `--bench-cmd`. |
| `agentvault restore [--run ID] [--to DIR] --yes` | Restore canonical source: byte-exact, and edits made after protection are kept. |
| `agentvault reveal FILE` | Show an obfuscated file with its original names and comments (the decipher key). |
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
