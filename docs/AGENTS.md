# Agent integrations

There is exactly **one skill** ([`SKILL.md`](../SKILL.md)), **one vault** and **one permission model**.
Adapters only teach each agent where to find them.

## How each agent is wired

### Claude Code
- Skill: `~/.claude/skills/agentvault/SKILL.md` (personal skill, so it is available in every project).
- `~/.claude/settings.json`:
  - `env.AGENTVAULT_AGENT = "claude-code"`, so every `agentvault` command Claude runs is attributed to,
    and limited by, the `claude-code` grant. Owner-only commands are refused.
  - `SessionStart` hook → `agentvault hook session-start` prints a short project brief (only inside a registered project, and silent elsewhere).
  - `Stop` hook → `agentvault hook stop` runs an incremental `sync`, which stays cheap when nothing changed.
- Hooks never fail the session. Errors go to stderr and the hook exits 0.

### OpenAI Codex
- Skill: `~/.codex/skills/agentvault/SKILL.md`.
- `~/.codex/AGENTS.md`: a marked block with the essential workflow (Codex loads it in every session).
- `~/.codex/config.toml`: `[mcp_servers.agentvault]` running `agentvault mcp --agent codex`, inside
  marker comments. It is not added if you already configured an `agentvault` server yourself.

### Cursor
- Skill copy: `~/.cursor/skills/agentvault/SKILL.md`.
- `~/.cursor/mcp.json`: `mcpServers.agentvault` running `agentvault mcp --agent cursor`.
- `agentvault init` writes a per-project rule `.cursor/rules/agentvault.mdc` (`alwaysApply: true`) and adds
  it to `.git/info/exclude`, so it is never committed.

### Any other agent
- **MCP** (Gemini CLI, Windsurf, Zed, Continue, Claude Desktop, …): `agentvault mcp-config my-agent` prints
  a config snippet. Authorise the agent with `agentvault authorize my-agent --projects my-project`.
- **CLI**: run `agentvault --agent my-agent ...`, or set `AGENTVAULT_AGENT=my-agent` in the agent's
  environment. Point the agent at `SKILL.md` as its instructions.
- The MCP server refuses to start without an agent identity. It never runs with owner rights.

## MCP tools

| Tool | Scope | Purpose |
|---|---|---|
| `agentvault_context` | read | ranked, token-budgeted knowledge, code and dependencies for a task |
| `agentvault_search` | read | knowledge search |
| `agentvault_status` | read | project and vault status |
| `agentvault_graph` | read | approximate call paths from a symbol |
| `agentvault_reveal` | read | protected file with its original names |
| `agentvault_record` | write | record knowledge (deduplicated, redacted) |
| `agentvault_sync` | write | incremental re-index and staleness detection |

All tools accept an optional `cwd` that selects the project. Otherwise the server's working directory is used.

## Identity and its limits

Agent identity is **declared** by the agent: `--agent`, `AGENTVAULT_AGENT`, or the MCP `--agent` argument. The
matching token is read from `<home>/agents/<name>.avtoken` (or `AGENTVAULT_TOKEN`). Grants therefore
keep *cooperating* agents inside their projects and scopes and attribute their actions in the audit log.
They do not stop a process running as your OS user from claiming another identity or acting as the
owner. See [SECURITY.md](SECURITY.md). For stronger separation, run an agent under its own OS user
or container, give it only its token (via `AGENTVAULT_TOKEN`), and use the `passphrase` keystore.

## Writing a new adapter

Add an `install_<agent>()` / `uninstall_<agent>()` pair to `src/agentvault/adapters.py` and register it in
`INSTALLERS`. Rules: copy (never fork) the canonical `SKILL.md`; edit agent config only inside
`agentvault:begin` / `agentvault:end` markers or under a dedicated key; back up a file once before the first edit;
write atomically; make uninstall remove exactly what install added.
