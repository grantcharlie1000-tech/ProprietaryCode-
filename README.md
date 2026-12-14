# AgentVault

**One AI skill. Two commands. Public code becomes an unreadable maze; your private local document is the map.**

```bash
agentvault protect      # Turn your codebase into a verified, zero-regression maze + private MASTER.md
agentvault restore      # Bring back clean, readable source anytime (keeping post-protection edits)
```

AgentVault transforms your repository into aggressively obfuscated, still-runnable source code while generating a comprehensive **private Master Map (`MASTER.md`) outside Git**. Your AI coding agents (Claude Code, Codex, Cursor, and any skill-aware agent) automatically consult that private map before reading or editing code, and automatically update it whenever they make changes — keeping agent productivity near normal while leaving anyone without the private map facing an impenetrable labyrinth.

- **No source encryption.** Every public file remains standard, directly runnable Python / JavaScript / TypeScript.
- **No broken functionality.** Every protection run stages the transformed tree and verifies your test suite before touching a single file.
- **No runtime performance regressions.** AST transforms are compile-time constant-folded or zero-overhead, and Control-Flow Flattening is benchmark-verified with automatic backoff if latency exceeds tolerance.
- **Zero third-party dependencies.** Pure Python 3.10+ standard library (optional Node.js enables `node --check` verification for JS/TS).
- **Strictly two user-facing commands:** `agentvault protect` and `agentvault restore`. Everything else happens automatically.

---

## How the Maze Works

When you run `agentvault protect`, AgentVault runs a multi-layer semantics-preserving pipeline:

| Layer | What Changes in Public Code | Runtime Impact |
|---|---|---|
| **Architectural Restructuring** | Purely internal Python modules are relocated into an opaque labyrinth subpackage (`_l*/_m*.py`) with rewritten internal imports. Self-contained functions from public modules are scattered across scrambled shard modules (`_l*/_s*.py`) under cryptic names, leaving zero-overhead direct re-export bindings in the original module paths. | **Zero** (direct imports, no wrapper frames) |
| **Aggressive Identifier Obfuscation** | Renames local variables, comprehensions, exception targets, coordinated closure/`nonlocal` cell variables, nested functions, private module globals, import aliases (`import math as _iq4`), and scoped JS/TS locals/parameters to non-sequential cryptic tokens. | **Zero** (identical bytecode slot access) |
| **Unconventional AST Rewrites** | De Morgan boolean rewrites (`if a and b:` → `if not (not a or not b):`), `is`/`is not` inversions, randomized `if`/`else` branch flips, ternary assignment folding, and independent adjacent tuple-assignment fusion. | **Zero** |
| **Compile-Time Constant Encoding** | Encodes integer literals as XOR expressions (`(0x5a3c ^ 0x5a39)`), which CPython and V8 constant-fold at compile/parse time into identical constant loads. | **Zero** (folded at compile time) |
| **Control-Flow Flattening (CFF)** | Flattens eligible multi-statement functions into scrambled hex state-machine dispatchers (`while _s != 0x3b: if _s == 0x91: ...`) so linear reading jumps erratically across blocks. Automatically backs off if `--bench-cmd` detects overhead above `--perf-tolerance`. | **Guarded** (verified by benchmark) |
| **Comment & Docstring Stripping** | Strips all comments and non-runtime docstrings (automatically preserving docstrings when `__doc__` or docstring-driven frameworks like `click`/`typer`/`fastapi`/`doctest` are detected) and packs adjacent simple statements with `;`. | **Zero** |

---

## The Private Master Map (Outside Git)

Before modifying any file, AgentVault creates a private local directory **strictly outside Git**:

- **Linux:** `~/.local/share/agentvault/projects/<project>-<hash>/`
- **macOS:** `~/Library/Application Support/AgentVault/projects/<project>-<hash>/`
- **Windows:** `%LOCALAPPDATA%\AgentVault\projects\<project>-<hash>\`
- **Override:** `$AGENTVAULT_HOME`

Inside that private directory:

- **`MASTER.md`** — the comprehensive private Master Document containing:
  - Architecture overview, entrypoints, detected build/test commands, and verification/benchmark metrics
  - Complete **File & Labyrinth Shard Map** (`original path` ↔ `obfuscated path / shard`)
  - Complete **Symbol, Import Alias & Local Identifier Ledger**
  - **Control-Flow Flattening State Tables** (mapping every hex state `0x91` directly back to the exact logical step it performs!)
  - **Preserved Original Comments & Docstrings Index**
  - **Living Change Log**, updated automatically whenever an agent edits protected code
- **`files/<slug>.md`** — per-file deep reference sheets containing the full original annotated source + local/CFF tables so agents don't bloat their context window on large repos.
- **`manifest.json`** — machine-readable hashes, restructuring ledger, and reversible mappings.
- **`snapshots/`** — byte-exact copies of every original file for lossless restoration.

### Automatic Agent Consult & Update Loop

`agentvault protect` (and the install script) automatically wires your AI coding agents with zero manual steps:

- **Global Skill:** Installs [`SKILL.md`](SKILL.md) for Claude Code (`~/.claude/skills/agentvault/`), Codex (`~/.codex/skills/agentvault/`), Cursor (`~/.cursor/skills/agentvault/`), and `~/.agents/skills/agentvault/`.
- **Claude Code Hooks:** Installs `SessionStart` (injects the private `MASTER.md` path at session start) plus `PostToolUse` (`Edit|Write|MultiEdit`) and `Stop` hooks that automatically sync `MASTER.md` after every edit and warn if any comment accidentally leaked into public code.
- **Git-Excluded Local Pointers:** For in-place git repositories, writes `CLAUDE.local.md` and `.cursor/rules/agentvault.mdc` listed strictly in `.git/info/exclude` (invisible to `git status` and never committed, and removed automatically on `agentvault restore`).
- **Codex Integration:** Adds a marked block in `~/.codex/AGENTS.md` pointing Codex to the automatic session lookup and sync helper.

---

## Install

Requires **Python 3.10+**. Node.js is optional (enables `node --check` syntax verification for JS/TS files).

**Linux / macOS**

```bash
git clone https://github.com/grantcharlie1000-tech/ProprietaryCode-.git AgentVault
sh AgentVault/scripts/install.sh
```

**Windows (PowerShell)**

```powershell
git clone https://github.com/grantcharlie1000-tech/ProprietaryCode-.git AgentVault
powershell -ExecutionPolicy Bypass -File AgentVault\scripts\install.ps1
```

Or install directly with `pip`:

```bash
pip install "git+https://github.com/grantcharlie1000-tech/ProprietaryCode-.git"
```

**Uninstall**

```bash
sh AgentVault/scripts/uninstall.sh             # removes CLI & agent integrations (keeps private vaults)
sh AgentVault/scripts/uninstall.sh --purge     # also deletes private vaults
```

Windows: `powershell -ExecutionPolicy Bypass -File AgentVault\scripts\uninstall.ps1`.

---

## Usage

### 1. Protect a Codebase

```bash
cd ~/code/my-project
agentvault protect
```

That's it. AgentVault automatically:
1. Checks that your git working tree is clean (pass `--allow-dirty` or `--out DIR` otherwise).
2. Saves byte-exact snapshots outside Git.
3. Restructures and obfuscates Python and JavaScript/TypeScript files in a staging directory.
4. Auto-detects and runs your test suite (and optional `--bench-cmd`) on both the original and obfuscated trees before applying anything.
5. Generates your private `MASTER.md` + `files/*.md` outside Git and wires local agent discovery.

**Common options for `agentvault protect`:**

```bash
agentvault protect --out ../my-project-public         # write obfuscated copy without touching the repo
agentvault protect --test-cmd "pytest -q"             # custom test command (or --no-test to skip)
agentvault protect --bench-cmd "python bench.py"      # enforce runtime perf ceiling (default +15%)
agentvault protect --perf-tolerance 0.05              # tighten max allowed overhead to 5%
agentvault protect --level standard                   # identifiers + comment stripping without CFF/packing
agentvault protect --dry-run                          # preview plan as JSON without modifying files
```

### 2. Restore Clean Source Anytime

```bash
agentvault restore
```

- **Unmodified files** restore **100% byte-for-byte** from the private snapshots, and all opaque labyrinth shard files and git-excluded local pointers are cleanly removed.
- **Files edited after protection** preserve every edit while automatically de-obfuscating identifiers and import aliases back to readable names (pass `--force-snapshot` to discard post-protection edits and restore exact snapshots).

---

## Honest Trade-offs

Obfuscation raises the reverse-engineering cost of reading public source dramatically while keeping the code directly runnable without decryption keys or runtime traps. It is **not** cryptographic DRM — runtime behaviour remains observable and determined reverse-engineers can still debug executing code. Also remember that commits made *before* running `agentvault protect` remain readable in git history; to publish only obfuscated code, push from a fresh repository or `--out DIR` export.

---

## Development & Testing

```bash
python -m venv .venv
# activate .venv, then:
pip install -e ".[dev]"
python -m pytest -q
```

## License

MIT. See [LICENSE](LICENSE).
