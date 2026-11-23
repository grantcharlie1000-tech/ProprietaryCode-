# Architecture

```
            ┌───────────── one canonical SKILL.md ─────────────┐
            │  Claude Code     Codex        Cursor     other MCP │
            │  skill + hooks   skill+MCP    skill+MCP   clients   │
            └───────┬──────────────┬────────────┬──────────┬─────┘
                    │ CLI (--agent)│ MCP stdio  │          │
                    ▼              ▼            ▼          ▼
              ┌─────────────────────────────────────────────────┐
              │ agentvault (Python): cli.py / mcp_server.py      │
              │   core.py  ─ context · record · sync · status    │
              │   knowledge.py  indexer.py  protect/  backup.py  │
              │   vault.py (sessions, grants)  store.py  audit   │
              │   crypto.py  keystore.py  secrets_scan.py        │
              └───────────────────────┬─────────────────────────┘
                                      ▼
        per-user data dir (never in a repo):  config.json  registry.avf  audit.log
                       keys/  agents/  paths/  projects/<id>/{knowledge,index,protect}.avf
                                                         snapshots/<run>.avf
```

## Modules

| Module | Responsibility |
|---|---|
| `paths.py` | OS detection, per-OS data dir, atomic owner-only writes, keeping the previous file generation |
| `crypto.py` | AES-256-GCM envelope (`AVF1`), key wrapping, scrypt, HKDF, recovery keys |
| `keystore.py` | Owner master key backends (keyring / passphrase / file) and the recovery slot |
| `vault.py` | Registry, project registration and resolution, owner and agent sessions, grants, revoke and rotation |
| `store.py` | Per-project encrypted documents, locking, snapshots, verify, repair, rekey |
| `knowledge.py` | Entry model, de-duplication, provenance, staleness, BM25 retrieval, rendering |
| `indexer.py` | Incremental indexing; Python AST, regex extractors for 12 other languages; dependency and call graph; command detection |
| `core.py` | Operations shared by the CLI, MCP and hooks: `sync`, `record`, `context`, `status` |
| `protect/` | Opt-in reversible transformations (`python_tx`, `js_tx`) and the verified `engine` |
| `backup.py` | Encrypted, manifest-checked backups and recovery-key restore |
| `adapters.py` | Installs the skill and integrations for each agent; clean uninstall |
| `mcp_server.py` | Dependency-free MCP (JSON-RPC 2.0 over stdio) exposing the same operations |
| `audit.py` | Hash-chained append-only audit log |

## Project identity

`init` registers the project's root directory. Lookup from any subdirectory works without a key. It walks up the tree, checking `.git/agentvault.id` (a random id inside `.git`, so it is never committed and survives moving the repo), then a salted hash of the directory path under `<home>/paths/`.

## Knowledge entry

```json
{"id": "a1b2c3d4e5", "kind": "failure", "title": "...", "body": "...",
 "paths": ["api/auth.py"], "symbols": [], "tags": [], "key": "optional-stable-key",
 "confidence": 0.9, "verified": true, "stale": false, "status": "active",
 "file_hashes": {"api/auth.py": "sha256[:24]"}, "revision": 2, "history": [...],
 "provenance": [{"actor": "agent:codex", "at": 1763856000.0, "verified": true,
                 "evidence": "pytest: 14 passed", "commit": "3f2a91c"}]}
```

- **De-duplication**: an identical normalised (kind, title, body), the same `key`, or the same (kind, title) updates the
  existing entry. The old body goes to `history`, which keeps 5 versions.
- **Staleness**: the entry stores hashes of the files it references. `sync` flags it stale when they change, and
  re-recording it with `--verified` clears the flag.
- **Speculation control**: unverified entries default to confidence 0.6, rank lower, and are labelled. Entries
  below `min_confidence` (0.3) never reach an agent's context.

## Retrieval (`context`)

1. BM25 over title (weighted ×2), body, tags, paths and symbols. The tokenizer splits camelCase and snake_case.
2. Boosts for overlap with `--paths`, for kind (conventions, decisions, architecture and failures first), for
   confidence and for verification. Penalties for staleness and age.
3. Code section: symbols whose names or docstrings match the task. Dependencies section: imports and importers of `--paths`.
4. Rendered as compact Markdown within a token budget (default 1200 ≈ 4.8 KB). Overflow is reported, not dumped.

## Index (`sync`)

Files come from `git ls-files -co --exclude-standard`, or a filtered walk. A file is re-read only when its
`(mtime, size)` changed, and re-parsed only when its SHA-256 changed, so an idle sync costs one `stat` per file.
Python is parsed with `ast` (functions, classes, methods, signatures, first docstring line, calls, imports,
`__main__` entry points). JS/TS, Go, Rust, Java, Kotlin, C#, C/C++, Ruby, PHP, Swift and Scala use regex
extractors, flagged `approximate`. Python and relative JS imports are resolved into a file-level
dependency graph, and a name-based call graph gives approximate execution paths (`agentvault graph`).

## Concurrency

Each project store and the registry have their own lock, created with `O_EXCL`. Stale locks, whose owner is dead or which are older than 10 minutes, are broken. Every read-modify-write runs under the lock. Readers take no lock, because writes are atomic renames and the previous generation is copied rather than moved away.
