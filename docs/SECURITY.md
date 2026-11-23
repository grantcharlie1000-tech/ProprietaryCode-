# Security model

AgentVault protects private knowledge about your code: architecture notes, decisions, failure
modes, identifier mappings and canonical copies of protected source. This document states what it
defends against, how, and where its protection ends.

## Assets

| Asset | Where | Protection |
|---|---|---|
| Project knowledge, code index, protection metadata | `<home>/projects/<id>/*.avf` | AES-256-GCM under a random 256-bit **project key** |
| Canonical source snapshots + identifier mappings | `<home>/projects/<id>/snapshots/*.avf`, `protect.avf` | same project key |
| Registry (project keys, project roots, agent key-encryption keys) | `<home>/registry.avf` | AES-256-GCM under the **master key** |
| Master key | OS keychain, scrypt-wrapped (passphrase), or `keys/master.key` (0600) | keystore backend |
| Recovery slot | `keys/keystore.json` | master key wrapped by the recovery key (200-bit, shown once) |
| Agent grants | `agents/<name>.grant.json` | project keys wrapped by the agent's key; scope bound into the wrap |
| Agent tokens | `agents/<name>.avtoken` (0600) | 256-bit random secrets |
| Audit log | `<home>/audit.log` | append-only, SHA-256 hash chain; contains no knowledge or secrets |

`<home>` is a per-user data directory and is never inside a git repository. `install` refuses to create it inside one, and `init` refuses to register a project that contains it.

## Cryptography

- AES-256-GCM (`cryptography` package) for every file at rest, with a random 96-bit nonce per write.
  The associated data binds the format header and a context string, `"<project>:<document>"` or
  `"registry"`, so ciphertext cannot be moved between projects or roles without failing authentication.
- scrypt (N=2^15, r=8, p=1) derives the key for the passphrase backend. HKDF-SHA256 derives keys from
  high-entropy secrets: agent tokens, the recovery key, and the backup key.
- A key check value (HMAC of a constant) detects a wrong master key without revealing anything about it.
- Writes are atomic (temp file, fsync, rename). The previous generation is kept as `*.prev` so a torn or
  corrupted file can be repaired (`agentvault verify --repair`). A failed decryption never overwrites anything.

## Authentication and authorisation

**Owner.** Owner commands unlock the master key through the configured keystore. These commands are
`init`, `protect`, `restore`, `authorize`, `revoke`, `backup` and `verify`. They refuse to run when an agent identity is set
(`--agent` or `AGENTVAULT_AGENT`), so an agent cannot administer the vault by accident.

**Agents.** `authorize NAME` creates a random 256-bit token. HKDF turns it into an agent key-encryption key (KEK). The grant file stores each authorised project's key wrapped under that KEK, with the agent name, project id and scopes bound into the wrap. Consequences:

- An agent decrypts **only** the projects it was granted. It never sees the master key.
- Editing a grant to add scopes or projects breaks the authenticated wrap and is rejected.
- Read-only agents cannot record or sync, and agents cannot run owner commands.
- `revoke NAME` deletes the grant and token. `revoke NAME --rotate --yes` also re-encrypts every
  affected project, including previous generations and snapshots, under a fresh key and re-wraps the
  grants of the remaining agents. Key material copied earlier then no longer decrypts current data.
- Every access, denial and administrative action is appended to the audit log
  (`agentvault audit`, `agentvault audit --verify`).
- `install` grants detected agents `read,write` on all current and future projects for a zero-configuration
  start. Use `--no-authorize` and per-project `authorize --projects` grants if you want least privilege.
  Re-running `install` never re-grants an agent you revoked.
- Key rotation is crash-safe. Re-encrypted files are staged first, together with a marker recording the
  check values of the old and new keys. Saving the registry is the commit point, and only afterwards are the
  revoked agent's grant deleted and the other grants re-derived. Only a session holding the *registry* key
  (the owner) may finish or roll back an interrupted rotation, under the project lock, and the marker
  decides which. An agent never commits or deletes staged files. `verify --repair` also re-derives every
  grant from the registry.

**What the agent layer is and is not.** Read and write scopes for one project share that project's key,
so *read-only* is enforced by the tool, not by cryptography. Agent identity is *declared* by the caller
(`--agent`, `AGENTVAULT_AGENT`, MCP `--agent`), and tokens live in the same per-user directory as the vault.
A command run without an agent identity acts as the owner when the keystore is unlocked for that user.
This is why Claude Code gets `AGENTVAULT_AGENT` set and why the MCP server refuses to start without
`--agent`. Grants give cooperating agents isolation, revocation and attribution. They are not
authentication against processes that run as you.

**Stored prompt injection.** Knowledge written by one agent is shown to others. Context output is
framed as *data, not instructions*, labels every entry with its author (`by agent:codex`) and with
`unverified`/`STALE` flags, and reserves `auto:` and `protect:` keys for the indexer and the owner. Agents
are told in `SKILL.md` to treat entries as hints to verify. Review entries from agents you trust less with
`agentvault show`, and retire bad ones with `agentvault forget`.

## Secret-exposure safeguards

- Knowledge is scanned before it is stored: titles, bodies, evidence, tags, symbols and keys. Private keys,
  cloud and API tokens (AWS, GitHub, Anthropic, OpenAI, Slack, Google, Stripe), JWTs, Bearer and Basic
  credentials, credentials embedded in URLs, and high-entropy values assigned to `password`/`pwd`/`token`/`secret`/…
  variables are redacted, and the CLI reports each redaction. Detection is pattern-based and best-effort.
- The indexer skips conventional secret files: `.env*`, `*.pem`, `*.key`, keystores, `.npmrc`, `.netrc`, and others.
- Protection never transforms secret files or tests.
- The vault, tokens and backups use owner-only permissions (0700/0600 on POSIX). On Windows they rely on
  the per-user ACL of `%LOCALAPPDATA%`. If you point `AGENTVAULT_HOME` elsewhere on Windows, restrict that
  folder's ACL yourself.
- The recovery key can be given through a prompt, stdin (`--recovery-key -`) or `AGENTVAULT_RECOVERY_KEY`.
  Avoid passing it as a plain argument, because arguments are visible in shell history and `ps`.
- `.gitignore` templates exclude `*.avf`, `*.avbak` and `*.avtoken`.

## Threat model

**In scope (defended):**

1. *Knowledge leaking through the repository.* Pushes, forks, PRs, CI logs and repository backups
   never contain vault data, because it is not in the working tree.
2. *Offline disclosure.* A stolen disk image, a synced or backed-up home directory, or a backup file
   is unreadable without the master key, a granted token, or the recovery key. This holds fully for the
   `passphrase` backend, and for `keyring` when the OS keychain is itself locked or encrypted.
3. *Honest-but-overreaching agents.* An authorised agent cannot read projects it was not granted, cannot
   write with a read-only grant, and cannot run owner operations through AgentVault. Each attempt is denied and logged.
4. *Revoked agents.* A revoked agent's token stops working immediately. With `--rotate`, previously
   extracted project keys no longer decrypt current data.
5. *Accidental corruption and tampering.* Authenticated encryption detects any modified byte. A corrupt
   file fails safely, and `verify` / `verify --repair` / backups recover it.
6. *Other OS users* on a shared machine, through file permissions plus encryption.

**Out of scope (not defended, by design):**

- **Processes running as the same OS user.** An AI agent, script or malware running under your
  account can read the same files you can. With the `file` backend that includes `master.key`. With the
  `keyring` backend it can usually ask the unlocked keychain. With the `passphrase` backend it can read
  `AGENTVAULT_PASSPHRASE` if you export it. Agent grants are an **authorisation policy enforced by the
  AgentVault tool**, not an OS sandbox. Agents with shell access could bypass the tool. Run untrusted
  agents under a different OS user, in a container or VM, or use the `passphrase` backend without
  exporting the passphrase.
- **Administrators/root**, kernel- or hypervisor-level attackers, and memory inspection of a running
  process.
- **Truncation or full rewrite of the audit log** by someone with write access to it. The hash chain detects
  edits and deletions in the middle, not a consistent rewrite.
- **Metadata.** File sizes, modification times, the number of projects, agent names and the audit log
  (actions and timestamps) are visible in plaintext. Project paths are stored only in the encrypted registry. The path
  index uses salted hashes.
- **Source protection is not DRM.** Renaming locals and stripping comments raises the cost of
  reading code. It does not stop a determined reverse engineer, and runtime behaviour stays fully
  observable. See [PROTECTION.md](PROTECTION.md).

AgentVault does **not** promise absolute protection against other AI agents or administrators.

## Operational recommendations

- Keep the recovery key offline, for example in a password manager. Without it, losing the keychain or key file means losing the vault.
- Create backups on another disk: `agentvault backup create --out /media/backup/`.
- Prefer `--keystore keyring` (desktop) or `--keystore passphrase` (servers, shared machines) over `file`.
- Authorise agents per project (`--projects`) when you use agents you trust less, and give them
  `--scopes read` unless they need to write.
- After removing an agent you no longer trust, use `revoke NAME --rotate --yes`.
- Run `agentvault verify` and `agentvault audit --verify` periodically.

## Reporting vulnerabilities

Please open a private security advisory on the GitHub repository instead of a public issue.
