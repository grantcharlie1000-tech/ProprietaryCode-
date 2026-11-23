---
description: Encrypt source files with AES-256-GCM so they cannot be read without your key
argument-hint: "[paths or globs] [--all]"
allowed-tools: Bash(agentvault:*), Bash(git status:*)
---

You are running the AgentVault **encryption** workflow (the strongest protection: without the key
the files are undecipherable, unlike obfuscation which only makes code hard to read).

Arguments: `$ARGUMENTS` (files/globs to encrypt; `--all` for every tracked file; default: source files).

Steps:

1. `agentvault status`; if not a registered project, run `agentvault init`.
2. Explain to the user, before acting, that encryption replaces the chosen files with `*.avenc`
   ciphertext and removes the plaintext from the working tree; to edit or run the code they must
   `agentvault unlock` (which needs the key). Confirm scope with them if `$ARGUMENTS` is empty.
3. Encrypt: `agentvault lock $ARGUMENTS` (this also git-ignores the plaintext and stages the
   ciphertext). Warn, from its output, about any file already committed in plaintext (history stays
   readable; a fresh repository is needed to publish only ciphertext).
4. Brief the user: how many files were encrypted, that the ciphertext is safe to commit/push, that
   the key is protected by their keystore and one-time recovery key, and that
   `agentvault unlock` brings the plaintext back for editing. The decipher key is their vault —
   keep the recovery key safe.
