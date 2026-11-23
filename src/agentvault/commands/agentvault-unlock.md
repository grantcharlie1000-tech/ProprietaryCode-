---
description: Decrypt files encrypted by AgentVault back into readable, editable source
argument-hint: "[paths or globs]"
allowed-tools: Bash(agentvault:*)
---

Decrypt AgentVault-locked files so they can be read, edited and run.

Steps:

1. `agentvault locked` to show which files are encrypted.
2. `agentvault unlock $ARGUMENTS` (no arguments = all locked files). This verifies each file's
   authentication tag and content hash; it will refuse a tampered file rather than produce garbage.
   By default the plaintext stays git-ignored and the ciphertext is kept, so re-encrypt edits later
   with `agentvault lock`. To stop encrypting a file entirely, use `agentvault unlock --permanently`.
3. Briefly confirm what was decrypted and remind the user to `agentvault lock` again before committing
   if they want the repository to contain only ciphertext.
