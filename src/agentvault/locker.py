"""Encrypted source locker: the front-line feature.

`agentvault lock` replaces each chosen source file with an authenticated AES-256-GCM
ciphertext (`<file>.avenc`) and removes the plaintext from the working tree. Without the
project key the ciphertext is indistinguishable from random data, so the code can be
committed, pushed, forked or backed up and remains **indecipherable to anyone who does not
hold the key** (AES-256-GCM, 256-bit key). `agentvault unlock` reverses it exactly.

The project key is random per project and is itself protected by the vault's master key
(OS keychain, passphrase, or key file) and the one-time recovery key. "The base knowledge
of the key" is therefore: an unlocked keystore on this machine, the passphrase, or the
recovery key plus a vault backup.

Honest boundary: to edit or run the code you must unlock it, which requires the key. The
guarantee is confidentiality at rest and in transit, not protection from a process that
already holds the unlocked key. See docs/SECURITY.md.

Safety:
* Each ciphertext embeds the plaintext's SHA-256, mode and size; unlock verifies the hash.
* Encryption is authenticated: a single flipped byte, or the wrong key, is rejected, never
  silently mis-decrypted.
* `lock` refuses to encrypt a file whose plaintext it cannot first read back identically.
* Plaintext paths are added to `.gitignore` so an unlocked file is never committed by accident,
  while the `.avenc` ciphertext is what git tracks.
* Secret files (.env, keys, …) and the vault itself are never touched.
"""

from __future__ import annotations

import base64
import os
import stat
import time
from pathlib import Path

from . import crypto
from .errors import TransformError, VaultCorruptError
from .indexer import list_files as _tracked_like
from .paths import os_name, replace_file, secure_write_bytes
from .secrets_scan import is_secret_file

ENC_SUFFIX = ".avenc"
GITIGNORE_BEGIN = "# agentvault:locked-plaintext:begin"
GITIGNORE_END = "# agentvault:locked-plaintext:end"


def _ctx(pid: str, rel: str) -> str:
    return f"{pid}:lock:{rel}"


def _sha(b: bytes) -> str:
    return crypto.sha256_hex(b)


def _git_tracked(root: Path) -> list[str] | None:
    import subprocess

    if not (root / ".git").exists():
        return None
    r = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
    return [f for f in r.stdout.decode("utf-8", "replace").split("\0") if f] if r.returncode == 0 else None


def _walk(root: Path) -> list[str]:
    from .indexer import IGNORE_DIRS

    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in IGNORE_DIRS and not d.startswith(".")]
        for fn in fns:
            out.append(os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/"))
    return out


def _from_fnmatch(rel: str, globs) -> bool:
    from fnmatch import fnmatch

    return any(fnmatch(rel, g) or fnmatch(rel.rsplit("/", 1)[-1], g) for g in globs)


def eligible(root: Path, paths=None, include=None, exclude=None, all_files=False) -> list[str]:
    """Resolve the set of plaintext files to lock."""
    root = Path(root)
    if paths:
        rels = []
        for p in paths:
            ap = (root / p).resolve()
            try:
                rel = ap.relative_to(root.resolve()).as_posix()
            except ValueError:
                raise TransformError(f"{p} is outside the project") from None
            if ap.is_dir():
                rels += [f for f in (_git_tracked(root) or _walk(root)) if f.startswith(rel + "/")]
            else:
                rels.append(rel)
    else:
        rels = _git_tracked(root)
        if rels is None:
            rels = _walk(root)
        if not all_files and not include:
            # default selection: real source files (same universe the indexer understands)
            srcset = set(_tracked_like(root))
            rels = [r for r in rels if r in srcset]
    out = []
    for rel in rels:
        if rel.endswith(ENC_SUFFIX) or is_secret_file(rel) or rel.split("/")[0] == ".git":
            continue
        if include and not _from_fnmatch(rel, include):
            continue
        if exclude and _from_fnmatch(rel, exclude):
            continue
        if (root / rel).is_file() and not (root / rel).is_symlink():
            out.append(rel)
    return sorted(set(out))


def _update_gitignore(root: Path, locked: set[str], unlocked: set[str]) -> None:
    """Maintain a marked block in .gitignore listing plaintext paths of locked files, so an
    unlocked plaintext file can never be committed by accident (the .avenc stays tracked)."""
    gi = root / ".gitignore"
    lines = gi.read_text(encoding="utf-8").splitlines() if gi.exists() else []
    outside, inside, in_block = [], [], False
    for ln in lines:
        if ln.strip() == GITIGNORE_BEGIN:
            in_block = True
        elif ln.strip() == GITIGNORE_END:
            in_block = False
        elif in_block:
            inside.append(ln)
        else:
            outside.append(ln)
    current = {ln.strip().lstrip("/") for ln in inside if ln.strip() and not ln.lstrip().startswith("#")}
    current = (current | locked) - unlocked
    while outside and not outside[-1].strip():
        outside.pop()
    out = list(outside)
    if current:
        if out:
            out.append("")
        out += [GITIGNORE_BEGIN,
                "# Plaintext of files encrypted by `agentvault lock`; the .avenc ciphertext is what git tracks.",
                *[f"/{r}" for r in sorted(current)], GITIGNORE_END]
    text = "\n".join(out)
    _write_text(gi, text + "\n" if text else "")


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.avtmp")
    tmp.write_text(text, encoding="utf-8")
    replace_file(tmp, path)


def _manifest(store):
    return store.load("locker")


def _git(root: Path, *args) -> bool:
    import subprocess

    r = subprocess.run(["git", "-C", str(root), *args], capture_output=True)
    return r.returncode == 0


def lock(session, pid: str, root: Path, *, paths=None, include=None, exclude=None, all_files=False,
         keep_plaintext=False, no_gitignore=False, no_git=False, dry_run=False) -> dict:
    key = session.project_key(pid, "write")
    store = session.store(pid, "write")
    root = Path(root)
    rels = eligible(root, paths, include, exclude, all_files)
    if not rels:
        raise TransformError("no eligible files to lock (try explicit paths, --include GLOB, or --all)")
    if dry_run:
        return {"dry_run": True, "would_lock": rels}
    report = {"locked": [], "relocked": [], "skipped": [], "target": str(root), "plaintext_in_history": []}
    tracked_before = set(_git_tracked(root) or [])
    with store.lock:
        man = _manifest(store)
        files = man.setdefault("files", {})
        for rel in rels:
            p = root / rel
            if not p.is_file():
                continue
            data = p.read_bytes()
            sha = _sha(data)
            try:
                mode = stat.S_IMODE(p.stat().st_mode)
            except OSError:
                mode = 0o644
            payload = {"v": 1, "sha": sha, "mode": mode, "size": len(data),
                       "data": base64.b64encode(data).decode("ascii"), "locked": round(time.time(), 3)}
            blob = crypto.seal_json(key, payload, _ctx(pid, rel))
            # verify round-trip before touching the working tree
            back = crypto.open_json(key, blob, _ctx(pid, rel))
            if base64.b64decode(back["data"]) != data:
                raise TransformError(f"{rel}: encryption self-check failed; file left unchanged")
            secure_write_bytes(p.with_name(p.name + ENC_SUFFIX), blob)
            already = rel in files
            files[rel] = {"sha": sha, "mode": mode, "size": len(data), "locked": payload["locked"]}
            if not keep_plaintext:
                p.unlink()
            (report["relocked"] if already else report["locked"]).append(rel)
        store.save("locker", man)
    done = report["locked"] + report["relocked"]
    if not no_gitignore and not keep_plaintext:
        _update_gitignore(root, set(done), set())
    if (root / ".git").exists() and not no_git and not keep_plaintext and done:
        # Stop tracking the plaintext and stage the ciphertext, so the next commit contains only .avenc.
        report["plaintext_in_history"] = sorted(r for r in done if r in tracked_before)
        if report["plaintext_in_history"]:
            _git(root, "rm", "--cached", "-q", "--ignore-unmatch", "--", *report["plaintext_in_history"])
        _git(root, "add", "--", *[r + ENC_SUFFIX for r in done])
        if not no_gitignore:
            _git(root, "add", "--", ".gitignore")
    session.log("lock", pid, files=len(done))
    return report


def unlock(session, pid: str, root: Path, *, paths=None, include=None, exclude=None,
           permanently=False, confirm_overwrite=False) -> dict:
    """Decrypt locked files into the working tree for editing or running.

    By default the ciphertext, manifest and .gitignore entries are kept, so the plaintext
    stays git-ignored and a commit made while unlocked still contains only ciphertext; run
    `agentvault lock` again to re-encrypt your edits. ``permanently=True`` stops encrypting
    the files: ciphertext and manifest entries are removed and the plaintext is un-ignored."""
    key = session.project_key(pid, "read")
    if permanently and "write" not in session.scopes_for(pid):
        raise TransformError("permanently decrypting requires write access to the project")
    store = session.store(pid, "write" if permanently else "read")
    root = Path(root)
    files = _manifest(store).get("files", {})
    want = set(eligible_locked(root, files, paths, include, exclude)) if (paths or include or exclude) else set(files)
    report = {"unlocked": [], "missing_ciphertext": [], "skipped": [], "target": str(root),
              "permanently": permanently}
    for rel in sorted(want):
        enc = root / (rel + ENC_SUFFIX)
        if not enc.exists():
            report["missing_ciphertext"].append(rel)
            continue
        payload = crypto.open_json(key, enc.read_bytes(), _ctx(pid, rel))  # authenticated decryption
        data = base64.b64decode(payload["data"])
        if _sha(data) != payload["sha"]:
            raise VaultCorruptError(f"{rel}: content hash mismatch after decryption")
        p = root / rel
        if p.exists() and _sha(p.read_bytes()) != payload["sha"] and not confirm_overwrite:
            report["skipped"].append(rel)  # never clobber unsaved edits made while unlocked
            continue
        secure_write_bytes(p, data)
        if os_name() != "windows":
            try:
                os.chmod(p, payload.get("mode", 0o644))
            except OSError:
                pass
        report["unlocked"].append(rel)
    if permanently and report["unlocked"]:
        with store.lock:
            m = _manifest(store)
            for rel in report["unlocked"]:
                m.get("files", {}).pop(rel, None)
                (root / (rel + ENC_SUFFIX)).unlink(missing_ok=True)
            store.save("locker", m)
        _update_gitignore(root, set(), set(report["unlocked"]))
        if (root / ".git").exists():
            _git(root, "rm", "--cached", "-q", "--ignore-unmatch", "--",
                 *[r + ENC_SUFFIX for r in report["unlocked"]])
    session.log("unlock", pid, files=len(report["unlocked"]), permanently=permanently or None)
    return report


def eligible_locked(root: Path, files: dict, paths=None, include=None, exclude=None) -> list[str]:
    rels = list(files)
    if paths:
        sel = set()
        for p in paths:
            rel = Path(p).as_posix().removesuffix(ENC_SUFFIX)
            sel |= {r for r in rels if r == rel or r.startswith(rel + "/")}
        rels = list(sel)
    if include:
        rels = [r for r in rels if _from_fnmatch(r, include)]
    if exclude:
        rels = [r for r in rels if not _from_fnmatch(r, exclude)]
    return sorted(rels)


def status(session, pid: str, root: Path) -> dict:
    store = session.store(pid, "read")
    files = _manifest(store).get("files", {})
    root = Path(root)
    present_cipher = sum(1 for r in files if (root / (r + ENC_SUFFIX)).exists())
    exposed = [r for r in files if (root / r).exists()]
    return {"locked": len(files), "ciphertext_present": present_cipher,
            "plaintext_exposed": sorted(exposed), "files": sorted(files)}


def verify(session, pid: str, root: Path) -> list[str]:
    key = session.project_key(pid, "read")
    store = session.store(pid, "read")
    files = _manifest(store).get("files", {})
    problems = []
    for rel, meta in files.items():
        enc = Path(root) / (rel + ENC_SUFFIX)
        if not enc.exists():
            problems.append(f"locked file {rel}: ciphertext {rel}{ENC_SUFFIX} is missing")
            continue
        try:
            payload = crypto.open_json(key, enc.read_bytes(), _ctx(pid, rel))
            if payload["sha"] != meta["sha"]:
                problems.append(f"locked file {rel}: hash in ciphertext does not match the manifest")
        except VaultCorruptError as exc:
            problems.append(f"locked file {rel}: {exc}")
    return problems
