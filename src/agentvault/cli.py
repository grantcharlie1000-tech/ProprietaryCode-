"""`agentvault` command-line interface."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from . import __version__, adapters, backup, core, indexer, knowledge
from .errors import AgentVaultError, AuthError, ConfirmationRequired, NotInstalledError, VerificationFailed
from .keystore import BACKENDS, choose_default_backend, keyring_available
from .paths import find_git_root, is_within, os_name
from .vault import Vault

KIND_CHOICES = sorted(knowledge.KINDS)


def out(args, data, text: str | None = None) -> None:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=str))
    else:
        print(text if text is not None else (data if isinstance(data, str) else json.dumps(data, indent=2, default=str)))


def _vault(args) -> Vault:
    return Vault(Path(args.home) if args.home else None)


def _owner(args):
    """Owner-only commands refuse to run under an agent identity, so an agent cannot
    administer the vault by accident (see SECURITY.md for the same-OS-user limitation)."""
    ambient = args.agent or os.environ.get("AGENTVAULT_AGENT")
    if not getattr(args, "owner", False):
        if ambient:
            _vault(args).audit.record(f"agent:{ambient}", args.cmd, ok=False, reason="owner-only command")
            raise AuthError(f"'{args.cmd}' is an owner-only command and cannot run as agent '{ambient}' "
                            "(pass --owner, or unset AGENTVAULT_AGENT, to act as the owner)")
    s = _vault(args).owner_session()
    if ambient:  # keep attribution honest: owner rights were taken while an agent identity was set
        s.vault.audit.record("owner", args.cmd, via="--owner", ambient_agent=ambient)
    return s


def _session(args, vault: Vault | None = None):
    v = vault or _vault(args)
    if getattr(args, "owner", False):
        return v.owner_session()
    return v.session(args.agent)


def _project(args, session) -> tuple[str, Path]:
    pid = session.require_project(Path.cwd(), args.project)
    return pid, core.project_root(session, pid, Path.cwd())


def _confirm(args, prompt: str) -> bool:
    if getattr(args, "yes", False):
        return True
    if sys.stdin.isatty() and not os.environ.get("AGENTVAULT_NONINTERACTIVE"):
        return input(f"{prompt} Type 'yes' to continue: ").strip().lower() == "yes"
    return False


# ----------------------------------------------------------------------------- install / uninstall

def cmd_install(args) -> int:
    if not args.owner and (args.agent or os.environ.get("AGENTVAULT_AGENT")):
        raise AuthError("install is an owner-only command; pass --owner or unset AGENTVAULT_AGENT")
    v = _vault(args)
    git_root = find_git_root(Path.cwd())
    if git_root and is_within(v.home, git_root):
        raise AuthError(f"refusing to create the vault inside git repository {git_root}; set AGENTVAULT_HOME elsewhere")
    created = False
    if not v.installed():
        backend = args.keystore if args.keystore != "auto" else choose_default_backend()
        if backend == "keyring" and not keyring_available():
            raise AuthError("OS keyring not available (pip install 'agentvault[keyring]' or choose another backend)")
        rk = v.initialize(backend)
        created = True
        print(f"Created AgentVault at {v.home} (OS: {os_name()}, keystore: {backend})")
        print("\n  RECOVERY KEY (shown once — store it offline, e.g. a password manager):\n")
        print(f"      {rk}\n")
        print("  It restores the vault from backups if this machine or its keystore is lost.\n")
        if backend == "file":
            print("  note: 'file' keystore keeps the master key in an owner-only file. For stronger protection run\n"
                  "        `agentvault keystore --backend passphrase` (or install keyring support).")
    else:
        print(f"AgentVault already installed at {v.home}")
    agents = adapters.detect() if args.agents == "auto" else [a for a in args.agents.split(",") if a and a != "none"]
    session = v.owner_session()
    revoked = v.config().get("revoked_agents", [])
    done = []
    for a in agents:
        if a not in adapters.INSTALLERS:
            print(f"  ! unknown agent adapter '{a}' (known: {', '.join(adapters.ADAPTERS)})", file=sys.stderr)
            continue
        try:
            files = adapters.INSTALLERS[a][0]()
        except Exception as exc:
            print(f"  ! {a}: {exc}", file=sys.stderr)
            continue
        if a in revoked:
            print(f"  ! {a} was revoked earlier; not re-authorising (run `agentvault authorize {a}` to re-grant)")
        elif not args.no_authorize and a not in session.agents():
            session.authorize(a, None, ["read", "write"], all_projects=True)
        done.append(a)
        print(f"  ✓ {a}: " + ", ".join(files))
    cfg = v.config()
    cfg["adapters"] = sorted(set(cfg.get("adapters", [])) | set(done))
    v.save_config(cfg)
    if not agents:
        print("  No supported agents detected. Use `agentvault install --agents claude-code,codex,cursor` or the MCP "
              "server (`agentvault mcp --agent NAME`).")
    session.log("install-adapters", agents=done, created=created)
    print("\nNext: cd into a project and run `agentvault init`.")
    return 0


def cmd_uninstall(args) -> int:
    if not args.owner and (args.agent or os.environ.get("AGENTVAULT_AGENT")):
        raise AuthError("uninstall is an owner-only command; pass --owner or unset AGENTVAULT_AGENT")
    v = _vault(args)
    # All purge safety checks run BEFORE anything is removed, so a refusal leaves the vault intact.
    if args.purge:
        if not v.installed():
            raise AgentVaultError(f"{v.home} does not look like an AgentVault vault; refusing to delete it")
        try:
            from . import locker

            sess = v.owner_session()
            reg = v.load_registry(sess.mk)
            locked_projects = {pid: n for pid in reg["projects"]
                               if (n := len(locker.at_risk(Path(reg["projects"][pid].get("root", "")),
                                                           sess.store(pid))))}
        except AgentVaultError:
            locked_projects = {}
        if locked_projects and not args.force:
            total = sum(locked_projects.values())
            raise ConfirmationRequired(
                f"{total} AES-encrypted file(s) across {len(locked_projects)} project(s) would become permanently "
                "undecryptable if the vault is deleted. Run `agentvault unlock` in each project first, or pass --force.")
        if not _confirm(args, f"PERMANENTLY delete the vault at {v.home} (all project knowledge)?"):
            raise ConfirmationRequired("purge requires --yes (consider `agentvault backup create` first)")
    installed = adapters.ADAPTERS
    if v.installed():
        try:
            installed = tuple(v.config().get("adapters", [])) or adapters.ADAPTERS
        except AgentVaultError:
            pass
    for a in installed:
        if a in adapters.INSTALLERS:
            adapters.INSTALLERS[a][1]()
    print("Removed agent integrations (skills, hooks, MCP entries).")
    if args.purge:
        v.keystore.destroy()
        shutil.rmtree(v.home, ignore_errors=True)
        print(f"Deleted {v.home}.")
    elif v.installed():
        v.audit.record("owner", "uninstall-adapters")
        print(f"Vault data kept at {v.home} (use --purge --yes to delete it).")
    return 0


# ----------------------------------------------------------------------------- projects

def cmd_init(args) -> int:
    session = _owner(args)
    v = session.vault
    root = Path(args.path).resolve() if args.path else v.project_root_guess()
    pid, created = session.register_project(root, args.name)
    print(f"{'Registered' if created else 'Already registered'} project {session.project_name(pid)} [{pid}] at {root}")
    if "cursor" in v.config().get("adapters", []):
        rule = adapters.cursor_project_rule(root)
        if rule:
            print(f"  cursor rule: {rule} (excluded from git via .git/info/exclude)")
    if not args.no_sync:
        res = core.sync(session, pid, root)
        print(f"  indexed {res['scanned']} files ({len(res['changed'])} parsed)")
    print(f"  knowledge is stored encrypted at {v.projects_dir / pid} — outside the repository")
    return 0


def cmd_new(args) -> int:
    session = _owner(args)
    v = session.vault
    root = Path(args.directory or args.name).resolve()
    if root.exists() and any(root.iterdir()):
        raise AgentVaultError(f"{root} exists and is not empty")
    root.mkdir(parents=True, exist_ok=True)
    (root / "README.md").write_text(f"# {args.name}\n")
    if not (root / ".gitignore").exists():
        (root / ".gitignore").write_text("__pycache__/\n*.pyc\nnode_modules/\n.env\n.venv/\ndist/\nbuild/\n")
    if args.git or args.github:
        subprocess.run(["git", "init", "-q", "-b", "main", str(root)], check=True)
        subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(root), "commit", "-q", "-m", "Initial commit"], check=False)
    pid, _ = session.register_project(root, args.name)
    core.sync(session, pid, root)
    print(f"Created project {args.name} [{pid}] at {root}")
    if args.github:
        if not shutil.which("gh"):
            raise AgentVaultError("--github needs the GitHub CLI (`gh`) installed and authenticated (`gh auth login`)")
        vis = "--private" if args.private else "--public"
        r = subprocess.run(["gh", "repo", "create", args.name, vis, "--source", str(root), "--push"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AgentVaultError(f"GitHub repository creation failed: {r.stderr.strip()}")
        print(r.stdout.strip() or "GitHub repository created and pushed.")
        session.log("new-github", pid)
    return 0


def cmd_projects(args) -> int:
    session = _session(args)
    projects = session.list_projects()
    if args.remove:
        session = _owner(args)
        pid = session.require_project(explicit=args.remove)
        session.remove_project(pid, confirm=_confirm(args, f"Delete all knowledge for project {pid}?"),
                               force=args.force)
        print(f"Removed project {pid}")
        return 0
    out(args, projects, "\n".join(f"{pid}  {m.get('name')}  {m.get('root') or ''}" for pid, m in projects.items())
        or "no projects")
    return 0


def cmd_status(args) -> int:
    v = _vault(args)
    if not v.installed():
        out(args, {"installed": False, "home": str(v.home)}, f"AgentVault not installed (expected at {v.home})")
        return 2
    session = _session(args, v)
    pid = v.resolve_project(Path.cwd()) if not args.project else session.require_project(explicit=args.project)
    info = {"home": str(v.home), "os": v.config().get("os"), "keystore": v.keystore.load_meta()["backend"],
            "actor": session.actor, "adapters": v.config().get("adapters", [])}
    if pid:
        info.update(core.status(session, pid))
    if args.json:
        out(args, info)
        return 0
    lines = [f"vault:     {info['home']}  (keystore: {info['keystore']}, os: {info['os']})",
             f"actor:     {info['actor']}", f"adapters:  {', '.join(info['adapters']) or 'none'}"]
    if pid:
        last = time.strftime("%Y-%m-%d %H:%M", time.localtime(info["last_sync"])) if info.get("last_sync") else "never"
        lines += [f"project:   {info['name']} [{pid}]  access: {','.join(info['access'])}",
                  f"knowledge: {info['entries']} entries ({info['stale']} stale, {info['unverified']} unverified) "
                  + " ".join(f"{k}={n}" for k, n in sorted(info['kinds'].items())),
                  f"index:     {info['indexed_files']} files, {info['symbols']} symbols, last sync {last}",
                  f"encrypted:  {info['locked_files']} source file(s) locked (AES-256-GCM)",
                  f"protection runs: {info['protected_runs']}"]
    else:
        lines.append("project:   (current directory is not a registered project — run `agentvault init`)")
    print("\n".join(lines))
    return 0


def cmd_sync(args) -> int:
    session = _session(args)
    pid, root = _project(args, session)
    res = core.sync(session, pid, root, full=args.full)
    out(args, res, f"scanned {res['scanned']} files: {len(res['changed'])} re-indexed, {len(res['removed'])} removed, "
                   f"{len(res['stale'])} knowledge entries flagged stale")
    return 0


def cmd_context(args) -> int:
    session = _session(args)
    pid, _ = _project(args, session)
    print(core.context(session, pid, args.task, args.paths, args.budget))
    return 0


def cmd_record(args) -> int:
    session = _session(args)
    pid, root = _project(args, session)
    body = args.body if args.body != "-" else sys.stdin.read()
    res = core.record(session, pid, root, kind=args.kind, title=args.title, body=body or "", paths=args.paths,
                      tags=args.tags, key=args.key, confidence=args.confidence, verified=args.verified,
                      evidence=args.evidence, symbols=args.symbols)
    msg = f"{res['action']} entry #{res['id']}"
    if res["redactions"]:
        msg += f" (redacted possible secrets: {', '.join(sorted(set(res['redactions'])))})"
    out(args, res, msg)
    return 0


def cmd_search(args) -> int:
    session = _session(args)
    pid, _ = _project(args, session)
    doc = session.store(pid).load("knowledge")
    hits = knowledge.search(doc, args.query, paths=args.paths, limit=args.limit, min_confidence=0.0,
                            kinds=args.kind)
    session.log("search", pid, hits=len(hits))
    out(args, [e for _, e in hits], "\n".join(knowledge.render_entry(e) for _, e in hits) or "no matches")
    return 0


def cmd_show(args) -> int:
    session = _session(args)
    pid, _ = _project(args, session)
    doc = session.store(pid).load("knowledge")
    if args.id:
        e = doc["entries"].get(args.id)
        if not e:
            raise AgentVaultError(f"no entry {args.id}")
        out(args, e, json.dumps(e, indent=2) if args.json else knowledge.render_entry(e, full=True)
            + "\n  provenance: " + "; ".join(f"{p['actor']}{' (verified)' if p.get('verified') else ''}"
                                             for p in e["provenance"]))
        return 0
    entries = [e for e in doc["entries"].values() if e["status"] == "active" and (not args.kind or e["kind"] in args.kind)]
    entries.sort(key=lambda e: (e["kind"], -e["updated"]))
    out(args, entries, "\n".join(knowledge.render_entry(e) for e in entries) or "no entries")
    return 0


def cmd_forget(args) -> int:
    session = _session(args)
    pid, _ = _project(args, session)
    if not session.is_owner and not args.yes:
        raise ConfirmationRequired("agents must pass --yes to retire an entry (it is kept in history, not deleted)")
    ok = session.store(pid, "write").update("knowledge", lambda d: knowledge.forget(d, args.id, session.actor, args.reason))
    if not ok:
        raise AgentVaultError(f"no entry {args.id}")
    session.log("forget", pid, entry=args.id)
    print(f"entry #{args.id} marked superseded")
    return 0


def cmd_graph(args) -> int:
    session = _session(args)
    pid, _ = _project(args, session)
    idx = session.store(pid).load("index")
    if args.file:
        f = args.file.replace("\\", "/")
        data = {"file": f, "imports": idx.get("graph", {}).get("deps", {}).get(f, []),
                "imported_by": indexer.reverse_deps(idx, f),
                "symbols": [f"{s['kind']} {s['name']}:{s['line']}" for s in idx.get("files", {}).get(f, {}).get("symbols", [])]}
        out(args, data, json.dumps(data, indent=2))
    else:
        lines = indexer.call_paths(idx, args.symbol, args.depth)
        out(args, lines, "\n".join(lines) or f"symbol {args.symbol!r} not found")
    return 0


# ----------------------------------------------------------------------------- encryption (front-line)

def cmd_lock(args) -> int:
    from . import locker

    if args.all and not args.yes:
        raise ConfirmationRequired("`lock --all` encrypts every source file and removes the plaintext; add --yes")
    session = _session(args)
    pid, root = _project(args, session)
    rep = locker.lock(session, pid, root, paths=args.paths, include=args.include, exclude=args.exclude,
                      all_files=args.all, keep_plaintext=args.keep_plaintext, no_gitignore=args.no_gitignore,
                      no_git=args.no_git, dry_run=args.dry_run)
    if args.json or args.dry_run:
        out(args, rep)
        return 0
    n = len(rep["locked"]) + len(rep["relocked"])
    print(f"encrypted {n} file(s) with AES-256-GCM -> *.avenc"
          + ("" if args.keep_plaintext else "; plaintext removed from the working tree"))
    if not args.keep_plaintext and not args.no_gitignore:
        print("  plaintext paths are git-ignored; ciphertext is staged - commit it with `git commit`")
    if rep["plaintext_in_history"]:
        print(f"  ! WARNING: {len(rep['plaintext_in_history'])} file(s) were already committed in plaintext. Encryption "
              "protects future commits only;\n    earlier commits still contain readable code. To publish only "
              "ciphertext, push to a NEW repository or rewrite history (e.g. git filter-repo).")
    for w in rep.get("git_warnings", []):
        print(f"  ! git: {w}")
    print("  without the key the ciphertext cannot be decrypted. Unlock to edit: `agentvault unlock`.")
    return 0


def cmd_unlock(args) -> int:
    from . import locker

    session = _session(args)
    pid, root = _project(args, session)
    if args.permanently and not args.yes:
        raise ConfirmationRequired("`unlock --permanently` stops encrypting these files; add --yes")
    rep = locker.unlock(session, pid, root, paths=args.paths, include=args.include, exclude=args.exclude,
                        permanently=args.permanently, confirm_overwrite=args.yes)
    msg = f"decrypted {len(rep['unlocked'])} file(s) (authenticated; content hashes verified)"
    if not args.permanently and rep["unlocked"]:
        msg += "\n  plaintext stays git-ignored; ciphertext unchanged. Re-encrypt edits with `agentvault lock`."
    if rep["skipped"]:
        msg += f"\n  ! {len(rep['skipped'])} skipped: a different plaintext exists (use --yes to overwrite): " \
               + ", ".join(rep["skipped"][:8])
    if rep["missing_ciphertext"]:
        msg += f"\n  ! {len(rep['missing_ciphertext'])} locked file(s) have no ciphertext in this tree"
    out(args, rep, msg)
    return 0


def cmd_locked(args) -> int:
    from . import locker

    session = _session(args)
    pid, root = _project(args, session)
    st = locker.status(session, pid, root)
    text = f"{st['locked']} file(s) encrypted; ciphertext present for {st['ciphertext_present']}"
    if st["plaintext_exposed"]:
        text += f"\n  ! plaintext currently on disk for {len(st['plaintext_exposed'])}: " \
                + ", ".join(st["plaintext_exposed"][:8]) + " (run `agentvault lock` to re-encrypt)"
    out(args, st, text)
    return 0


# ----------------------------------------------------------------------------- protection

def cmd_protect(args) -> int:
    from .protect import engine

    session = _owner(args)
    pid, root = _project(args, session)
    run = engine.protect(session, pid, root, out=Path(args.out) if args.out else None, in_place=args.in_place,
                         confirm=args.yes, test_cmd=args.test_cmd, bench_cmd=args.bench_cmd,
                         perf_tolerance=args.perf_tolerance, bench_runs=args.bench_runs, include=args.include,
                         exclude=args.exclude, rename=not args.no_rename, strip_docstrings=args.strip_docstrings,
                         languages=args.languages.split(","), dry_run=args.dry_run)
    if args.json or args.dry_run:
        out(args, run)
        return 0
    print(engine.brief(run))
    return 0


def cmd_restore(args) -> int:
    from .protect import engine

    session = _owner(args)
    pid, _ = _project(args, session)
    rep = engine.restore(session, pid, run_id=args.run, target=Path(args.to) if args.to else None,
                         confirm=args.yes, force_snapshot=args.force_snapshot)
    out(args, rep, f"restored run {rep['run']} into {rep['target']}: {len(rep['exact'])} files byte-exact, "
                   f"{len(rep['revealed'])} edited files de-obfuscated (edits kept)"
                   + "".join(f"\n  ! conflict: {c}" for c in rep["conflicts"]))
    return 8 if rep["conflicts"] else 0


def cmd_reveal(args) -> int:
    from .protect import engine

    session = _session(args)
    pid, root = _project(args, session)
    text = engine.reveal(session, pid, Path(args.file), root)
    sys.stdout.flush()
    sys.stdout.buffer.write(text.encode("utf-8"))  # exact bytes: no newline translation on Windows
    sys.stdout.buffer.flush()
    return 0


# ----------------------------------------------------------------------------- verification / backup / keys

def cmd_verify(args) -> int:
    from .protect import engine

    v = _vault(args)
    problems, notes = [], []
    if not v.installed():
        raise NotInstalledError(f"no vault at {v.home}")
    session = _owner(args)
    reg = v.load_registry(session.mk)  # raises VaultCorruptError if bad
    notes.append(f"registry ok ({len(reg['projects'])} projects, {len(reg['agents'])} agents)")
    if args.repair:
        notes.append(f"re-derived {session.rewrite_grants()} agent grant(s) from the registry")
    for pid in reg["projects"]:
        store = session.store(pid, "write")
        if args.repair:
            fixed = store.repair()
            if fixed:
                notes.append(f"project {pid}: repaired {', '.join(fixed)} from previous generation")
                session.log("repair", pid, docs=fixed)
        p = store.verify()
        try:
            from . import locker

            root_p = Path(reg["projects"][pid].get("root", ""))
            if root_p.exists():
                p += locker.verify(session, pid, root_p)
        except AgentVaultError as exc:
            p.append(str(exc))
        try:
            p += engine.verify_runs(store)
        except AgentVaultError as exc:
            p.append(str(exc))
        problems += [f"project {pid}: {x}" for x in p]
    for name, a in reg["agents"].items():
        try:
            gs = v.agent_session(name, None)
            for pid in a.get("projects", []):
                gs.project_key(pid)
        except AgentVaultError as exc:
            problems.append(f"agent {name}: {exc}")
    ok, msg = v.audit.verify()
    (notes if ok else problems).append(f"audit log: {msg}")
    session.log("verify", ok=not problems, problems=len(problems))
    out(args, {"ok": not problems, "problems": problems, "notes": notes},
        "\n".join([f"✓ {n}" for n in notes] + [f"✗ {p}" for p in problems]) + ("\nOK" if not problems else ""))
    if problems:
        raise VerificationFailed(f"{len(problems)} problem(s) found")
    return 0


def cmd_backup(args) -> int:
    v = _vault(args)
    if args.action == "create":
        session = _owner(args)
        path = backup.create(v, session.mk, Path(args.out) if args.out else None)
        print(f"encrypted backup written to {path}")
        return 0
    if args.action == "verify":
        mk = None
        rk = _recovery_key(args)
        if v.installed() and not rk:
            mk = _owner(args).mk
        info = backup.verify(Path(args.file), rk, mk)
        out(args, info, f"backup OK: {info['files']} files, created {info['created']}")
        return 0
    if args.action == "restore":
        mk = None
        rk = _recovery_key(args)
        if v.installed() and not rk:
            mk = _owner(args).mk
        backend = args.keystore if args.keystore != "auto" else choose_default_backend()
        info = backup.restore(v, Path(args.file), rk, mk, backend=backend,
                              force=args.force, confirm=args.yes)
        print(f"restored {info['files']} files from backup created {info['created']} (keystore: {backend})")
        if info["moved_aside"]:
            print(f"previous vault moved to {info['moved_aside']}")
        return 0
    return 1


def _recovery_key(args) -> str | None:
    """Recovery key from --recovery-key VALUE, --recovery-key - (stdin), $AGENTVAULT_RECOVERY_KEY,
    or an interactive prompt. Prefer stdin/prompt: argv is visible in shell history and `ps`."""
    rk = getattr(args, "recovery_key", None)
    if rk == "-":
        return sys.stdin.readline().strip()
    if rk:
        return rk
    env = os.environ.get("AGENTVAULT_RECOVERY_KEY")
    if env:
        return env
    if getattr(args, "cmd", "") == "recover" and sys.stdin.isatty() and not os.environ.get("AGENTVAULT_NONINTERACTIVE"):
        import getpass

        return getpass.getpass("Recovery key: ")
    return None


def cmd_recover(args) -> int:
    v = _vault(args)
    rk = _recovery_key(args)
    if not rk:
        raise AuthError("provide the recovery key (prompt, `--recovery-key -` via stdin, or AGENTVAULT_RECOVERY_KEY)")
    mk = v.keystore.unlock_with_recovery(rk)
    backend = args.keystore if args.keystore != "auto" else choose_default_backend()
    v.keystore.set_backend(mk, backend)
    v.audit.record("owner", "recover", backend=backend)
    print(f"owner access restored using the recovery key (keystore: {backend})")
    return 0


def cmd_keystore(args) -> int:
    session = _owner(args)
    v = session.vault
    v.keystore.set_backend(session.mk, args.backend)
    session.log("keystore-change", backend=args.backend)
    print(f"owner key now protected by: {args.backend}")
    return 0


def cmd_authorize(args) -> int:
    session = _owner(args)
    projects = args.project_list or []
    if not projects and not args.all_projects:
        pid = session.vault.resolve_project(Path.cwd())
        if not pid:
            raise AgentVaultError("specify --project NAME/ID, --all-projects, or run inside a registered project")
        projects = [pid]
    token = session.authorize(args.name, projects, args.scopes.split(","), all_projects=args.all_projects)
    print(f"authorised agent '{args.name}' ({args.scopes}) for "
          f"{'all projects' if args.all_projects else ', '.join(projects)}")
    print(f"token stored at {session.vault.agents_dir / (args.name + '.avtoken')} (owner-only permissions)")
    if args.show_token:
        print(token)
    return 0


def cmd_revoke(args) -> int:
    session = _owner(args)
    pid = session.require_project(explicit=args.project) if args.project else None
    rotated = session.revoke(args.name, pid, rotate=args.rotate, confirm=args.yes)
    print(f"revoked '{args.name}'{' for project ' + pid if pid else ''}"
          + (f"; re-encrypted {len(rotated)} project(s) with fresh keys" if rotated else ""))
    return 0


def cmd_agents(args) -> int:
    session = _owner(args)
    data = session.agents()
    out(args, data, "\n".join(f"{n}: scopes={','.join(a['scopes'])} projects="
                              f"{'ALL' if a['all_projects'] else len(a['projects'])}" for n, a in data.items())
        or "no agents authorised")
    return 0


def cmd_audit(args) -> int:
    v = _vault(args)
    if args.verify:
        ok, msg = v.audit.verify()
        print(("OK: " if ok else "TAMPERED/CORRUPT: ") + msg)
        return 0 if ok else 8
    entries = v.audit.read(args.limit)
    out(args, entries, "\n".join(
        f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(e.get('t', 0)))} {e.get('actor')} {e.get('action')}"
        f"{' ' + e['project'] if e.get('project') else ''}{'' if e.get('ok', True) else ' DENIED'}" for e in entries))
    return 0


def cmd_mcp(args) -> int:
    from .mcp_server import serve

    if not args.owner and not (args.agent or os.environ.get("AGENTVAULT_AGENT")):
        raise AuthError("the MCP server must run as an authorised agent: `agentvault mcp --agent NAME` "
                        "(it never runs with owner rights)")
    serve(args.agent, Path(args.home) if args.home else None)
    return 0


def cmd_hook(args) -> int:
    """Agent lifecycle hooks. Always exit 0 and stay quiet when not applicable."""
    try:
        v = _vault(args)
        if not v.installed():
            return 0
        pid = v.resolve_project(Path.cwd())
        if not pid:
            return 0
        session = v.session(args.agent)
        if args.event == "session-start":
            st = core.status(session, pid)
            print(f"[AgentVault] Project '{st['name']}' has private knowledge: {st['entries']} entries "
                  f"({st['stale']} stale), {st['indexed_files']} indexed files. Follow the agentvault skill: run "
                  f"`agentvault context \"<task>\" --paths <files>` before substantial edits and "
                  f"`agentvault record ... --verified` after verified work.")
            print(core.context(session, pid, "architecture conventions decisions build test", budget=400))
        elif args.event == "stop":
            root = core.project_root(session, pid, Path.cwd())
            if "write" in session.scopes_for(pid):
                core.sync(session, pid, root)
    except Exception as exc:  # hooks must never break the agent
        print(f"[AgentVault] hook skipped: {exc}", file=sys.stderr)
    return 0


def cmd_mcp_config(args) -> int:
    print(adapters.mcp_config_snippet(args.agent_name))
    return 0


# ----------------------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agentvault", description="Encrypt your source code so it cannot be read without your key; plus private, encrypted project knowledge for your AI coding agents.")
    p.add_argument("--version", action="version", version=f"agentvault {__version__}")
    p.add_argument("--home", help="vault location (default: per-OS user data dir or $AGENTVAULT_HOME)")
    p.add_argument("--agent", help="act as this authorised agent (default: $AGENTVAULT_AGENT, else owner)")
    p.add_argument("--owner", action="store_true", help="act as the vault owner, ignoring any agent identity")
    p.add_argument("--project", help="project name or id (default: detect from current directory)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    sub = p.add_subparsers(dest="cmd", required=True, metavar="COMMAND")
    # Global options are also accepted after the sub-command (e.g. `agentvault mcp --agent cursor`).
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--home", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--agent", default=argparse.SUPPRESS, help="act as this authorised agent")
    common.add_argument("--owner", action="store_true", default=argparse.SUPPRESS,
                        help="act as the vault owner, ignoring any agent identity")
    common.add_argument("--project", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)

    def add(name, fn, help_):
        sp = sub.add_parser(name, help=help_, description=help_, parents=[common])
        sp.set_defaults(fn=fn)
        return sp

    sp = add("install", cmd_install, "create the vault and configure detected coding agents")
    sp.add_argument("--agents", default="auto", help="auto | none | comma list of claude-code,codex,cursor")
    sp.add_argument("--keystore", default="auto", choices=("auto",) + BACKENDS)
    sp.add_argument("--no-authorize", action="store_true", help="do not grant installed agents access")
    sp = add("uninstall", cmd_uninstall, "remove agent integrations (and optionally the vault)")
    sp.add_argument("--purge", action="store_true", help="also delete the vault and keys (destructive)")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--force", action="store_true", help="purge even if projects have encrypted files")

    sp = add("init", cmd_init, "register the current (or given) project in the vault and index it")
    sp.add_argument("path", nargs="?")
    sp.add_argument("--name")
    sp.add_argument("--no-sync", action="store_true")
    sp = add("new", cmd_new, "create a new project directory, optionally with git and a GitHub repo")
    sp.add_argument("name")
    sp.add_argument("--directory")
    sp.add_argument("--git", action="store_true", help="initialise a git repository")
    sp.add_argument("--github", action="store_true", help="also create a GitHub repo via `gh` (explicit opt-in)")
    sp.add_argument("--private", action="store_true", help="make the GitHub repo private")
    sp = add("projects", cmd_projects, "list projects (or remove one with --remove)")
    sp.add_argument("--remove", metavar="PROJECT")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--force", action="store_true", help="remove even if the project has encrypted files")
    add("status", cmd_status, "show vault and project status")
    sp = add("lock", cmd_lock, "ENCRYPT source files (AES-256-GCM): unreadable without your key")
    sp.add_argument("paths", nargs="*", help="files or directories (default: all source files)")
    sp.add_argument("--include", nargs="*", help="glob(s) to include, e.g. '*.py' 'src/*'")
    sp.add_argument("--exclude", nargs="*", help="glob(s) to exclude")
    sp.add_argument("--all", action="store_true", help="every tracked file, not only recognised source")
    sp.add_argument("--keep-plaintext", action="store_true", help="write ciphertext but keep the plaintext")
    sp.add_argument("--no-gitignore", action="store_true", help="do not add plaintext paths to .gitignore")
    sp.add_argument("--no-git", action="store_true", help="do not untrack plaintext / stage ciphertext in git")
    sp.add_argument("--yes", action="store_true", help="confirm destructive breadth (required for --all)")
    sp.add_argument("--dry-run", action="store_true")
    sp = add("unlock", cmd_unlock, "DECRYPT locked files (requires the key)")
    sp.add_argument("paths", nargs="*")
    sp.add_argument("--include", nargs="*")
    sp.add_argument("--exclude", nargs="*")
    sp.add_argument("--permanently", action="store_true",
                    help="stop encrypting these files: remove ciphertext and un-ignore the plaintext")
    sp.add_argument("--yes", action="store_true", help="overwrite a differing plaintext already on disk")
    add("locked", cmd_locked, "show which files are encrypted and whether plaintext is exposed")
    sp = add("sync", cmd_sync, "incrementally index the project and flag stale knowledge")
    sp.add_argument("--full", action="store_true")
    sp = add("context", cmd_context, "print the most relevant knowledge for a task (token-budgeted)")
    sp.add_argument("task")
    sp.add_argument("--paths", nargs="*", default=[])
    sp.add_argument("--budget", type=int)
    sp = add("record", cmd_record, "record verified knowledge (deduplicated, secrets redacted)")
    sp.add_argument("--kind", required=True, choices=KIND_CHOICES)
    sp.add_argument("--title", required=True)
    sp.add_argument("--body", default="", help="text, or '-' to read stdin")
    sp.add_argument("--paths", nargs="*", default=[])
    sp.add_argument("--tags", nargs="*", default=[])
    sp.add_argument("--symbols", nargs="*", default=[])
    sp.add_argument("--key", help="stable key: later records with the same key update this entry")
    sp.add_argument("--confidence", type=float)
    sp.add_argument("--verified", action="store_true", help="the fact was verified (tests/build/observation)")
    sp.add_argument("--evidence", help="how it was verified, e.g. 'pytest -q passed'")
    sp = add("search", cmd_search, "search knowledge")
    sp.add_argument("query")
    sp.add_argument("--paths", nargs="*", default=[])
    sp.add_argument("--kind", nargs="*")
    sp.add_argument("--limit", type=int, default=10)
    sp = add("show", cmd_show, "show one entry or list entries")
    sp.add_argument("id", nargs="?")
    sp.add_argument("--kind", nargs="*")
    sp = add("forget", cmd_forget, "mark an entry superseded (kept in history)")
    sp.add_argument("id")
    sp.add_argument("--reason", default="")
    sp.add_argument("--yes", action="store_true")
    sp = add("graph", cmd_graph, "show call paths from a symbol, or a file's dependencies")
    sp.add_argument("symbol", nargs="?", default="main")
    sp.add_argument("--file")
    sp.add_argument("--depth", type=int, default=4)

    sp = add("protect", cmd_protect, "OPT-IN: produce a verified, reversible protected version of the source")
    sp.add_argument("--out", help="write the protected copy here (repository untouched)")
    sp.add_argument("--in-place", action="store_true", help="transform the working tree (needs --yes, clean git)")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--test-cmd", help="tests that must pass before and after, e.g. 'python -m pytest -q'")
    sp.add_argument("--bench-cmd", help="command timed before/after to enforce --perf-tolerance")
    sp.add_argument("--perf-tolerance", type=float, default=0.15)
    sp.add_argument("--bench-runs", type=int, default=3)
    sp.add_argument("--include", nargs="*")
    sp.add_argument("--exclude", nargs="*")
    sp.add_argument("--no-rename", action="store_true", help="do not rename identifiers")
    sp.add_argument("--strip-docstrings", action="store_true",
                    help="also remove docstrings (off by default: frameworks such as click/typer/FastAPI read them)")
    sp.add_argument("--languages", default="python,javascript")
    sp.add_argument("--dry-run", action="store_true")
    sp = add("restore", cmd_restore, "restore canonical source from a protection run")
    sp.add_argument("--run")
    sp.add_argument("--to", help="restore into this directory instead of the run's target")
    sp.add_argument("--yes", action="store_true")
    sp.add_argument("--force-snapshot", action="store_true", help="discard edits made after protection")
    sp = add("reveal", cmd_reveal, "print a protected file with original names/comments")
    sp.add_argument("file")

    sp = add("verify", cmd_verify, "check vault integrity (encryption, snapshots, grants, audit chain)")
    sp.add_argument("--repair", action="store_true", help="fall back to previous generation for corrupt files")
    sp = add("backup", cmd_backup, "create, verify or restore encrypted backups")
    sp.add_argument("action", choices=("create", "verify", "restore"))
    sp.add_argument("file", nargs="?")
    sp.add_argument("--out")
    sp.add_argument("--recovery-key")
    sp.add_argument("--keystore", default="auto", choices=("auto",) + BACKENDS)
    sp.add_argument("--force", action="store_true")
    sp.add_argument("--yes", action="store_true")
    sp = add("recover", cmd_recover, "regain owner access with the recovery key")
    sp.add_argument("--recovery-key", help="the key, or '-' to read it from stdin (default: prompt)")
    sp.add_argument("--keystore", default="auto", choices=("auto",) + BACKENDS)
    sp = add("keystore", cmd_keystore, "change how the owner master key is protected")
    sp.add_argument("--backend", required=True, choices=BACKENDS)
    sp = add("authorize", cmd_authorize, "authorise an agent for projects")
    sp.add_argument("name")
    sp.add_argument("--projects", dest="project_list", nargs="*")
    sp.add_argument("--all-projects", action="store_true", help="include all current and future projects")
    sp.add_argument("--scopes", default="read,write")
    sp.add_argument("--show-token", action="store_true", help="print the token (for agents on other configs)")
    sp = add("revoke", cmd_revoke, "revoke an agent (optionally rotating project keys)")
    sp.add_argument("name")
    sp.add_argument("--rotate", action="store_true", help="re-encrypt affected projects with new keys")
    sp.add_argument("--yes", action="store_true")
    add("agents", cmd_agents, "list authorised agents")
    sp = add("audit", cmd_audit, "show or verify the local audit log")
    sp.add_argument("--limit", type=int, default=30)
    sp.add_argument("--verify", action="store_true")
    add("mcp", cmd_mcp, "run the MCP server on stdio (for Cursor, Codex, Claude Code, other MCP clients)")
    sp = add("mcp-config", cmd_mcp_config, "print an MCP client config snippet")
    sp.add_argument("agent_name", nargs="?", default="my-agent")
    sp = add("hook", cmd_hook, "internal: agent lifecycle hooks (used by adapters)")
    sp.add_argument("event", choices=("session-start", "stop"))
    return p


def _configure_streams() -> None:
    """Never crash on output encoding (e.g. Windows cp1252 consoles/pipes): emit UTF-8 to pipes
    (what agents read) and replace unencodable characters on legacy consoles."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream.isatty():
                stream.reconfigure(errors="replace")  # type: ignore[attr-defined]
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError, OSError):
            pass


def main(argv: list[str] | None = None) -> int:
    _configure_streams()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.cmd == "backup" and args.action in ("verify", "restore") and not args.file:
        parser.error(f"backup {args.action} needs a FILE")
    try:
        return int(args.fn(args) or 0)
    except AgentVaultError as exc:
        print(f"agentvault: error: {exc}", file=sys.stderr)
        return exc.exit_code
    except ValueError as exc:  # invalid input (bad path, reserved key, unknown kind, ...)
        print(f"agentvault: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
