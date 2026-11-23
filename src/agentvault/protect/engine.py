"""Protection engine: explicit opt-in, verified, reversible source transformation.

Guarantees
----------
1. **Never silent.** Default mode writes a protected *copy* to an output directory; the
   repository is untouched. In-place mode requires ``--in-place --yes`` and a clean git
   working tree.
2. **Canonical source is always recoverable.** Before anything is written, every file that
   will be transformed is stored byte-for-byte in an encrypted snapshot inside the vault,
   together with SHA-256 hashes and the private identifier mapping.
3. **Functionality is verified.** With ``--test-cmd`` the original tests must pass on the
   canonical tree *and* on the transformed tree. With ``--bench-cmd`` the transformed tree
   must stay within ``--perf-tolerance`` of the baseline. On any failure nothing is applied.
4. **No traps.** Transformations are semantics-preserving renames/strips only; no runtime
   checks, licence locks, time bombs or hidden dependencies are ever introduced.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

from ..errors import ConfirmationRequired, TransformError, VerificationFailed
from ..indexer import IGNORE_DIRS, list_files
from ..secrets_scan import is_secret_file
from . import js_tx, python_tx

PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _git_files(root: Path) -> list[str] | None:
    if not (root / ".git").exists():
        return None
    r = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True)
    return [f for f in r.stdout.decode().split("\0") if f] if r.returncode == 0 else None


def _git_clean(root: Path) -> bool:
    r = subprocess.run(["git", "-C", str(root), "status", "--porcelain"], capture_output=True, text=True)
    return r.returncode == 0 and not r.stdout.strip()


def _all_files(root: Path) -> list[str]:
    files = _git_files(root)
    if files is None:
        files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in IGNORE_DIRS and not d.startswith(".")]
            files += [os.path.relpath(os.path.join(dp, f), root).replace("\\", "/") for f in fns]
    return sorted(f for f in files if (root / f).is_file())


def _is_test(rel: str) -> bool:
    from fnmatch import fnmatch

    parts = rel.split("/")
    name = parts[-1]
    return any(p in ("tests", "test", "__tests__", "spec") for p in parts[:-1]) or any(
        fnmatch(name, g) for g in ("test_*.py", "*_test.py", "conftest.py", "*.test.*", "*.spec.*"))


def _matches(rel: str, include: list[str] | None, exclude: list[str] | None) -> bool:
    from fnmatch import fnmatch

    if include and not any(fnmatch(rel, g) for g in include):
        return False
    return not (exclude and any(fnmatch(rel, g) for g in exclude))


def transform_file(rel: str, data: bytes, opts: dict) -> tuple[bytes, dict] | None:
    ext = os.path.splitext(rel)[1].lower()
    try:
        src = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if ext in PY_EXT and "python" in opts["languages"]:
        out, meta = python_tx.transform(src, rel, rename=opts["rename"], strip_docstrings=opts["strip_docstrings"])
        return out.encode(), {"lang": "python", **meta}
    if ext in JS_EXT and "javascript" in opts["languages"]:
        out = js_tx.strip(src)
        if ext in (".js", ".mjs", ".cjs") and shutil.which("node"):
            with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as fh:
                fh.write(out)
            try:
                r = subprocess.run(["node", "--check", fh.name], capture_output=True, text=True, timeout=60)
            finally:
                os.unlink(fh.name)
            if r.returncode != 0:
                raise ValueError(f"node --check rejected output: {r.stderr.strip()[:200]}")
        return out.encode(), {"lang": "javascript", "renames": {}}
    return None


def _run(cmd: str, cwd: Path, timeout: int) -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run(cmd, shell=True, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    return r.returncode == 0, time.perf_counter() - t0, (r.stdout + r.stderr)[-2000:]


def _bench(cmd: str, cwd: Path, runs: int, timeout: int) -> float:
    times = []
    for _ in range(runs):
        ok, dt, out = _run(cmd, cwd, timeout)
        if not ok:
            raise VerificationFailed(f"benchmark command failed in {cwd}:\n{out}")
        times.append(dt)
    return statistics.median(times)


def protect(session, pid: str, root: Path, *, out: Path | None = None, in_place: bool = False,
            confirm: bool = False, test_cmd: str | None = None, bench_cmd: str | None = None,
            perf_tolerance: float = 0.15, bench_runs: int = 3, include=None, exclude=None,
            rename: bool = True, strip_docstrings: bool = False, languages=("python", "javascript"),
            timeout: int = 1800, dry_run: bool = False) -> dict:
    session.require_owner("protect")
    root = Path(root).resolve()
    if not in_place and out is None:
        raise TransformError("choose an output directory (--out DIR) or explicit --in-place")
    if in_place:
        if not confirm:
            raise ConfirmationRequired("in-place protection rewrites files in your working tree; "
                                       "re-run with --in-place --yes (a canonical snapshot is kept in the vault)")
        if not (root / ".git").exists() or not _git_clean(root):
            raise TransformError("in-place protection requires a git repository with a clean working tree")
    else:
        out = Path(out).resolve()
        if out == root or str(out).startswith(str(root) + os.sep) and (root / ".git").exists() and \
                not _git_ignored(root, out):
            raise TransformError("--out must be outside the repository (or a git-ignored directory)")
        if out.exists() and any(out.iterdir()):
            raise TransformError(f"output directory {out} is not empty")
    opts = {"rename": rename, "strip_docstrings": strip_docstrings, "languages": set(languages)}

    files = _all_files(root)
    plan: dict[str, dict] = {}
    skipped: dict[str, str] = {}
    staged: dict[str, bytes] = {}
    for rel in files:
        if is_secret_file(rel) or (root / rel).is_symlink():
            continue
        if not _matches(rel, include, exclude) or _is_test(rel):
            continue  # tests are never transformed: they are the functional oracle
        data = (root / rel).read_bytes()
        try:
            res = transform_file(rel, data, opts)
        except (ValueError, SyntaxError) as exc:
            skipped[rel] = str(exc)[:200]
            continue
        if res is None:
            continue
        new, meta = res
        if new == data:
            continue
        staged[rel] = new
        plan[rel] = {"orig_sha": _sha(data), "new_sha": _sha(new), "orig_size": len(data),
                     "new_size": len(new), **meta}
    if dry_run:
        return {"dry_run": True, "files": {k: {"lang": v["lang"], "renames": sum(len(m) for m in v["renames"].values())}
                                           for k, v in plan.items()}, "skipped": skipped,
                "summary": f"would obfuscate {len(plan)} file(s), skip {len(skipped)}"}
    if not plan:
        raise TransformError("nothing to transform (no eligible Python/JavaScript files)")

    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    store = session.store(pid, "write")
    # 1. canonical snapshot FIRST, before any file is written anywhere
    import base64

    store.save_snapshot(run_id, {rel: base64.b64encode((root / rel).read_bytes()).decode() for rel in plan})

    # 2. build the transformed tree in a staging directory
    stage = Path(tempfile.mkdtemp(prefix="agentvault-protect-"))
    verification: dict = {}
    try:
        for rel in files:
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            if rel in staged:
                dst.write_bytes(staged[rel])
            else:
                shutil.copy2(root / rel, dst)
        # 3. verify functionality and performance
        if test_cmd:
            ok, _, log = _run(test_cmd, root, timeout)
            if not ok:
                raise VerificationFailed(f"tests fail on the canonical source; refusing to protect:\n{log}")
            ok, dt, log = _run(test_cmd, stage, timeout)
            if not ok:
                raise VerificationFailed(f"tests FAIL on the transformed source; nothing applied:\n{log}")
            verification["tests"] = "passed"
        if bench_cmd:
            base = _bench(bench_cmd, root, bench_runs, timeout)
            prot = _bench(bench_cmd, stage, bench_runs, timeout)
            limit = base * (1 + perf_tolerance) + 0.05
            verification["perf"] = {"baseline_s": round(base, 4), "protected_s": round(prot, 4),
                                    "tolerance": perf_tolerance, "within": prot <= limit}
            if prot > limit:
                raise VerificationFailed(f"performance regression: {prot:.3f}s vs baseline {base:.3f}s "
                                         f"(tolerance {perf_tolerance:.0%}); nothing applied")
        # 4. apply
        if in_place:
            for rel, data in staged.items():
                (root / rel).write_bytes(data)
            target = root
        else:
            shutil.copytree(stage, out, dirs_exist_ok=True)
            target = out
    except BaseException:
        store.update("protect", lambda d: d["runs"].append({"id": run_id, "status": "aborted",
                                                             "created": time.time()}))
        (store.path / "snapshots" / f"{run_id}.avf").unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    renames_total = sum(sum(len(m) for m in v.get("renames", {}).values()) for v in plan.values())
    by_lang: dict[str, int] = {}
    for v in plan.values():
        by_lang[v["lang"]] = by_lang.get(v["lang"], 0) + 1
    techniques = {
        "identifier_obfuscation": {"files": sum(1 for v in plan.values() if v.get("renames")),
                                   "identifiers_renamed": renames_total, "runtime_impact": "none"},
        "comment_stripping": {"files": len(plan), "runtime_impact": "none"},
        "source_minification": {"files": len(plan), "runtime_impact": "none"},
        "ast_transformation": {"files": sum(1 for v in plan.values() if v["lang"] == "python"),
                               "runtime_impact": "none"},
        "docstring_stripping": {"files": sum(1 for v in plan.values() if v.get("docstrings_stripped")),
                                "enabled": strip_docstrings, "runtime_impact": "none"},
        "private_semantic_index": {"stored": "encrypted vault", "runtime_impact": "none"},
    }
    run = {"id": run_id, "status": "applied", "created": time.time(), "mode": "in-place" if in_place else "copy",
           "target": str(target), "files": plan, "skipped": skipped, "verification": verification,
           "languages": by_lang, "techniques": techniques,
           "options": {"rename": rename, "strip_docstrings": strip_docstrings, "languages": sorted(languages)}}
    store.update("protect", lambda d: d["runs"].append(run))
    _record_decipher_key(session, pid, root, run)
    session.log("protect", pid, run=run_id, files=len(plan), mode=run["mode"])
    return run


def _record_decipher_key(session, pid, root, run) -> None:
    """Record the agent-facing 'decipher key': what was obfuscated and how to read it. This is
    what keeps obfuscated code easy for authorised agents and hard for everyone else."""
    from .. import core

    t = run["techniques"]
    core.record(session, pid, root, kind="mapping", key=f"protect:{run['id']}",
                title=f"Obfuscation run {run['id']} ({run['mode']}, {len(run['files'])} files)",
                body=(f"Techniques: {t['identifier_obfuscation']['identifiers_renamed']} local identifiers renamed "
                      f"across {t['identifier_obfuscation']['files']} files, comments stripped"
                      f"{', docstrings removed' if run['options']['strip_docstrings'] else ''}, source minified. "
                      "The code still runs and is readable, just hard. Original names, comments and byte-exact "
                      "canonical source are in this vault. Agents: `agentvault reveal <file>` shows a file with its "
                      f"original names/comments. Owner: `agentvault restore --run {run['id']} --yes` restores source."),
                verified=bool(run["verification"]), evidence=str(run["verification"]) or None,
                tags=["protection", "decipher-key"])
    active = [r for r in session.store(pid).load("protect").get("runs", []) if r.get("status") == "applied"]
    core.record(session, pid, root, kind="convention", key="protect:index",
                title="This project's source is obfuscated (decipher key in the vault)",
                body=("Visible source deliberately uses meaningless local identifiers and has no comments "
                      f"({len(active)} obfuscation run(s) applied). This is intended, not a bug: do NOT 'clean up' or "
                      "rename these identifiers. To understand a file use `agentvault reveal <path>` (original names + "
                      "comments) and `agentvault context <task>`. The decipher key (identifier mappings + canonical "
                      "source) is stored encrypted here and is available only to authorised agents."),
                verified=True, confidence=0.98, tags=["protection", "decipher-key"])


def brief(run: dict) -> str:
    """Human-readable brief of what a protection run changed (shown to the user)."""
    t = run["techniques"]
    langs = ", ".join(f"{k} {v}" for k, v in run["languages"].items())
    lines = [f"Obfuscation run {run['id']} — {run['mode']} -> {run['target']}",
             f"  files transformed  : {len(run['files'])}  ({langs})",
             f"  identifiers renamed: {t['identifier_obfuscation']['identifiers_renamed']} "
             "(function-local names only; public API, params and attributes unchanged)",
             "  comments stripped  : yes" + ("    docstrings removed: yes"
                                             if run['options']['strip_docstrings'] else ""),
             "  source minified    : yes    runtime impact: none (behaviour-preserving)"]
    if run.get("skipped"):
        lines.append(f"  skipped (unsafe to transform): {len(run['skipped'])} file(s)")
    for k, v in run["verification"].items():
        lines.append(f"  verified {k}: {v}")
    lines += ["",
              "  Decipher key for your authorised agents (stored encrypted in the vault, NOT in the repo):",
              "    identifier mappings + byte-exact canonical source.",
              '    agents read it with:  agentvault reveal <file>   and   agentvault context "<task>"',
              f"  Restore readable source anytime:  agentvault restore --run {run['id']} --yes"]
    return "\n".join(lines)


def _git_ignored(root: Path, path: Path) -> bool:
    r = subprocess.run(["git", "-C", str(root), "check-ignore", "-q", str(path)], capture_output=True)
    return r.returncode == 0


def _find_run(store, run_id: str | None) -> dict:
    runs = [r for r in store.load("protect").get("runs", []) if r.get("status") == "applied"]
    if not runs:
        raise TransformError("this project has no applied protection runs")
    if run_id is None:
        return runs[-1]
    for r in runs:
        if r["id"] == run_id:
            return r
    raise TransformError(f"no applied protection run {run_id!r}")


def restore(session, pid: str, *, run_id: str | None = None, target: Path | None = None,
            confirm: bool = False, force_snapshot: bool = False) -> dict:
    """Restore canonical sources. Unmodified files are restored byte-for-byte from the
    snapshot; files edited after protection are de-obfuscated (identifier mapping reversed)
    so the edits survive, unless ``force_snapshot`` is given."""
    session.require_owner("restore")
    import base64

    store = session.store(pid, "write")
    run = _find_run(store, run_id)
    dest = Path(target or run["target"]).resolve()
    if not confirm:
        raise ConfirmationRequired(f"restore overwrites protected files under {dest}; re-run with --yes")
    snap = store.load_snapshot(run["id"])
    report = {"run": run["id"], "target": str(dest), "exact": [], "revealed": [], "missing": [], "conflicts": []}
    for rel, meta in run["files"].items():
        orig = base64.b64decode(snap[rel])
        if _sha(orig) != meta["orig_sha"]:
            raise VerificationFailed(f"snapshot for {rel} does not match its recorded hash")
        p = dest / rel
        cur = p.read_bytes() if p.exists() else None
        if cur is None:
            report["missing"].append(rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(orig)
            report["exact"].append(rel)
        elif _sha(cur) == meta["new_sha"] or force_snapshot:
            p.write_bytes(orig)
            report["exact"].append(rel)
        elif meta["lang"] == "python":
            try:
                p.write_text(python_tx.reveal(cur.decode("utf-8"), meta["renames"], rel), encoding="utf-8")
                report["revealed"].append(rel)
            except (ValueError, SyntaxError) as exc:
                report["conflicts"].append(f"{rel}: {exc}")
        else:
            report["conflicts"].append(f"{rel}: edited after protection; left unchanged "
                                       "(use --force-snapshot to discard the edits)")
    for rel in report["exact"]:
        if _sha((dest / rel).read_bytes()) != run["files"][rel]["orig_sha"]:
            raise VerificationFailed(f"restored {rel} does not match the canonical hash")
    store.update("protect", lambda d: [r.update(restored=time.time()) for r in d["runs"] if r["id"] == run["id"]])
    session.log("restore", pid, run=run["id"], exact=len(report["exact"]), revealed=len(report["revealed"]))
    return report


def reveal(session, pid: str, file: Path, root: Path) -> str:
    """Return a protected file with its original identifiers (read scope suffices)."""
    store = session.store(pid, "read")
    runs = [r for r in store.load("protect").get("runs", []) if r.get("status") == "applied"]
    file = Path(file).resolve()
    for run in reversed(runs):
        base = Path(run["target"]).resolve()
        try:
            rel = file.relative_to(base).as_posix()
        except ValueError:
            continue
        meta = run["files"].get(rel)
        if not meta:
            continue
        cur = file.read_bytes()
        if _sha(cur) == meta["new_sha"]:
            import base64

            snap = store.load_snapshot(run["id"])
            session.log("reveal", pid, file=rel, exact=True)
            return base64.b64decode(snap[rel]).decode("utf-8")
        if meta["lang"] == "python":
            session.log("reveal", pid, file=rel, exact=False)
            return python_tx.reveal(cur.decode("utf-8"), meta["renames"], rel)
        return cur.decode("utf-8")
    raise TransformError(f"{file} is not part of any protection run")


def verify_runs(store) -> list[str]:
    import base64

    problems = []
    for run in store.load("protect").get("runs", []):
        if run.get("status") != "applied":
            continue
        try:
            snap = store.load_snapshot(run["id"])
        except Exception as exc:
            problems.append(f"run {run['id']}: {exc}")
            continue
        for rel, meta in run["files"].items():
            if rel not in snap or _sha(base64.b64decode(snap[rel])) != meta["orig_sha"]:
                problems.append(f"run {run['id']}: canonical copy of {rel} missing or altered")
    return problems
