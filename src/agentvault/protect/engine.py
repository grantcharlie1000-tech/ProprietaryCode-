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
                                           for k, v in plan.items()}, "skipped": skipped}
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

    run = {"id": run_id, "status": "applied", "created": time.time(), "mode": "in-place" if in_place else "copy",
           "target": str(target), "files": plan, "skipped": skipped, "verification": verification,
           "options": {"rename": rename, "strip_docstrings": strip_docstrings, "languages": sorted(languages)}}
    store.update("protect", lambda d: d["runs"].append(run))
    from .. import core

    core.record(session, pid, root, kind="mapping", key=f"protect:{run_id}",
                title=f"Source protection run {run_id} ({run['mode']}, {len(plan)} files)",
                body=f"Files under {target} were transformed (comments stripped"
                     f"{', docstrings removed' if strip_docstrings else ''}{', local identifiers renamed' if rename else ''}). "
                     f"Canonical originals and identifier mappings are in the vault. Use `agentvault reveal <file>` to "
                     f"read a protected file with original names and `agentvault restore --run {run_id}` to restore.",
                verified=bool(verification), evidence=str(verification) or None, tags=["protection"])
    session.log("protect", pid, run=run_id, files=len(plan), mode=run["mode"])
    return run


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
