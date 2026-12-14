"""Whole-project obfuscation and restoration engine.

Pipeline for ``protect``:
1. Discover project files (respecting git / ignore dirs / secrets / test exclusion).
2. Capture byte-exact original snapshots and rich semantic metadata (comments, docstrings,
   symbols, architecture, dependency graph, detected build/test commands).
3. Perform whole-project architectural restructuring (labyrinth package, module relocation,
   cross-file function sharding).
4. Apply aggressive Python and JS/TS obfuscation (cryptic identifiers, closures, import aliases,
   De Morgan / branch inversions, compile-time constant XOR, Control-Flow Flattening, packing).
5. Build a staged tree and verify:
   - Syntax / compilation of every transformed file.
   - Functional test suite (auto-detected or ``--test-cmd``) on BOTH canonical and obfuscated trees.
   - Runtime performance benchmark (``--bench-cmd`` or built-in timing): if latency regresses
     beyond ``--perf-tolerance``, automatically disable CFF and re-verify so runtime performance
     is strictly preserved.
6. Atomically save canonical snapshots, ``manifest.json``, and the comprehensive private
   ``MASTER.md`` (+ per-file ``files/*.md``) outside Git, apply the obfuscated files, and wire
   automatic agent discovery (skill + hooks + git-excluded local pointers).

Pipeline for ``restore``:
1. Unmodified protected files restore 100% byte-for-byte from snapshots; labyrinth shards and
   git-excluded local agent pointers are cleanly removed.
2. Files edited after protection preserve edits by reversing identifier/import obfuscation
   (unless ``--force-snapshot`` is passed).
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import shutil
import statistics
import subprocess
import tempfile
import time
from fnmatch import fnmatch
from pathlib import Path

from ..errors import ProjectNotProtectedError, TransformError, VerificationFailed
from ..paths import (
    IGNORE_DIRS,
    atomic_write_bytes,
    atomic_write_text,
    find_git_root,
    git_clean,
    git_ignored,
    git_tracked_files,
    is_secret_file,
    project_vault_dir,
    register_project,
    secure_mkdir,
    unregister_project,
)
from . import js_obf, python_obf, restructure

PY_EXT = {".py"}
JS_EXT = {".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _all_files(root: Path) -> list[str]:
    files = git_tracked_files(root)
    if files is None:
        files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in IGNORE_DIRS and not d.startswith(".")]
            for fn in fns:
                files.append(os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/"))
    return sorted(f for f in files if (root / f).is_file())


def _is_test_or_bench(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    return (
        any(p in ("tests", "test", "__tests__", "spec", "benchmarks", "bench") for p in parts[:-1])
        or any(fnmatch(name, g) for g in ("test_*.py", "*_test.py", "conftest.py", "*.test.*", "*.spec.*", "bench*.py", "setup.py"))
    )


def _matches(rel: str, include: list[str] | None, exclude: list[str] | None) -> bool:
    if include and not any(fnmatch(rel, g) for g in include):
        return False
    if exclude and any(fnmatch(rel, g) for g in exclude):
        return False
    return True


def detect_commands(root: Path) -> dict[str, str]:
    """Auto-detect project test / build / lint commands."""
    cmds: dict[str, str] = {}
    pj = root / "package.json"
    if pj.exists():
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            pm = "pnpm" if (root / "pnpm-lock.yaml").exists() else "yarn" if (root / "yarn.lock").exists() else "npm"
            for k in ("test", "build", "lint", "typecheck"):
                script = data.get("scripts", {}).get(k)
                if script and "no test specified" not in script:
                    cmds[k] = f"{pm} {k}" if k == "test" else f"{pm} run {k}"
        except ValueError:
            pass
    if (root / "pyproject.toml").exists() or (root / "pytest.ini").exists() or (root / "tests").is_dir():
        text = (root / "pyproject.toml").read_text(encoding="utf-8", errors="replace") if (root / "pyproject.toml").exists() else ""
        if "pytest" in text or (root / "tests").is_dir() or (root / "pytest.ini").exists():
            import sys
            cmds.setdefault("test", f'"{sys.executable}" -m pytest -q -p no:cacheprovider')
        if "[build-system]" in text:
            cmds.setdefault("build", "python -m build")
    if (root / "Cargo.toml").exists():
        cmds.setdefault("test", "cargo test")
        cmds.setdefault("build", "cargo build")
    if (root / "go.mod").exists():
        cmds.setdefault("test", "go test ./...")
        cmds.setdefault("build", "go build ./...")
    return cmds


def _run_cmd(cmd: str, cwd: Path, timeout: int) -> tuple[bool, float, str]:
    t0 = time.perf_counter()
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    r = subprocess.run(cmd, shell=True, cwd=str(cwd), capture_output=True, text=True, timeout=timeout, env=env)
    return r.returncode == 0, time.perf_counter() - t0, (r.stdout + r.stderr)[-2500:]


def _bench_cmd(cmd: str, cwd: Path, runs: int, timeout: int) -> float:
    times: list[float] = []
    # 1 warmup run when runs >= 3
    if runs >= 3:
        ok, _, out = _run_cmd(cmd, cwd, timeout)
        if not ok:
            raise VerificationFailed(f"benchmark warmup failed in {cwd}:\n{out}")
    for _ in range(runs):
        ok, dt, out = _run_cmd(cmd, cwd, timeout)
        if not ok:
            raise VerificationFailed(f"benchmark command failed in {cwd}:\n{out}")
        times.append(dt)
    return statistics.median(times)


def _transform_tree(
    root: Path,
    all_files: list[str],
    eligible_py: dict[str, bytes],
    eligible_js: dict[str, bytes],
    *,
    seed: int,
    level: str,
    enable_cff: bool,
    enable_restructure: bool,
) -> dict:
    """Run restructuring + Python/JS obfuscation in memory and return staged bytes + metadata."""
    # Capture original metadata BEFORE any restructuring/obfuscation!
    orig_meta: dict[str, dict] = {}
    py_texts: dict[str, str] = {}
    for rel, raw in eligible_py.items():
        txt = raw.decode("utf-8")
        py_texts[rel] = txt
        orig_meta[rel] = {"lang": "python", **python_obf.extract_python_metadata(txt, rel)}
    js_texts: dict[str, str] = {}
    for rel, raw in eligible_js.items():
        txt = raw.decode("utf-8")
        js_texts[rel] = txt
        orig_meta[rel] = {
            "lang": "typescript" if rel.endswith((".ts", ".mts", ".cts")) else "javascript",
            **js_obf.extract_js_metadata(txt, rel),
        }

    # Architectural restructuring for Python
    if enable_restructure and py_texts:
        restruct = restructure.restructure_python_project(root, all_files, py_texts, seed=seed)
    else:
        pinned = restructure.compute_pinned_globals(root, all_files, py_texts) if py_texts else {}
        restruct = {
            "sources": dict(py_texts),
            "created_files": [],
            "removed_files": [],
            "relocated_modules": [],
            "sharded_functions": [],
            "pinned_globals": pinned,
        }

    aggressive = level == "aggressive"
    staged_files: dict[str, bytes] = {}
    file_records: dict[str, dict] = {}
    skipped: dict[str, str] = {}

    # Obfuscate all Python files (original + relocated + newly created labyrinth shards)
    for idx, (rel, src) in enumerate(sorted(restruct["sources"].items())):
        if not src.strip():
            staged_files[rel] = src.encode("utf-8")
            continue
        fseed = seed ^ (idx * 0x9E3779B1) ^ int(hashlib.sha256(rel.encode()).hexdigest()[:8], 16)
        pins = restruct["pinned_globals"].get(rel, set())
        is_init = rel.endswith("/__init__.py") or rel == "__init__.py"
        try:
            obf_src, meta = python_obf.obfuscate_python(
                src,
                rel,
                seed=fseed,
                pinned_globals=pins,
                enable_imports=not is_init,
                enable_private_globals=True,
                enable_locals=True,
                enable_closures=True,
                enable_ast_transforms=aggressive,
                enable_const_encoding=aggressive,
                enable_cff=aggressive and enable_cff,
                strip_docstrings=True,
                pack_statements=aggressive,
            )
        except (ValueError, SyntaxError) as exc:
            # If this is a shard/relocated file, keep restructured source; if original, mark skipped
            if rel in restruct["created_files"]:
                staged_files[rel] = src.encode("utf-8")
                meta = {"lang": "python", "import_renames": {}, "private_renames": {}, "local_renames": {}, "cff": {}, "docstrings_stripped": 0, "ast_stats": {}}
            else:
                skipped[rel] = str(exc)[:200]
                continue
        else:
            staged_files[rel] = obf_src.encode("utf-8")

        orig_bytes = eligible_py.get(rel)
        # Preserve original metadata (comments/docstrings BEFORE restructure) if available
        meta_clean = {k: v for k, v in meta.items() if k != "metadata"}
        file_records[rel] = {
            "lang": "python",
            "is_labyrinth": rel in restruct["created_files"],
            "orig_sha": _sha(orig_bytes) if orig_bytes is not None else None,
            "obf_sha": _sha(staged_files[rel]),
            "orig_size": len(orig_bytes) if orig_bytes is not None else 0,
            "obf_size": len(staged_files[rel]),
            **meta_clean,
        }

    # Obfuscate all JS/TS files
    for idx, (rel, src) in enumerate(sorted(js_texts.items())):
        fseed = seed ^ ((idx + 1000) * 0x85EBCA6B) ^ int(hashlib.sha256(rel.encode()).hexdigest()[:8], 16)
        try:
            obf_src, meta = js_obf.obfuscate_js(
                src,
                rel,
                seed=fseed,
                enable_rename=True,
                enable_const_encoding=aggressive,
            )
        except (ValueError, SyntaxError) as exc:
            skipped[rel] = str(exc)[:200]
            continue
        staged_files[rel] = obf_src.encode("utf-8")
        orig_bytes = eligible_js[rel]
        meta_clean = {k: v for k, v in meta.items() if k != "metadata"}
        file_records[rel] = {
            "lang": meta["lang"],
            "is_labyrinth": False,
            "orig_sha": _sha(orig_bytes),
            "obf_sha": _sha(staged_files[rel]),
            "orig_size": len(orig_bytes),
            "obf_size": len(staged_files[rel]),
            **meta_clean,
        }

    return {
        "staged_files": staged_files,
        "file_records": file_records,
        "orig_meta": orig_meta,
        "created_files": restruct["created_files"],
        "removed_files": restruct["removed_files"],
        "relocated_modules": restruct["relocated_modules"],
        "sharded_functions": restruct["sharded_functions"],
        "skipped": skipped,
    }


def _populate_stage(root: Path, stage: Path, all_files: list[str], tx: dict) -> None:
    removed = set(tx["removed_files"])
    staged = tx["staged_files"]
    for rel in all_files:
        if rel in removed:
            continue
        dst = stage / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if rel in staged:
            dst.write_bytes(staged[rel])
        else:
            shutil.copy2(root / rel, dst)
    for rel in tx["created_files"]:
        if rel in staged:
            dst = stage / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(staged[rel])


def protect(
    root: Path,
    *,
    out: Path | None = None,
    home: Path | None = None,
    test_cmd: str | None = None,
    skip_tests: bool = False,
    bench_cmd: str | None = None,
    perf_tolerance: float = 0.15,
    bench_runs: int = 3,
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    languages: tuple[str, ...] = ("python", "javascript"),
    level: str = "aggressive",
    seed: int | None = None,
    allow_dirty: bool = False,
    dry_run: bool = False,
    timeout: int = 1800,
    wire_agents: bool = True,
) -> dict:
    """Transform a codebase into an aggressively obfuscated maze + generate its private Master Document."""
    from .. import agents, master_doc

    root = Path(root).resolve()
    if not root.is_dir():
        raise TransformError(f"project path does not exist: {root}")

    in_place = out is None
    if in_place:
        if (root / ".git").exists() and not allow_dirty and not git_clean(root):
            raise TransformError(
                "working tree has uncommitted changes; commit/stash first, pass --allow-dirty, or use --out DIR"
            )
    else:
        out = Path(out).resolve()
        if out == root or (str(out).startswith(str(root) + os.sep) and (root / ".git").exists() and not git_ignored(root, out)):
            raise TransformError("--out must be outside the repository (or git-ignored)")
        if out.exists() and any(out.iterdir()):
            raise TransformError(f"output directory {out} is not empty")

    vault_dir = project_vault_dir(root, home)
    # Prevent double-protecting an already-protected in-place repository!
    manifest_file = vault_dir / "manifest.json"
    if in_place and manifest_file.exists():
        try:
            existing_m = json.loads(manifest_file.read_text(encoding="utf-8"))
            if existing_m.get("status") == "active" and existing_m.get("mode") == "in-place":
                raise TransformError(
                    "this repository is already protected; run `agentvault restore` first before re-protecting"
                )
        except (OSError, ValueError):
            pass

    all_files = _all_files(root)
    langs = {x.strip().lower() for x in languages if x.strip()}
    eligible_py: dict[str, bytes] = {}
    eligible_js: dict[str, bytes] = {}
    for rel in all_files:
        if is_secret_file(rel) or (root / rel).is_symlink():
            continue
        if not _matches(rel, include, exclude) or _is_test_or_bench(rel):
            continue
        ext = os.path.splitext(rel)[1].lower()
        raw = (root / rel).read_bytes()
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if ext in PY_EXT and "python" in langs:
            eligible_py[rel] = raw
        elif ext in JS_EXT and "javascript" in langs:
            eligible_js[rel] = raw

    if not eligible_py and not eligible_js:
        raise TransformError("nothing to transform (no eligible Python or JavaScript/TypeScript files found)")

    run_seed = seed if seed is not None else int.from_bytes(secrets.token_bytes(4), "big")
    commands = detect_commands(root)
    effective_test_cmd = None if skip_tests else (test_cmd or commands.get("test"))

    tx = _transform_tree(
        root, all_files, eligible_py, eligible_js,
        seed=run_seed, level=level, enable_cff=True, enable_restructure=True,
    )

    if dry_run:
        return {
            "dry_run": True,
            "files_transformed": len(tx["file_records"]),
            "labyrinth_files": len(tx["created_files"]),
            "relocated_modules": len(tx["relocated_modules"]),
            "sharded_functions": len(tx["sharded_functions"]),
            "skipped": tx["skipped"],
            "test_cmd": effective_test_cmd,
        }

    # Verify in a staging directory BEFORE touching the repo or out directory
    verification: dict = {}
    cff_backed_off = False
    restructure_backed_off = False

    def _verify_staged(candidate_tx: dict) -> tuple[Path, dict]:
        stage = Path(tempfile.mkdtemp(prefix="agentvault-stage-"))
        ver: dict = {}
        try:
            _populate_stage(root, stage, all_files, candidate_tx)
            if effective_test_cmd:
                ok, base_t, log = _run_cmd(effective_test_cmd, root, timeout)
                if not ok:
                    raise VerificationFailed(f"tests fail on canonical source; refusing to protect:\n{log}")
                ok, obf_t, log = _run_cmd(effective_test_cmd, stage, timeout)
                if not ok:
                    raise VerificationFailed(f"tests failed on obfuscated source:\n{log}")
                ver["tests"] = {"status": "passed", "cmd": effective_test_cmd, "baseline_s": round(base_t, 4), "protected_s": round(obf_t, 4)}
            if bench_cmd:
                base_b = _bench_cmd(bench_cmd, root, bench_runs, timeout)
                obf_b = _bench_cmd(bench_cmd, stage, bench_runs, timeout)
                limit = base_b * (1.0 + perf_tolerance) + 0.03
                ver["benchmark"] = {
                    "cmd": bench_cmd,
                    "baseline_s": round(base_b, 5),
                    "protected_s": round(obf_b, 5),
                    "overhead_pct": round(((obf_b - base_b) / base_b) * 100.0, 2) if base_b > 0 else 0.0,
                    "tolerance_pct": round(perf_tolerance * 100.0, 1),
                    "passed": obf_b <= limit,
                }
                if obf_b > limit:
                    raise VerificationFailed(
                        f"performance regression: {obf_b:.4f}s vs baseline {base_b:.4f}s "
                        f"(tolerance {perf_tolerance:.0%})"
                    )
            return stage, ver
        except BaseException:
            shutil.rmtree(stage, ignore_errors=True)
            raise

    stage: Path | None = None
    try:
        try:
            stage, verification = _verify_staged(tx)
        except VerificationFailed as first_exc:
            # Adaptive fallback 1: if performance regressed (or CFF issue), retry without CFF
            if level == "aggressive" and "performance regression" in str(first_exc):
                cff_backed_off = True
                tx = _transform_tree(
                    root, all_files, eligible_py, eligible_js,
                    seed=run_seed, level=level, enable_cff=False, enable_restructure=True,
                )
                stage, verification = _verify_staged(tx)
                verification["cff_auto_backoff"] = True
            elif "tests failed on obfuscated source" in str(first_exc) and (tx["relocated_modules"] or tx["sharded_functions"]):
                # Adaptive fallback 2: if restructuring broke dynamic test imports, retry without restructuring
                restructure_backed_off = True
                tx = _transform_tree(
                    root, all_files, eligible_py, eligible_js,
                    seed=run_seed, level=level, enable_cff=True, enable_restructure=False,
                )
                stage, verification = _verify_staged(tx)
                verification["restructure_auto_backoff"] = True
            else:
                raise

        # Save canonical snapshots FIRST (outside Git) before writing any target files!
        snap_dir = vault_dir / "snapshots"
        if snap_dir.exists():
            shutil.rmtree(snap_dir)
        secure_mkdir(snap_dir)
        all_originals = {**eligible_py, **eligible_js}
        orig_hashes: dict[str, str] = {}
        for rel, raw in all_originals.items():
            atomic_write_bytes(snap_dir / rel, raw, private=True)
            orig_hashes[rel] = _sha(raw)

        # Apply transformed tree
        if in_place:
            for rel in tx["removed_files"]:
                p = root / rel
                if p.exists():
                    p.unlink()
            for rel, data in tx["staged_files"].items():
                dst = root / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_bytes(data)
            target = root
        else:
            assert out is not None
            shutil.copytree(stage, out, dirs_exist_ok=True)
            target = out
    finally:
        if stage is not None:
            shutil.rmtree(stage, ignore_errors=True)

    run_id = time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3)
    manifest = {
        "version": 1,
        "run_id": run_id,
        "status": "active",
        "created": time.time(),
        "mode": "in-place" if in_place else "copy",
        "root": str(root),
        "target": str(target),
        "vault_dir": str(vault_dir),
        "seed": run_seed,
        "level": level,
        "cff_enabled": (level == "aggressive") and not cff_backed_off,
        "restructure_enabled": not restructure_backed_off,
        "commands": commands,
        "verification": verification,
        "orig_hashes": orig_hashes,
        "files": tx["file_records"],
        "created_files": tx["created_files"],
        "removed_files": tx["removed_files"],
        "relocated_modules": tx["relocated_modules"],
        "sharded_functions": tx["sharded_functions"],
        "skipped": tx["skipped"],
        "post_edits": [],
    }
    atomic_write_text(vault_dir / "manifest.json", json.dumps(manifest, indent=2) + "\n", private=True)

    # Generate the comprehensive private MASTER.md + per-file deep maps outside Git
    master_path = master_doc.generate(vault_dir, manifest, tx["orig_meta"], all_originals)
    register_project(root, vault_dir, target=target, home=home)

    # Automatically wire agents (global skill/hooks + git-excluded local pointers for in-place git repos)
    agent_wiring = {"global": [], "local": []}
    if wire_agents:
        agent_wiring["global"] = agents.ensure_global_agents()
        if in_place:
            agent_wiring["local"] = agents.install_repo_pointers(root, master_path)

    return {
        "run_id": run_id,
        "mode": manifest["mode"],
        "target": str(target),
        "vault_dir": str(vault_dir),
        "master_doc": str(master_path),
        "stats": _summarize_stats(manifest),
        "verification": verification,
        "skipped": tx["skipped"],
        "agent_wiring": agent_wiring,
    }


def _summarize_stats(manifest: dict) -> dict:
    files = manifest["files"]
    py_files = [m for m in files.values() if m["lang"] == "python"]
    js_files = [m for m in files.values() if m["lang"] in ("javascript", "typescript")]
    local_renames = sum(sum(len(v) for v in m.get("local_renames", {}).values()) for m in py_files)
    import_renames = sum(len(m.get("import_renames", {})) for m in py_files)
    private_renames = sum(len(m.get("private_renames", {})) for m in py_files)
    js_renames = sum(len(m.get("renames", {})) for m in js_files)
    cff_funcs = sum(len(m.get("cff", {})) for m in py_files)
    const_enc = sum(m.get("ast_stats", {}).get("const_encoded", 0) for m in py_files) + sum(
        m.get("const_encoded", 0) for m in js_files
    )
    bool_rewrites = sum(m.get("ast_stats", {}).get("bool_rewrites", 0) for m in py_files)
    branch_inv = sum(m.get("ast_stats", {}).get("branch_inversions", 0) for m in py_files)
    docstrings = sum(m.get("docstrings_stripped", 0) for m in py_files)
    return {
        "files_transformed": len(files),
        "python_files": len(py_files),
        "js_ts_files": len(js_files),
        "identifiers_renamed": local_renames + import_renames + private_renames + js_renames,
        "import_aliases": import_renames,
        "cff_functions": cff_funcs,
        "constants_encoded": const_enc,
        "bool_rewrites": bool_rewrites,
        "branch_inversions": branch_inv,
        "docstrings_stripped": docstrings,
        "labyrinth_files": len(manifest.get("created_files", [])),
        "relocated_modules": len(manifest.get("relocated_modules", [])),
        "sharded_functions": len(manifest.get("sharded_functions", [])),
    }


def format_protect_brief(result: dict) -> str:
    s = result["stats"]
    lines = [
        f"AgentVault protection complete ({result['run_id']}) -> {result['target']}",
        f"  files obfuscated    : {s['files_transformed']} (python: {s['python_files']}, js/ts: {s['js_ts_files']})",
        f"  identifiers renamed : {s['identifiers_renamed']} (incl. {s['import_aliases']} import aliases)",
        f"  control-flow flat.  : {s['cff_functions']} function(s) flattened into hex state machines",
        f"  AST / expr rewrites : {s['constants_encoded']} encoded constants, {s['bool_rewrites']} De Morgan, {s['branch_inversions']} branch flips",
        f"  architecture maze   : {s['labyrinth_files']} labyrinth file(s), {s['relocated_modules']} relocated module(s), {s['sharded_functions']} sharded function(s)",
        f"  comments/docstrings : stripped ({s['docstrings_stripped']} docstrings removed)",
    ]
    ver = result.get("verification", {})
    if "tests" in ver:
        t = ver["tests"]
        lines.append(f"  tests verified      : PASSED ({t['cmd']})")
    if "benchmark" in ver:
        b = ver["benchmark"]
        lines.append(
            f"  benchmark verified  : {b['protected_s']}s vs baseline {b['baseline_s']}s "
            f"({b['overhead_pct']:+.1f}%, limit +{b['tolerance_pct']}%)"
        )
    if ver.get("cff_auto_backoff"):
        lines.append("  perf auto-tuning    : CFF automatically disabled to stay within perf tolerance")
    lines += [
        "",
        f"  Private Master Map  : {result['master_doc']}  (outside Git)",
        "  Restore anytime     : agentvault restore",
    ]
    return "\n".join(lines)


def restore(
    root: Path,
    *,
    to: Path | None = None,
    home: Path | None = None,
    force_snapshot: bool = False,
) -> dict:
    """Restore canonical readable source from a protected project.

    Unmodified files are restored byte-for-byte from private snapshots and labyrinth files
    are removed cleanly. Files modified after protection preserve their edits by reversing
    identifier/import renames (unless ``force_snapshot=True``).
    """
    from .. import agents

    root = Path(root).resolve()
    vault_dir = project_vault_dir(root, home)
    manifest_file = vault_dir / "manifest.json"
    if not manifest_file.exists():
        # Maybe the user ran `agentvault restore` inside a `--out` copy directory; look up via registry
        from ..paths import lookup_project
        found = lookup_project(root, home)
        if found and (Path(found["vault_dir"]) / "manifest.json").exists():
            vault_dir = Path(found["vault_dir"])
            manifest_file = vault_dir / "manifest.json"
        else:
            raise ProjectNotProtectedError(f"no AgentVault protection manifest found for {root}")

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    dest = Path(to or manifest["target"]).resolve()
    snap_dir = vault_dir / "snapshots"
    if not snap_dir.is_dir():
        raise VerificationFailed(f"snapshot directory missing at {snap_dir}")

    report = {
        "run_id": manifest["run_id"],
        "target": str(dest),
        "exact": [],
        "deobfuscated": [],
        "removed_labyrinth": [],
        "preserved_labyrinth": [],
        "conflicts": [],
    }

    created_set = set(manifest.get("created_files", []))
    relocated_by_new = {m["new_path"]: m for m in manifest.get("relocated_modules", [])}
    file_records = manifest.get("files", {})
    orig_hashes = manifest.get("orig_hashes", {})

    # 1. Check labyrinth files: remove unmodified shards/relocated files; preserve/deobfuscate edited ones
    edited_labyrinth: set[str] = set()
    for lrel in sorted(created_set):
        lp = dest / lrel
        if not lp.exists():
            continue
        cur = lp.read_bytes()
        rec = file_records.get(lrel)
        is_unmodified = (rec is None and cur == b"") or (rec is not None and _sha(cur) == rec.get("obf_sha"))
        if is_unmodified or force_snapshot:
            lp.unlink()
            report["removed_labyrinth"].append(lrel)
        else:
            # Edited after protection!
            edited_labyrinth.add(lrel)
            if lrel in relocated_by_new:
                # Relocated module was edited: de-obfuscate and write back to its ORIGINAL path!
                orig_rel = relocated_by_new[lrel]["orig_path"]
                try:
                    restored_txt = python_obf.deobfuscate_python(cur.decode("utf-8"), rec or {}, orig_rel)
                    out_p = dest / orig_rel
                    out_p.parent.mkdir(parents=True, exist_ok=True)
                    out_p.write_text(restored_txt, encoding="utf-8")
                    lp.unlink()
                    report["deobfuscated"].append(orig_rel)
                    report["removed_labyrinth"].append(lrel)
                except (ValueError, SyntaxError) as exc:
                    report["conflicts"].append(f"{lrel}: edited relocated module could not be auto-deobfuscated ({exc})")
                    report["preserved_labyrinth"].append(lrel)
            else:
                # Edited shard file: deobfuscate in place and keep so no edit is lost!
                try:
                    if rec and rec.get("lang") == "python":
                        lp.write_text(python_obf.deobfuscate_python(cur.decode("utf-8"), rec, lrel), encoding="utf-8")
                except (ValueError, SyntaxError):
                    pass
                report["preserved_labyrinth"].append(lrel)
                report["conflicts"].append(
                    f"{lrel}: labyrinth shard was edited after protection; de-obfuscated and kept "
                    f"(use --force-snapshot to discard edits and remove shard)"
                )

    # Remove empty labyrinth directories
    for lrel in sorted(created_set, key=lambda x: -x.count("/")):
        parent = (dest / lrel).parent
        while parent != dest and parent.exists():
            try:
                parent.rmdir()
            except OSError:
                break
            parent = parent.parent

    # 2. Restore original canonical files
    for orig_rel, orig_sha in sorted(orig_hashes.items()):
        if orig_rel in report["deobfuscated"]:
            continue  # already restored with post-protection edits from relocated module
        snap_file = snap_dir / orig_rel
        if not snap_file.exists():
            raise VerificationFailed(f"missing snapshot for {orig_rel}")
        orig_bytes = snap_file.read_bytes()
        if _sha(orig_bytes) != orig_sha:
            raise VerificationFailed(f"snapshot hash mismatch for {orig_rel}")

        p = dest / orig_rel
        rec = file_records.get(orig_rel)
        cur = p.read_bytes() if p.exists() else None
        if cur is None or force_snapshot or (rec and _sha(cur) == rec.get("obf_sha")):
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(orig_bytes)
            report["exact"].append(orig_rel)
        elif rec and rec.get("lang") == "python":
            try:
                deobf = python_obf.deobfuscate_python(cur.decode("utf-8"), rec, orig_rel)
                p.write_text(deobf, encoding="utf-8")
                report["deobfuscated"].append(orig_rel)
            except (ValueError, SyntaxError) as exc:
                report["conflicts"].append(f"{orig_rel}: {exc}")
        elif rec and rec.get("lang") in ("javascript", "typescript"):
            deobf = js_obf.deobfuscate_js(cur.decode("utf-8"), rec)
            p.write_text(deobf, encoding="utf-8")
            report["deobfuscated"].append(orig_rel)
        else:
            report["conflicts"].append(f"{orig_rel}: modified after protection; kept as-is (use --force-snapshot to overwrite)")

    # Verify byte-exact restored files
    for rel in report["exact"]:
        if _sha((dest / rel).read_bytes()) != orig_hashes[rel]:
            raise VerificationFailed(f"restored {rel} failed hash verification")

    # Clean up git-excluded local agent pointers when restoring in-place
    if dest == Path(manifest["root"]).resolve():
        agents.remove_repo_pointers(dest)
        manifest["status"] = "restored"
        manifest["restored"] = time.time()
        atomic_write_text(manifest_file, json.dumps(manifest, indent=2) + "\n", private=True)
        unregister_project(Path(manifest["root"]), home=home)

    return report
