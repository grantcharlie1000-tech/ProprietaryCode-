"""Whole-project Python architectural restructuring (labyrinth layout).

Transforms a clean, semantically structured Python package into a scattered, opaque
module labyrinth while preserving 100% of public/test imports and zero call overhead:

1. **Internal Module Relocation**: Moves purely internal modules (not directly imported by
   tests or entrypoints, and not relying on `__file__`/`__path__`/`__main__`) into an opaque
   labyrinth subpackage (`<pkg>/_l<hex>/_m<hex>.py`) and rewrites all internal imports.
2. **Cross-File Function Sharding**: Extracts self-contained functions (including pure
   sibling call clusters in topological order) out of public modules into scrambled labyrinth
   shard modules (`<pkg>/_l<hex>/_s<hex>.py`) under cryptic names, leaving zero-overhead
   direct re-export aliases (`from <pkg>._l<hex>._s0 import _f3a as add`) in the original
   module paths.

Every relocation and shard move is recorded in the restructuring plan for both `MASTER.md`
and lossless `agentvault restore`.
"""

from __future__ import annotations

import ast
import os
import random
import re
from pathlib import Path

from .python_obf import BUILTINS, NameGenerator

_FILE_INTROSPECTION = {
    "__file__", "__path__", "__package__", "__spec__", "pkgutil", "importlib",
}
_UNSAFE_SHARD_REFS = {
    "__file__", "__name__", "__doc__", "__package__", "__spec__",
    "globals", "locals", "vars", "eval", "exec", "inspect", "super",
    "pickle", "dill", "cloudpickle", "multiprocessing",
}


def _module_info(rel: str, all_py: set[str]) -> tuple[str, str, str] | None:
    """Return (source_root_prefix, top_pkg, dotted_mod) for a package Python file, or None if flat script."""
    if not rel.endswith(".py"):
        return None
    parts = rel.split("/")
    # Detect `src/<pkg>/...` or `lib/<pkg>/...` vs `<pkg>/...`
    if len(parts) >= 3 and parts[0] in ("src", "lib") and f"{parts[0]}/{parts[1]}/__init__.py" in all_py:
        src_root = parts[0]
        mod_parts = parts[1:]
    elif len(parts) >= 2 and f"{parts[0]}/__init__.py" in all_py:
        src_root = ""
        mod_parts = parts
    else:
        return None

    top_pkg = mod_parts[0]
    if mod_parts[-1] == "__init__.py":
        dotted = ".".join(mod_parts[:-1])
    else:
        dotted = ".".join([*mod_parts[:-1], mod_parts[-1][:-3]])
    return src_root, top_pkg, dotted


def _resolve_relative_module(cur_mod: str, is_init: bool, level: int, module: str | None) -> str:
    pkg_parts = cur_mod.split(".") if is_init else cur_mod.split(".")[:-1]
    if level > 1:
        pkg_parts = pkg_parts[: max(0, len(pkg_parts) - (level - 1))]
    if module:
        return ".".join([*pkg_parts, module]) if pkg_parts else module
    return ".".join(pkg_parts)


def _scan_external_usage(root: Path, all_files: list[str], protected_py: set[str]) -> tuple[set[str], set[str], dict[str, set[str]]]:
    """Scan tests, non-protected Python files, and pyproject.toml for external module & symbol refs.

    Returns (external_modules, patched_modules, external_symbols_by_mod).
    """
    external_mods: set[str] = set()
    patched_mods: set[str] = set()
    ext_syms: dict[str, set[str]] = {}

    # 1. pyproject.toml entrypoints (`pkg.mod:fn`)
    pj = root / "pyproject.toml"
    if pj.exists():
        text = pj.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r'["\']([A-Za-z_][\w.]*):([A-Za-z_]\w*)["\']', text):
            mod, sym = m.group(1), m.group(2)
            external_mods.add(mod)
            parts = mod.split(".")
            for i in range(1, len(parts)):
                external_mods.add(".".join(parts[:i]))
            ext_syms.setdefault(mod, set()).add(sym)

    # 2. All Python files NOT in protected_py (tests, scripts, benchmarks)
    for rel in all_files:
        if not rel.endswith(".py") or rel in protected_py:
            continue
        try:
            src = (root / rel).read_text(encoding="utf-8")
            tree = ast.parse(src, rel)
        except (OSError, SyntaxError, ValueError):
            continue

        uses_patch = "monkeypatch" in src or "mock.patch" in src or "patch(" in src
        imported_here: set[str] = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                for a in n.names:
                    external_mods.add(a.name)
                    imported_here.add(a.name)
                    parts = a.name.split(".")
                    for i in range(1, len(parts)):
                        external_mods.add(".".join(parts[:i]))
            elif isinstance(n, ast.ImportFrom) and n.module:
                external_mods.add(n.module)
                imported_here.add(n.module)
                parts = n.module.split(".")
                for i in range(1, len(parts)):
                    external_mods.add(".".join(parts[:i]))
                for a in n.names:
                    if a.name != "*":
                        ext_syms.setdefault(n.module, set()).add(a.name)
                        sub = f"{n.module}.{a.name}"
                        external_mods.add(sub)
                        imported_here.add(sub)
        if uses_patch:
            patched_mods.update(imported_here)

    return external_mods, patched_mods, ext_syms


def _scan_internal_symbol_refs(
    sources: dict[str, str],
    rel_to_mod: dict[str, tuple[str, str, str]],
) -> dict[str, set[str]]:
    """Collect symbols imported from each project module by OTHER project modules."""
    imported_syms: dict[str, set[str]] = {}
    all_mods = {m[2] for m in rel_to_mod.values()}
    for rel, src in sources.items():
        if rel not in rel_to_mod:
            continue
        _, _, cur_mod = rel_to_mod[rel]
        is_init = rel.endswith("/__init__.py") or rel == "__init__.py"
        try:
            tree = ast.parse(src, rel)
        except SyntaxError:
            continue
        for n in ast.walk(tree):
            if isinstance(n, ast.ImportFrom):
                if n.level:
                    target = _resolve_relative_module(cur_mod, is_init, n.level, n.module)
                else:
                    target = n.module or ""
                if target in all_mods:
                    for a in n.names:
                        if a.name == "*":
                            imported_syms.setdefault(target, set()).add("*")
                        else:
                            imported_syms.setdefault(target, set()).add(a.name)
            elif isinstance(n, ast.Import):
                for a in n.names:
                    if a.name in all_mods:
                        imported_syms.setdefault(a.name, set()).add("*")
    return imported_syms


def _uses_any_name(tree: ast.AST, names: set[str]) -> bool:
    for n in ast.walk(tree):
        if isinstance(n, ast.Name) and n.id in names:
            return True
        if isinstance(n, ast.Import):
            if any(a.name.split(".")[0] in names for a in n.names):
                return True
        if isinstance(n, ast.ImportFrom):
            if (n.module or "").split(".")[0] in names:
                return True
    return False


def _has_main_guard(tree: ast.Module) -> bool:
    for n in tree.body:
        if isinstance(n, ast.If) and isinstance(n.test, ast.Compare):
            if isinstance(n.test.left, ast.Name) and n.test.left.id == "__name__":
                return True
    return False


def _rewrite_imports_for_moves(
    tree: ast.Module,
    cur_mod: str,
    is_init: bool,
    moved_mods: dict[str, str],
    *,
    was_moved_from: str | None = None,
) -> bool:
    """Rewrite `import` and `from ... import` statements in ``tree`` after module relocations."""
    changed = False
    orig_mod = was_moved_from or cur_mod

    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module != "__future__":
            if node.level:
                abs_target = _resolve_relative_module(orig_mod, is_init, node.level, node.module)
                # If this module itself moved, ALL relative imports must become absolute!
                if abs_target in moved_mods:
                    node.level = 0
                    node.module = moved_mods[abs_target]
                    changed = True
                elif was_moved_from is not None:
                    # Check if importing a submodule that moved: `from . import helpers`
                    new_names = []
                    sub_moved = False
                    for a in node.names:
                        cand = f"{abs_target}.{a.name}" if abs_target else a.name
                        if cand in moved_mods:
                            sub_moved = True
                        new_names.append(a)
                    if not sub_moved:
                        node.level = 0
                        node.module = abs_target
                        changed = True
                    else:
                        # Single-alias submodule import `from . import helper`
                        if len(node.names) == 1:
                            a = node.names[0]
                            cand = f"{abs_target}.{a.name}" if abs_target else a.name
                            new_mod = moved_mods[cand]
                            parent_mod, leaf = new_mod.rsplit(".", 1)
                            node.level = 0
                            node.module = parent_mod
                            a.asname = a.asname or a.name
                            a.name = leaf
                            changed = True
                else:
                    # Check `from . import moved_sub`
                    if len(node.names) == 1 and node.names[0].name != "*":
                        a = node.names[0]
                        cand = f"{abs_target}.{a.name}" if abs_target else a.name
                        if cand in moved_mods:
                            new_mod = moved_mods[cand]
                            parent_mod, leaf = new_mod.rsplit(".", 1)
                            node.level = 0
                            node.module = parent_mod
                            a.asname = a.asname or a.name
                            a.name = leaf
                            changed = True
            else:
                target = node.module or ""
                if target in moved_mods:
                    node.module = moved_mods[target]
                    changed = True
                elif len(node.names) == 1 and node.names[0].name != "*":
                    a = node.names[0]
                    cand = f"{target}.{a.name}" if target else a.name
                    if cand in moved_mods:
                        new_mod = moved_mods[cand]
                        parent_mod, leaf = new_mod.rsplit(".", 1)
                        node.module = parent_mod
                        a.asname = a.asname or a.name
                        a.name = leaf
                        changed = True
        elif isinstance(node, ast.Import):
            for a in node.names:
                if a.name in moved_mods and a.asname:
                    a.name = moved_mods[a.name]
                    changed = True
    return changed


def _extract_module_imports_map(tree: ast.Module) -> dict[str, ast.stmt]:
    """Map top-level imported binding name -> standalone import AST node (non-relative stdlib/3rd-party only)."""
    imp_map: dict[str, ast.stmt] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for a in stmt.names:
                if "." in a.name and not a.asname:
                    continue
                bound = a.asname or a.name
                imp_map[bound] = ast.Import(names=[ast.alias(name=a.name, asname=a.asname)])
        elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module and stmt.module != "__future__":
            for a in stmt.names:
                if a.name == "*":
                    continue
                bound = a.asname or a.name
                imp_map[bound] = ast.ImportFrom(
                    module=stmt.module,
                    names=[ast.alias(name=a.name, asname=a.asname)],
                    level=0,
                )
    return imp_map


def _free_globals_of_function(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    """Return names loaded in ``fn`` that are NOT bound as parameters or locals inside ``fn``."""
    bound: set[str] = set()
    a = fn.args
    for arg in a.posonlyargs + a.args + a.kwonlyargs:
        bound.add(arg.arg)
    if a.vararg:
        bound.add(a.vararg.arg)
    if a.kwarg:
        bound.add(a.kwarg.arg)

    loaded: set[str] = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name):
            if isinstance(n.ctx, ast.Store):
                bound.add(n.id)
            elif isinstance(n.ctx, ast.Load):
                loaded.add(n.id)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            bound.add(n.name)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not fn:
            bound.add(n.name)
        elif isinstance(n, (ast.Import, ast.ImportFrom)):
            for al in n.names:
                bound.add((al.asname or al.name).split(".")[0])
    return loaded - bound - BUILTINS


def _function_shardable(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    if fn.decorator_list:
        return False
    # Skip annotations referencing local module types (simplifies shard self-containment)
    if fn.returns is not None:
        return False
    a = fn.args
    for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
        if arg.annotation is not None:
            return False
    for n in ast.walk(fn):
        if isinstance(n, ast.Global):
            return False
        if isinstance(n, ast.Name) and n.id in _UNSAFE_SHARD_REFS:
            return False
        if isinstance(n, ast.Attribute) and n.attr in ("__doc__", "__file__", "__name__"):
            return False
    return True


def compute_pinned_globals(
    root: Path,
    all_files: list[str],
    py_sources: dict[str, str],
) -> dict[str, set[str]]:
    """Compute per-file symbols referenced by external tests, entrypoints, or other modules."""
    protected_py = set(py_sources.keys())
    all_py = {f for f in all_files if f.endswith(".py")} | protected_py
    rel_to_mod: dict[str, tuple[str, str, str]] = {}
    for rel in sorted(protected_py):
        info = _module_info(rel, all_py)
        if info:
            rel_to_mod[rel] = info
    _, _, ext_syms = _scan_external_usage(root, all_files, protected_py)
    internal_syms = _scan_internal_symbol_refs(py_sources, rel_to_mod)
    pinned: dict[str, set[str]] = {}
    for rel, (_, _, mod) in rel_to_mod.items():
        pins = set(ext_syms.get(mod, set())) | set(internal_syms.get(mod, set()))
        if "*" in pins:
            pins.discard("*")
            try:
                t = ast.parse(py_sources[rel], rel)
                for s in t.body:
                    if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not s.name.startswith("_"):
                        pins.add(s.name)
                    elif isinstance(s, ast.Assign):
                        for tg in s.targets:
                            if isinstance(tg, ast.Name) and not tg.id.startswith("_"):
                                pins.add(tg.id)
            except SyntaxError:
                pass
        pinned[rel] = pins
    return pinned


def restructure_python_project(
    root: Path,
    all_files: list[str],
    py_sources: dict[str, str],
    *,
    seed: int = 1337,
) -> dict:
    """Restructure Python packages in ``py_sources`` into an opaque labyrinth layout.

    Returns a dict with:
      - ``sources``: updated {rel_path: python_source} (including newly created labyrinth shard files,
        excluding relocated original files)
      - ``created_files``: list of newly created labyrinth file paths (relative POSIX)
      - ``removed_files``: list of original file paths relocated into the labyrinth
      - ``relocated_modules``: [{orig_path, new_path, orig_module, new_module}]
      - ``sharded_functions``: [{orig_path, orig_name, shard_path, shard_module, shard_name}]
      - ``pinned_globals``: {rel_path: set of externally/internally imported symbol names}
    """
    rng = random.Random(seed ^ 0xA5A55A5A)
    protected_py = set(py_sources.keys())
    all_py = {f for f in all_files if f.endswith(".py")} | protected_py

    rel_to_mod: dict[str, tuple[str, str, str]] = {}
    mod_to_rel: dict[str, str] = {}
    for rel in sorted(protected_py):
        info = _module_info(rel, all_py)
        if info:
            rel_to_mod[rel] = info
            mod_to_rel[info[2]] = rel

    external_mods, patched_mods, ext_syms = _scan_external_usage(root, all_files, protected_py)
    internal_syms = _scan_internal_symbol_refs(py_sources, rel_to_mod)

    # Compute pinned_globals per file (symbols that MUST keep their public name in that module)
    pinned_globals: dict[str, set[str]] = {}
    for rel, (_, _, mod) in rel_to_mod.items():
        pins = set(ext_syms.get(mod, set())) | set(internal_syms.get(mod, set()))
        if "*" in pins:
            pins.discard("*")
            # Module is star-imported or imported as a module object; pin all public (non-underscore) names
            try:
                t = ast.parse(py_sources[rel], rel)
                for s in t.body:
                    if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and not s.name.startswith("_"):
                        pins.add(s.name)
                    elif isinstance(s, ast.Assign):
                        for tg in s.targets:
                            if isinstance(tg, ast.Name) and not tg.id.startswith("_"):
                                pins.add(tg.id)
            except SyntaxError:
                pass
        pinned_globals[rel] = pins

    # Group modules by (src_root, top_pkg)
    by_pkg: dict[tuple[str, str], list[str]] = {}
    for rel, (src_root, top_pkg, _) in rel_to_mod.items():
        by_pkg.setdefault((src_root, top_pkg), []).append(rel)

    working: dict[str, str] = dict(py_sources)
    created_files: list[str] = []
    removed_files: list[str] = []
    relocated_modules: list[dict] = []
    sharded_functions: list[dict] = []

    gen = NameGenerator(seed ^ 0x13579BDF, set())

    for (src_root, top_pkg), pkg_rels in sorted(by_pkg.items()):
        # Choose a unique opaque labyrinth subpackage name inside top_pkg
        labyrinth_pkg = gen.next("_l")
        pkg_prefix = f"{src_root}/{top_pkg}" if src_root else top_pkg
        lab_dir = f"{pkg_prefix}/{labyrinth_pkg}"
        lab_mod_prefix = f"{top_pkg}.{labyrinth_pkg}"

        # Track whether we actually put anything in this package's labyrinth
        lab_files: dict[str, str] = {}

        # ----- Pass A: Purely Internal Module Relocation -----
        moved_mods: dict[str, str] = {}  # orig_dotted -> new_dotted
        moved_rel_map: dict[str, tuple[str, str, str]] = {}  # orig_rel -> (new_rel, orig_mod, new_mod)

        # Avoid moving modules imported via bare `import pkg.sub` without `as` (would break `pkg.sub.x` attr chains)
        bare_dotted_imports: set[str] = set()
        for other_rel in pkg_rels:
            try:
                ot = ast.parse(working[other_rel], other_rel)
            except SyntaxError:
                continue
            for n in ast.walk(ot):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        if not a.asname:
                            bare_dotted_imports.add(a.name)
                elif isinstance(n, ast.ImportFrom) and any(a.name == "*" for a in n.names):
                    # Be conservative if star-imported
                    if n.module:
                        bare_dotted_imports.add(n.module)

        for rel in sorted(pkg_rels):
            _, _, dotted = rel_to_mod[rel]
            fname = os.path.basename(rel)
            if fname in ("__init__.py", "__main__.py"):
                continue
            if dotted in external_mods or dotted in patched_mods or dotted in bare_dotted_imports:
                continue
            try:
                tree = ast.parse(working[rel], rel)
            except SyntaxError:
                continue
            if _uses_any_name(tree, _FILE_INTROSPECTION) or _has_main_guard(tree):
                continue
            # Also skip if any other module does `from . import <leaf>` with multiple names in one ImportFrom
            leaf_mod = dotted.rsplit(".", 1)[-1]
            parent_mod = dotted.rsplit(".", 1)[0]
            multi_sub_imp = False
            for other_rel in pkg_rels:
                if other_rel == rel:
                    continue
                try:
                    ot = ast.parse(working[other_rel], other_rel)
                except SyntaxError:
                    continue
                o_is_init = other_rel.endswith("/__init__.py")
                _, _, o_mod = rel_to_mod[other_rel]
                for n in ast.walk(ot):
                    if isinstance(n, ast.ImportFrom) and len(n.names) > 1:
                        tgt = _resolve_relative_module(o_mod, o_is_init, n.level, n.module) if n.level else (n.module or "")
                        if tgt == parent_mod and any(a.name == leaf_mod for a in n.names):
                            multi_sub_imp = True
                            break
                if multi_sub_imp:
                    break
            if multi_sub_imp:
                continue

            obf_mod_leaf = gen.next("_m")
            new_rel = f"{lab_dir}/{obf_mod_leaf}.py"
            new_dotted = f"{lab_mod_prefix}.{obf_mod_leaf}"
            moved_mods[dotted] = new_dotted
            moved_rel_map[rel] = (new_rel, dotted, new_dotted)

        if moved_mods:
            # Rewrite imports in all package files (and relocated files themselves)
            for rel in list(pkg_rels):
                _, _, cur_mod = rel_to_mod[rel]
                is_init = rel.endswith("/__init__.py")
                try:
                    tree = ast.parse(working[rel], rel)
                except SyntaxError:
                    continue
                was_from = cur_mod if rel in moved_rel_map else None
                if _rewrite_imports_for_moves(tree, cur_mod, is_init, moved_mods, was_moved_from=was_from):
                    ast.fix_missing_locations(tree)
                    working[rel] = ast.unparse(tree) + "\n"

            for orig_rel, (new_rel, orig_mod, new_mod) in moved_rel_map.items():
                lab_files[new_rel] = working.pop(orig_rel)
                removed_files.append(orig_rel)
                pinned_globals[new_rel] = pinned_globals.pop(orig_rel, set())
                relocated_modules.append({
                    "orig_path": orig_rel,
                    "new_path": new_rel,
                    "orig_module": orig_mod,
                    "new_module": new_mod,
                })

        # ----- Pass B: Cross-File Function Sharding -----
        # Extract pure / self-contained functions (and topological pure call clusters) into labyrinth shards!
        remaining_rels = [r for r in sorted(pkg_rels) if r in working and not r.endswith("/__init__.py")]
        shard_buckets: list[dict] = []  # each: {"rel": str, "mod": str, "imports": dict[str, ast.stmt], "stmts": list[ast.stmt]}
        n_shards = min(3, max(2, len(remaining_rels)))
        for _ in range(n_shards):
            sname = gen.next("_s")
            shard_buckets.append({
                "rel": f"{lab_dir}/{sname}.py",
                "mod": f"{lab_mod_prefix}.{sname}",
                "imports": {},
                "stmts": [],
            })

        any_sharded = False
        for rel in remaining_rels:
            _, _, cur_mod = rel_to_mod[rel]
            if cur_mod in patched_mods:
                continue
            src = working[rel]
            try:
                tree = ast.parse(src, rel)
            except SyntaxError:
                continue
            if _uses_any_name(tree, _UNSAFE_SHARD_REFS):
                continue

            imp_map = _extract_module_imports_map(tree)
            # Only allow stdlib / external non-project imports inside extracted shards
            project_top_pkgs = {m[1] for m in rel_to_mod.values()}
            safe_imp_map = {}
            for bound, imp_stmt in imp_map.items():
                if isinstance(imp_stmt, ast.Import):
                    root_pkg = imp_stmt.names[0].name.split(".")[0]
                else:
                    root_pkg = (imp_stmt.module or "").split(".")[0]
                if root_pkg not in project_top_pkgs:
                    safe_imp_map[bound] = imp_stmt

            # Collect top-level functions in this module
            top_funcs: dict[str, ast.FunctionDef | ast.AsyncFunctionDef] = {}
            dup_names: set[str] = set()
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if stmt.name in top_funcs:
                        dup_names.add(stmt.name)
                    top_funcs[stmt.name] = stmt

            candidates = {
                nm: fn
                for nm, fn in top_funcs.items()
                if nm not in dup_names and _function_shardable(fn)
            }
            if not candidates:
                continue

            # Iteratively compute fixed point of shardable functions whose free globals are ONLY
            # in safe_imp_map OR other shardable functions in this module (and acyclic!)
            free_by_fn = {nm: _free_globals_of_function(fn) for nm, fn in candidates.items()}
            valid = set(candidates.keys())
            while True:
                next_valid = {
                    nm for nm in valid
                    if free_by_fn[nm].issubset(set(safe_imp_map.keys()) | (valid - {nm}))
                }
                if next_valid == valid:
                    break
                valid = next_valid

            # Topological sort (leaves first; drop any cycles)
            ordered: list[str] = []
            temp_valid = set(valid)
            while temp_valid:
                ready = sorted(
                    nm for nm in temp_valid
                    if not (free_by_fn[nm] & (temp_valid - {nm}))
                )
                if not ready:
                    break  # cycle: skip cyclic subset
                ordered.extend(ready)
                temp_valid -= set(ready)

            if not ordered:
                continue

            # Assign each ordered function to a shard bucket in non-decreasing bucket index
            # so shard i only ever imports from shard <= i (strictly acyclic!).
            fn_to_shard: dict[str, tuple[int, str, str]] = {}  # orig_name -> (bucket_idx, shard_mod, obf_name)
            for pos, nm in enumerate(ordered):
                fn = candidates[nm]
                deps = free_by_fn[nm] & set(fn_to_shard.keys())
                min_bucket = max((fn_to_shard[d][0] for d in deps), default=0)
                bidx = min(n_shards - 1, max(min_bucket, pos % n_shards))
                obf_fn_name = gen.next("_f")
                fn_to_shard[nm] = (bidx, shard_buckets[bidx]["mod"], obf_fn_name)

                # Clone function, rename def + internal calls to sharded siblings
                fn_copy = ast.parse(ast.unparse(fn)).body[0]
                assert isinstance(fn_copy, (ast.FunctionDef, ast.AsyncFunctionDef))
                fn_copy.name = obf_fn_name

                bucket = shard_buckets[bidx]
                for dep in sorted(free_by_fn[nm]):
                    if dep in safe_imp_map:
                        bucket["imports"].setdefault(dep, safe_imp_map[dep])
                    elif dep in fn_to_shard:
                        d_bidx, d_mod, d_obf = fn_to_shard[dep]
                        if d_bidx != bidx:
                            bucket["imports"].setdefault(
                                d_obf,
                                ast.ImportFrom(module=d_mod, names=[ast.alias(name=d_obf, asname=None)], level=0),
                            )
                        # Rewrite calls to `dep` inside fn_copy -> `d_obf`
                        for sub in ast.walk(fn_copy):
                            if isinstance(sub, ast.Name) and sub.id == dep:
                                sub.id = d_obf

                bucket["stmts"].append(fn_copy)
                sharded_functions.append({
                    "orig_path": rel,
                    "orig_name": nm,
                    "shard_path": bucket["rel"],
                    "shard_module": bucket["mod"],
                    "shard_name": obf_fn_name,
                })
                any_sharded = True

            # Replace extracted function defs in the original module with zero-overhead direct imports!
            new_body: list[ast.stmt] = []
            for stmt in tree.body:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and stmt.name in fn_to_shard:
                    _, s_mod, s_name = fn_to_shard[stmt.name]
                    new_body.append(
                        ast.ImportFrom(
                            module=s_mod,
                            names=[ast.alias(name=s_name, asname=stmt.name)],
                            level=0,
                        )
                    )
                else:
                    new_body.append(stmt)
            tree.body = new_body
            ast.fix_missing_locations(tree)
            working[rel] = ast.unparse(tree) + "\n"
            # Pin the re-exported names in this facade module so python_obf doesn't alias away public APIs
            pinned_globals.setdefault(rel, set()).update(fn_to_shard.keys())

        if any_sharded:
            for bucket in shard_buckets:
                if not bucket["stmts"]:
                    continue
                mod_ast = ast.Module(body=[*bucket["imports"].values(), *bucket["stmts"]], type_ignores=[])
                ast.fix_missing_locations(mod_ast)
                lab_files[bucket["rel"]] = ast.unparse(mod_ast) + "\n"
                # Pin all exported shard function names (`_f...`) so obfuscator doesn't rename them
                pinned_globals[bucket["rel"]] = {
                    s.name for s in bucket["stmts"] if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef))
                }

        if lab_files:
            init_rel = f"{lab_dir}/__init__.py"
            lab_files[init_rel] = ""
            for lrel, lsrc in lab_files.items():
                working[lrel] = lsrc
                created_files.append(lrel)

    return {
        "sources": working,
        "created_files": sorted(set(created_files)),
        "removed_files": sorted(set(removed_files)),
        "relocated_modules": relocated_modules,
        "sharded_functions": sharded_functions,
        "pinned_globals": pinned_globals,
    }
