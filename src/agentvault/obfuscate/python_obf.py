"""Aggressive, semantics-preserving Python AST obfuscation.

Layers applied (all zero-encryption, zero external dependencies):
1. Comment & docstring extraction (for the private Master Document) followed by stripping.
2. Import alias obfuscation (`import math as _q7a`, `from x import Y as _r2k`).
3. Private module-level symbol renaming (internal `_helpers`, classes, constants).
4. Coordinated local, closure/cell/nonlocal, comprehension, exception, and nested-function renaming.
5. Zero-overhead AST transformations:
   - Compile-time constant-folded integer expression encoding (`(0x5a3c ^ 0x5a39)` -> identical `LOAD_CONST`).
   - Boolean De Morgan rewrites and `is`/`is not` inversions in boolean test contexts.
   - `if`/`else` branch inversions and ternary assignment folding.
   - Independent adjacent assignment tuple fusion.
6. Control-Flow Flattening (CFF) with scrambled hex integer state-machine dispatchers on
   eligible multi-statement functions, recording state-ID -> logical-step maps for `MASTER.md`.
7. Compact semicolon statement packing and blank-line removal.

Every transformed module is syntax-compiled and scope-checked before being accepted.
"""

from __future__ import annotations

import ast
import builtins
import copy
import io
import keyword
import random
import re
import symtable
import tokenize
from dataclasses import dataclass, field

DYNAMIC_CALLS = {"locals", "vars", "eval", "exec", "dir", "globals"}
MODULE_INTROSPECTION = {
    "locals", "vars", "eval", "exec", "_getframe", "currentframe", "f_locals",
    "getouterframes", "getinnerframes", "settrace", "f_back", "f_globals",
}
GLOBAL_INTROSPECTION = {"globals", "vars", "eval", "exec", "dir"}
DOCSTRING_FRAMEWORKS = {"doctest", "docopt", "click", "typer", "fastapi", "fire"}
BUILTINS = set(dir(builtins))
RESERVED = set(keyword.kwlist) | set(getattr(keyword, "softkwlist", [])) | BUILTINS


class RevealError(ValueError):
    """Raised when post-protection edits make reversing renames ambiguous."""


class NameGenerator:
    """Deterministic-per-seed cryptic identifier generator."""

    _LEAD = "abcdefghjkmnpqrstvwxyz"
    _BODY = "abcdefghjkmnpqrstvwxyz0123456789"

    def __init__(self, seed: int, forbidden: set[str]):
        self._rng = random.Random(seed)
        self._used = set(forbidden) | RESERVED

    def next(self, prefix: str = "_") -> str:
        for length in (3, 4, 5, 6):
            for _ in range(32):
                cand = prefix + self._rng.choice(self._LEAD) + "".join(
                    self._rng.choice(self._BODY) for _ in range(length - 1)
                )
                if cand not in self._used and not cand.startswith("__"):
                    self._used.add(cand)
                    return cand
        i = 0
        while True:
            cand = f"{prefix}z{i:x}"
            i += 1
            if cand not in self._used:
                self._used.add(cand)
                return cand


@dataclass
class FileMetadata:
    comments: list[dict] = field(default_factory=list)
    docstrings: list[dict] = field(default_factory=list)
    symbols: list[dict] = field(default_factory=list)
    imports: list[str] = field(default_factory=list)
    has_main: bool = False


def extract_python_metadata(src: str, filename: str = "<src>") -> dict:
    """Capture original comments, docstrings, symbols, and imports BEFORE obfuscation."""
    meta = FileMetadata()
    try:
        tree = ast.parse(src, filename)
    except (SyntaxError, ValueError):
        return {
            "comments": [], "docstrings": [], "symbols": [], "imports": [], "has_main": False,
        }

    # Build line -> enclosing scope name map for attaching comments to symbols
    ranges: list[tuple[int, int, str]] = []

    def _collect_symbols(body, parent: str | None = None):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                qname = f"{parent}.{n.name}" if parent else n.name
                end = getattr(n, "end_lineno", n.lineno) or n.lineno
                ranges.append((n.lineno, end, qname))
                args = [a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs]
                if n.args.vararg:
                    args.append("*" + n.args.vararg.arg)
                if n.args.kwarg:
                    args.append("**" + n.args.kwarg.arg)
                doc = ast.get_docstring(n)
                if doc:
                    meta.docstrings.append({"scope": qname, "line": n.lineno, "text": doc.strip()})
                calls = sorted({
                    c.func.id if isinstance(c.func, ast.Name) else c.func.attr
                    for c in ast.walk(n)
                    if isinstance(c, ast.Call) and isinstance(c.func, (ast.Name, ast.Attribute))
                })[:40]
                meta.symbols.append({
                    "name": n.name,
                    "qualname": qname,
                    "kind": "method" if parent else "function",
                    "async": isinstance(n, ast.AsyncFunctionDef),
                    "line": n.lineno,
                    "parent": parent,
                    "sig": f"({', '.join(args)})",
                    "doc": (doc or "").strip().splitlines()[0][:140] if doc else "",
                    "calls": calls,
                })
                _collect_symbols(n.body, qname)
            elif isinstance(n, ast.ClassDef):
                qname = f"{parent}.{n.name}" if parent else n.name
                end = getattr(n, "end_lineno", n.lineno) or n.lineno
                ranges.append((n.lineno, end, qname))
                bases = [ast.unparse(b) for b in n.bases]
                doc = ast.get_docstring(n)
                if doc:
                    meta.docstrings.append({"scope": qname, "line": n.lineno, "text": doc.strip()})
                meta.symbols.append({
                    "name": n.name,
                    "qualname": qname,
                    "kind": "class",
                    "line": n.lineno,
                    "parent": parent,
                    "bases": bases,
                    "doc": (doc or "").strip().splitlines()[0][:140] if doc else "",
                })
                _collect_symbols(n.body, qname)

    mod_doc = ast.get_docstring(tree)
    if mod_doc:
        meta.docstrings.append({"scope": "<module>", "line": 1, "text": mod_doc.strip()})
    _collect_symbols(tree.body)

    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            meta.imports.extend(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            base = ("." * n.level) + (n.module or "")
            meta.imports.append(base)
        elif isinstance(n, ast.If):
            t = n.test
            if isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__":
                meta.has_main = True

    def _scope_for_line(line: int) -> str:
        best = "<module>"
        best_span = 10**9
        for s, e, q in ranges:
            if s <= line <= e and (e - s) < best_span:
                best, best_span = q, e - s
        return best

    try:
        for tok in tokenize.generate_tokens(io.StringIO(src).readline):
            if tok.type == tokenize.COMMENT:
                text = tok.string.strip()
                if tok.start[0] <= 2 and (text.startswith("#!") or "coding" in text):
                    continue
                meta.comments.append({
                    "line": tok.start[0],
                    "scope": _scope_for_line(tok.start[0]),
                    "text": text,
                })
    except (tokenize.TokenError, IndentationError):
        pass

    return {
        "comments": meta.comments,
        "docstrings": meta.docstrings,
        "symbols": meta.symbols,
        "imports": sorted(set(i for i in meta.imports if i)),
        "has_main": meta.has_main,
    }


def _header(src: str) -> str:
    keep = []
    lines = src.splitlines()
    for i, line in enumerate(lines[:2]):
        if (i == 0 and line.startswith("#!")) or re.match(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+", line):
            keep.append(line)
    return "\n".join(keep) + ("\n" if keep else "")


def _collect_all_names(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Name):
            names.add(n.id)
        elif isinstance(n, ast.Attribute):
            names.add(n.attr)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(n.name)
        elif isinstance(n, ast.arg):
            names.add(n.arg)
        elif isinstance(n, ast.alias):
            names.add((n.asname or n.name).split(".")[0])
        elif isinstance(n, ast.ExceptHandler) and n.name:
            names.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            names.update(n.names)
    return names


def _uses_future_annotations(tree: ast.Module) -> bool:
    for n in tree.body[:6]:
        if isinstance(n, ast.ImportFrom) and n.module == "__future__":
            if any(a.name == "annotations" for a in n.names):
                return True
    return False


def _annotation_names(tree: ast.AST) -> set[str]:
    """Return identifiers referenced inside any type annotation (which become strings under future annotations)."""
    found: set[str] = set()

    def _harvest(node: ast.AST | None):
        if node is None:
            return
        for sub in ast.walk(node):
            if isinstance(sub, ast.Name):
                found.add(sub.id)
            elif isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                found.update(re.findall(r"\b[A-Za-z_]\w*\b", sub.value))

    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _harvest(n.returns)
            a = n.args
            for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                _harvest(arg.annotation)
        elif isinstance(n, ast.AnnAssign):
            _harvest(n.annotation)
    return found


def _needs_docstrings(src: str, tree: ast.Module) -> bool:
    if "__doc__" in src:
        return True
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.name.split(".")[0].lower() in DOCSTRING_FRAMEWORKS:
                    return True
        elif isinstance(n, ast.ImportFrom):
            mod = (n.module or "").split(".")[0].lower()
            if mod in DOCSTRING_FRAMEWORKS:
                return True
    return False


def _strip_docstrings(tree: ast.AST) -> int:
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if (
                body
                and isinstance(body[0], ast.Expr)
                and isinstance(body[0].value, ast.Constant)
                and isinstance(body[0].value.value, str)
            ):
                body.pop(0)
                count += 1
                if not body:
                    body.append(ast.Pass())
    return count


def _global_refs(src: str, filename: str) -> set[str]:
    names: set[str] = set()
    stack = [symtable.symtable(src, filename, "exec")]
    while stack:
        t = stack.pop()
        if t.get_type() != "module":
            names.update(s.get_name() for s in t.get_symbols() if s.is_global() and s.is_referenced())
        stack.extend(t.get_children())
    return names


class _ScopeIndex:
    """Index symtable entries by (type, name, lineno)."""

    def __init__(self, src: str, filename: str):
        self.root = symtable.symtable(src, filename, "exec")
        self.by_key: dict[tuple[str, str, int], symtable.SymbolTable] = {}
        self._walk(self.root)

    def _walk(self, tab: symtable.SymbolTable):
        for child in tab.get_children():
            t = child.get_type()
            if t in ("function", "class"):
                self.by_key.setdefault((t, child.get_name(), child.get_lineno()), child)
            self._walk(child)

    def get_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> symtable.SymbolTable | None:
        return self.by_key.get(("function", node.name, node.lineno))


def _func_own_nodes(node: ast.AST):
    """Yield AST nodes belonging to ``node``'s scope (not entering nested def/lambda/class bodies)."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack.extend(n.decorator_list)
                stack.extend(d for d in n.args.defaults + n.args.kw_defaults if d is not None)
                a = n.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                    if arg.annotation is not None:
                        stack.append(arg.annotation)
                if n.returns is not None:
                    stack.append(n.returns)
            elif isinstance(n, ast.Lambda):
                stack.extend(d for d in n.args.defaults + n.args.kw_defaults if d is not None)
            else:
                stack.extend(n.decorator_list + n.bases + [k.value for k in n.keywords])
            continue
        stack.extend(ast.iter_child_nodes(n))


def _qualnames(tree: ast.AST):
    seen: dict[str, int] = {}

    def walk(node, prefix: str):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = f"{prefix}{child.name}"
                if not isinstance(child, ast.ClassDef):
                    i = seen.get(q, 0)
                    seen[q] = i + 1
                    yield f"{q}#{i}", child
                yield from walk(child, q + ".")
            else:
                yield from walk(child, prefix)

    yield from walk(tree, "")


def _rewrite_module_global_refs(tree: ast.Module, scopes: _ScopeIndex, mapping: dict[str, str]) -> None:
    """Rename module-level symbols (imports, private globals/functions/classes) respecting inner scope shadowing."""
    if not mapping:
        return
    rev_mapping = {v: k for k, v in mapping.items()}

    def _walk_scope(node: ast.AST, tab: symtable.SymbolTable | None, active: dict[str, str]):
        if not active:
            return
        if isinstance(node, ast.Name):
            if node.id in active:
                node.id = active[node.id]
            return
        if isinstance(node, ast.Global):
            node.names = [active.get(nm, nm) for nm in node.names]
            return
        # Update module-level definitions directly
        if isinstance(node, ast.Module):
            for stmt in node.body:
                if isinstance(stmt, ast.Import):
                    for a in stmt.names:
                        bound = a.asname or a.name
                        if "." not in a.name or a.asname:
                            if bound in active:
                                a.asname = active[bound]
                elif isinstance(stmt, ast.ImportFrom) and stmt.module != "__future__":
                    for a in stmt.names:
                        if a.name == "*":
                            continue
                        bound = a.asname or a.name
                        if bound in active:
                            a.asname = active[bound]
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    if stmt.name in active:
                        stmt.name = active[stmt.name]

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Name) and child.id in active:
                child.id = active[child.id]
            elif isinstance(child, ast.Global):
                child.names = [active.get(nm, nm) for nm in child.names]
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Decorators, defaults, annotations evaluate in outer scope!
                for expr in (
                    child.decorator_list
                    + [d for d in child.args.defaults + child.args.kw_defaults if d is not None]
                    + ([child.returns] if child.returns else [])
                    + [
                        arg.annotation
                        for arg in (
                            child.args.posonlyargs
                            + child.args.args
                            + child.args.kwonlyargs
                            + [x for x in (child.args.vararg, child.args.kwarg) if x]
                        )
                        if arg.annotation is not None
                    ]
                ):
                    _walk_scope(expr, tab, active)
                orig_fn_name = rev_mapping.get(child.name, child.name)
                ftab = scopes.by_key.get(("function", orig_fn_name, child.lineno))
                if ftab is None:
                    continue
                inner_active = {}
                for k, v in active.items():
                    try:
                        sym = ftab.lookup(k)
                        # Only propagate if k is a module global (not local/parameter/free) in ftab
                        if sym.is_global() and not sym.is_local() and not sym.is_parameter() and not sym.is_free():
                            inner_active[k] = v
                    except KeyError:
                        # Not directly referenced in ftab, may be referenced in deeper nested func
                        inner_active[k] = v
                for stmt in child.body:
                    _walk_scope(stmt, ftab, inner_active)
            elif isinstance(child, ast.Lambda):
                for d in child.args.defaults:
                    _walk_scope(d, tab, active)
                for d in child.args.kw_defaults:
                    if d is not None:
                        _walk_scope(d, tab, active)
                lparams = {
                    a.arg
                    for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs
                }
                if child.args.vararg:
                    lparams.add(child.args.vararg.arg)
                if child.args.kwarg:
                    lparams.add(child.args.kwarg.arg)
                inner_active = {k: v for k, v in active.items() if k not in lparams}
                _walk_scope(child.body, tab, inner_active)
            elif isinstance(child, ast.ClassDef):
                for expr in child.decorator_list + child.bases + [k.value for k in child.keywords]:
                    _walk_scope(expr, tab, active)
                # Class body may assign attributes with same name as globals; find assigned class names
                assigned_in_class = _direct_assigned_names(child.body)
                inner_active = {k: v for k, v in active.items() if k not in assigned_in_class}
                for stmt in child.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        # Methods inside class see module globals directly, NOT class attributes!
                        _walk_scope(stmt, tab, active)
                    else:
                        _walk_scope(stmt, tab, inner_active)
            elif isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                # First generator iter evaluates in outer scope
                comp_targets: set[str] = set()
                for gi, gen in enumerate(child.generators):
                    if gi == 0:
                        _walk_scope(gen.iter, tab, active)
                    else:
                        _walk_scope(gen.iter, tab, {k: v for k, v in active.items() if k not in comp_targets})
                    comp_targets.update(_target_names(gen.target))
                    for if_expr in gen.ifs:
                        _walk_scope(if_expr, tab, {k: v for k, v in active.items() if k not in comp_targets})
                inner_active = {k: v for k, v in active.items() if k not in comp_targets}
                if isinstance(child, ast.DictComp):
                    _walk_scope(child.key, tab, inner_active)
                    _walk_scope(child.value, tab, inner_active)
                else:
                    _walk_scope(child.elt, tab, inner_active)
            else:
                _walk_scope(child, tab, active)

    _walk_scope(tree, scopes.root, mapping)


def _target_names(target: ast.AST) -> set[str]:
    return {n.id for n in ast.walk(target) if isinstance(n, ast.Name)}


def _direct_assigned_names(stmts: list[ast.stmt]) -> set[str]:
    out: set[str] = set()
    for s in stmts:
        if isinstance(s, ast.Assign):
            for t in s.targets:
                out.update(_target_names(t))
        elif isinstance(s, (ast.AugAssign, ast.AnnAssign)):
            out.update(_target_names(s.target))
        elif isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(s.name)
    return out


def _select_module_renames(
    tree: ast.Module,
    scopes: _ScopeIndex,
    pinned_globals: set[str],
    gen: NameGenerator,
    *,
    enable_imports: bool,
    enable_private_globals: bool,
    future_annotations: bool,
) -> tuple[dict[str, str], dict[str, str]]:
    """Choose safe module-level import aliases and private symbol renames."""
    import_map: dict[str, str] = {}
    private_map: dict[str, str] = {}

    # Collect __all__ exports if defined
    pinned = set(pinned_globals)
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name) and t.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple, ast.Set)):
                    for elt in stmt.value.elts:
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                            pinned.add(elt.value)
        elif isinstance(stmt, ast.ImportFrom) and any(a.name == "*" for a in stmt.names):
            # Star import makes global scope unpredictable
            return {}, {}

    if future_annotations:
        pinned.update(_annotation_names(tree))

    # Avoid aliasing/renaming symbols referenced as strings in getattr/setattr/hasattr/delattr
    for n in ast.walk(tree):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("getattr", "setattr", "hasattr", "delattr"):
            for a in n.args:
                if isinstance(a, ast.Constant) and isinstance(a.value, str):
                    pinned.add(a.value)

    # Track names defined more than once or bound via non-import + import mix
    top_defs: dict[str, list[str]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for a in stmt.names:
                if "." in a.name and not a.asname:
                    pinned.add(a.name.split(".")[0])
                    continue
                bound = a.asname or a.name
                top_defs.setdefault(bound, []).append("import")
        elif isinstance(stmt, ast.ImportFrom):
            if stmt.module == "__future__":
                continue
            for a in stmt.names:
                if a.name == "*":
                    continue
                bound = a.asname or a.name
                top_defs.setdefault(bound, []).append("import")
        elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            top_defs.setdefault(stmt.name, []).append("def")
        elif isinstance(stmt, ast.Assign):
            for t in stmt.targets:
                if isinstance(t, ast.Name):
                    top_defs.setdefault(t.id, []).append("assign")
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
            top_defs.setdefault(stmt.target.id, []).append("assign")

    # Never rename names bound inside top-level try/if/for conditional imports/defs (too tricky if half-renamed)
    conditional_binds: set[str] = set()
    for stmt in tree.body:
        if isinstance(stmt, (ast.If, ast.Try, ast.For, ast.While, ast.With)):
            for sub in ast.walk(stmt):
                if isinstance(sub, (ast.Import, ast.ImportFrom)):
                    for a in sub.names:
                        conditional_binds.add((a.asname or a.name).split(".")[0])
                elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    conditional_binds.add(sub.name)
                elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    conditional_binds.add(sub.id)
    pinned.update(conditional_binds)

    # Ensure no name is in `del name` at module level if we aren't handling it — actually `_rewrite_module_global_refs`
    # handles ast.Name in Del context too! Just skip dunder names and pinned names.
    for name, kinds in sorted(top_defs.items()):
        if name in pinned or name.startswith("__") or name in RESERVED:
            continue
        if len(set(kinds)) > 1:
            continue
        kind = kinds[0]
        if kind == "import" and enable_imports:
            import_map[name] = gen.next("_i")
        elif kind in ("def", "assign") and enable_private_globals and name.startswith("_"):
            private_map[name] = gen.next("_g")

    return import_map, private_map


def _subtree_has_dynamic(node: ast.AST) -> bool:
    for n in ast.walk(node):
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in DYNAMIC_CALLS:
            return True
        if type(n).__name__ == "Match":
            return True
    return False


def _renamable_in_func(fn: ast.FunctionDef | ast.AsyncFunctionDef, table: symtable.SymbolTable, *, allow_closures: bool) -> tuple[set[str], set[str]]:
    """Return (plain_locals, closure_locals) safe to rename in ``fn``."""
    own_nodes = list(_func_own_nodes(fn))
    for n in own_nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in DYNAMIC_CALLS:
            return set(), set()
        if type(n).__name__ == "Match":
            return set(), set()

    blocked: set[str] = set()
    nested_defs: set[str] = set()
    for n in own_nodes:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                blocked.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            nested_defs.add(n.name)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            blocked.update(n.names)

    # Collect cell variables captured by nested scopes
    captured_by_child: set[str] = set()
    child_has_dynamic = _subtree_has_dynamic(fn)
    for child in table.get_children():
        stack = [child]
        while stack:
            c = stack.pop()
            for s in c.get_symbols():
                if s.is_free():
                    captured_by_child.add(s.get_name())
            stack.extend(c.get_children())

    plain: set[str] = set()
    closures: set[str] = set()
    for sym in table.get_symbols():
        nm = sym.get_name()
        if not sym.is_local() or sym.is_parameter() or sym.is_global() or sym.is_free():
            continue
        if getattr(sym, "is_nonlocal", lambda: False)():
            continue
        if nm.startswith("__") or nm in blocked or nm == "__class__":
            continue
        try:
            if nm in table.get_frees():
                continue
        except Exception:
            pass
        if nm in captured_by_child:
            if allow_closures and not child_has_dynamic:
                closures.add(nm)
        else:
            plain.add(nm)
    return plain, closures


def _apply_local_renames(fn: ast.FunctionDef | ast.AsyncFunctionDef, mapping: dict[str, str], closure_names: set[str]) -> None:
    """Rename plain locals in ``fn`` and coordinated closure/nonlocal vars across nested scopes."""
    # 1. Direct scope of fn (including nested def/class names defined inside fn!)
    for n in _func_own_nodes(fn):
        if isinstance(n, ast.Name) and n.id in mapping:
            n.id = mapping[n.id]
        elif isinstance(n, ast.ExceptHandler) and n.name in mapping:
            n.name = mapping[n.name]
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name in mapping:
            n.name = mapping[n.name]

    # 2. Propagate closure_names into nested scopes where they are NOT shadowed as local/param/global
    if not closure_names:
        return
    cmap = {k: mapping[k] for k in closure_names if k in mapping}

    def _propagate(scope_node: ast.AST, active: dict[str, str]):
        if not active:
            return
        if isinstance(scope_node, ast.Name):
            if scope_node.id in active:
                scope_node.id = active[scope_node.id]
            return
        if isinstance(scope_node, ast.Nonlocal):
            scope_node.names = [active.get(nm, nm) for nm in scope_node.names]
            return
        for child in ast.iter_child_nodes(scope_node):
            if isinstance(child, ast.Name) and child.id in active:
                child.id = active[child.id]
            elif isinstance(child, ast.Nonlocal):
                child.names = [active.get(nm, nm) for nm in child.names]
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Outer-evaluated parts
                for expr in (
                    child.decorator_list
                    + [d for d in child.args.defaults + child.args.kw_defaults if d is not None]
                    + ([child.returns] if child.returns else [])
                ):
                    _propagate(expr, active)
                # Find params & locally-bound (non-nonlocal) vars in child
                params = {
                    a.arg for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs
                }
                if child.args.vararg:
                    params.add(child.args.vararg.arg)
                if child.args.kwarg:
                    params.add(child.args.kwarg.arg)
                nonlocals: set[str] = set()
                globals_: set[str] = set()
                stores: set[str] = set()
                for sub in _func_own_nodes(child):
                    if isinstance(sub, ast.Nonlocal):
                        nonlocals.update(sub.names)
                    elif isinstance(sub, ast.Global):
                        globals_.update(sub.names)
                    elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        stores.add(sub.id)
                    elif isinstance(sub, ast.ExceptHandler) and sub.name:
                        stores.add(sub.name)
                    elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        stores.add(sub.name)
                shadowed = (params | globals_ | (stores - nonlocals))
                inner_active = {k: v for k, v in active.items() if k not in shadowed}
                for stmt in child.body:
                    _propagate(stmt, inner_active)
            elif isinstance(child, ast.Lambda):
                for d in child.args.defaults:
                    _propagate(d, active)
                for d in child.args.kw_defaults:
                    if d is not None:
                        _propagate(d, active)
                lparams = {a.arg for a in child.args.posonlyargs + child.args.args + child.args.kwonlyargs}
                if child.args.vararg:
                    lparams.add(child.args.vararg.arg)
                if child.args.kwarg:
                    lparams.add(child.args.kwarg.arg)
                _propagate(child.body, {k: v for k, v in active.items() if k not in lparams})
            elif isinstance(child, ast.ClassDef):
                for expr in child.decorator_list + child.bases + [k.value for k in child.keywords]:
                    _propagate(expr, active)
                assigned = _direct_assigned_names(child.body)
                for stmt in child.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _propagate(stmt, active)
                    else:
                        _propagate(stmt, {k: v for k, v in active.items() if k not in assigned})
            elif isinstance(child, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                comp_targets: set[str] = set()
                for gi, gen in enumerate(child.generators):
                    if gi == 0:
                        _propagate(gen.iter, active)
                    else:
                        _propagate(gen.iter, {k: v for k, v in active.items() if k not in comp_targets})
                    comp_targets.update(_target_names(gen.target))
                    for if_expr in gen.ifs:
                        _propagate(if_expr, {k: v for k, v in active.items() if k not in comp_targets})
                inner_active = {k: v for k, v in active.items() if k not in comp_targets}
                if isinstance(child, ast.DictComp):
                    _propagate(child.key, inner_active)
                    _propagate(child.value, inner_active)
                else:
                    _propagate(child.elt, inner_active)
            else:
                _propagate(child, active)

    # Walk nested functions/lambdas/classes inside fn
    for n in _func_own_nodes(fn):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Only enter body (decorators/defaults already handled in step 1)
                params = {a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs}
                if n.args.vararg:
                    params.add(n.args.vararg.arg)
                if n.args.kwarg:
                    params.add(n.args.kwarg.arg)
                nonlocals: set[str] = set()
                globals_: set[str] = set()
                stores: set[str] = set()
                for sub in _func_own_nodes(n):
                    if isinstance(sub, ast.Nonlocal):
                        nonlocals.update(sub.names)
                    elif isinstance(sub, ast.Global):
                        globals_.update(sub.names)
                    elif isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        stores.add(sub.id)
                    elif isinstance(sub, ast.ExceptHandler) and sub.name:
                        stores.add(sub.name)
                    elif isinstance(sub, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                        stores.add(sub.name)
                inner_active = {k: v for k, v in cmap.items() if k not in (params | globals_ | (stores - nonlocals))}
                for stmt in n.body:
                    _propagate(stmt, inner_active)
            elif isinstance(n, ast.Lambda):
                lparams = {a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs}
                if n.args.vararg:
                    lparams.add(n.args.vararg.arg)
                if n.args.kwarg:
                    lparams.add(n.args.kwarg.arg)
                _propagate(n.body, {k: v for k, v in cmap.items() if k not in lparams})
            elif isinstance(n, ast.ClassDef):
                assigned = _direct_assigned_names(n.body)
                for stmt in n.body:
                    if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        _propagate(stmt, cmap)
                    else:
                        _propagate(stmt, {k: v for k, v in cmap.items() if k not in assigned})


# ----------------------------------------------------------------------------- AST transforms


def _obfuscate_bool_expr(expr: ast.expr, rng: random.Random) -> ast.expr:
    """Apply semantically exact De Morgan and `is`/`is not` inversions in boolean contexts."""
    if isinstance(expr, ast.BoolOp) and len(expr.values) == 2:
        a = _obfuscate_bool_expr(expr.values[0], rng)
        b = _obfuscate_bool_expr(expr.values[1], rng)
        if isinstance(expr.op, ast.And):
            # a and b  <=>  not (not a or not b) — identical short-circuit & __bool__ semantics!
            return ast.UnaryOp(
                op=ast.Not(),
                operand=ast.BoolOp(
                    op=ast.Or(),
                    values=[
                        ast.UnaryOp(op=ast.Not(), operand=a),
                        ast.UnaryOp(op=ast.Not(), operand=b),
                    ],
                ),
            )
        if isinstance(expr.op, ast.Or):
            # a or b   <=>  not (not a and not b) — identical short-circuit & __bool__ semantics!
            return ast.UnaryOp(
                op=ast.Not(),
                operand=ast.BoolOp(
                    op=ast.And(),
                    values=[
                        ast.UnaryOp(op=ast.Not(), operand=a),
                        ast.UnaryOp(op=ast.Not(), operand=b),
                    ],
                ),
            )
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        op = expr.ops[0]
        if isinstance(op, ast.Is):
            return ast.UnaryOp(
                op=ast.Not(),
                operand=ast.Compare(left=expr.left, ops=[ast.IsNot()], comparators=expr.comparators),
            )
        if isinstance(op, ast.IsNot):
            return ast.UnaryOp(
                op=ast.Not(),
                operand=ast.Compare(left=expr.left, ops=[ast.Is()], comparators=expr.comparators),
            )
    return expr


def _is_pure_expr(node: ast.expr) -> bool:
    """True when evaluating ``node`` cannot have side effects or mutate external state."""
    for sub in ast.walk(node):
        if isinstance(sub, (ast.Call, ast.Await, ast.Yield, ast.YieldFrom, ast.NamedExpr, ast.Attribute, ast.Subscript)):
            return False
    return True


def _fuse_adjacent_assigns(body: list[ast.stmt]) -> list[ast.stmt]:
    """Fuse independent adjacent simple assignments `a = e1; b = e2` -> `a, b = e1, e2`."""
    out: list[ast.stmt] = []
    i = 0
    while i < len(body):
        cur = body[i]
        if (
            i + 1 < len(body)
            and isinstance(cur, ast.Assign)
            and len(cur.targets) == 1
            and isinstance(cur.targets[0], ast.Name)
            and isinstance(body[i + 1], ast.Assign)
            and len(body[i + 1].targets) == 1
            and isinstance(body[i + 1].targets[0], ast.Name)
        ):
            nxt = body[i + 1]
            t1, t2 = cur.targets[0].id, nxt.targets[0].id
            e2_names = {n.id for n in ast.walk(nxt.value) if isinstance(n, ast.Name)}
            if t1 != t2 and t1 not in e2_names and _is_pure_expr(cur.value) and _is_pure_expr(nxt.value):
                fused = ast.Assign(
                    targets=[ast.Tuple(elts=[cur.targets[0], nxt.targets[0]], ctx=ast.Store())],
                    value=ast.Tuple(elts=[cur.value, nxt.value], ctx=ast.Load()),
                )
                out.append(fused)
                i += 2
                continue
        out.append(cur)
        i += 1
    return out


class _AstObfuscator(ast.NodeTransformer):
    """Zero-overhead unconventional AST transforms (De Morgan, branch flips, ternary fold, const XOR)."""

    def __init__(self, rng: random.Random, *, encode_consts: bool, ast_transforms: bool):
        self.rng = rng
        self.encode_consts = encode_consts
        self.ast_transforms = ast_transforms
        self._in_pattern = False
        self._in_annotation = False
        self.stats = {"const_encoded": 0, "bool_rewrites": 0, "branch_inversions": 0, "ternary_folds": 0, "assign_fusions": 0}

    def visit_Match(self, node):
        prev = self._in_pattern
        self._in_pattern = True
        self.generic_visit(node)
        self._in_pattern = prev
        return node

    def visit_FunctionDef(self, node):
        node.body = [self.visit(s) for s in node.body]
        if self.ast_transforms:
            before = len(node.body)
            node.body = _fuse_adjacent_assigns(node.body)
            self.stats["assign_fusions"] += before - len(node.body)
        return node

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_If(self, node: ast.If):
        node.body = [self.visit(s) for s in node.body]
        node.orelse = [self.visit(s) for s in node.orelse]
        node.test = self.visit(node.test)
        if not self.ast_transforms:
            return node
        # Skip `if __name__ == "__main__":`
        if isinstance(node.test, ast.Compare) and isinstance(node.test.left, ast.Name) and node.test.left.id == "__name__":
            return node

        # Fold `if cond: x = a else: x = b` -> `x = b if not cond else a`
        if (
            len(node.body) == 1
            and len(node.orelse) == 1
            and isinstance(node.body[0], ast.Assign)
            and isinstance(node.orelse[0], ast.Assign)
            and len(node.body[0].targets) == 1
            and len(node.orelse[0].targets) == 1
            and isinstance(node.body[0].targets[0], ast.Name)
            and isinstance(node.orelse[0].targets[0], ast.Name)
            and node.body[0].targets[0].id == node.orelse[0].targets[0].id
        ):
            target = node.body[0].targets[0]
            cond = _obfuscate_bool_expr(node.test, self.rng)
            self.stats["ternary_folds"] += 1
            return ast.Assign(
                targets=[target],
                value=ast.IfExp(
                    test=ast.UnaryOp(op=ast.Not(), operand=cond),
                    body=node.orelse[0].value,
                    orelse=node.body[0].value,
                ),
            )

        new_test = _obfuscate_bool_expr(node.test, self.rng)
        if new_test is not node.test:
            node.test = new_test
            self.stats["bool_rewrites"] += 1

        # Invert `if cond: A else: B` -> `if not cond: B else: A`
        if node.orelse and self.rng.random() < 0.75:
            node.test = ast.UnaryOp(op=ast.Not(), operand=node.test)
            node.body, node.orelse = node.orelse, node.body
            self.stats["branch_inversions"] += 1
        return node

    def visit_While(self, node: ast.While):
        node.body = [self.visit(s) for s in node.body]
        node.orelse = [self.visit(s) for s in node.orelse]
        node.test = self.visit(node.test)
        if self.ast_transforms:
            new_test = _obfuscate_bool_expr(node.test, self.rng)
            if new_test is not node.test:
                node.test = new_test
                self.stats["bool_rewrites"] += 1
        return node

    def visit_IfExp(self, node: ast.IfExp):
        self.generic_visit(node)
        if self.ast_transforms:
            new_test = _obfuscate_bool_expr(node.test, self.rng)
            if new_test is not node.test:
                node.test = new_test
                self.stats["bool_rewrites"] += 1
        return node

    def visit_Constant(self, node: ast.Constant):
        if (
            self.encode_consts
            and not self._in_pattern
            and not self._in_annotation
            and type(node.value) is int  # strict type check: bool is subclass of int!
            and 2 <= abs(node.value) <= 0x3FFFFFFF
        ):
            v = node.value
            mask = self.rng.randint(0x101, 0xFFFF)
            self.stats["const_encoded"] += 1
            if v >= 0:
                return ast.BinOp(
                    left=ast.Constant(value=mask),
                    op=ast.BitXor(),
                    right=ast.Constant(value=v ^ mask),
                )
            pos = -v
            return ast.UnaryOp(
                op=ast.USub(),
                operand=ast.BinOp(
                    left=ast.Constant(value=mask),
                    op=ast.BitXor(),
                    right=ast.Constant(value=pos ^ mask),
                ),
            )
        return node


# ----------------------------------------------------------------------------- Control-Flow Flattening (CFF)


def _contains_yield_or_match(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for n in _func_own_nodes(fn):
        if isinstance(n, (ast.Yield, ast.YieldFrom)):
            return True
        if type(n).__name__ == "Match":
            return True
    return False


def _stmt_summary(stmt: ast.stmt) -> str:
    """Short human-readable preview of a statement (captured BEFORE CFF for MASTER.md)."""
    try:
        raw = ast.unparse(stmt).splitlines()[0]
    except Exception:
        raw = type(stmt).__name__
    return raw[:100] + ("..." if len(raw) > 100 else "")


def _stmt_always_terminates(stmts: list[ast.stmt]) -> bool:
    if not stmts:
        return False
    last = stmts[-1]
    if isinstance(last, (ast.Return, ast.Raise)):
        return True
    if isinstance(last, ast.If) and last.orelse:
        return _stmt_always_terminates(last.body) and _stmt_always_terminates(last.orelse)
    return False


def _flatten_function(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    gen: NameGenerator,
    rng: random.Random,
    orig_summaries: list[str] | None = None,
) -> dict | None:
    """Flatten a multi-statement function into a scrambled hex state-machine dispatcher.

    Returns state-ID -> step-description mapping for MASTER.md, or None if not eligible.
    """
    if _contains_yield_or_match(fn):
        return None

    # Hoist preserved docstring and global/nonlocal declarations
    hoisted: list[ast.stmt] = []
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        hoisted.append(body.pop(0))

    exec_stmts: list[ast.stmt] = []
    for s in body:
        if isinstance(s, (ast.Global, ast.Nonlocal)):
            hoisted.append(s)
        else:
            exec_stmts.append(s)

    if len(exec_stmts) < 4:
        return None

    # Allocate unique hex state IDs
    used_ids: set[int] = set()

    def _new_state() -> int:
        while True:
            sid = rng.randint(0x11, 0xFFF)
            if sid not in used_ids:
                used_ids.add(sid)
                return sid

    state_var = gen.next("_s")
    exit_id = _new_state()

    # Build linear + branch-expanded state blocks
    # Each block entry: (state_id, stmts_list, description)
    blocks: list[tuple[int, list[ast.stmt], str]] = []
    block_ids = [_new_state() for _ in exec_stmts]

    for idx, stmt in enumerate(exec_stmts):
        sid = block_ids[idx]
        nxt = block_ids[idx + 1] if idx + 1 < len(exec_stmts) else exit_id
        desc = (
            orig_summaries[idx]
            if orig_summaries and idx < len(orig_summaries)
            else _stmt_summary(stmt)
        )

        # Expand top-level `if cond: T [else: E]` into dedicated dispatch states
        if isinstance(stmt, ast.If) and not any(
            isinstance(x, (ast.Break, ast.Continue)) for x in _func_own_nodes(stmt)
        ):
            t_id = _new_state()
            e_id = _new_state() if stmt.orelse else nxt
            dispatch = ast.Assign(
                targets=[ast.Name(id=state_var, ctx=ast.Store())],
                value=ast.IfExp(
                    test=stmt.test,
                    body=ast.Constant(value=t_id),
                    orelse=ast.Constant(value=e_id),
                ),
            )
            blocks.append((sid, [dispatch], f"Branch: {desc}"))

            t_body = list(stmt.body)
            if not _stmt_always_terminates(t_body):
                t_body.append(
                    ast.Assign(
                        targets=[ast.Name(id=state_var, ctx=ast.Store())],
                        value=ast.Constant(value=nxt),
                    )
                )
            blocks.append((t_id, t_body, f"True-branch of: {desc}"))

            if stmt.orelse:
                e_body = list(stmt.orelse)
                if not _stmt_always_terminates(e_body):
                    e_body.append(
                        ast.Assign(
                            targets=[ast.Name(id=state_var, ctx=ast.Store())],
                            value=ast.Constant(value=nxt),
                        )
                    )
                blocks.append((e_id, e_body, f"Else-branch of: {desc}"))
        else:
            b_stmts = [stmt]
            if not _stmt_always_terminates(b_stmts):
                b_stmts.append(
                    ast.Assign(
                        targets=[ast.Name(id=state_var, ctx=ast.Store())],
                        value=ast.Constant(value=nxt),
                    )
                )
            blocks.append((sid, b_stmts, desc))

    entry_id = block_ids[0]
    state_map = {hex(sid): desc for sid, _, desc in blocks}
    state_map[hex(exit_id)] = "<exit>"

    # Scramble physical order of state blocks so linear reading is maximally disorienting
    shuffled = list(blocks)
    rng.shuffle(shuffled)

    # Build chained if/elif dispatcher inside `while _s != exit_id:`
    chain: list[ast.stmt] = []
    for sid, b_stmts, _ in reversed(shuffled):
        cond = ast.Compare(
            left=ast.Name(id=state_var, ctx=ast.Load()),
            ops=[ast.Eq()],
            comparators=[ast.Constant(value=sid)],
        )
        chain = [ast.If(test=cond, body=b_stmts, orelse=chain)]

    init_stmt = ast.Assign(
        targets=[ast.Name(id=state_var, ctx=ast.Store())],
        value=ast.Constant(value=entry_id),
    )
    loop_stmt = ast.While(
        test=ast.Compare(
            left=ast.Name(id=state_var, ctx=ast.Load()),
            ops=[ast.NotEq()],
            comparators=[ast.Constant(value=exit_id)],
        ),
        body=chain,
        orelse=[],
    )
    fn.body = hoisted + [init_stmt, loop_stmt]
    return {"state_var": state_var, "entry": hex(entry_id), "exit": hex(exit_id), "states": state_map}


def _pack_simple_lines(code: str) -> str:
    """Pack adjacent simple single-line statements at the same indentation using `; `."""
    lines = code.splitlines()
    out: list[str] = []
    buf: list[str] = []
    buf_indent: str | None = None

    _COMPOUND_PREFIX = (
        "def ", "async def ", "class ", "if ", "elif ", "else:", "for ", "async for ",
        "while ", "try:", "except", "finally:", "with ", "async with ", "match ", "case ",
        "@", "import ", "from ", "return", "raise", "yield", "break", "continue",
    )

    def _flush():
        nonlocal buf, buf_indent
        if buf:
            out.append(f"{buf_indent}{'; '.join(buf)}")
            buf = []
            buf_indent = None

    def _is_packable(stripped: str) -> bool:
        if not stripped or stripped.startswith("#"):
            return False
        if stripped.startswith(_COMPOUND_PREFIX):
            return False
        # Must be a balanced single line (no unclosed brackets / line continuations / multiline strings)
        if stripped.endswith(("\\", ":", ",", "(", "[", "{")) or '"""' in stripped or "'''" in stripped:
            return False
        if stripped.count("(") != stripped.count(")") or stripped.count("[") != stripped.count("]") or stripped.count("{") != stripped.count("}"):
            return False
        return len(stripped) <= 90

    for line in lines:
        if not line.strip():
            continue
        indent = line[: len(line) - len(line.lstrip(" "))]
        stripped = line.strip()
        if _is_packable(stripped) and (buf_indent is None or indent == buf_indent) and len(buf) < 3:
            buf_indent = indent
            buf.append(stripped)
        else:
            _flush()
            out.append(line)
    _flush()
    return "\n".join(out) + "\n"


def obfuscate_python(
    src: str,
    filename: str = "<src>",
    *,
    seed: int = 1337,
    pinned_globals: set[str] | None = None,
    enable_imports: bool = True,
    enable_private_globals: bool = True,
    enable_locals: bool = True,
    enable_closures: bool = True,
    enable_ast_transforms: bool = True,
    enable_const_encoding: bool = True,
    enable_cff: bool = True,
    strip_docstrings: bool = True,
    pack_statements: bool = True,
) -> tuple[str, dict]:
    """Aggressively obfuscate a Python source string while preserving exact runtime behaviour."""
    m = re.search(r"coding[:=][ \t]*([-\w.]+)", "\n".join(src.splitlines()[:2]))
    if m and m.group(1).lower().replace("_", "-") not in ("utf-8", "utf8"):
        raise ValueError(f"{filename}: non-UTF-8 source encoding declaration ({m.group(1)}); not transformed")

    tree = ast.parse(src, filename)
    metadata = extract_python_metadata(src, filename)

    # Capture pre-obfuscation top-level statement summaries per function for CFF documentation in MASTER.md
    pre_summaries: dict[str, list[str]] = {}
    for key, fn in _qualnames(tree):
        body = list(fn.body)
        if (
            body
            and isinstance(body[0], ast.Expr)
            and isinstance(body[0].value, ast.Constant)
            and isinstance(body[0].value.value, str)
        ):
            body.pop(0)
        pre_summaries[key] = [_stmt_summary(s) for s in body if not isinstance(s, (ast.Global, ast.Nonlocal))]

    all_names = _collect_all_names(tree)
    gen = NameGenerator(seed, all_names)
    rng = random.Random(seed ^ 0x9E3779B9)

    used_ids = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {
        n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)
    }
    has_frame_introspection = bool(used_ids & MODULE_INTROSPECTION) or any(
        isinstance(n, (ast.Import, ast.ImportFrom))
        and any(
            a.name.split(".")[0] in ("inspect", "pdb", "traceback")
            or (getattr(n, "module", None) or "").startswith("inspect")
            for a in n.names
        )
        for n in ast.walk(tree)
    )
    has_global_introspection = bool(used_ids & GLOBAL_INTROSPECTION) or has_frame_introspection

    scopes = _ScopeIndex(src, filename)
    future_ann = _uses_future_annotations(tree)

    # 1. Import alias & private module-level renames
    import_renames: dict[str, str] = {}
    private_renames: dict[str, str] = {}
    if not has_global_introspection and (enable_imports or enable_private_globals):
        import_renames, private_renames = _select_module_renames(
            tree,
            scopes,
            set(pinned_globals or ()),
            gen,
            enable_imports=enable_imports,
            enable_private_globals=enable_private_globals,
            future_annotations=future_ann,
        )
        combined_mod_renames = {**import_renames, **private_renames}
        if combined_mod_renames:
            _rewrite_module_global_refs(tree, scopes, combined_mod_renames)

    # 2. Coordinated local + closure + nested-function renames
    local_renames: dict[str, dict[str, str]] = {}
    if enable_locals and not has_frame_introspection:
        # Rebuild qualname keys AFTER private_renames so keys match the emitted module,
        # while also keeping original qualnames in metadata.
        # Note: scopes was indexed from original src; map back via lineno.
        for key, fn in _qualnames(tree):
            # Look up symtable by original name or current name + lineno
            orig_fn_name = next((k for k, v in private_renames.items() if v == fn.name), fn.name)
            table = scopes.by_key.get(("function", orig_fn_name, fn.lineno))
            if table is None:
                continue
            plain, closures = _renamable_in_func(fn, table, allow_closures=enable_closures)
            all_local = sorted(plain | closures)
            if not all_local:
                continue
            lmap = {nm: gen.next("_v") for nm in all_local}
            _apply_local_renames(fn, lmap, closures)
            local_renames[key] = lmap

    # 3. Docstring stripping (automatic framework safety check)
    docstrings_stripped = 0
    if strip_docstrings and not _needs_docstrings(src, tree):
        docstrings_stripped = _strip_docstrings(tree)

    # 4. Zero-overhead unconventional AST transforms (De Morgan, branch flips, ternary fold, const XOR, assign fusion)
    ast_stats = {"const_encoded": 0, "bool_rewrites": 0, "branch_inversions": 0, "ternary_folds": 0, "assign_fusions": 0}
    if enable_ast_transforms or enable_const_encoding:
        tx = _AstObfuscator(rng, encode_consts=enable_const_encoding, ast_transforms=enable_ast_transforms)
        tree = tx.visit(tree)
        ast_stats = tx.stats

    # 5. Control-Flow Flattening on eligible multi-statement functions
    cff_map: dict[str, dict] = {}
    if enable_cff:
        for key, fn in _qualnames(tree):
            # Map back to pre_summaries key (handling top-level renamed private functions)
            orig_key = key
            for orig_n, obf_n in private_renames.items():
                if key.startswith(obf_n + "#") or key.startswith(obf_n + "."):
                    orig_key = orig_n + key[len(obf_n):]
                    break
            info = _flatten_function(fn, gen, rng, pre_summaries.get(orig_key))
            if info:
                cff_map[key] = info

    ast.fix_missing_locations(tree)
    unparsed = ast.unparse(tree) + "\n"
    if pack_statements:
        packed = _pack_simple_lines(unparsed)
        try:
            ast.parse(packed, filename)
            unparsed = packed
        except SyntaxError:
            pass

    out = _header(src) + unparsed
    compile(out, filename, "exec")

    # Verify scope integrity: no local variable accidentally became a new global reference
    orig_globals = _global_refs(src, filename)
    new_globals = _global_refs(out, filename)
    expected_new = set(orig_globals)
    for orig_nm, obf_nm in {**import_renames, **private_renames}.items():
        if orig_nm in expected_new:
            expected_new.discard(orig_nm)
            expected_new.add(obf_nm)
    # Allow expected_new to be a superset or equal; specifically ensure no spurious leaked locals
    leaked = (new_globals - expected_new) - set(import_renames.values()) - set(private_renames.values())
    if leaked:
        raise ValueError(f"{filename}: scope integrity check failed (unexpected globals: {sorted(leaked)})")

    return out, {
        "lang": "python",
        "import_renames": import_renames,
        "private_renames": private_renames,
        "local_renames": local_renames,
        "cff": cff_map,
        "docstrings_stripped": docstrings_stripped,
        "ast_stats": ast_stats,
        "metadata": metadata,
    }


def deobfuscate_python(src: str, meta: dict, filename: str = "<src>") -> str:
    """Reverse identifier and import renames on post-protection edited Python code.

    Preserves user/agent edits while making the code readable again. Raises RevealError
    if an edit introduced an unresolvable variable name collision.
    """
    tree = ast.parse(src, filename)
    import_renames: dict[str, str] = meta.get("import_renames", {})
    private_renames: dict[str, str] = meta.get("private_renames", {})
    local_renames: dict[str, dict[str, str]] = meta.get("local_renames", {})

    # 1. Reverse function-local & closure renames
    for key, fn in _qualnames(tree):
        lmap = local_renames.get(key)
        if not lmap:
            continue
        present = (
            {n.id for n in _func_own_nodes(fn) if isinstance(n, ast.Name)}
            | {n.name for n in _func_own_nodes(fn) if isinstance(n, ast.ExceptHandler) and n.name}
            | {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
        )
        clash = sorted(orig for orig, obf in lmap.items() if orig in present and obf in present)
        if clash:
            raise RevealError(f"{filename}:{key}: edited code clashes with original name(s) {clash}")
        rev = {obf: orig for orig, obf in lmap.items()}
        _apply_local_renames(fn, rev, set(rev.keys()))

    # 2. Reverse module-level import aliases & private renames
    rev_mod = {obf: orig for orig, obf in {**import_renames, **private_renames}.items()}
    if rev_mod:
        unparsed_mid = ast.unparse(tree)
        tree = ast.parse(unparsed_mid, filename)
        scopes = _ScopeIndex(unparsed_mid, filename)
        _rewrite_module_global_refs(tree, scopes, rev_mod)
        # Clean redundant `import x as x` / `from m import y as y`
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for a in stmt.names:
                    if a.asname == a.name:
                        a.asname = None
            elif isinstance(stmt, ast.ImportFrom):
                for a in stmt.names:
                    if a.asname == a.name:
                        a.asname = None

    ast.fix_missing_locations(tree)
    return _header(src) + ast.unparse(tree) + "\n"
