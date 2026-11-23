"""Reversible Python transformations built on ``ast`` + ``symtable``.

Transformations
---------------
* **Comment stripping / minification** – the module is re-emitted with ``ast.unparse``,
  which drops comments and blank lines and normalises formatting. A shebang line and a
  PEP 263 encoding line are preserved.
* **Docstring stripping** – optional; automatically disabled for any module that
  mentions ``__doc__`` (argparse/click/doctest commonly depend on docstrings).
* **Identifier obfuscation** – renames *provably function-local* variables only. A
  variable is renamed only if ``symtable`` reports it local to the function, it is not a
  parameter (keyword-argument callers would break), not captured by a nested scope, not
  bound by ``import``/``match``, and the function does not call ``locals``/``vars``/
  ``eval``/``exec``/``dir``. Public names, attributes, parameters, globals and class members
  are never renamed, so imports, reflection and external callers keep working.

Every transformation is verified: the output must compile, and reversing the identifier
mapping on the output AST must reproduce the original AST (minus docstrings) exactly.
"""

from __future__ import annotations

import ast
import re
import symtable

DYNAMIC_CALLS = {"locals", "vars", "eval", "exec", "dir", "globals"}
# If a module touches frames/locals anywhere (possibly via aliases), renaming is disabled for it.
INTROSPECTION = {"locals", "vars", "eval", "exec", "_getframe", "currentframe", "f_locals", "getouterframes",
                 "getinnerframes", "settrace", "f_back", "f_globals"}


class _Scopes:
    """Map (function name, lineno) -> symtable for that function."""

    def __init__(self, src: str, filename: str):
        self.by_key: dict[tuple[str, int], symtable.SymbolTable] = {}
        self._walk(symtable.symtable(src, filename, "exec"))

    def _walk(self, tab):
        for child in tab.get_children():
            if child.get_type() == "function":
                self.by_key.setdefault((child.get_name(), child.get_lineno()), child)
            self._walk(child)

    def get(self, node) -> symtable.SymbolTable | None:
        return self.by_key.get((node.name, node.lineno))


def _func_children(node):
    """Yield nodes inside ``node`` but not inside nested function/lambda/class scopes."""
    stack = list(ast.iter_child_nodes(node))
    while stack:
        n = stack.pop()
        yield n
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            # decorators/defaults/bases are evaluated in *this* scope; bodies are not
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                stack.extend(n.decorator_list)
                stack.extend(d for d in n.args.defaults + n.args.kw_defaults if d is not None)
                a = n.args
                for arg in a.posonlyargs + a.args + a.kwonlyargs + [x for x in (a.vararg, a.kwarg) if x]:
                    if arg.annotation is not None:
                        stack.append(arg.annotation)  # annotations evaluate in the enclosing scope
                if n.returns:
                    stack.extend([n.returns])
            elif isinstance(n, ast.Lambda):
                stack.extend(d for d in n.args.defaults + n.args.kw_defaults if d is not None)
            else:
                stack.extend(n.decorator_list + n.bases + [k.value for k in n.keywords])
            continue
        stack.extend(ast.iter_child_nodes(n))


def _renamable(fn, table: symtable.SymbolTable) -> set[str]:
    body_nodes = list(_func_children(fn))
    for n in body_nodes:
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in DYNAMIC_CALLS:
            return set()
        if type(n).__name__ == "Match":
            return set()
    blocked = set()
    for n in body_nodes:
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            for a in n.names:
                blocked.add((a.asname or a.name).split(".")[0])
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            blocked.add(n.name)  # bound via a string field, not an ast.Name
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            blocked.update(n.names)
    names = set()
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
        names.add(nm)
    # Exclude cell variables (captured by nested scopes): any nested scope that has nm free.
    for child in table.get_children():
        stack = [child]
        while stack:
            c = stack.pop()
            for s in c.get_symbols():
                if s.is_free() and s.get_name() in names:
                    names.discard(s.get_name())
            stack.extend(c.get_children())
    return names


def _qualnames(tree):
    """Yield (key, node) for every function, key = 'Qual.name#occurrence'."""
    seen: dict[str, int] = {}

    def walk(node, prefix):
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


def _apply_renames(fn, mapping: dict[str, str]) -> None:
    for n in _func_children(fn):
        if isinstance(n, ast.Name) and n.id in mapping:
            n.id = mapping[n.id]
        elif isinstance(n, ast.ExceptHandler) and n.name in mapping:
            n.name = mapping[n.name]


def _strip_docstrings(tree) -> int:
    count = 0
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(getattr(body[0], "value", None), ast.Constant) \
                    and isinstance(body[0].value.value, str):
                body.pop(0)
                count += 1
                if not body:
                    body.append(ast.Pass())
    return count


def _header(src: str) -> str:
    keep = []
    lines = src.splitlines()
    for i, line in enumerate(lines[:2]):
        if (i == 0 and line.startswith("#!")) or re.match(r"^[ \t\f]*#.*?coding[:=][ \t]*[-\w.]+", line):
            keep.append(line)
    return "\n".join(keep) + ("\n" if keep else "")


def transform(src: str, filename: str = "<src>", rename: bool = True, strip_docstrings: bool = False) -> tuple[str, dict]:
    m = re.search(r"coding[:=][ \t]*([-\w.]+)", "\n".join(src.splitlines()[:2]))
    if m and m.group(1).lower().replace("_", "-") not in ("utf-8", "utf8"):
        raise ValueError(f"{filename}: non-UTF-8 source encoding declaration ({m.group(1)}); not transformed")
    tree = ast.parse(src, filename)
    original = ast.parse(src, filename)
    existing = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
               {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)} | \
               {a.arg for n in ast.walk(tree) if isinstance(n, ast.arguments)
                for a in n.posonlyargs + n.args + n.kwonlyargs}
    mapping: dict[str, dict[str, str]] = {}
    counter = 0
    used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
           {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    if used & INTROSPECTION or any(isinstance(n, (ast.Import, ast.ImportFrom)) and any(
            (a.name.split(".")[0] in ("inspect", "pdb", "traceback")) or (getattr(n, "module", None) or "").startswith("inspect")
            for a in n.names) for n in ast.walk(tree)):
        rename = False  # frame/locals introspection: renaming could change observable behaviour
    if rename:
        scopes = _Scopes(src, filename)
        for key, fn in _qualnames(tree):
            table = scopes.get(fn)
            if table is None:
                continue
            names = sorted(_renamable(fn, table))
            if not names:
                continue
            local_map = {}
            for nm in names:
                while True:
                    new = f"_v{counter:x}"
                    counter += 1
                    if new not in existing:
                        break
                local_map[nm] = new
            _apply_renames(fn, local_map)
            mapping[key] = local_map
    docs = False
    if strip_docstrings and "__doc__" not in src:
        _strip_docstrings(tree)
        _strip_docstrings(original)
        docs = True
    out = _header(src) + ast.unparse(tree) + "\n"
    compile(out, filename, "exec")
    # Reversibility proof: undo renames on a fresh parse of the output and compare ASTs.
    if ast.dump(ast.parse(reveal(out, mapping, filename, keep_header=False))) != ast.dump(original):
        raise ValueError(f"{filename}: reversibility check failed; file left unchanged")
    # Binding check: renaming must never turn a local into a global/builtin lookup.
    if _global_refs(out, filename) != _global_refs(src, filename):
        raise ValueError(f"{filename}: scope check failed after renaming; file left unchanged")
    return out, {"renames": mapping, "docstrings_stripped": docs}


def _global_refs(src: str, filename: str) -> set[str]:
    names: set[str] = set()
    stack = [symtable.symtable(src, filename, "exec")]
    while stack:
        t = stack.pop()
        if t.get_type() != "module":
            names.update(s.get_name() for s in t.get_symbols() if s.is_global() and s.is_referenced())
        stack.extend(t.get_children())
    return names


class RevealError(ValueError):
    pass


def reveal(src: str, renames: dict, filename: str = "<src>", keep_header: bool = True) -> str:
    """Reverse identifier renames on (possibly edited) transformed code. Refuses (raises
    RevealError) rather than guessing when edits make the mapping ambiguous."""
    tree = ast.parse(src, filename)
    seen_keys = set()
    for key, fn in _qualnames(tree):
        m = renames.get(key)
        if not m:
            continue
        seen_keys.add(key)
        present = {n.id for n in _func_children(fn) if isinstance(n, ast.Name)} | \
                  {n.name for n in _func_children(fn) if isinstance(n, ast.ExceptHandler) and n.name} | \
                  {a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs}
        clash = sorted(orig for orig in m if orig in present)
        if clash:
            raise RevealError(f"{filename}:{key}: edited code already uses original name(s) {clash}; "
                              "refusing to merge variables")
        _apply_renames(fn, {v: k for k, v in m.items()})
    leftover = {v for k, mm in renames.items() for v in mm.values()} & \
               {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    if leftover:
        raise RevealError(f"{filename}: functions were renamed or reordered since protection; "
                          f"mapping no longer applies ({len(leftover)} obfuscated names remain)")
    return (_header(src) if keep_header else "") + ast.unparse(tree) + "\n"
