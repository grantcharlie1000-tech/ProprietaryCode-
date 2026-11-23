"""Incremental code indexer: symbols, imports, dependency graph, call graph, commands.

* Python is parsed with the standard-library ``ast`` (exact).
* JavaScript/TypeScript, Go, Rust, Java/Kotlin, C#, C/C++, Ruby, PHP use lightweight
  regular-expression extractors (approximate; labelled as such).
* Only files whose (mtime, size) changed since the last sync are read and parsed, so a sync
  of an unchanged repository costs one ``stat`` per file.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from .secrets_scan import is_secret_file

MAX_FILE = 1_000_000
IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", "target",
               ".mypy_cache", ".pytest_cache", ".tox", ".idea", ".vscode", ".next", "coverage", ".gradle",
               "vendor", ".agentvault"}
LANG = {
    ".py": "python", ".pyi": "python", ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".go": "go", ".rs": "rust",
    ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".c": "c", ".h": "c", ".cpp": "cpp",
    ".cc": "cpp", ".hpp": "cpp", ".rb": "ruby", ".php": "php", ".swift": "swift", ".scala": "scala",
}
DOC_EXT = {".md", ".rst", ".txt", ".toml", ".json", ".yaml", ".yml", ".cfg", ".ini"}


def list_files(root: Path) -> list[str]:
    root = Path(root)
    files: list[str] = []
    if (root / ".git").exists():
        try:
            out = subprocess.run(["git", "-C", str(root), "ls-files", "-co", "--exclude-standard", "-z"],
                                 capture_output=True, timeout=60, check=True).stdout
            files = [f for f in out.decode("utf-8", "replace").split("\0") if f]
        except (OSError, subprocess.SubprocessError):
            files = []
    if not files:
        for dp, dns, fns in os.walk(root):
            dns[:] = [d for d in dns if d not in IGNORE_DIRS and not d.startswith(".")]
            for fn in fns:
                files.append(os.path.relpath(os.path.join(dp, fn), root).replace("\\", "/"))
    out = []
    for f in files:
        if not (root / f).is_file():  # deleted but still in the git index
            continue
        parts = f.split("/")
        if any(p in IGNORE_DIRS for p in parts[:-1]) or is_secret_file(f):
            continue
        ext = os.path.splitext(f)[1].lower()
        if ext in LANG or ext in DOC_EXT or os.path.basename(f) in ("Makefile", "Dockerfile", "justfile"):
            out.append(f)
    return sorted(out)


# ----------------------------------------------------------------------------- python

def _py_module_name(rel: str) -> str:
    mod = rel[:-3] if rel.endswith(".py") else rel
    mod = mod.replace("/", ".")
    for prefix in ("src.", "lib."):
        if mod.startswith(prefix):
            mod = mod[len(prefix):]
    return mod[:-9] if mod.endswith(".__init__") else mod


def parse_python(src: str, rel: str) -> dict:
    try:
        tree = ast.parse(src)
    except (SyntaxError, ValueError) as exc:
        return {"error": f"syntax error: {exc}", "symbols": [], "imports": []}
    symbols, imports = [], []
    entry = False

    def calls_in(node) -> list[str]:
        names = set()
        for n in ast.walk(node):
            if isinstance(n, ast.Call):
                f = n.func
                if isinstance(f, ast.Name):
                    names.add(f.id)
                elif isinstance(f, ast.Attribute):
                    names.add(f.attr)
        return sorted(names)[:40]

    def visit(body, parent=None):
        for n in body:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = [a.arg for a in n.args.posonlyargs + n.args.args + n.args.kwonlyargs]
                doc = (ast.get_docstring(n) or "").strip().split("\n")[0][:120]
                symbols.append({"name": n.name, "kind": "method" if parent else "function", "line": n.lineno,
                                "parent": parent, "sig": f"({', '.join(args)})", "doc": doc,
                                "calls": calls_in(n)})
            elif isinstance(n, ast.ClassDef):
                bases = [ast.unparse(b) for b in n.bases] if hasattr(ast, "unparse") else []
                doc = (ast.get_docstring(n) or "").strip().split("\n")[0][:120]
                symbols.append({"name": n.name, "kind": "class", "line": n.lineno, "parent": parent,
                                "bases": bases, "doc": doc})
                visit(n.body, n.name)

    visit(tree.body)
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            imports.extend(a.name for a in n.names)
        elif isinstance(n, ast.ImportFrom):
            base = n.module or ""
            if n.level:
                pkg = _py_module_name(rel).split(".")
                if not rel.endswith("__init__.py"):
                    pkg = pkg[:-1]
                pkg = pkg[: len(pkg) - (n.level - 1)] if n.level > 1 else pkg
                base = ".".join(pkg + ([base] if base else []))
            imports.append(base)
            imports.extend(f"{base}.{a.name}" for a in n.names if a.name != "*")
        elif isinstance(n, ast.If):
            t = n.test
            if (isinstance(t, ast.Compare) and isinstance(t.left, ast.Name) and t.left.id == "__name__"):
                entry = True
    return {"symbols": symbols, "imports": sorted(set(i for i in imports if i)), "entry": entry}


# ----------------------------------------------------------------------------- regex languages

_RX = {
    "javascript": [
        (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)", re.M), "function"),
        (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)", re.M), "class"),
        (re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|[A-Za-z_$][\w$]*)\s*=>", re.M), "function"),
        (re.compile(r"^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][\w$]*)", re.M), "type"),
    ],
    "go": [(re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M), "function"),
           (re.compile(r"^type\s+([A-Za-z_]\w*)\s+(?:struct|interface)", re.M), "class")],
    "rust": [(re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*(?:<[^>]*>)?\s*\(([^)]*)\)", re.M), "function"),
             (re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait)\s+([A-Za-z_]\w*)", re.M), "class")],
    "java": [(re.compile(r"^\s*(?:public|private|protected)?\s*(?:abstract\s+|final\s+)?(?:class|interface|enum|record)\s+([A-Za-z_]\w*)", re.M), "class"),
             (re.compile(r"^\s*(?:public|private|protected)\s+(?:static\s+)?(?:final\s+)?[\w<>\[\],\s]+?\s+([a-z]\w*)\s*\(([^)]*)\)\s*(?:throws [\w., ]+)?\s*\{", re.M), "function")],
    "csharp": [(re.compile(r"^\s*(?:public|private|protected|internal)?\s*(?:static\s+|sealed\s+|abstract\s+|partial\s+)*(?:class|interface|struct|record|enum)\s+([A-Za-z_]\w*)", re.M), "class"),
               (re.compile(r"^\s*(?:public|private|protected|internal)\s+(?:static\s+|async\s+|override\s+|virtual\s+)*[\w<>\[\],?]+\s+([A-Z]\w*)\s*\(([^)]*)\)", re.M), "function")],
    "c": [(re.compile(r"^[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\(([^;{)]*)\)\s*\{", re.M), "function"),
          (re.compile(r"^\s*(?:typedef\s+)?struct\s+([A-Za-z_]\w*)", re.M), "class")],
    "ruby": [(re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)", re.M), "function"),
             (re.compile(r"^\s*(?:class|module)\s+([A-Z]\w*)", re.M), "class")],
    "php": [(re.compile(r"^\s*(?:public|private|protected|static|\s)*function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M), "function"),
            (re.compile(r"^\s*(?:abstract\s+|final\s+)?class\s+([A-Za-z_]\w*)", re.M), "class")],
}
_RX["typescript"] = _RX["javascript"]
_RX["kotlin"] = [(re.compile(r"^\s*(?:\w+\s+)*fun\s+(?:<[^>]*>\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M), "function"),
                 (re.compile(r"^\s*(?:\w+\s+)*(?:class|interface|object)\s+([A-Za-z_]\w*)", re.M), "class")]
_RX["cpp"] = _RX["c"] + [(re.compile(r"^\s*class\s+([A-Za-z_]\w*)", re.M), "class")]
_RX["swift"] = [(re.compile(r"^\s*(?:\w+\s+)*func\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M), "function"),
                (re.compile(r"^\s*(?:\w+\s+)*(?:class|struct|protocol|enum)\s+([A-Za-z_]\w*)", re.M), "class")]
_RX["scala"] = [(re.compile(r"^\s*(?:\w+\s+)*def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)", re.M), "function"),
                (re.compile(r"^\s*(?:\w+\s+)*(?:class|object|trait)\s+([A-Za-z_]\w*)", re.M), "class")]

_IMPORTS = {
    "javascript": re.compile(r"""(?:import\s[^'"]*?from\s*|import\s*\(?\s*|require\s*\(\s*|export\s[^'"]*?from\s*)['"]([^'"]+)['"]"""),
    "go": re.compile(r'^\s*(?:import\s+)?(?:\w+\s+)?"([\w./-]+)"', re.M),
    "rust": re.compile(r"^\s*(?:pub\s+)?(?:use|mod)\s+([\w:]+)", re.M),
    "java": re.compile(r"^\s*import\s+(?:static\s+)?([\w.]+)", re.M),
    "csharp": re.compile(r"^\s*using\s+([\w.]+)\s*;", re.M),
    "c": re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.M),
    "ruby": re.compile(r"""^\s*require(?:_relative)?\s+['"]([^'"]+)['"]""", re.M),
    "php": re.compile(r"^\s*use\s+([\w\\]+)", re.M),
}
_IMPORTS["typescript"] = _IMPORTS["javascript"]
_IMPORTS["cpp"] = _IMPORTS["c"]
_IMPORTS["kotlin"] = _IMPORTS["java"]
_IMPORTS["scala"] = _IMPORTS["java"]
_IMPORTS["swift"] = re.compile(r"^\s*import\s+(\w+)", re.M)
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "function", "sizeof", "else"}


def parse_regex(src: str, lang: str) -> dict:
    symbols = []
    for rx, kind in _RX.get(lang, []):
        for m in rx.finditer(src):
            name = m.group(1)
            if name in _KEYWORDS:
                continue
            line = src.count("\n", 0, m.start()) + 1
            sym = {"name": name, "kind": kind, "line": line, "parent": None}
            if m.lastindex and m.lastindex >= 2 and m.group(2) is not None:
                sym["sig"] = "(" + " ".join(m.group(2).split())[:120] + ")"
            symbols.append(sym)
    imps = _IMPORTS.get(lang)
    imports = sorted(set(imps.findall(src))) if imps else []
    seen, uniq = set(), []
    for s in sorted(symbols, key=lambda s: s["line"]):
        k = (s["name"], s["line"])
        if k not in seen:
            seen.add(k)
            uniq.append(s)
    entry = lang == "go" and "func main(" in src or lang == "rust" and "fn main(" in src
    return {"symbols": uniq, "imports": imports, "entry": bool(entry), "approximate": True}


# ----------------------------------------------------------------------------- sync

def sync(root: Path, index: dict, full: bool = False) -> dict:
    """Update ``index`` in place. Returns ``{"changed": [...], "removed": [...], "scanned": n}``."""
    root = Path(root)
    files = index.setdefault("files", {})
    current = list_files(root)
    cur_set = set(current)
    changed, removed = [], []
    for rel in list(files):
        if rel not in cur_set:
            if (root / (rel + ".avenc")).exists():
                files[rel]["locked"] = True  # encrypted at rest: keep what we learned about it
                continue
            del files[rel]
            removed.append(rel)
    for rel in current:
        p = root / rel
        try:
            st = p.stat()
        except OSError:
            continue
        old = files.get(rel)
        if old:
            old.pop("locked", None)
        if not full and old and old.get("mtime") == st.st_mtime_ns and old.get("size") == st.st_size:
            continue
        if st.st_size > MAX_FILE:
            files[rel] = {"mtime": st.st_mtime_ns, "size": st.st_size, "skipped": "too large"}
            continue
        data = p.read_bytes()
        sha = hashlib.sha256(data).hexdigest()[:24]
        if old and old.get("sha") == sha and not full:
            old["mtime"], old["size"] = st.st_mtime_ns, st.st_size
            continue
        if b"\0" in data[:4096]:
            continue
        ext = os.path.splitext(rel)[1].lower()
        lang = LANG.get(ext)
        rec = {"mtime": st.st_mtime_ns, "size": st.st_size, "sha": sha, "lang": lang or "text",
               "lines": data.count(b"\n") + 1}
        if lang:
            src = data.decode("utf-8", "replace")
            rec.update(parse_python(src, rel) if lang == "python" else parse_regex(src, lang))
        files[rel] = rec
        changed.append(rel)
    index["commands"] = detect_commands(root)
    index["updated"] = round(time.time(), 3)
    index["graph"] = build_graph(files)
    return {"changed": changed, "removed": removed, "scanned": len(current)}


def _resolve_import(imp: str, rel: str, files: dict, pymods: dict) -> str | None:
    if imp in pymods:
        return pymods[imp]
    if "." in imp and imp.rsplit(".", 1)[0] in pymods:
        return pymods[imp.rsplit(".", 1)[0]]
    if imp.startswith("."):
        base = os.path.normpath(os.path.join(os.path.dirname(rel), imp)).replace("\\", "/")
        for cand in (base, *(base + e for e in (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")),
                     *(base + "/index" + e for e in (".ts", ".tsx", ".js"))):
            if cand in files:
                return cand
    return None


def build_graph(files: dict) -> dict:
    pymods = {_py_module_name(r): r for r, f in files.items() if f.get("lang") == "python"}
    deps: dict[str, list[str]] = {}
    for rel, f in files.items():
        out = set()
        for imp in f.get("imports", []):
            tgt = _resolve_import(imp, rel, files, pymods)
            if tgt and tgt != rel:
                out.add(tgt)
        if out:
            deps[rel] = sorted(out)
    return {"deps": deps, "entrypoints": sorted(r for r, f in files.items() if f.get("entry"))}


def reverse_deps(index: dict, rel: str) -> list[str]:
    return sorted(src for src, tgts in index.get("graph", {}).get("deps", {}).items() if rel in tgts)


def call_paths(index: dict, start: str, depth: int = 4) -> list[str]:
    """Approximate execution paths from ``start`` (a symbol name) using the name-based call graph."""
    by_name: dict[str, list[tuple[str, dict]]] = {}
    for rel, f in index.get("files", {}).items():
        for s in f.get("symbols", []):
            by_name.setdefault(s["name"], []).append((rel, s))
    lines, seen = [], set()

    def walk(name: str, d: int, prefix: str):
        for rel, s in by_name.get(name, [])[:3]:
            key = (rel, s["name"], s["line"])
            label = f"{prefix}{s['name']}  ({rel}:{s['line']})"
            if key in seen:
                lines.append(label + " ↺")
                continue
            seen.add(key)
            lines.append(label)
            if d < depth:
                for c in s.get("calls", []):
                    if c in by_name and c != name:
                        walk(c, d + 1, prefix + "  → ")

    walk(start, 0, "")
    return lines


def detect_commands(root: Path) -> dict:
    cmds: dict[str, dict] = {}
    pj = root / "package.json"
    if pj.exists():
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
            pm = "pnpm" if (root / "pnpm-lock.yaml").exists() else "yarn" if (root / "yarn.lock").exists() else "npm"
            for k in ("build", "test", "lint", "dev", "start", "typecheck"):
                if k in data.get("scripts", {}):
                    cmds[k] = {"cmd": f"{pm} run {k}" if k not in ("test", "start") else f"{pm} {k}",
                               "source": "package.json", "detail": data["scripts"][k]}
        except ValueError:
            pass
    if (root / "pyproject.toml").exists() or (root / "setup.py").exists() or (root / "pytest.ini").exists():
        text = (root / "pyproject.toml").read_text(encoding="utf-8", errors="replace") if (root / "pyproject.toml").exists() else ""
        if "pytest" in text or (root / "tests").is_dir() or (root / "pytest.ini").exists():
            cmds.setdefault("test", {"cmd": "python -m pytest", "source": "pyproject.toml/tests"})
        if "[build-system]" in text:
            cmds.setdefault("build", {"cmd": "python -m build", "source": "pyproject.toml"})
        if "ruff" in text:
            cmds.setdefault("lint", {"cmd": "ruff check .", "source": "pyproject.toml"})
    if (root / "Cargo.toml").exists():
        cmds.setdefault("build", {"cmd": "cargo build", "source": "Cargo.toml"})
        cmds.setdefault("test", {"cmd": "cargo test", "source": "Cargo.toml"})
    if (root / "go.mod").exists():
        cmds.setdefault("build", {"cmd": "go build ./...", "source": "go.mod"})
        cmds.setdefault("test", {"cmd": "go test ./...", "source": "go.mod"})
    mk = root / "Makefile"
    if mk.exists():
        targets = re.findall(r"^([A-Za-z][\w-]*):", mk.read_text(encoding="utf-8", errors="replace"), re.M)
        for t in ("build", "test", "lint", "check"):
            if t in targets:
                cmds.setdefault(t, {"cmd": f"make {t}", "source": "Makefile"})
    return cmds


def overview(index: dict) -> str:
    files = index.get("files", {})
    langs: dict[str, int] = {}
    dirs: dict[str, int] = {}
    nsym = 0
    for rel, f in files.items():
        lang = f.get("lang", "text")
        if lang != "text":
            langs[lang] = langs.get(lang, 0) + 1
        top = rel.split("/")[0] if "/" in rel else "."
        dirs[top] = dirs.get(top, 0) + 1
        nsym += len(f.get("symbols", []))
    g = index.get("graph", {})
    indeg: dict[str, int] = {}
    for tgts in g.get("deps", {}).values():
        for t in tgts:
            indeg[t] = indeg.get(t, 0) + 1
    hubs = sorted(indeg.items(), key=lambda x: -x[1])[:6]
    parts = [
        f"{len(files)} indexed files, {nsym} symbols. Languages: "
        + ", ".join(f"{k} ({v})" for k, v in sorted(langs.items(), key=lambda x: -x[1])) + ".",
        "Top-level layout: " + ", ".join(f"{k}/ ({v})" for k, v in sorted(dirs.items(), key=lambda x: -x[1])[:10]) + ".",
    ]
    if g.get("entrypoints"):
        parts.append("Entry points: " + ", ".join(g["entrypoints"][:8]) + ".")
    if hubs:
        parts.append("Most-depended-on modules: " + ", ".join(f"{h} ({n} importers)" for h, n in hubs) + ".")
    cmds = index.get("commands", {})
    if cmds:
        parts.append("Commands: " + "; ".join(f"{k}: `{v['cmd']}`" for k, v in cmds.items()) + ".")
    return " ".join(parts)
