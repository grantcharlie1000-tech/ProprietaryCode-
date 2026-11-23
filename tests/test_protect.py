import ast
import os
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from agentvault.protect import js_tx, python_tx

TRICKY = textwrap.dedent('''\
    import functools
    from collections import defaultdict
    COUNTER = 0

    def deco(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            out = fn(*args, **kwargs)
            return out
        return wrapper

    def uses_global():
        global COUNTER
        COUNTER += 1
        local_copy = COUNTER
        return local_copy

    def closure():
        captured = 10
        def inner():
            return captured + 1
        return inner()

    def nonlocal_user():
        value = 0
        def bump():
            nonlocal value
            value += 1
        bump(); bump()
        return value

    def walrus(items):
        found = [y for x in items if (y := x * 2) > 2]
        return found, y

    def comprehension_shadow(data):
        x = 100
        squares = [x * x for x in data]
        return squares, x

    class Widget:
        size = 3
        doubled = [i * 2 for i in range(2)]
        def area(self, k=2):
            """Doc."""
            base = self.size * k
            return base

        def uses_super(self):
            res = super().__repr__()
            return res.startswith("<")

    def exc_handler():
        try:
            1 / 0
        except ZeroDivisionError as problem:
            message = str(problem)
        return message

    def deleter():
        temp = 5
        del temp
        try:
            return temp  # noqa
        except UnboundLocalError:
            return "unbound"

    def fstrings(name):
        greeting = f"hi {name!r:>10} {{literal}}"
        return greeting

    def defaults(a, b=None, *rest, c=3, **kw):
        merged = defaultdict(list)
        merged[a].append(b)
        return dict(merged), rest, c, kw

    def kwonly_callers():
        return defaults(1, b=2, c=4, z=5)

    async def agen():
        total = 0
        async for item in aiter_([1, 2]):
            total += item
        return total

    async def aiter_(xs):
        for v in xs:
            yield v

    ''')
if sys.version_info >= (3, 10):
    TRICKY += textwrap.dedent('''
        def match_stmt(cmd):
            match cmd:
                case {"op": op_name}:
                    return op_name
                case _:
                    return None
        ''')


def _run_module(src):
    ns = {"__name__": "m"}
    exec(compile(src, "m", "exec"), ns)
    import asyncio

    return {
        "wrapped": ns["deco"](lambda: 5)(),
        "global": (ns["uses_global"](), ns["uses_global"]()),
        "closure": ns["closure"](), "nonlocal": ns["nonlocal_user"](), "walrus": ns["walrus"]([1, 2, 3]),
        "shadow": ns["comprehension_shadow"]([1, 2]),
        "widget": (ns["Widget"]().area(), ns["Widget"].doubled, ns["Widget"]().uses_super()),
        "exc": ns["exc_handler"](), "del": ns["deleter"](), "f": ns["fstrings"]("bo"),
        "kw": ns["kwonly_callers"](), "async": asyncio.run(ns["agen"]()),
        "match": ns["match_stmt"]({"op": "go"}) if "match_stmt" in ns else None,
    }


def test_python_transform_preserves_behaviour_on_tricky_code():
    out, meta = python_tx.transform(TRICKY, "tricky.py", strip_docstrings=True)
    assert _run_module(out) == _run_module(TRICKY)
    assert meta["renames"], "expected some locals to be renamed"
    renamed = {k for m in meta["renames"].values() for k in m}
    # never renamed: params, globals, captured, dynamic-scope functions, match functions
    assert "captured" not in renamed and "value" not in renamed
    assert "op_name" not in renamed and "COUNTER" not in renamed
    assert "out" in renamed and "local_copy" in renamed and "problem" in renamed
    assert "# noqa" not in out and '"""Doc."""' not in out


def test_python_reveal_reverses_renames():
    out, meta = python_tx.transform(TRICKY, "tricky.py")
    assert '"""Doc."""' in out or "'Doc.'" in out  # docstrings kept by default
    back = python_tx.reveal(out, meta["renames"])
    assert ast.dump(ast.parse(back)) == ast.dump(ast.parse(TRICKY))


def test_introspection_disables_renaming():
    for src in ("def f():\n    secret = 1\n    return locals()['secret']\n",
                "import sys\ndef f():\n    v = 1\n    return sys._getframe().f_locals['v']\n",
                "L = locals\ndef f():\n    v = 1\n    return L()['v']\n",
                "def f():\n    v = 7\n    return eval('v')\n"):
        out, meta = python_tx.transform(src)
        assert meta["renames"] == {}
        ns = {}
        exec(out, ns)
        assert ns["f"]() in (1, 7)


def test_nested_annotations_and_encoding_cookie():
    src = "T = str\ndef f():\n    T = int\n    def g(x: T):\n        return x\n    return g.__annotations__['x']\n"
    out, _ = python_tx.transform(src)
    ns = {}
    exec(out, ns)
    assert ns["f"]() is int
    with pytest.raises(ValueError, match="non-UTF-8"):
        python_tx.transform("# -*- coding: latin-1 -*-\nx = 1\n")


def test_reveal_refuses_ambiguous_edits():
    src = "def f(a):\n    result = a + 1\n    return result\n"
    out, meta = python_tx.transform(src)
    new = list(meta["renames"]["f#0"].values())[0]
    edited = out.replace(f"return {new}", f"result = 100\n    return {new}")
    with pytest.raises(python_tx.RevealError, match="already uses original"):
        python_tx.reveal(edited, meta["renames"])
    renamed_fn = out.replace("def f(", "def g(")
    with pytest.raises(python_tx.RevealError, match="renamed or reordered"):
        python_tx.reveal(renamed_fn, meta["renames"])


def test_python_keeps_docstrings_when_dunder_doc_used():
    src = 'def f():\n    """help text"""\n    return f.__doc__\n'
    out, meta = python_tx.transform(src)
    assert not meta["docstrings_stripped"] and "help text" in out


def test_transform_own_source_tree_is_reversible():
    src_dir = Path(__file__).resolve().parents[1] / "src" / "agentvault"
    for f in src_dir.rglob("*.py"):
        code = f.read_text()
        out, meta = python_tx.transform(code, str(f))  # raises if reversibility/scope checks fail
        compile(out, str(f), "exec")


JS = textwrap.dedent('''\
    #!/usr/bin/env node
    /*! License: MIT */
    // line comment
    const a = 10 / 2 / 5; // division not regex
    const re = /[/*]+\\/\\//g;
    const s = '/* not a comment */';
    const t = `tmpl ${a /* inner comment */ + 1} // still template ${`nested ${a}`}`;
    let x = a
    /2/1 // division continues across the newline
    function f(y) { return y
      / 2 }
    console.log(JSON.stringify([a, re.source, s, t, x, f(8), "x".replace(re, "")]));
    ''')


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_strip_preserves_behaviour(tmp_path):
    out = js_tx.strip(JS)
    assert "line comment" not in out and "License: MIT" in out and "inner comment" not in out
    a, b = tmp_path / "a.js", tmp_path / "b.js"
    a.write_text(JS, encoding="utf-8")
    b.write_text(out, encoding="utf-8")
    ra = subprocess.run(["node", str(a)], capture_output=True, text=True)
    rb = subprocess.run(["node", str(b)], capture_output=True, text=True)
    assert ra.returncode == 0, ra.stderr
    assert ra.stdout == rb.stdout


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_regex_after_control_header(tmp_path):
    src = ("const op = '*';\nconst id = 7;\nif (op) /[/*+*/-]/.test(op) && console.log('m'); // c\n"
           "if (op) /`/.test('`') && console.log('t');\nconst u = `http://example.com/${id}`; // c\n"
           "const half = (1 + 2) / 3; // c\nconsole.log(u, half);\n")
    out = js_tx.strip(src)
    assert "// c" not in out
    a, b = tmp_path / "a.js", tmp_path / "b.js"
    a.write_text(src)
    b.write_text(out)
    ra = subprocess.run(["node", str(a)], capture_output=True, text=True)
    rb = subprocess.run(["node", str(b)], capture_output=True, text=True)
    assert ra.returncode == 0 and ra.stdout == rb.stdout


def test_js_ambiguous_slash_after_brace_is_refused_and_directives_kept():
    with pytest.raises(ValueError, match="regular expression"):
        js_tx.strip("function f(){}\n/ab/.test(x); // c\n")
    out = js_tx.strip("/// <reference path='a'/>\n// @ts-ignore\nx(/* @__PURE__ */ y()); // drop\nimport(/* webpackChunkName: 'a' */ 'a');\n")
    assert "<reference" in out and "@ts-ignore" in out and "@__PURE__" in out and "webpackChunkName" in out
    assert "drop" not in out


def test_js_strip_rejects_unlexable_input():
    with pytest.raises(ValueError):
        js_tx.strip("const s = 'unterminated\n")


def _pytest_cmd():
    return f'"{sys.executable}" -m pytest -q -p no:cacheprovider'


def test_protect_copy_verified_and_restore_exact(installed, cli, env):
    project = installed["project"]
    before = {p: p.read_bytes() for p in project.rglob("*") if p.is_file() and ".git" not in p.parts}
    out = env["tmp"] / "protected"
    r = cli("protect", "--out", out, "--strip-docstrings", "--test-cmd", _pytest_cmd(),
            "--bench-cmd", f'"{sys.executable}" bench.py',
            "--perf-tolerance", "0.5", "--bench-runs", "2")
    assert "Obfuscation run" in r.stdout and "verified tests: passed" in r.stdout
    # repository untouched
    after = {p: p.read_bytes() for p in project.rglob("*") if p.is_file() and ".git" not in p.parts}
    assert before == after
    prot_core = (out / "calc" / "core.py").read_text()
    assert "add two numbers" not in prot_core and "Convention:" not in prot_core
    assert "def add(a, b)" in prot_core  # public API unchanged
    # protected code passes the ORIGINAL functional tests
    t = subprocess.run(_pytest_cmd(), shell=True, cwd=out, capture_output=True, text=True)
    assert t.returncode == 0, t.stdout + t.stderr
    # tests themselves are never transformed
    assert (out / "tests" / "test_calc.py").read_bytes() == (project / "tests" / "test_calc.py").read_bytes()
    # agents can read original names/comments
    rev = cli("--agent", "codex", "reveal", out / "calc" / "core.py").stdout
    assert rev == (project / "calc" / "core.py").read_text()
    # restore into a fresh directory is byte-exact
    dest = env["tmp"] / "restored"
    shutil.copytree(out, dest)
    cli("restore", "--to", dest, "--yes")
    for rel in ("calc/core.py", "calc/cli.py", "calc/__init__.py", "web/util.js"):
        assert (dest / rel).read_bytes() == (project / rel).read_bytes(), rel
    st = cli.json("status")
    assert st["protected_runs"] == 1


def test_protect_never_silent_in_place(installed, cli):
    r = cli("protect", check=False)
    assert r.returncode == 7 and "--in-place" in r.stderr
    r = cli("protect", "--in-place", check=False)
    assert r.returncode == 5
    (installed["project"] / "dirty.txt").write_text("x")
    r = cli("protect", "--in-place", "--yes", check=False)
    assert r.returncode == 7 and "clean" in r.stderr


def test_protect_in_place_then_edit_then_restore(installed, cli):
    project = installed["project"]
    original = (project / "calc" / "core.py").read_text()
    cli("protect", "--in-place", "--yes", "--test-cmd", _pytest_cmd())
    prot = (project / "calc" / "core.py").read_text()
    assert prot != original
    # untouched file restores byte-exact; edited file keeps its edit and regains names
    stats_src = prot.replace("return {'mean'", "assert True\n    return {'mean'")
    assert stats_src != prot
    (project / "calc" / "core.py").write_text(stats_src)
    cli("restore", "--yes")
    restored = (project / "calc" / "core.py").read_text()
    assert "assert True" in restored and "variance" in restored and "_v" not in restored
    from conftest import SAMPLE_FILES

    assert (project / "calc" / "cli.py").read_text() == SAMPLE_FILES["calc/cli.py"]
    t = subprocess.run(_pytest_cmd(), shell=True, cwd=project, capture_output=True, text=True)
    assert t.returncode == 0
    cli("restore", "--yes", "--force-snapshot")
    assert (project / "calc" / "core.py").read_text() == original


def test_failing_tests_abort_protection(installed, cli, env):
    r = cli("protect", "--out", env["tmp"] / "p2", "--test-cmd", f'"{sys.executable}" -c "raise SystemExit(1)"',
            check=False)
    assert r.returncode == 8 and not (env["tmp"] / "p2").exists()


def test_performance_threshold_enforced(installed, cli, env, monkeypatch):
    from agentvault.protect import engine

    calls = iter([0.1, 5.0])
    monkeypatch.setattr(engine, "_bench", lambda *a, **k: next(calls))
    from agentvault.vault import Vault
    from agentvault.errors import VerificationFailed

    v = Vault(installed["home"])
    s = v.owner_session()
    pid = v.resolve_project(installed["project"])
    with pytest.raises(VerificationFailed, match="performance"):
        engine.protect(s, pid, installed["project"], out=env["tmp"] / "p3", bench_cmd="x", perf_tolerance=0.1)
    assert not (env["tmp"] / "p3").exists()


def test_protected_agentvault_passes_its_own_tests(tmp_path):
    """Dogfood: protect AgentVault's own source and run part of its test-suite against it."""
    from agentvault.protect.engine import transform_file

    repo = Path(__file__).resolve().parents[1]
    dst = tmp_path / "src"
    shutil.copytree(repo / "src", dst)
    opts = {"rename": True, "strip_docstrings": False, "languages": {"python"}}
    n = 0
    for f in dst.rglob("*.py"):
        res = transform_file(f.name, f.read_bytes(), opts)
        if res:
            f.write_bytes(res[0])
            n += 1
    assert n > 10
    env = {**os.environ, "PYTHONPATH": str(dst)}
    which = subprocess.run([sys.executable, "-c", "import agentvault.knowledge as k; print(k.__file__)"],
                           env=env, capture_output=True, text=True).stdout
    assert str(dst) in which
    tests = [str(repo / "tests" / t) for t in ("test_knowledge.py", "test_crypto.py", "test_indexer.py")]
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *tests,
                        "-k", "not restarts and not via_sync"], env=env, cwd=tmp_path, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]


def test_obfuscation_brief_and_decipher_key(installed, cli):
    r = cli("--owner", "protect", "--in-place", "--yes", "--test-cmd", _pytest_cmd())
    assert "Obfuscation run" in r.stdout and "identifiers renamed:" in r.stdout
    assert "Decipher key" in r.stdout and "agentvault reveal" in r.stdout
    # the standing "do not clean up" convention is recorded and always surfaces in context
    ctx = cli("--agent", "codex", "context", "edit the cart total").stdout
    assert "obfuscated" in ctx.lower() and "decipher key" in ctx.lower()
    # and the per-run decipher-key mapping is searchable
    assert "Obfuscation run" in cli("--agent", "codex", "search", "decipher key").stdout


def test_protect_requires_owner_but_runs_with_owner_flag(installed, cli):
    r = cli("protect", "--out", "/tmp/nope", check=False, extra_env={"AGENTVAULT_AGENT": "claude-code"})
    assert r.returncode == 3 and "owner" in r.stderr
    r = cli("--owner", "protect", "--out", str(installed["tmp"] / "dryrun"), "--dry-run",
            extra_env={"AGENTVAULT_AGENT": "claude-code"})
    assert r.returncode == 0
