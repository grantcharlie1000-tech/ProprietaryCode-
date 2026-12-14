import ast
import asyncio
import dis
import sys
import textwrap

import pytest

from agentvault.obfuscate import python_obf

TRICKY = textwrap.dedent('''\
    """Tricky module docstring."""
    import functools
    import math
    from collections import defaultdict

    COUNTER = 0
    _INTERNAL_OFFSET = 42


    def _private_scale(n):
        # private helper
        factor = 3
        return n * factor + _INTERNAL_OFFSET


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


    def closure_and_nested():
        captured = 10
        bonus = 5
        def inner(step):
            return captured + bonus + step
        total = inner(2)
        return total


    def nonlocal_user():
        value = 0
        def bump():
            nonlocal value
            value += 1
        bump()
        bump()
        final_val = value
        return final_val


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
            """Compute area."""
            base = self.size * k
            scaled = _private_scale(base)
            return scaled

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


    def multi_step_cff(a, b, flag):
        # eligible for Control-Flow Flattening + De Morgan + branch flip + const encoding
        step1 = a + 17
        step2 = b * 4
        if flag and step1 > 10:
            chosen = step1 + step2
        else:
            chosen = step1 - step2
        adjusted = chosen + int(math.sqrt(16))
        if adjusted is not None:
            result = adjusted * 2
        else:
            result = 0
        return result


    def defaults(a, b=None, *rest, c=3, **kw):
        merged = defaultdict(list)
        merged[a].append(b)
        return dict(merged), rest, c, kw


    def kwonly_callers():
        return defaults(1, b=2, c=4, z=5)


    async def agen():
        total = 0
        async for item in aiter_([1, 2, 3]):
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


def _exec_tricky(src: str) -> dict:
    ns = {"__name__": "tricky_mod"}
    exec(compile(src, "tricky_mod.py", "exec"), ns)
    return {
        "wrapped": ns["deco"](lambda: 5)(),
        "global": (ns["uses_global"](), ns["uses_global"]()),
        "closure": ns["closure_and_nested"](),
        "nonlocal": ns["nonlocal_user"](),
        "walrus": ns["walrus"]([1, 2, 3]),
        "shadow": ns["comprehension_shadow"]([1, 2]),
        "widget": (ns["Widget"]().area(), ns["Widget"].doubled, ns["Widget"]().uses_super()),
        "exc": ns["exc_handler"](),
        "del": ns["deleter"](),
        "f": ns["fstrings"]("bo"),
        "cff_true": ns["multi_step_cff"](5, 3, True),
        "cff_false": ns["multi_step_cff"](5, 3, False),
        "kw": ns["kwonly_callers"](),
        "async": asyncio.run(ns["agen"]()),
        "match": ns["match_stmt"]({"op": "go"}) if "match_stmt" in ns else None,
    }


def test_aggressive_python_obfuscation_preserves_all_tricky_semantics():
    out, meta = python_obf.obfuscate_python(TRICKY, "tricky.py", seed=42)
    assert _exec_tricky(out) == _exec_tricky(TRICKY)

    # Aggressive layers actually fired
    assert meta["import_renames"], "expected import aliases"
    assert "math" in meta["import_renames"]
    assert "_private_scale" in meta["private_renames"]
    assert "_INTERNAL_OFFSET" in meta["private_renames"]
    assert meta["local_renames"], "expected local/closure renames"
    assert meta["cff"], "expected control-flow flattening on multi-step functions"
    assert meta["ast_stats"]["const_encoded"] > 0
    assert meta["ast_stats"]["bool_rewrites"] > 0
    assert meta["docstrings_stripped"] >= 2

    # Closures and nonlocal variables ARE renamed!
    closure_renamed = meta["local_renames"]["closure_and_nested#0"]
    assert "captured" in closure_renamed and "inner" in closure_renamed
    nonlocal_renamed = meta["local_renames"]["nonlocal_user#0"]
    assert "value" in nonlocal_renamed and "bump" in nonlocal_renamed

    # Comments and docstrings stripped from public output, preserved in metadata
    assert "Tricky module docstring" not in out
    assert "# private helper" not in out
    assert any("private helper" in c["text"] for c in meta["metadata"]["comments"])
    assert any("Tricky module docstring" in d["text"] for d in meta["metadata"]["docstrings"])


def test_demorgan_short_circuit_side_effects_identical():
    src = textwrap.dedent("""\
        log = []
        def side(label, val):
            log.append(label)
            return val
        def check(a, b):
            if side("A", a) and side("B", b):
                res = 1
            else:
                res = 0
            if side("C", a) or side("D", b):
                res += 10
            return res
    """)
    out, _ = python_obf.obfuscate_python(src, "sc.py", seed=7)
    for a, b in ((False, True), (True, False), (True, True), (False, False)):
        ns1, ns2 = {}, {}
        exec(src, ns1)
        exec(out, ns2)
        assert ns1["check"](a, b) == ns2["check"](a, b)
        assert ns1["log"] == ns2["log"]


def test_constant_xor_is_compile_time_folded_zero_bytecode_overhead():
    src = "def calc(x):\n    return x + 42\n"
    out, meta = python_obf.obfuscate_python(src, "const.py", seed=99, enable_cff=False)
    assert meta["ast_stats"]["const_encoded"] == 1
    assert "42" not in out and "^" in out
    code_orig = compile(src, "o.py", "exec").co_consts[0]
    code_obf = compile(out, "obf.py", "exec").co_consts[0]
    ops_orig = [(i.opname, i.argval) for i in dis.get_instructions(code_orig)]
    ops_obf = [(i.opname, i.argval) for i in dis.get_instructions(code_obf)]
    assert ops_orig == ops_obf, f"expected identical folded bytecode:\n{ops_orig}\nvs\n{ops_obf}"


def test_future_annotations_and_dataclass_stay_intact():
    src = textwrap.dedent("""\
        from __future__ import annotations
        from dataclasses import dataclass
        from typing import get_type_hints

        @dataclass
        class Item:
            name: str
            qty: int

            def total(self, price: int) -> int:
                raw = self.qty * price
                return raw

        def hints():
            return get_type_hints(Item)
    """)
    out, _ = python_obf.obfuscate_python(src, "dc.py", seed=12)
    ns = {}
    exec(compile(out, "dc.py", "exec"), ns)
    assert ns["Item"]("widget", 3).total(10) == 30
    assert ns["hints"]() == {"name": str, "qty": int}


def test_introspection_and_dunder_doc_guards():
    for src in (
        "def f():\n    secret = 1\n    return locals()['secret']\n",
        "import sys\ndef f():\n    v = 1\n    return sys._getframe().f_locals['v']\n",
        "def f():\n    v = 7\n    return eval('v')\n",
    ):
        out, meta = python_obf.obfuscate_python(src, "intro.py", seed=5)
        assert meta["local_renames"] == {}
        ns = {}
        exec(out, ns)
        assert ns["f"]() in (1, 7)

    doc_src = 'def f():\n    """keep me"""\n    return f.__doc__\n'
    out, meta = python_obf.obfuscate_python(doc_src, "doc.py", seed=5)
    assert meta["docstrings_stripped"] == 0 and "keep me" in out


def test_non_utf8_encoding_cookie_refused():
    with pytest.raises(ValueError, match="non-UTF-8"):
        python_obf.obfuscate_python("# -*- coding: latin-1 -*-\nx = 1\n", "bad.py")


def test_deobfuscate_python_preserves_post_protection_edits():
    src = textwrap.dedent("""\
        import math
        def _helper(n):
            return n + 1
        def calc(x):
            val = math.floor(x)
            return _helper(val)
    """)
    out, meta = python_obf.obfuscate_python(src, "edit.py", seed=11, enable_cff=False, enable_const_encoding=False)
    obf_val = meta["local_renames"]["calc#0"]["val"]
    obf_helper = meta["private_renames"]["_helper"]
    edited = out.replace(f"return {obf_helper}({obf_val})", f"{obf_val} = {obf_val} + 10\n    return {obf_helper}({obf_val})")
    restored = python_obf.deobfuscate_python(edited, meta, "edit.py")
    assert "val = val + 10" in restored
    assert "import math" in restored and "def _helper(" in restored
    ns = {}
    exec(restored, ns)
    assert ns["calc"](3.7) == 14
