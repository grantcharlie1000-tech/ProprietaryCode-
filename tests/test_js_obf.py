import shutil
import subprocess
import textwrap

import pytest

from agentvault.obfuscate import js_obf

JS_COMPLEX = textwrap.dedent("""\
    #!/usr/bin/env node
    /*! License: MIT */
    // Top line comment
    const a = 10 / 2 / 5; // division not regex
    const re = /[/*]+\\/\\//g;
    const s = '/* not a comment */';
    const t = `tmpl ${a /* inner comment */ + 1} // still template ${`nested ${a}`}`;
    let x = a
    /2/1 // division across newline
    function computePrice(unitPrice, count) {
      const subtotal = unitPrice * count;
      const shipping = 12; // flat rate
      const obj = { label: "order", amount: subtotal + shipping };
      return obj.amount;
    }
    function keepShorthand(alpha) {
      const beta = alpha + 5;
      return { beta, kind: "ok" };
    }
    console.log(JSON.stringify([a, re.source, s, t, x, computePrice(7, 3), keepShorthand(4), "x".replace(re, "")]));
""")


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_obfuscation_preserves_runtime_and_obfuscates_identifiers_and_consts(tmp_path):
    out, meta = js_obf.obfuscate_js(JS_COMPLEX, "app.js", seed=42)
    assert "Top line comment" not in out
    assert "inner comment" not in out
    assert "License: MIT" in out
    assert meta["renames"], "expected local JS identifiers to be renamed"
    assert "subtotal" in meta["renames"] and "unitPrice" in meta["renames"]
    # Shorthand property `beta` MUST NOT be renamed so `{ beta }` keeps key name "beta"
    assert "beta" not in meta["renames"]
    assert meta["const_encoded"] > 0
    assert any("Top line comment" in c["text"] for c in meta["metadata"]["comments"])

    a, b = tmp_path / "a.js", tmp_path / "b.js"
    a.write_text(JS_COMPLEX, encoding="utf-8")
    b.write_text(out, encoding="utf-8")
    ra = subprocess.run(["node", str(a)], capture_output=True, text=True)
    rb = subprocess.run(["node", str(b)], capture_output=True, text=True)
    assert ra.returncode == 0, ra.stderr
    assert rb.returncode == 0, rb.stderr
    assert ra.stdout == rb.stdout


@pytest.mark.skipif(not shutil.which("node"), reason="node not installed")
def test_js_regex_after_control_header_and_directives(tmp_path):
    src = (
        "/// <reference path='a'/>\n// @ts-ignore\n"
        "const op = '*';\nconst id = 7;\n"
        "if (op) /[/*+*/-]/.test(op) && console.log('m'); // drop\n"
        "const half = (1 + 2) / 3;\nconsole.log(id, half);\n"
    )
    out, _ = js_obf.obfuscate_js(src, "ctrl.js", seed=5)
    assert "<reference" in out and "@ts-ignore" in out and "drop" not in out
    a, b = tmp_path / "a.js", tmp_path / "b.js"
    a.write_text(src, encoding="utf-8")
    b.write_text(out, encoding="utf-8")
    ra = subprocess.run(["node", str(a)], capture_output=True, text=True)
    rb = subprocess.run(["node", str(b)], capture_output=True, text=True)
    assert ra.returncode == 0 and ra.stdout == rb.stdout


def test_js_ambiguous_slash_and_unterminated_rejected():
    with pytest.raises(ValueError, match="regex"):
        js_obf.obfuscate_js("function f(){}\n/ab/.test(x); // c\n", "amb.js")
    with pytest.raises(ValueError):
        js_obf.obfuscate_js("const s = 'unterminated\n", "bad.js")


def test_js_deobfuscate_reverses_local_renames():
    src = "function calc(price, qty) {\n  const total = price * qty;\n  return total;\n}\n"
    out, meta = js_obf.obfuscate_js(src, "calc.js", seed=17, enable_const_encoding=False)
    assert "total" not in out
    rev = js_obf.deobfuscate_js(out, meta)
    assert "total" in rev and "price" in rev and "qty" in rev
