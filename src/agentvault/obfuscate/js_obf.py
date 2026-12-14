"""Aggressive, semantics-preserving JavaScript / TypeScript obfuscation.

Features:
- Accurate lexer distinguishing strings, nested template literals (`${...}`), regex literals,
  and comments (preserving licence headers and tool directives like `@ts-ignore`, `@__PURE__`).
- Captures all stripped comments and symbol declarations for the private Master Document.
- Safe scope-aware renaming of function-local `const`/`let`/`var` bindings and parameters
  (automatically guarding against property access, object literal shorthand, destructuring keys,
  exports, `eval`/`with`/`arguments`, and JS/TS globals).
- Compile-time-folded integer XOR expression encoding (`(0x5a ^ 0x5f)`).
- Compact whitespace/blank-line stripping while preserving ASI newlines.
- Verified with `node --check` when Node.js is installed.
"""

from __future__ import annotations

import random
import re
import shutil
import subprocess
import tempfile

_REGEX_PREV_KEYWORDS = {
    "return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
    "case", "do", "else", "yield", "await",
}
_PUNCT_BEFORE_REGEX = set("(,=:[!&|?{};+-*%<>~^")
_ID = re.compile(r"[A-Za-z_$][\w$]*")
_NUM = re.compile(r"(?:0[xXoObB][\da-fA-F_]+|\d[\d_]*\.?[\d_]*(?:[eE][+-]?\d+)?|\.\d[\d_]*(?:[eE][+-]?\d+)?)n?")

_DIRECTIVES = (
    "@license", "@preserve", "@ts-", "@jsx", "eslint", "webpack", "__PURE__", "__NO_SIDE_EFFECTS__",
    "@vite-ignore", "istanbul", "c8 ignore", "@flow", "prettier-ignore", "sourceMappingURL",
    "@__INLINE__", "global ", "jshint", "@vue/",
)

_JS_RESERVED = {
    "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default", "delete",
    "do", "else", "enum", "export", "extends", "false", "finally", "for", "function", "if", "import",
    "in", "instanceof", "let", "new", "null", "return", "super", "switch", "this", "throw", "true",
    "try", "typeof", "var", "void", "while", "with", "yield", "as", "async", "from", "of", "static",
    "get", "set", "type", "interface", "implements", "private", "protected", "public", "readonly",
    "declare", "namespace", "abstract", "override", "satisfies", "keyof", "infer", "unknown", "never",
    "any", "string", "number", "boolean", "symbol", "bigint", "object", "undefined", "NaN", "Infinity",
    "arguments", "eval", "console", "window", "global", "globalThis", "document", "module", "exports",
    "require", "process", "Buffer", "Math", "JSON", "Object", "Array", "String", "Number", "Boolean",
    "Symbol", "BigInt", "Function", "Date", "RegExp", "Error", "TypeError", "RangeError", "SyntaxError",
    "Map", "Set", "WeakMap", "WeakSet", "Promise", "Proxy", "Reflect", "URL", "fetch", "setTimeout",
    "setInterval", "clearTimeout", "clearInterval", "parseInt", "parseFloat", "isNaN", "isFinite",
    "encodeURI", "decodeURI", "encodeURIComponent", "decodeURIComponent", "Intl", "Uint8Array",
}


class LexError(ValueError):
    pass


def lex(src: str) -> list[tuple[str, str]]:
    """Return a list of (type, text) tokens: ws, nl, comment, str, tmpl, regex, id, num, punct, divx."""
    toks: list[tuple[str, str]] = []
    i, n = 0, len(src)
    brace_stack: list[str] = []
    paren_stack: list[bool] = []
    last_paren_was_header = False

    def prev_sig():
        for t, v in reversed(toks):
            if t not in ("ws", "nl", "comment"):
                return t, v
        return None, None

    def read_template(j: int) -> int:
        j += 1
        while j < n:
            c = src[j]
            if c == "\\":
                j += 2
                continue
            if c == "`":
                return j + 1
            if c == "$" and j + 1 < n and src[j + 1] == "{":
                brace_stack.append("tmpl")
                return j + 2
            j += 1
        raise LexError("unterminated template literal")

    while i < n:
        c = src[i]
        if c == "\n":
            toks.append(("nl", c))
            i += 1
            continue
        if c in " \t\r\f\v\ufeff":
            j = i
            while j < n and src[j] in " \t\r\f\v\ufeff":
                j += 1
            toks.append(("ws", src[i:j]))
            i = j
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            toks.append(("comment", src[i:j]))
            i = j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise LexError("unterminated block comment")
            toks.append(("comment", src[i : j + 2]))
            i = j + 2
            continue
        if c in "'\"":
            j = i + 1
            while j < n and src[j] != c:
                if src[j] == "\\":
                    j += 1
                elif src[j] == "\n":
                    raise LexError("newline in string literal")
                j += 1
            if j >= n:
                raise LexError("unterminated string")
            toks.append(("str", src[i : j + 1]))
            i = j + 1
            continue
        if c == "`":
            j = read_template(i)
            toks.append(("tmpl", src[i:j]))
            i = j
            continue
        if c == "(":
            sig = [(t, v) for t, v in toks[-6:] if t not in ("ws", "nl", "comment")]
            is_header = (
                bool(sig)
                and sig[-1][0] == "id"
                and sig[-1][1] in ("if", "while", "for", "with")
                and not (len(sig) > 1 and sig[-2] == ("punct", "."))
            )
            paren_stack.append(is_header)
            toks.append(("punct", c))
            i += 1
            continue
        if c == ")":
            last_paren_was_header = paren_stack.pop() if paren_stack else False
            toks.append(("punct", c))
            i += 1
            continue
        if c == "{":
            brace_stack.append("{")
            toks.append(("punct", c))
            i += 1
            continue
        if c == "}":
            if brace_stack and brace_stack[-1] == "tmpl":
                brace_stack.pop()
                j = read_template(i)
                toks.append(("tmpl", src[i:j]))
                i = j
                continue
            if brace_stack:
                brace_stack.pop()
            toks.append(("punct", c))
            i += 1
            continue
        if c == "/":
            pt, pv = prev_sig()
            is_regex = (
                pt is None
                or (pt == "punct" and pv[-1] in _PUNCT_BEFORE_REGEX and pv not in (")", "]", "}"))
                or (pt == "id" and pv in _REGEX_PREV_KEYWORDS)
            )
            if pt == "punct" and pv in ("++", "--"):
                is_regex = False
            if pt == "punct" and pv == ")" and last_paren_was_header:
                is_regex = True
            elif not is_regex and pt == "punct" and pv == "}":
                toks.append(("divx", c))
                i += 1
                continue
            if is_regex:
                j, in_class = i + 1, False
                while j < n:
                    ch = src[j]
                    if ch == "\\":
                        j += 2
                        continue
                    if ch == "\n":
                        raise LexError("newline in regex literal")
                    if ch == "[":
                        in_class = True
                    elif ch == "]":
                        in_class = False
                    elif ch == "/" and not in_class:
                        break
                    j += 1
                j += 1
                while j < n and (src[j].isalnum() or src[j] in "_$"):
                    j += 1
                toks.append(("regex", src[i:j]))
                i = j
                continue
        m = _ID.match(src, i)
        if m:
            toks.append(("id", m.group()))
            i = m.end()
            continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = _NUM.match(src, i)
            toks.append(("num", m.group()))
            i = m.end()
            continue
        for op in (
            ">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
            "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=",
            "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>",
        ):
            if src.startswith(op, i):
                toks.append(("punct", op))
                i += len(op)
                break
        else:
            toks.append(("punct", c))
            i += 1
    return toks


def _keep_comment(text: str) -> bool:
    return text.startswith(("/*!", "///")) or any(d in text for d in _DIRECTIVES)


def extract_js_metadata(src: str, filename: str = "<js>") -> dict:
    """Extract original JS/TS comments, symbols, and imports before stripping/obfuscation."""
    comments: list[dict] = []
    symbols: list[dict] = []
    imports: list[str] = []

    try:
        toks = lex(src)
    except LexError:
        return {"comments": [], "docstrings": [], "symbols": [], "imports": [], "has_main": False}

    line = 1
    for t, v in toks:
        if t == "comment" and not _keep_comment(v):
            comments.append({"line": line, "scope": "<module>", "text": v.strip()})
        line += v.count("\n")

    for pat, kind in (
        (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(([^)]*)\)", re.M), "function"),
        (re.compile(r"^\s*(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_$][\w$]*)", re.M), "class"),
        (re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|[A-Za-z_$][\w$]*)\s*=>", re.M), "function"),
    ):
        for m in pat.finditer(src):
            nm = m.group(1)
            if nm in _JS_RESERVED:
                continue
            ln = src.count("\n", 0, m.start()) + 1
            sig = f"({m.group(2).strip()})" if m.lastindex and m.lastindex >= 2 and m.group(2) is not None else ""
            symbols.append({"name": nm, "qualname": nm, "kind": kind, "line": ln, "parent": None, "sig": sig, "doc": ""})

    imp_rx = re.compile(r"""(?:import\s[^'"]*?from\s*|require\s*\(\s*|export\s[^'"]*?from\s*)['"]([^'"]+)['"]""")
    imports = sorted(set(imp_rx.findall(src)))
    return {"comments": comments, "docstrings": [], "symbols": symbols, "imports": imports, "has_main": False}


def _find_matching(sig_indices: list[int], toks: list[tuple[str, str]], start_pos: int, open_ch: str, close_ch: str) -> int | None:
    depth = 0
    for pos in range(start_pos, len(sig_indices)):
        t, v = toks[sig_indices[pos]]
        if t == "punct" and v == open_ch:
            depth += 1
        elif t == "punct" and v == close_ch:
            depth -= 1
            if depth == 0:
                return pos
    return None


def _collect_js_function_renames(
    toks: list[tuple[str, str]],
    rng: random.Random,
    is_ts: bool,
) -> tuple[dict[int, str], dict[str, str]]:
    """Safely find token-index replacements for function-local variables & parameters."""
    # Disable if file uses dynamic eval / with
    sig_indices = [idx for idx, (t, _) in enumerate(toks) if t not in ("ws", "nl", "comment")]
    all_ids = {toks[i][1] for i in sig_indices if toks[i][0] == "id"}
    if "eval" in all_ids or "with" in all_ids or "arguments" in all_ids:
        return {}, {}

    # Detect identifiers used in shorthand object literals `{ foo }` or `{ foo, bar }` anywhere in the file
    # and refuse to rename those names so `{ foo }` never breaks object keys!
    shorthand_or_exported: set[str] = set()
    for p, idx in enumerate(sig_indices):
        t, v = toks[idx]
        if t != "id":
            continue
        prev = toks[sig_indices[p - 1]] if p > 0 else (None, None)
        nxt = toks[sig_indices[p + 1]] if p + 1 < len(sig_indices) else (None, None)
        # `{ x }` or `{ x, ... }` or `{ ..., x }` (not `x: ...`)
        if prev in (("punct", "{"), ("punct", ",")) and nxt in (("punct", "}"), ("punct", ","), ("punct", "=")):
            shorthand_or_exported.add(v)
        # `export ...`
        if prev == ("id", "export"):
            shorthand_or_exported.add(v)

    used_names = set(all_ids) | _JS_RESERVED

    def _fresh() -> str:
        lead = "abcdefghjkmnpqrstvwxyz"
        body = "abcdefghjkmnpqrstvwxyz0123456789"
        while True:
            cand = "_j" + rng.choice(lead) + rng.choice(body) + rng.choice(body)
            if cand not in used_names:
                used_names.add(cand)
                return cand

    replacements: dict[int, str] = {}
    rename_ledger: dict[str, str] = {}

    # Find classic `function [name](params) { body }` blocks (non-nested local scopes)
    p = 0
    while p < len(sig_indices):
        idx = sig_indices[p]
        if toks[idx] == ("id", "function"):
            # Skip optional `*` and optional function name
            q = p + 1
            if q < len(sig_indices) and toks[sig_indices[q]] == ("punct", "*"):
                q += 1
            if q < len(sig_indices) and toks[sig_indices[q]][0] == "id":
                q += 1
            if q < len(sig_indices) and toks[sig_indices[q]] == ("punct", "("):
                close_p = _find_matching(sig_indices, toks, q, "(", ")")
                if close_p is not None:
                    # Skip optional TypeScript return type `: Type` before `{`
                    b_start = close_p + 1
                    if is_ts and b_start < len(sig_indices) and toks[sig_indices[b_start]] == ("punct", ":"):
                        while b_start < len(sig_indices) and toks[sig_indices[b_start]] != ("punct", "{"):
                            b_start += 1
                    if b_start < len(sig_indices) and toks[sig_indices[b_start]] == ("punct", "{"):
                        b_end = _find_matching(sig_indices, toks, b_start, "{", "}")
                        if b_end is not None:
                            # Collect simple parameter names (no destructuring `{`/`[`)
                            param_toks = sig_indices[q + 1 : close_p]
                            has_complex_param = any(
                                toks[k][1] in ("{", "[", "...") for k in param_toks
                            )
                            locals_in_fn: set[str] = set()
                            if not has_complex_param:
                                # Extract param identifiers (before any `:` type or `=` default)
                                expect_param = True
                                paren_d = 0
                                for k in param_toks:
                                    tk, vk = toks[k]
                                    if tk == "punct" and vk in ("(", "[", "<"):
                                        paren_d += 1
                                    elif tk == "punct" and vk in (")", "]", ">"):
                                        paren_d = max(0, paren_d - 1)
                                    elif paren_d == 0 and tk == "punct" and vk == ",":
                                        expect_param = True
                                    elif paren_d == 0 and expect_param and tk == "id":
                                        if vk not in _JS_RESERVED and vk not in shorthand_or_exported:
                                            locals_in_fn.add(vk)
                                        expect_param = False

                            # Collect `const|let|var name = ...` simple declarations in body
                            for bp in range(b_start + 1, b_end):
                                bi = sig_indices[bp]
                                if toks[bi][0] == "id" and toks[bi][1] in ("const", "let", "var"):
                                    if bp + 1 < b_end and toks[sig_indices[bp + 1]][0] == "id":
                                        vname = toks[sig_indices[bp + 1]][1]
                                        if vname not in _JS_RESERVED and vname not in shorthand_or_exported:
                                            locals_in_fn.add(vname)

                            # Exclude any identifier shadowed as an object property key or shorthand inside this function
                            for bp in range(b_start + 1, b_end):
                                bi = sig_indices[bp]
                                if toks[bi][0] == "id" and toks[bi][1] in locals_in_fn:
                                    prev = toks[sig_indices[bp - 1]] if bp > 0 else (None, None)
                                    nxt = toks[sig_indices[bp + 1]] if bp + 1 < len(sig_indices) else (None, None)
                                    if prev == ("punct", "{") and nxt in (("punct", "}"), ("punct", ",")):
                                        locals_in_fn.discard(toks[bi][1])
                                    elif prev == ("punct", ",") and nxt in (("punct", "}"), ("punct", ",")):
                                        # Could be object literal shorthand
                                        locals_in_fn.discard(toks[bi][1])

                            if locals_in_fn:
                                fn_map = {nm: _fresh() for nm in sorted(locals_in_fn)}
                                # Replace in param list and body, skipping property accesses `.nm` / `?.nm` and object keys `nm:`
                                for rp in range(q + 1, b_end):
                                    ri = sig_indices[rp]
                                    if ri in replacements:
                                        continue
                                    rt, rv = toks[ri]
                                    if rt != "id" or rv not in fn_map:
                                        continue
                                    prev = toks[sig_indices[rp - 1]] if rp > 0 else (None, None)
                                    nxt = toks[sig_indices[rp + 1]] if rp + 1 < len(sig_indices) else (None, None)
                                    if prev in (("punct", "."), ("punct", "?.")):
                                        continue
                                    # Object key `foo: val` (only when preceded by `{` or `,`, not ternary `? a : b`!)
                                    if nxt == ("punct", ":") and prev in (("punct", "{"), ("punct", ",")):
                                        continue
                                    # TypeScript type annotation position (preceded by `:` in param/var) — only rename binding, not type
                                    if is_ts and prev == ("punct", ":"):
                                        continue
                                    replacements[ri] = fn_map[rv]
                                rename_ledger.update(fn_map)
                            p = b_end
        p += 1

    return replacements, rename_ledger


def obfuscate_js(
    src: str,
    filename: str = "<js>",
    *,
    seed: int = 1337,
    enable_rename: bool = True,
    enable_const_encoding: bool = True,
) -> tuple[str, dict]:
    """Obfuscate JavaScript or TypeScript source while preserving behaviour."""
    shebang = ""
    body_src = src
    if body_src.startswith("#!"):
        k = body_src.find("\n")
        shebang, body_src = (body_src, "") if k < 0 else (body_src[: k + 1], body_src[k + 1 :])

    metadata = extract_js_metadata(body_src, filename)
    toks = lex(body_src)
    is_ts = filename.lower().endswith((".ts", ".mts", ".cts"))

    # Safety check for ambiguous `/` after `}`
    line, ambiguous_lines = 1, set()
    for t, v in toks:
        if t == "divx":
            ambiguous_lines.add(line)
        if t in ("comment", "str", "tmpl", "regex") and line in ambiguous_lines:
            raise ValueError(
                f"{filename}: line {line}: '/' after '}}' may start a regex; file left unchanged"
            )
        line += v.count("\n")

    rng = random.Random(seed ^ 0x517CC1B7)
    replacements: dict[int, str] = {}
    rename_ledger: dict[str, str] = {}
    if enable_rename:
        replacements, rename_ledger = _collect_js_function_renames(toks, rng, is_ts)

    sig_indices = [idx for idx, (t, _) in enumerate(toks) if t not in ("ws", "nl", "comment")]
    sig_pos_map = {idx: pos for pos, idx in enumerate(sig_indices)}

    out: list[str] = []
    const_encoded = 0
    for idx, (t, v) in enumerate(toks):
        if t == "comment":
            if _keep_comment(v):
                out.append(v)
            elif "\n" in v:
                out.append("\n")
            else:
                out.append(" ")
        elif idx in replacements:
            out.append(replacements[idx])
        elif (
            enable_const_encoding
            and t == "num"
            and v.isdigit()
            and not (len(v) > 1 and v.startswith("0"))
        ):
            val = int(v)
            pos = sig_pos_map.get(idx, -1)
            prev = toks[sig_indices[pos - 1]] if pos > 0 else (None, None)
            nxt = toks[sig_indices[pos + 1]] if 0 <= pos and pos + 1 < len(sig_indices) else (None, None)
            # Only encode safe integer literals inside expressions (not object keys `2: x` or member chains)
            safe_ctx = (
                2 <= val <= 0x3FFFFFFF
                and nxt != ("punct", ":")
                and nxt != ("punct", ".")
                and prev != ("punct", ".")
            )
            if safe_ctx:
                mask = rng.randint(0x101, 0xFFFF)
                out.append(f"({hex(mask)}^{hex(val ^ mask)})")
                const_encoded += 1
            else:
                out.append(v)
        else:
            out.append(v)

    text = "".join(out)
    lines = [ln.rstrip() for ln in text.split("\n")]
    result = shebang + "\n".join(ln for ln in lines if ln.strip()) + "\n"

    # Syntax-verify JS files with Node.js when available
    ext = "." + filename.rsplit(".", 1)[-1].lower() if "." in filename else ".js"
    if ext in (".js", ".mjs", ".cjs") and shutil.which("node"):
        with tempfile.NamedTemporaryFile("w", suffix=ext, delete=False, encoding="utf-8") as fh:
            fh.write(result)
            tmp_name = fh.name
        try:
            r = subprocess.run(["node", "--check", tmp_name], capture_output=True, text=True, timeout=60)
        finally:
            import os
            os.unlink(tmp_name)
        if r.returncode != 0:
            raise ValueError(f"node --check rejected obfuscated JS: {r.stderr.strip()[:200]}")

    return result, {
        "lang": "typescript" if is_ts else "javascript",
        "renames": rename_ledger,
        "const_encoded": const_encoded,
        "metadata": metadata,
    }


def deobfuscate_js(src: str, meta: dict) -> str:
    """Reverse local JS identifier renames on edited obfuscated JS/TS files."""
    renames: dict[str, str] = meta.get("renames", {})
    if not renames:
        return src
    rev = {obf: orig for orig, obf in renames.items()}
    toks = lex(src)
    out = [rev[v] if t == "id" and v in rev else v for t, v in toks]
    return "".join(out)
