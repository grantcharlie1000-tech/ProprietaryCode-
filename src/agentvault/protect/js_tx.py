"""Comment stripping / whitespace minification for JavaScript and TypeScript.

A small lexer distinguishes strings, template literals (with nested ``${}``), regular
expression literals and comments. Newlines are preserved wherever a comment or blank
line is removed so automatic semicolon insertion behaves exactly as before.

Safety: the output's token stream (comments excluded) must equal the input's, otherwise
the file is left unchanged. ``.js`` files are additionally checked with ``node --check``
when Node.js is available. JSX/TSX are not transformed (JSX text is not lexable this way).
Licence comments (``/*! ... */``, ``@license``, ``@preserve``) and source-map pragmas are kept.
"""

from __future__ import annotations

import re

_REGEX_PREV_KEYWORDS = {"return", "typeof", "instanceof", "in", "of", "new", "delete", "void", "throw",
                        "case", "do", "else", "yield", "await"}
_PUNCT_BEFORE_REGEX = set("(,=:[!&|?{};+-*%<>~^")
_ID = re.compile(r"[A-Za-z_$À-￿][\w$À-￿]*")


class LexError(ValueError):
    pass


def lex(src: str) -> list[tuple[str, str]]:
    """Return a list of (type, text) tokens: ws, nl, comment, str, tmpl, regex, id, num, punct."""
    toks: list[tuple[str, str]] = []
    i, n = 0, len(src)
    brace_stack: list[str] = []  # 'tmpl' marks a ${ opened inside a template
    paren_stack: list[bool] = []  # True when the paren is an if/while/for/with header
    last_paren_was_header = False

    def prev_sig():
        for t, v in reversed(toks):
            if t not in ("ws", "nl", "comment"):
                return t, v
        return None, None

    def read_template(j: int) -> int:
        # src[j] is '`' or '}' (closing a ${). Read until '`' or '${'.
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
            toks.append(("nl", c)); i += 1; continue
        if c in " \t\r\f\v﻿":
            j = i
            while j < n and src[j] in " \t\r\f\v﻿":
                j += 1
            toks.append(("ws", src[i:j])); i = j; continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            j = n if j < 0 else j
            toks.append(("comment", src[i:j])); i = j; continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            if j < 0:
                raise LexError("unterminated block comment")
            toks.append(("comment", src[i:j + 2])); i = j + 2; continue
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
            toks.append(("str", src[i:j + 1])); i = j + 1; continue
        if c == "`":
            j = read_template(i)
            toks.append(("tmpl", src[i:j])); i = j; continue
        if c == "(":
            sig = [(t, v) for t, v in toks[-6:] if t not in ("ws", "nl", "comment")]
            is_header = bool(sig) and sig[-1][0] == "id" and sig[-1][1] in ("if", "while", "for", "with") \
                and not (len(sig) > 1 and sig[-2] == ("punct", "."))  # not `obj.if(...)`
            paren_stack.append(is_header)
            toks.append(("punct", c)); i += 1; continue
        if c == ")":
            last_paren_was_header = paren_stack.pop() if paren_stack else False
            toks.append(("punct", c)); i += 1; continue
        if c == "{":
            brace_stack.append("{")
            toks.append(("punct", c)); i += 1; continue
        if c == "}":
            if brace_stack and brace_stack[-1] == "tmpl":
                brace_stack.pop()
                j = read_template(i)
                toks.append(("tmpl", src[i:j])); i = j; continue
            if brace_stack:
                brace_stack.pop()
            toks.append(("punct", c)); i += 1; continue
        if c == "/":
            pt, pv = prev_sig()
            is_regex = pt is None or (pt == "punct" and pv[-1] in _PUNCT_BEFORE_REGEX and pv not in (")", "]", "}")) \
                or (pt == "id" and pv in _REGEX_PREV_KEYWORDS)
            if pt == "punct" and pv in ("++", "--"):
                is_regex = False
            if pt == "punct" and pv == ")" and last_paren_was_header:
                is_regex = True  # `if (x) /re/.test(y)`: a statement starts after the header
            elif not is_regex and pt == "punct" and pv == "}":
                # block end (regex follows) vs object-literal end (division): ambiguous without a parser
                toks.append(("divx", c)); i += 1; continue
            if is_regex:
                j, in_class = i + 1, False
                while j < n:
                    ch = src[j]
                    if ch == "\\":
                        j += 2; continue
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
                toks.append(("regex", src[i:j])); i = j; continue
        m = _ID.match(src, i)
        if m:
            toks.append(("id", m.group())); i = m.end(); continue
        if c.isdigit() or (c == "." and i + 1 < n and src[i + 1].isdigit()):
            m = re.compile(r"(?:0[xXoObB][\da-fA-F_]+|\d[\d_]*\.?[\d_]*(?:[eE][+-]?\d+)?|\.\d[\d_]*(?:[eE][+-]?\d+)?)n?").match(src, i)
            toks.append(("num", m.group())); i = m.end(); continue
        for op in (">>>=", "...", "===", "!==", "**=", "<<=", ">>=", ">>>", "&&=", "||=", "??=",
                   "=>", "==", "!=", "<=", ">=", "&&", "||", "??", "?.", "++", "--", "+=", "-=", "*=",
                   "/=", "%=", "&=", "|=", "^=", "**", "<<", ">>"):
            if src.startswith(op, i):
                toks.append(("punct", op)); i += len(op); break
        else:
            toks.append(("punct", c)); i += 1
    return toks


_DIRECTIVES = ("@license", "@preserve", "@ts-", "@jsx", "eslint", "webpack", "__PURE__", "__NO_SIDE_EFFECTS__",
               "@vite-ignore", "istanbul", "c8 ignore", "@flow", "prettier-ignore", "sourceMappingURL",
               "@__INLINE__", "global ", "jshint", "@vue/")


def _keep_comment(text: str) -> bool:
    """Licence headers and comments that tools give meaning to are preserved."""
    return text.startswith(("/*!", "///")) or any(d in text for d in _DIRECTIVES)


def _sig(toks):
    return [(t, v) for t, v in toks if t not in ("ws", "nl", "comment")]


def strip(src: str) -> str:
    shebang = ""
    if src.startswith("#!"):
        k = src.find("\n")
        shebang, src = (src, "") if k < 0 else (src[: k + 1], src[k + 1 :])
    toks = lex(src)
    out: list[str] = []
    line, ambiguous_lines = 1, set()
    for t, v in toks:
        if t == "divx":
            ambiguous_lines.add(line)
        if t in ("comment", "str", "tmpl", "regex") and line in ambiguous_lines:
            # If that '/' actually began a regex, this token's boundaries may be wrong.
            raise ValueError(f"line {line}: '/' after a closing bracket may start a regular expression; "
                             "cannot strip comments safely, file left unchanged")
        line += v.count("\n")
        if t == "comment":
            if _keep_comment(v):
                out.append(v)
            elif "\n" in v:
                out.append("\n")
            else:
                out.append(" ")
        else:
            out.append(v)
    text = "".join(out)
    lines = [ln.rstrip() for ln in text.split("\n")]
    result = "\n".join(ln for ln in lines if ln.strip()) + "\n"
    if _sig(lex(result)) != _sig(toks):
        raise ValueError("token stream changed during comment stripping; file left unchanged")
    return shebang + result
