# Optional source protection

`agentvault protect` is an **explicit, opt-in** tool for projects you own or are authorised to
transform. It produces a version of your source that is harder to read casually. Behaviour,
performance and tests are unchanged, and it is fully reversible.

It is *not* DRM or a security boundary. Determined readers can still analyse the code, and the
running program behaves exactly as before. Use it to reduce casual exposure of a distributed or
shared copy, never as your only protection for secrets. Secrets do not belong in source code.

## Safety rules (enforced, not just documented)

| Rule | How it is enforced |
|---|---|
| Never silent | The default writes a **copy** to `--out DIR`, which must be outside the repo or git-ignored. In-place mode needs `--in-place --yes` *and* a clean git working tree. |
| Canonical source always recoverable | Before any file is written, every file that will be transformed is stored byte-for-byte in an encrypted snapshot in the vault, with its SHA-256 and the identifier mapping. `verify` re-checks the snapshots. |
| Functionality preserved | `--test-cmd` must pass on the canonical tree **and** on the transformed tree. Tests (`tests/`, `test_*.py`, `*.spec.*`, …) are never transformed, because they are the oracle. |
| Performance preserved | `--bench-cmd` is timed `--bench-runs` times on both trees. The median must stay within `--perf-tolerance` (default 15%, plus 50 ms to absorb noise). |
| All-or-nothing | Everything is built and verified in a staging directory. On any failure nothing is applied and the snapshot is discarded. |
| No traps | Only semantics-preserving renames and strips. No runtime checks, licence locks, time bombs, network calls or new dependencies are ever introduced. |
| Edits are never discarded | `restore` puts back unmodified files byte-exact. A Python file edited after protection gets its original names back with the edits kept, or the restore reports a conflict. Other edited files are left alone unless you pass `--force-snapshot`. |

## Techniques: research summary and what is implemented

| Technique | Status | Notes |
|---|---|---|
| **Comment stripping** | ✅ Python and JS/TS | Python: re-emitted from the AST. JS/TS: a lexer aware of strings, templates and regexes. Shebangs, encoding lines, licence headers (`/*!`, `@license`) and tool directives (`/// <reference>`, `@ts-ignore`, `eslint`, `webpackChunkName`, `@__PURE__`, …) are kept. |
| **Minification (whitespace and layout)** | ✅ conservative | Python: normalised by `ast.unparse` (blank lines and comments removed). JS: trailing whitespace and blank lines removed, with **newlines preserved** so automatic semicolon insertion is unaffected. Full JS minification is better left to dedicated bundlers (esbuild, terser) in your build. |
| **Identifier obfuscation** | ✅ Python, provably local names only | Renames only variables that `symtable` proves local to a function. Never renames parameters (keyword callers), globals, attributes, class members, names captured by closures, or names bound by `import`/`def`/`class`/`match`. Disabled for any module that uses `locals`, `vars`, `eval`, `exec`, frame introspection or `inspect`. |
| **Docstring stripping** | ✅ opt-in (`--strip-docstrings`) | Off by default, because click, typer, FastAPI, argparse helpers, PLY and doctest read docstrings at runtime. It is also refused automatically for modules that mention `__doc__`. |
| **AST transformations** | ✅ framework | Every Python transform is an AST rewrite verified three ways: the output compiles; reversing the mapping on the re-parsed output gives an AST identical to the original; and the set of global and builtin names each scope references is unchanged, so a rename can never turn a local into a global lookup. |
| **Private semantic mappings** | ✅ | `{function qualname#occurrence: {original: obfuscated}}` is stored encrypted in the vault. `agentvault reveal FILE` lets authorised agents read protected files with their original names and comments. |
| **Build-time code generation** | ✅ as a pipeline step | `agentvault protect --out build/protected --test-cmd ...` is designed to run in a release build. The repository keeps the canonical source and only the build output is transformed. |
| Compile-time metaprogramming (e.g. Rust macros, C++ templates, Zig `comptime`) | 📝 documented, not implemented | These languages already ship compiled artefacts. For them, prefer release builds with stripped symbols (`strip`, `-s`, `panic=abort`, `-fvisibility=hidden`) over source transformation. |
| Renaming of public APIs, attributes, string-based reflection | ❌ deliberately not done | It cannot be proven safe without whole-program analysis, and it is the classic source of hidden runtime failures. |
| Control-flow flattening, opaque predicates, encryption of code at runtime | ❌ deliberately not done | They hurt performance and debuggability, and they behave like the fragile traps this project refuses to introduce. |

## Usage

```bash
# protected copy for distribution; the repository is untouched
agentvault protect --out ../myapp-protected \
  --test-cmd "python -m pytest -q" \
  --bench-cmd "python bench.py" --perf-tolerance 0.10

# preview what would change
agentvault protect --out /tmp/x --dry-run

# in place (clean git tree required); all-or-nothing
agentvault protect --in-place --yes --test-cmd "npm test"

# read a protected file with its original names and comments (owner or authorised agent)
agentvault reveal src/billing.py

# restore canonical source
agentvault restore --yes                       # latest run, in its original target
agentvault restore --run 20261123-101500-ab12cd --to ./restored --yes
agentvault restore --yes --force-snapshot      # discard edits made after protection
```

## Limitations

- Python obfuscation renames function locals only. Module-level names and public APIs stay readable.
- JS/TS support is comment and blank-line stripping only. JSX/TSX are not transformed. The lexer decides
  regex vs division like a JS tokenizer: after an `if`/`while`/`for` header `)` a regex follows, and after
  other `)` and after `]` it is division. After `}`, block end and object-literal end cannot be told apart
  without a parser, so a file with a `/` there followed by a string, template, regex or comment on the same
  line is refused and left unchanged.
- `.js`, `.mjs` and `.cjs` output is additionally checked with `node --check` when Node.js is installed. TypeScript is checked by
  token-stream equality only.
- Re-protecting an already protected tree is not supported. Restore first.
