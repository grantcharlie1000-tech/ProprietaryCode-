"""Generate and automatically maintain the private Master Document (MASTER.md) outside Git.

Layout inside `<AGENTVAULT_HOME>/projects/<project-id>/`:
  - `MASTER.md`      : Comprehensive, scannable master map of the entire protected codebase.
  - `files/<slug>.md`: Per-file deep reference (original annotated source + full symbol/CFF map).
  - `manifest.json`  : Machine-readable hashes, moves, renames, CFF states, and post-edit ledger.
  - `snapshots/`     : Byte-exact canonical original files for lossless restoration.
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import time
from pathlib import Path

from .obfuscate import js_obf, python_obf
from .paths import IGNORE_DIRS, atomic_write_text, is_secret_file, secure_mkdir

_SYNC_BEGIN = "<!-- agentvault:sync:begin -->"
_SYNC_END = "<!-- agentvault:sync:end -->"


def _file_slug(rel: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9._-]+", "__", rel.replace("\\", "/"))
    h = hashlib.sha256(rel.encode("utf-8")).hexdigest()[:6]
    return f"{safe}-{h}.md"


def _md_code(text: str) -> str:
    return f"`{text.replace('`', '')}`"


def _write_per_file_doc(
    files_dir: Path,
    orig_rel: str,
    orig_source: str,
    orig_meta: dict,
    obf_rel: str | None,
    obf_rec: dict | None,
    shards_for_file: list[dict],
    all_records: dict[str, dict],
) -> str:
    slug = _file_slug(orig_rel)
    lang = orig_meta.get("lang", "text")
    fence = "python" if lang == "python" else ("typescript" if lang == "typescript" else "javascript")

    lines = [
        f"# File Map: `{orig_rel}`",
        "",
        f"- **Original path**: `{orig_rel}`",
        f"- **Current path in maze**: `{obf_rel or orig_rel}`" + (" *(relocated)*" if obf_rel and obf_rel != orig_rel else ""),
        f"- **Language**: `{lang}`",
        "",
    ]

    if shards_for_file:
        lines += [
            "## Extracted Labyrinth Shards",
            "",
            "| Original Function | Labyrinth File | Obfuscated Name |",
            "|---|---|---|",
        ]
        for sh in shards_for_file:
            lines.append(f"| `{sh['orig_name']}` | `{sh['shard_path']}` | `{sh['shard_name']}` |")
        lines.append("")

    # Symbol & Identifier Mappings (from the file itself + any shards holding its functions)
    rec = obf_rec or {}
    imp_renames = rec.get("import_renames", {})
    priv_renames = rec.get("private_renames", {})
    loc_renames = rec.get("local_renames", {})
    js_renames = rec.get("renames", {})

    if imp_renames or priv_renames or loc_renames or js_renames:
        lines += ["## Identifier & Import Mappings", ""]
        if imp_renames:
            lines += ["### Import Aliases", "", "| Original | Obfuscated |", "|---|---|"]
            for k, v in sorted(imp_renames.items()):
                lines.append(f"| `{k}` | `{v}` |")
            lines.append("")
        if priv_renames:
            lines += ["### Private Module Symbols", "", "| Original | Obfuscated |", "|---|---|"]
            for k, v in sorted(priv_renames.items()):
                lines.append(f"| `{k}` | `{v}` |")
            lines.append("")
        if loc_renames:
            lines += ["### Function-Local & Closure Variables", ""]
            for fn_key, lmap in sorted(loc_renames.items()):
                pairs = ", ".join(f"`{k}` -> `{v}`" for k, v in sorted(lmap.items()))
                lines.append(f"- **`{fn_key}`**: {pairs}")
            lines.append("")
        if js_renames:
            lines += ["### Local JS/TS Identifiers", "", "| Original | Obfuscated |", "|---|---|"]
            for k, v in sorted(js_renames.items()):
                lines.append(f"| `{k}` | `{v}` |")
            lines.append("")

    # Also include local renames and CFF maps from sharded functions!
    shard_cff_entries: list[tuple[str, str, dict]] = []
    for sh in shards_for_file:
        srec = all_records.get(sh["shard_path"], {})
        sname = sh["shard_name"]
        for fn_key, lmap in srec.get("local_renames", {}).items():
            if fn_key.startswith(sname + "#") or fn_key.startswith(sname + "."):
                lines.append(
                    f"- **Shard `{sh['shard_path']}` (`{sh['orig_name']}` as `{sname}`) locals**: "
                    + ", ".join(f"`{k}` -> `{v}`" for k, v in sorted(lmap.items()))
                )
        for fn_key, cff_info in srec.get("cff", {}).items():
            if fn_key.startswith(sname + "#") or fn_key.startswith(sname + "."):
                shard_cff_entries.append((f"{sh['orig_name']} (`{sh['shard_path']}:{sname}`)", fn_key, cff_info))

    cff_direct = rec.get("cff", {})
    if cff_direct or shard_cff_entries:
        lines += ["", "## Control-Flow Flattening State Maps", ""]
        for fn_key, info in sorted(cff_direct.items()):
            lines.append(f"### `{fn_key}` (state var `{info['state_var']}`, entry `{info['entry']}`, exit `{info['exit']}`)")
            lines.append("")
            lines += ["| State ID | Original Logical Step |", "|---|---|"]
            for sid, desc in info.get("states", {}).items():
                lines.append(f"| `{sid}` | {desc.replace('|', '\\|')} |")
            lines.append("")
        for label, _, info in shard_cff_entries:
            lines.append(f"### {label} (state var `{info['state_var']}`, entry `{info['entry']}`, exit `{info['exit']}`)")
            lines.append("")
            lines += ["| State ID | Original Logical Step |", "|---|---|"]
            for sid, desc in info.get("states", {}).items():
                lines.append(f"| `{sid}` | {desc.replace('|', '\\|')} |")
            lines.append("")

    # Original Comments & Docstrings
    docs = orig_meta.get("docstrings", [])
    comments = orig_meta.get("comments", [])
    if docs or comments:
        lines += ["## Preserved Docstrings & Comments", ""]
        for d in docs:
            lines.append(f"- **Docstring `{d['scope']}` (L{d['line']})**: {d['text'].splitlines()[0]}")
            if len(d["text"].splitlines()) > 1:
                lines += ["", "  ```text", *[f"  {ln}" for ln in d["text"].splitlines()], "  ```", ""]
        for c in comments:
            lines.append(f"- **Comment `{c['scope']}` (L{c['line']})**: `{c['text']}`")
        lines.append("")

    # Full Original Canonical Source (so authorised agents can read exact original intent instantly!)
    lines += [
        "## Original Annotated Source (Canonical Reference)",
        "",
        f"```{fence}",
        orig_source.rstrip("\n"),
        "```",
        "",
    ]

    atomic_write_text(files_dir / slug, "\n".join(lines), private=True)
    return slug


def generate(
    vault_dir: Path,
    manifest: dict,
    orig_meta: dict[str, dict],
    originals: dict[str, bytes],
) -> Path:
    """Generate `MASTER.md` and per-file `files/*.md` maps inside `vault_dir` (outside Git)."""
    secure_mkdir(vault_dir)
    files_dir = vault_dir / "files"
    secure_mkdir(files_dir)

    relocated_by_orig = {m["orig_path"]: m for m in manifest.get("relocated_modules", [])}
    shards_by_orig: dict[str, list[dict]] = {}
    for sh in manifest.get("sharded_functions", []):
        shards_by_orig.setdefault(sh["orig_path"], []).append(sh)

    all_records = manifest.get("files", {})
    per_file_slugs: dict[str, str] = {}
    for orig_rel in sorted(originals.keys()):
        reloc = relocated_by_orig.get(orig_rel)
        obf_rel = reloc["new_path"] if reloc else orig_rel
        obf_rec = all_records.get(obf_rel)
        slug = _write_per_file_doc(
            files_dir,
            orig_rel,
            originals[orig_rel].decode("utf-8", errors="replace"),
            orig_meta.get(orig_rel, {}),
            obf_rel,
            obf_rec,
            shards_by_orig.get(orig_rel, []),
            all_records,
        )
        per_file_slugs[orig_rel] = slug

    # Store slug lookup in manifest for fast auto-sync later
    manifest["file_docs"] = per_file_slugs
    atomic_write_text(vault_dir / "manifest.json", json.dumps(manifest, indent=2) + "\n", private=True)

    proj_name = Path(manifest["root"]).name
    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(manifest["created"]))
    ver = manifest.get("verification", {})
    cmds = manifest.get("commands", {})

    lines = [
        f"# AgentVault Private Master Map — `{proj_name}`",
        "",
        "> **PRIVATE LOCAL DOCUMENT — OUTSIDE GIT.**",
        "> This document is the complete map to the obfuscated codebase. **NEVER** copy its contents,",
        "> original names, comments, or mappings into the public repository, commit messages, or PRs.",
        "",
        "## 1. Agent Operating Protocol (Mandatory)",
        "",
        "1. **Consult this map BEFORE reading or editing obfuscated files.** Look up the file in Section 3",
        "   and open its linked deep sheet in `files/` to see the exact original annotated code, variable",
        "   mappings, shard locations, and Control-Flow Flattening (CFF) state tables.",
        "2. **Edit the maze in place, preserving obfuscated style:**",
        "   - Do **NOT** revert obfuscated identifiers, import aliases, or labyrinth shards back to readable names.",
        "   - Do **NOT** add explanatory comments or docstrings to public obfuscated files.",
        "   - Use opaque short names (e.g., `_v9k`, `_f4m`) for any new local variables or internal helpers.",
        "3. **Update this Master Map AFTER every modification:**",
        "   - Record what you changed, any new symbols/states, and why in the **Living Change Log** below",
        "     (and let the automatic sync refresh file hashes and symbol tables).",
        "4. **Verify** changes with the project's real test command listed below.",
        "",
        "## 2. Project Overview & Verification",
        "",
        f"- **Repository root**: `{manifest['root']}`",
        f"- **Protected target**: `{manifest['target']}` (`{manifest['mode']}`)",
        f"- **Protection run**: `{manifest['run_id']}` at `{ts}` (level: `{manifest['level']}`)",
        f"- **Private vault dir**: `{vault_dir}`",
    ]
    if cmds:
        lines.append("- **Detected commands**: " + "; ".join(f"**{k}**: `{v}`" for k, v in sorted(cmds.items())))
    if "tests" in ver:
        t = ver["tests"]
        lines.append(
            f"- **Functional tests**: PASSED (`{t['cmd']}`, baseline `{t['baseline_s']}s` vs protected `{t['protected_s']}s`)"
        )
    if "benchmark" in ver:
        b = ver["benchmark"]
        lines.append(
            f"- **Runtime benchmark**: `{b['protected_s']}s` vs baseline `{b['baseline_s']}s` "
            f"(`{b['overhead_pct']:+.1f}%`, tolerance `+{b['tolerance_pct']}%`)"
        )
    lines.append("")

    # Section 3: Architecture & File/Shard Map
    lines += [
        "## 3. Architecture & File Restructuring Map",
        "",
        "| Original File | Current Maze Location | Shards / Role | Deep Sheet |",
        "|---|---|---|---|",
    ]
    for orig_rel in sorted(originals.keys()):
        reloc = relocated_by_orig.get(orig_rel)
        cur_loc = reloc["new_path"] if reloc else orig_rel
        shs = shards_by_orig.get(orig_rel, [])
        if reloc:
            role = f"Relocated (`{reloc['orig_module']}` -> `{reloc['new_module']}`)"
        elif shs:
            shard_files = sorted({s["shard_path"] for s in shs})
            role = f"Facade + {len(shs)} sharded fn(s) in " + ", ".join(f"`{x}`" for x in shard_files)
        else:
            role = "Obfuscated in place"
        slug = per_file_slugs[orig_rel]
        lines.append(f"| `{orig_rel}` | `{cur_loc}` | {role} | [files/{slug}](files/{slug}) |")
    lines.append("")

    if manifest.get("sharded_functions"):
        lines += [
            "### Cross-File Function Shard Ledger",
            "",
            "| Original Location | Original Function | Labyrinth Shard | Obfuscated Function |",
            "|---|---|---|---|",
        ]
        for sh in manifest["sharded_functions"]:
            lines.append(
                f"| `{sh['orig_path']}` | `{sh['orig_name']}` | `{sh['shard_path']}` | `{sh['shard_name']}` |"
            )
        lines.append("")

    # Section 4: Architecture, Symbols & Dependency Graph
    lines += ["## 4. Original Architecture, Symbols & Dependencies", ""]
    for orig_rel in sorted(originals.keys()):
        om = orig_meta.get(orig_rel, {})
        syms = om.get("symbols", [])
        imps = om.get("imports", [])
        lines.append(f"### `{orig_rel}`" + (" *(entrypoint)*" if om.get("has_main") else ""))
        if imps:
            lines.append("- **Imports**: " + ", ".join(f"`{i}`" for i in imps[:20]))
        if syms:
            for s in syms:
                doc_s = f" — {s['doc']}" if s.get("doc") else ""
                sig_s = s.get("sig", "")
                lines.append(f"- `{s['kind']}` **`{s['qualname']}{sig_s}`** (L{s['line']}){doc_s}")
        else:
            lines.append("- *(module-level script / re-exports)*")
        lines.append("")

    # Section 5: Master Identifier & Import Alias Summary
    lines += ["## 5. Key Identifier, Import & CFF Mappings", ""]
    any_cff = False
    for path_key, rec in sorted(all_records.items()):
        imp_r = rec.get("import_renames", {})
        priv_r = rec.get("private_renames", {})
        loc_r = rec.get("local_renames", {})
        js_r = rec.get("renames", {})
        cff = rec.get("cff", {})
        if not (imp_r or priv_r or loc_r or js_r or cff):
            continue
        lines.append(f"### `{path_key}`")
        if imp_r:
            lines.append("- **Import aliases**: " + ", ".join(f"`{k}`=`{v}`" for k, v in sorted(imp_r.items())))
        if priv_r:
            lines.append("- **Private symbols**: " + ", ".join(f"`{k}`=`{v}`" for k, v in sorted(priv_r.items())))
        if loc_r:
            for fn_k, m in sorted(loc_r.items()):
                lines.append(f"- **Locals `{fn_k}`**: " + ", ".join(f"`{k}`=`{v}`" for k, v in sorted(m.items())))
        if js_r:
            lines.append("- **JS/TS locals**: " + ", ".join(f"`{k}`=`{v}`" for k, v in sorted(js_r.items())))
        if cff:
            any_cff = True
            for fn_k, info in sorted(cff.items()):
                states_s = "; ".join(f"`{sid}`: {desc}" for sid, desc in info.get("states", {}).items())
                lines.append(f"- **CFF `{fn_k}`** (var `{info['state_var']}`, start `{info['entry']}`): {states_s}")
        lines.append("")
    if not any_cff:
        lines.append("*(No functions required Control-Flow Flattening in this run.)*\n")

    # Section 6: Preserved Comments & Docstrings Index
    lines += ["## 6. Preserved Comments & Docstrings Index", ""]
    comment_count = 0
    for orig_rel in sorted(originals.keys()):
        om = orig_meta.get(orig_rel, {})
        docs = om.get("docstrings", [])
        comms = om.get("comments", [])
        if not docs and not comms:
            continue
        lines.append(f"### `{orig_rel}`")
        for d in docs:
            comment_count += 1
            body = " ".join(ln.strip() for ln in d["text"].splitlines() if ln.strip())[:400]
            lines.append(f"- `[doc]` **`{d['scope']}`** (L{d['line']}): {body}")
        for c in comms:
            comment_count += 1
            lines.append(f"- `[#]` **`{c['scope']}`** (L{c['line']}): `{c['text']}`")
        lines.append("")
    if comment_count == 0:
        lines.append("*(No comments or docstrings were present in the original source.)*\n")

    # Section 7: Living Change Log (automatically maintained by AgentVault sync hooks & agents)
    lines += [
        "## 7. Living Change Log & Post-Protection Sync",
        "",
        _SYNC_BEGIN,
        "*(No post-protection edits recorded yet. Agents and automatic hooks update this section whenever protected files change.)*",
        _SYNC_END,
        "",
    ]

    master_path = vault_dir / "MASTER.md"
    atomic_write_text(master_path, "\n".join(lines), private=True)
    return master_path


def _detect_public_comment_leaks(path: Path, lang: str) -> list[str]:
    """Detect newly introduced comments in an edited obfuscated file."""
    try:
        src = path.read_text(encoding="utf-8")
    except OSError:
        return []
    if lang == "python":
        meta = python_obf.extract_python_metadata(src, str(path))
        return [f"L{c['line']}: {c['text'][:80]}" for c in meta["comments"][:10]]
    if lang in ("javascript", "typescript"):
        meta = js_obf.extract_js_metadata(src, str(path))
        return [f"L{c['line']}: {c['text'][:80]}" for c in meta["comments"][:10]]
    return []


def _extract_current_symbols(path: Path, lang: str) -> list[str]:
    try:
        src = path.read_text(encoding="utf-8")
    except OSError:
        return []
    if lang == "python":
        meta = python_obf.extract_python_metadata(src, str(path))
        return [f"{s['kind']} {s['qualname']}{s.get('sig', '')}" for s in meta["symbols"]]
    if lang in ("javascript", "typescript"):
        meta = js_obf.extract_js_metadata(src, str(path))
        return [f"{s['kind']} {s['qualname']}{s.get('sig', '')}" for s in meta["symbols"]]
    return []


def sync_after_edit(vault_dir: Path, repo_root: Path, *, note: str | None = None) -> dict:
    """Automatically detect post-protection edits in ``repo_root`` and update ``MASTER.md`` + ``manifest.json``."""
    manifest_file = vault_dir / "manifest.json"
    master_file = vault_dir / "MASTER.md"
    if not manifest_file.exists() or not master_file.exists():
        return {"synced": False, "reason": "no active manifest"}

    manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
    if manifest.get("status") != "active":
        return {"synced": False, "reason": "project not actively protected"}

    target = Path(manifest.get("target") or repo_root).resolve()
    file_records = manifest.get("files", {})
    modified: list[dict] = []
    missing: list[str] = []
    added: list[dict] = []
    comment_warnings: list[str] = []

    known_paths = set(file_records.keys()) | set(manifest.get("created_files", []))

    for rel, rec in sorted(file_records.items()):
        p = target / rel
        if not p.exists():
            missing.append(rel)
            continue
        cur_bytes = p.read_bytes()
        cur_sha = hashlib.sha256(cur_bytes).hexdigest()
        if cur_sha != rec.get("obf_sha"):
            lang = rec.get("lang", "python")
            syms = _extract_current_symbols(p, lang)
            leaks = _detect_public_comment_leaks(p, lang)
            if leaks:
                comment_warnings.extend(f"`{rel}` {lk}" for lk in leaks)
            modified.append({
                "path": rel,
                "lang": lang,
                "sha": cur_sha[:16],
                "size": len(cur_bytes),
                "symbols": syms[:25],
                "comment_leaks": leaks,
            })

    # Detect newly created source files outside tests
    for dp, dns, fns in os.walk(target):
        dns[:] = [d for d in dns if d not in IGNORE_DIRS and not d.startswith(".")]
        for fn in fns:
            rel = os.path.relpath(os.path.join(dp, fn), target).replace("\\", "/")
            if rel in known_paths or is_secret_file(rel):
                continue
            ext = os.path.splitext(rel)[1].lower()
            if ext not in (".py", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts"):
                continue
            parts = rel.split("/")
            if any(x in ("tests", "test", "__tests__", "spec") for x in parts[:-1]) or fn.startswith("test_"):
                continue
            lang = "python" if ext == ".py" else ("typescript" if ext.startswith(".t") else "javascript")
            p = target / rel
            leaks = _detect_public_comment_leaks(p, lang)
            if leaks:
                comment_warnings.extend(f"`{rel}` {lk}" for lk in leaks)
            added.append({
                "path": rel,
                "lang": lang,
                "symbols": _extract_current_symbols(p, lang)[:25],
                "comment_leaks": leaks,
            })

    ts = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    post_edits = manifest.get("post_edits", [])
    if modified or added or missing or note:
        post_edits.append({
            "timestamp": ts,
            "modified": [m["path"] for m in modified],
            "added": [a["path"] for a in added],
            "missing": missing,
            "note": note or "",
        })
        # Keep latest 50 sync entries
        manifest["post_edits"] = post_edits[-50:]
        atomic_write_text(manifest_file, json.dumps(manifest, indent=2) + "\n", private=True)

    # Rebuild the auto-synced section of MASTER.md cleanly
    sync_lines = [f"*Last automatic sync: `{ts}`*", ""]
    if not modified and not added and not missing:
        sync_lines.append("- Working tree matches the obfuscated protection baseline (0 drifted files).")
    else:
        if modified:
            sync_lines.append(f"### Modified Protected Files ({len(modified)})")
            for m in modified:
                sym_str = ", ".join(f"`{s}`" for s in m["symbols"][:8]) or "*(no top-level symbols)*"
                sync_lines.append(f"- **`{m['path']}`** (`sha:{m['sha']}`, {m['size']} B) — current symbols: {sym_str}")
            sync_lines.append("")
        if added:
            sync_lines.append(f"### Newly Added Source Files ({len(added)})")
            for a in added:
                sym_str = ", ".join(f"`{s}`" for s in a["symbols"][:8]) or "*(module)*"
                sync_lines.append(f"- **`{a['path']}`** (`{a['lang']}`) — symbols: {sym_str}")
            sync_lines.append("")
        if missing:
            sync_lines.append("### Removed Protected Files")
            for rel in missing:
                sync_lines.append(f"- `{rel}`")
            sync_lines.append("")
    if comment_warnings:
        sync_lines += [
            "### Warning: Comments Detected in Public Maze",
            "The following comments were found in edited public source files — move their explanation here and strip them from public code:",
            *[f"- {w}" for w in comment_warnings[:15]],
            "",
        ]
    if post_edits:
        sync_lines += ["### Edit History", ""]
        for entry in post_edits[-15:]:
            parts = []
            if entry["modified"]:
                parts.append("modified: " + ", ".join(f"`{x}`" for x in entry["modified"]))
            if entry["added"]:
                parts.append("added: " + ", ".join(f"`{x}`" for x in entry["added"]))
            if entry["missing"]:
                parts.append("removed: " + ", ".join(f"`{x}`" for x in entry["missing"]))
            if entry.get("note"):
                parts.append(f"note: {entry['note']}")
            sync_lines.append(f"- `{entry['timestamp']}` — " + ("; ".join(parts) or "sync"))
        sync_lines.append("")

    # Also append live edit diff notes into each modified file's deep sheet!
    file_docs = manifest.get("file_docs", {})
    relocated_by_new = {m["new_path"]: m["orig_path"] for m in manifest.get("relocated_modules", [])}
    files_dir = vault_dir / "files"
    for m in modified:
        orig_rel = relocated_by_new.get(m["path"], m["path"])
        slug = file_docs.get(orig_rel)
        if slug and (files_dir / slug).exists():
            doc_p = files_dir / slug
            doc_txt = doc_p.read_text(encoding="utf-8")
            marker = "\n<!-- agentvault:file-sync:begin -->"
            if marker in doc_txt:
                doc_txt = doc_txt.split(marker, 1)[0]
            doc_txt += (
                f"{marker}\n\n## Live Post-Protection Edit Snapshot (`{ts}`)\n\n"
                f"- Current file: `{m['path']}` (`sha:{m['sha']}`)\n"
                f"- Current symbols: {', '.join(f'`{s}`' for s in m['symbols']) or '*(none)*'}\n"
                f"<!-- agentvault:file-sync:end -->\n"
            )
            atomic_write_text(doc_p, doc_txt, private=True)

    master_txt = master_file.read_text(encoding="utf-8")
    new_block = f"{_SYNC_BEGIN}\n" + "\n".join(sync_lines).rstrip() + f"\n{_SYNC_END}"
    if _SYNC_BEGIN in master_txt and _SYNC_END in master_txt:
        master_txt = re.sub(
            re.escape(_SYNC_BEGIN) + r".*?" + re.escape(_SYNC_END),
            lambda _: new_block,
            master_txt,
            flags=re.S,
        )
    else:
        master_txt = master_txt.rstrip() + "\n\n## 7. Living Change Log & Post-Protection Sync\n\n" + new_block + "\n"
    atomic_write_text(master_file, master_txt, private=True)

    return {
        "synced": True,
        "master_doc": str(master_file),
        "modified": [m["path"] for m in modified],
        "added": [a["path"] for a in added],
        "missing": missing,
        "comment_warnings": comment_warnings,
    }
