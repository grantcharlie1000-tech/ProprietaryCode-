"""Knowledge model: recording with de-duplication/provenance, staleness, and retrieval.

Design goals:
* **No duplicates** – identical content is merged; a stable ``key`` or an identical
  (kind, title) pair updates the existing entry instead of creating a new one.
* **No speculation by default** – entries carry ``confidence`` and ``verified``; unverified
  entries rank lower and are labelled. Low-confidence entries are hidden from context.
* **No outdated knowledge** – entries remember the hashes of the files they describe;
  ``sync`` flags them stale when those files change, and retrieval labels them.
* **Small context** – retrieval returns a ranked, deduplicated digest within a token budget.
"""

from __future__ import annotations

import hashlib
import math
import posixpath
import re
import secrets
import time
from pathlib import Path

from .secrets_scan import redact

KINDS = {
    "architecture": 1.3, "decision": 1.3, "convention": 1.3, "failure": 1.25, "build": 1.2,
    "test": 1.15, "debug": 1.15, "dependency": 1.05, "symbol": 1.0, "discovery": 1.0,
    "change": 0.85, "mapping": 0.8, "note": 0.9,
}
MAX_BODY = 4000
_TOKEN = re.compile(r"[^\W_]+")
_STOP = set("""a an and are as at be by for from has have in into is it its of on or that the
this to was were will with we you your should must can not do does how what when where which
why add fix make update use using new code file files function""".split())


def tokens(text: str) -> list[str]:
    out = []
    for raw in _TOKEN.findall(text or ""):
        parts = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])|\d+", raw) or [raw]
        for t in {raw.lower(), *(p.lower() for p in parts)}:
            if len(t) > 1 and t not in _STOP:
                out.append(t)
    return out


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", (s or "").strip().lower())


RESERVED_KEYS = {"auto:": "agentvault:indexer", "protect:": "owner"}


def norm_path(p: str) -> str:
    """Normalise a project-relative path; reject paths escaping the project root."""
    q = posixpath.normpath(p.replace("\\", "/"))
    while q.startswith("./"):
        q = q[2:]
    if q == ".." or q.startswith(("../", "/")) or re.match(r"^[A-Za-z]:", q):
        raise ValueError(f"path {p!r} is outside the project")
    return q


def content_hash(kind: str, title: str, body: str) -> str:
    return hashlib.sha256(f"{kind}\x00{_norm(title)}\x00{_norm(body)}".encode()).hexdigest()[:24]


def file_hash(root: Path, rel: str) -> str | None:
    p = root / rel
    try:
        return hashlib.sha256(p.read_bytes()).hexdigest()[:24]
    except OSError:
        return None


def record(doc: dict, *, kind: str, title: str, body: str, actor: str, root: Path | None = None,
           tags=None, paths=None, symbols=None, key: str | None = None, confidence: float | None = None,
           verified: bool = False, evidence: str | None = None, commit: str | None = None) -> dict:
    """Insert or merge an entry. Returns ``{"id", "action", "redactions"}``."""
    if kind not in KINDS:
        raise ValueError(f"unknown kind {kind!r}; choose from {', '.join(sorted(KINDS))}")
    title, f1 = redact(title.strip())
    body, f2 = redact(body.strip())
    evidence_r, f3 = redact(evidence or "")
    extra: list[str] = []

    def _clean(values):
        out = []
        for v in values or []:
            r, f = redact(str(v))
            extra.extend(f)
            out.append(r)
        return out

    tags, symbols = _clean(tags), _clean(symbols)
    if key:
        key, fk = redact(key)
        extra.extend(fk)
        for prefix, owner in RESERVED_KEYS.items():
            if key.startswith(prefix) and actor != owner:
                raise ValueError(f"keys starting with {prefix!r} are reserved for {owner}")
    f3 = f3 + extra
    if not title:
        raise ValueError("title must not be empty")
    if len(body) > MAX_BODY:
        body = body[:MAX_BODY] + " …[truncated]"
    if confidence is None:
        confidence = 0.9 if verified else 0.6
    confidence = max(0.0, min(1.0, float(confidence)))
    paths = sorted({norm_path(p) for p in (paths or []) if p})
    now = round(time.time(), 3)
    entries = doc.setdefault("entries", {})
    chash = content_hash(kind, title, body)
    hashes = {p: file_hash(root, p) for p in paths} if root else {}

    def _reserved_owned_by_other(e) -> bool:
        ek = e.get("key") or ""
        for prefix, owner in RESERVED_KEYS.items():
            if ek.startswith(prefix) and ek != key and actor != owner:
                return True
        return False

    target = None
    if key:
        target = next((e for e in entries.values() if e.get("key") == key and e["status"] != "superseded"), None)
    if target is None:
        target = next((e for e in entries.values() if e.get("hash") == chash and e["status"] != "superseded"
                       and not _reserved_owned_by_other(e)), None)
    if target is None:
        nt = _norm(title)
        target = next((e for e in entries.values()
                       if e["kind"] == kind and _norm(e["title"]) == nt and e["status"] != "superseded"
                       and not _reserved_owned_by_other(e)), None)

    prov = {"actor": actor, "at": now, "verified": verified, "evidence": evidence_r or None, "commit": commit}
    if target is not None:
        same = target.get("hash") == chash
        if not same:
            hist = target.setdefault("history", [])
            hist.append({"body": target["body"], "at": target["updated"], "by": target["provenance"][-1]["actor"]})
            del hist[:-5]
            target["body"] = body
            target["title"] = title
            target["hash"] = chash
            target["revision"] = target.get("revision", 1) + 1
        target["tags"] = sorted(set(target.get("tags", [])) | set(tags or []))
        target["paths"] = sorted(set(target.get("paths", [])) | set(paths))
        target["symbols"] = sorted(set(target.get("symbols", [])) | set(symbols or []))
        target["file_hashes"] = {**target.get("file_hashes", {}), **hashes}
        target["verified"] = target.get("verified", False) or verified
        target["confidence"] = max(confidence, target["confidence"]) if same else confidence
        target["stale"] = False
        target["status"] = "active"
        target["updated"] = now
        target["seen"] = target.get("seen", 1) + 1
        target["provenance"] = (target.get("provenance", []) + [prov])[-10:]
        if key:
            target["key"] = key
        return {"id": target["id"], "action": "unchanged" if same else "updated", "redactions": f1 + f2 + f3}

    eid = secrets.token_hex(5)
    entries[eid] = {
        "id": eid, "kind": kind, "title": title, "body": body, "tags": sorted(set(tags or [])),
        "paths": paths, "symbols": sorted(set(symbols or [])), "key": key, "hash": chash,
        "confidence": confidence, "verified": verified, "status": "active", "stale": False,
        "file_hashes": hashes, "created": now, "updated": now, "revision": 1, "seen": 1,
        "provenance": [prov],
    }
    return {"id": eid, "action": "created", "redactions": f1 + f2 + f3}


def forget(doc: dict, eid: str, actor: str, reason: str = "") -> bool:
    e = doc.get("entries", {}).get(eid)
    if not e:
        return False
    e["status"] = "superseded"
    e["provenance"].append({"actor": actor, "at": round(time.time(), 3), "forgot": reason or True})
    return True


def mark_stale(doc: dict, root: Path, changed: set[str] | None = None) -> list[str]:
    """Flag entries whose referenced files changed or vanished. Returns flagged ids."""
    flagged = []
    for e in doc.get("entries", {}).values():
        if e["status"] != "active" or e.get("stale") or not e.get("file_hashes"):
            continue
        for p, h in e["file_hashes"].items():
            if changed is not None and p not in changed:
                continue
            if not (root / p).exists() and (root / (p + ".avenc")).exists():
                continue  # encrypted at rest, not changed
            if file_hash(root, p) != h:
                e["stale"] = True
                flagged.append(e["id"])
                break
    return flagged


# ---------------------------------------------------------------------------- retrieval

def _entry_text(e: dict) -> list[str]:
    return (tokens(e["title"]) * 2 + tokens(e["body"]) + tokens(" ".join(e.get("tags", [])))
            + tokens(" ".join(e.get("paths", []))) + tokens(" ".join(e.get("symbols", []))))


def _safe_norm(p: str) -> str | None:
    try:
        return norm_path(p)
    except ValueError:
        return None


def search(doc: dict, query: str, paths=None, limit: int = 20, min_confidence: float = 0.3,
           include_stale: bool = True, kinds=None) -> list[tuple[float, dict]]:
    entries = [e for e in doc.get("entries", {}).values() if e["status"] == "active"
               and e["confidence"] >= min_confidence and (include_stale or not e.get("stale"))
               and (not kinds or e["kind"] in kinds)]
    if not entries:
        return []
    q = set(tokens(query))
    paths = [q for q in (_safe_norm(p) for p in (paths or [])) if q]
    docs = [(e, _entry_text(e)) for e in entries]
    n = len(docs)
    avgdl = sum(len(t) for _, t in docs) / n or 1.0
    df: dict[str, int] = {}
    for _, t in docs:
        for w in set(t):
            df[w] = df.get(w, 0) + 1
    now = time.time()
    scored = []
    for e, t in docs:
        tf: dict[str, int] = {}
        for w in t:
            tf[w] = tf.get(w, 0) + 1
        bm25 = 0.0
        for w in q:
            if w in tf:
                idf = math.log(1 + (n - df[w] + 0.5) / (df[w] + 0.5))
                bm25 += idf * tf[w] * 2.2 / (tf[w] + 1.2 * (0.25 + 0.75 * len(t) / avgdl))
        path_bonus = 0.0
        for p in paths:
            for ep in e.get("paths", []):
                if ep == p:
                    path_bonus += 3.0
                elif ep.rsplit("/", 1)[0] == p.rsplit("/", 1)[0]:
                    path_bonus += 0.75
        always = 0.6 if e["kind"] in ("convention", "architecture", "build") else 0.0
        base = bm25 + path_bonus + always
        if base <= 0:
            continue
        age_days = (now - e["updated"]) / 86400
        score = base * KINDS[e["kind"]] * (0.5 + e["confidence"]) * (1.15 if e.get("verified") else 1.0)
        score *= 0.6 if e.get("stale") else 1.0
        score *= 1.0 / (1.0 + age_days / 365)
        scored.append((score, e))
    scored.sort(key=lambda x: -x[0])
    return scored[:limit]


def render_entry(e: dict, full: bool = False) -> str:
    flags = []
    if e.get("stale"):
        flags.append("STALE: referenced files changed")
    if not e.get("verified"):
        flags.append(f"unverified, conf {e['confidence']:.1f}")
    by = e.get("provenance", [{}])[-1].get("actor", "?")
    flags.append(f"by {by}")
    head = f"- [{e['kind']}] {e['title']}" + f" ({'; '.join(flags)})" + f" #{e['id']}"
    body = e["body"] if full else (e["body"][:400] + ("…" if len(e["body"]) > 400 else ""))
    lines = [head]
    if body:
        lines.append("  " + body.replace("\n", "\n  "))
    if e.get("paths"):
        lines.append("  files: " + ", ".join(e["paths"][:6]))
    return "\n".join(lines)


def approx_tokens(s: str) -> int:
    return max(1, len(s) // 4)
