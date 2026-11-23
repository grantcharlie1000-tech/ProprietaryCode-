"""Protection against accidental secret exposure.

Knowledge written by agents is scanned and likely secrets are redacted *before* it is
encrypted and stored, which greatly reduces the chance of echoing them back into an agent
context window or a backup. Pattern-based detection is best-effort, not a guarantee. The
indexer also skips files that conventionally hold secrets.
"""

from __future__ import annotations

import fnmatch
import math
import re

PATTERNS: list[tuple[str, re.Pattern]] = [
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----[\s\S]*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("slack-token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
    ("agentvault-token", re.compile(r"\bavt_[A-Za-z0-9_\-]{20,}")),
    ("bearer-token", re.compile(r"(?i)(?<=\bbearer\s)[A-Za-z0-9\-._~+/]{16,}=*")),
    ("basic-auth", re.compile(r"(?i)(?<=\bbasic\s)[A-Za-z0-9+/]{16,}=*")),
    ("url-credentials", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
]

_ASSIGN = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:password|passwd|passphrase|pass|pwd|secret|api[_-]?key|token|private[_-]?key|access[_-]?key|credentials?|auth)[A-Za-z0-9_]*)"
    r"(\s*[:=]\s*)([\"']?)((?(3)[^\"'\n]{6,}|[^\s\"',;]{6,}))(\3)"
)

SECRET_FILE_GLOBS = [
    ".env", ".env.*", "*.pem", "*.key", "*.p12", "*.pfx", "id_rsa*", "id_ed25519*", "*.keystore",
    "*.jks", "credentials*.json", "secrets.json", "secrets.y*ml", "*.secret", "*.secrets", ".npmrc", ".pypirc", ".netrc", "*.avtoken",
]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum(n / len(s) * math.log2(n / len(s)) for n in freq.values())


def redact(text: str) -> tuple[str, list[str]]:
    """Return ``(redacted_text, [finding types])``."""
    findings: list[str] = []
    for name, pat in PATTERNS:
        def _sub(m, name=name):
            findings.append(name)
            return f"[REDACTED:{name}]"

        text = pat.sub(_sub, text)

    def _assign(m):
        value = m.group(4)
        if value.startswith("[REDACTED") or value.lower() in {"none", "null", "true", "false"}:
            return m.group(0)
        if value.startswith(("$", "{", "<", "os.", "process.", "env")):
            return m.group(0)  # references to env vars/placeholders, not literals
        if _entropy(value) < 3.0 and not any(c.isdigit() for c in value):
            return m.group(0)
        findings.append("assigned-secret")
        return f"{m.group(1)}{m.group(2)}{m.group(3)}[REDACTED:assigned-secret]{m.group(5)}"

    text = _ASSIGN.sub(_assign, text)
    return text, findings


def is_secret_file(relpath: str) -> bool:
    name = relpath.replace("\\", "/").rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(name.lower(), g) for g in SECRET_FILE_GLOBS)
