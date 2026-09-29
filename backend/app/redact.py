"""Secret redaction: every secret-looking value becomes its first 4 chars + '****'."""

import re

# (pattern, group that holds the secret; 0 = whole match)
_RULES = [
    (re.compile(r"-----BEGIN[A-Z ]*PRIVATE KEY-----.*?-----END[A-Z ]*PRIVATE KEY-----", re.S), 0),
    (re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{20,}"), 0),
    (re.compile(r"\bcst_[A-Za-z0-9_-]{20,}"), 0),  # CommitShield CI token
    (re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), 0),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"), 0),
    (re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]*"), 0),  # JWT
    (re.compile(r"(?i)\bbearer\s+([\w.~+/=-]{8,})"), 1),
    (re.compile(r"://[^:/@\s]+:([^@\s/]+)@"), 1),  # password in a URL
    (
        re.compile(
            r"""(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)"""
            r"""["']?\s*[:=]\s*["']?([^\s"',;&]+)"""
        ),
        1,
    ),
]


_SENSITIVE_KEY = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization")


def redact_obj(value):
    """Redact every string in a JSON-like structure; values under secret-sounding keys are masked outright."""
    if isinstance(value, dict):
        return {k: mask(str(v)) if _SENSITIVE_KEY.search(str(k)) and v else redact_obj(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_obj(v) for v in value]
    return redact(value) if isinstance(value, str) else value


def mask(value: str) -> str:
    return value[:4] + "****"


def redact(text: str) -> str:
    # Collect spans from every rule on the original text, merge overlaps, mask once.
    spans = sorted(m.span(g) for pattern, g in _RULES for m in pattern.finditer(text))
    merged: list[list[int]] = []
    for start, end in spans:
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    out, pos = [], 0
    for start, end in merged:
        out += [text[pos:start], mask(text[start:end])]
        pos = end
    return "".join(out) + text[pos:]
