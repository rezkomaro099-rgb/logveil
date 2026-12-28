"""Conservative, local-only log cleaning primitives."""

from __future__ import annotations

import re

# ANSI CSI, OSC, and two-character escape sequences commonly emitted by terminals.
_ANSI_ESCAPE = re.compile(
    r"(?:\x1B\][^\x07]*(?:\x07|\x1B\\)|\x1B\[[0-?]*[ -/]*[@-~]|\x1B[@-_])"
)

# These patterns intentionally target named credential fields and recognizable token
# prefixes. They do not try to identify arbitrary sensitive-looking text.
_SECRET_FIELD = re.compile(
    r"(?i)(\b(?:api[-_ ]?key|access[-_ ]?key|secret(?:[-_ ]?key)?|password|passwd|token|auth(?:entication)?[-_ ]?token|private[-_ ]?key)\b\s*[:=]\s*)([\"']?)([^\s,;\]}\"']+)(\2)"
)
_BEARER = re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9._~+/=-]+)")
_AWS_ACCESS_KEY = re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,})\b")
_SLACK_TOKEN = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")


def strip_ansi(text: str) -> str:
    """Remove common ANSI terminal control sequences from *text*."""
    return _ANSI_ESCAPE.sub("", text)


def redact(text: str, replacement: str = "[REDACTED]") -> str:
    """Strip terminal escapes and redact a conservative set of credential forms.

    The function is deterministic and never performs I/O or network access. Pattern
    coverage is intentionally limited: callers should still review logs before sharing.
    """
    cleaned = strip_ansi(text)
    cleaned = _SECRET_FIELD.sub(lambda m: f"{m.group(1)}{m.group(2)}{replacement}{m.group(4)}", cleaned)
    cleaned = _BEARER.sub(lambda m: f"{m.group(1)}{replacement}", cleaned)
    cleaned = _AWS_ACCESS_KEY.sub(replacement, cleaned)
    cleaned = _GITHUB_TOKEN.sub(replacement, cleaned)
    cleaned = _SLACK_TOKEN.sub(replacement, cleaned)
    cleaned = _JWT.sub(replacement, cleaned)
    return cleaned
