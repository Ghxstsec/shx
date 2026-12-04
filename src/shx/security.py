"""Command policy: gate destructive actions proposed by an agent."""

from __future__ import annotations

import re

PATTERNS: list[tuple[str, str]] = [
    (r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+/(?:\s|$)", "recursive delete of /"),
    (r"rm\s+-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*\s+/(?:\s|$)", "recursive delete of /"),
    (r"\bmkfs(\.\w+)?\b", "filesystem format"),
    (r"\bdd\b[^\n]*of=/dev/", "raw write to a block device"),
    (r"(curl|wget)[^|\n]*\|\s*(sudo\s+)?(ba)?sh", "pipe-to-shell"),
    (r"\b(shutdown|reboot|halt|poweroff)\b", "host shutdown"),
    (r":\(\)\s*\{.*\};\s*:", "fork bomb"),
    (r"\bchmod\s+-R\s+777\s+/(?:\s|$)", "world-writable root"),
]

_COMPILED = [(re.compile(p, re.IGNORECASE), reason) for p, reason in PATTERNS]


def needs_approval(command: str, mode: str = "destructive") -> str | None:
    """Return a human-readable reason if ``command`` must be approved."""
    if mode == "never":
        return None
    if mode == "always":
        return "approval policy is 'always'"
    for regex, reason in _COMPILED:
        if regex.search(command):
            return reason
    return None
