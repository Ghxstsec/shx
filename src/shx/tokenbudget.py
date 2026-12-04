"""Token-aware output shaping.

Every byte that reaches an agent's context is expensive. This module is the
single place where raw terminal output becomes a bounded, deduplicated,
optionally filtered payload.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .util import strip_ansi

INTERESTING = re.compile(
    r"(?i)(error|warn|fail|denied|refused|not found|invalid|password|passwd|"
    r"secret|token|api[_-]?key|root|suid|sudo|capabilit|cron|uid=|gid=|"
    r"shell|kernel|exploit|vulnerab)"
)

# Internal exec markers must never reach an agent or the UI.
MARKER_RE = re.compile(r"__SHX_[BE]_[0-9a-f]{8}(?:_-?\d+)?__")

_MODES = {"tail", "head", "middle", "grep", "summary", "raw"}


@dataclass
class BudgetMeta:
    bytes_total: int
    lines_total: int
    bytes_shown: int
    truncated: bool
    mode: str


def _dedup(lines: list[str]) -> list[str]:
    out: list[str] = []
    prev: str | None = None
    count = 0
    for line in lines:
        if line == prev:
            count += 1
            continue
        if prev is not None:
            out.append(prev if count == 1 else f"{prev}   (x{count})")
        prev = line
        count = 1
    if prev is not None:
        out.append(prev if count == 1 else f"{prev}   (x{count})")
    return out


def _clip(text: str, budget: int, mode: str) -> tuple[str, bool]:
    raw = text.encode("utf-8", errors="replace")
    if len(raw) <= budget:
        return text, False

    if mode == "head":
        return raw[:budget].decode("utf-8", errors="ignore") + "\n[... shx: truncated ...]\n", True
    if mode == "tail":
        return "[... shx: truncated ...]\n" + raw[-budget:].decode("utf-8", errors="ignore"), True

    # middle: keep both ends, drop the boring center
    head = budget * 2 // 5
    tail = budget - head
    return (
        raw[:head].decode("utf-8", errors="ignore")
        + "\n[... shx: truncated ...]\n"
        + raw[-tail:].decode("utf-8", errors="ignore")
    ), True


def apply(
    text: str,
    budget: int,
    mode: str = "tail",
    pattern: str | None = None,
    *,
    strip: bool = True,
) -> tuple[str, BudgetMeta]:
    """Shape terminal output for an agent.

    ``mode`` is one of tail/head/middle/grep/summary/raw. ``grep`` requires a
    regex in ``pattern``.
    """
    if mode not in _MODES:
        mode = "tail"
    if strip:
        text = strip_ansi(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    lines = [line for line in lines if not MARKER_RE.search(line)]
    while lines and lines[-1] == "":
        lines.pop()

    total_bytes = len(text.encode("utf-8", errors="replace"))
    total_lines = len(lines)

    if mode == "grep":
        rx = re.compile(pattern or ".", re.IGNORECASE)
        matched = [ln for ln in lines if rx.search(ln)]
        body = "\n".join(_dedup(matched))
        if not matched:
            body = f"[... shx: no lines matched {pattern!r} ...]"
    elif mode == "summary":
        keep: list[str] = []
        for ln in lines:
            if INTERESTING.search(ln):
                keep.append(ln)
        if not keep:
            keep = lines[-20:]
        else:
            if lines:
                keep = lines[:2] + keep + lines[-2:]
        body = "\n".join(_dedup(keep))
    else:
        body = "\n".join(_dedup(lines))

    body, truncated = _clip(body, budget, "middle" if mode in {"grep", "summary"} else mode)
    if not truncated and mode in {"grep", "summary"} and total_bytes > budget:
        truncated = True

    shown = len(body.encode("utf-8", errors="replace"))
    footer = (
        f"\n[... shx: {total_bytes} bytes, {total_lines} lines, "
        f"showing {shown}, mode={mode} ...]"
    )
    if mode != "raw":
        body = body.rstrip("\n") + footer

    return body, BudgetMeta(
        bytes_total=total_bytes,
        lines_total=total_lines,
        bytes_shown=shown,
        truncated=truncated,
        mode=mode,
    )
