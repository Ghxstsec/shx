"""Small helpers: ids, ansi stripping, local IP detection, decoding."""

from __future__ import annotations

import re
import secrets
import socket
import time

ANSI_RE = re.compile(
    r"""
    \x1B(?:[@-Z\\-_]          # Fe escape sequences
    | \[[0-?]*[ -/]*[@-~]     # CSI
    | \][^\x07]*(?:\x07|\x1B\\)  # OSC
    )
    """,
    re.VERBOSE,
)

ALT_SCREEN_RE = re.compile(rb"\x1b\[\?(?:1049|47|1047)[hl]")


def now() -> float:
    return time.time()


def new_id(prefix: str = "sh") -> str:
    return f"{prefix}-{secrets.token_hex(3)}"


def strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")


def has_alt_screen(data: bytes) -> bool:
    return bool(ALT_SCREEN_RE.search(data))


def detect_lhost() -> str:
    """Best-effort local IP used to reach back from a target."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("1.1.1.1", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def safe_name(value: str, fallback: str = "session") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", value).strip("-")
    return cleaned or fallback


def human_bytes(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f}{unit}" if unit == "B" else f"{n:.1f}{unit}"
        n /= 1024
    return f"{n:.1f}TB"
