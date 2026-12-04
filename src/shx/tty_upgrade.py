"""Upgrade a dumb reverse shell into a real PTY, automatically.

The classic manual dance (Ctrl-Z, stty raw, stty rows/cols, fg) is not needed:
the broker owns the socket and knows the viewport, so it performs the local
half itself.
"""

from __future__ import annotations

import asyncio

from .exec_engine import execute
from .probe import probe
from .session import Session


def _ladder(session: Session) -> list[tuple[str, str]]:
    caps = session.caps
    methods: list[tuple[str, str]] = []
    if caps.has.get("python3"):
        methods.append(("python3", """python3 -c 'import pty;pty.spawn("/bin/bash")'"""))
    if caps.has.get("python"):
        methods.append(("python", """python -c 'import pty;pty.spawn("/bin/bash")'"""))
    if caps.has.get("script"):
        methods.append(("script", "script -qc /bin/bash /dev/null"))
    if caps.has.get("socat"):
        methods.append(
            ("socat", "socat exec:'bash -li',pty,stderr,setsid,sigint,sane")
        )
    return methods


async def _set_winsize(session: Session, cols: int, rows: int) -> None:
    await execute(
        session,
        f"export TERM=xterm-256color; stty rows {rows} cols {cols}",
        timeout_ms=3000,
        settle_ms=300,
        holder="shx",
        marker=False,
        use_lease=False,
    )


async def upgrade(session: Session, cols: int = 160, rows: int = 40) -> dict:
    if not session.caps.probed:
        await probe(session)

    if session.caps.tty:
        await _set_winsize(session, cols, rows)
        return {"state": "already_tty", "tty": True}

    methods = _ladder(session)
    if not methods:
        return {
            "state": "no_method",
            "tried": [],
            "hint": "no python/python3/script/socat found on target",
        }

    tried: list[str] = []
    for name, command in methods:
        tried.append(name)
        await execute(
            session,
            command,
            timeout_ms=3500,
            settle_ms=700,
            holder="shx",
            marker=False,
            use_lease=False,
        )
        await asyncio.sleep(0.3)
        check = await execute(
            session,
            "tty",
            timeout_ms=2500,
            settle_ms=300,
            holder="shx",
            marker=False,
            use_lease=False,
            budget=512,
        )
        if "/dev/pts" in check.output or "/dev/tty" in check.output:
            session.caps.tty = True
            await _set_winsize(session, cols, rows)
            return {
                "state": "upgraded",
                "method": name,
                "tried": tried,
                "tty": True,
                "output": check.output.strip(),
            }

    return {
        "state": "failed",
        "tried": tried,
        "hint": "target accepted the command but still reports no tty",
    }
