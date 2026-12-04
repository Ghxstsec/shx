"""The ``exec`` primitive: marker + quiescence + explicit state machine.

This is the module that turns a byte stream into something an agent (especially
a small local model) can act on without guessing.
"""

from __future__ import annotations

import asyncio
import re
import secrets
import time

from .models import ExecResult
from .session import SECRET_PROMPT_RE, Session
from .tokenbudget import apply
from .util import decode, has_alt_screen, strip_ansi

# In-flight output ceiling for a single exec. The bus keeps its own (smaller)
# scrollback; this only bounds the per-call capture buffer.
MAX_CAPTURE = 4 * 1024 * 1024

PROMPT_RE = re.compile(r"(?m)^([^\r\n]{0,120}[$#>%])\s*$")
AWAITING_RE = re.compile(
    r"(?i)("
    r"(password|passphrase|passwd)\s*[:>]\s*$|"
    r"\[sudo\]\s*password\s+for\s+.*:|"
    r"\((y/n|yes/no)\)\s*$|"
    r"\[(y/n|yes/no)\]\s*$|"
    r"(continue|proceed|overwrite|confirm)\?.*$|"
    r"(login|username|user)\s*:\s*$|"
    r"^(mysql|sqlite|postgres|irb|>>>)\s*>?\s*$|"
    r"press\s+(any\s+key|enter)\s+to\s+continue"
    r")"
)


def _payload(session: Session, cmd: str, nonce: str, marker: bool) -> bytes:
    if not marker:
        return (cmd + "\n").encode()
    dialect = session.dialect
    if dialect in {"raw", "line"} and session.caps.posix:
        return (
            f"printf '\\n__SHX_B_{nonce}__\\n'; {cmd}; "
            f"printf '\\n__SHX_E_{nonce}_%s__\\n' \"$?\"\n"
        ).encode()
    if dialect == "cmd":
        return f"{cmd} & echo __SHX_E_{nonce}_%ERRORLEVEL%__\n".encode()
    if dialect == "powershell":
        return f'{cmd}; Write-Output "__SHX_E_{nonce}_$LASTEXITCODE__"\n'.encode()
    return (cmd + "\n").encode()


def _tail_text(buf: bytes, limit: int = 600) -> str:
    return strip_ansi(decode(buf[-limit:]))


async def execute(
    session: Session,
    cmd: str,
    *,
    timeout_ms: int | None = None,
    settle_ms: int | None = None,
    budget: int | None = None,
    mode: str = "tail",
    holder: str = "agent",
    marker: bool = True,
    use_lease: bool = True,
    quiet: bool = False,
) -> ExecResult:
    settings = session.settings
    timeout = (timeout_ms if timeout_ms is not None else settings.exec_timeout_ms) / 1000.0
    settle = (settle_ms if settle_ms is not None else settings.settle_ms) / 1000.0
    budget = budget if budget is not None else settings.budget

    acquired = False
    if use_lease:
        ok, lease = session.leases.acquire(session.id, holder, ttl=timeout + 3)
        if not ok:
            return ExecResult(
                session=session.id,
                state="busy",
                driver=lease.holder if lease else None,
                duration_ms=0,
            )
        acquired = True

    try:
        async with session.lock:
            nonce = secrets.token_hex(4)
            start_cursor = session.bus.cursor()
            # A new command means the previous prompt was answered or abandoned.
            session.disarm_secret()
            if quiet:
                session.quiet_out = True
            state = "running"
            try:
                await session.write(
                    _payload(session, cmd, nonce, marker),
                    actor=holder,
                    display=cmd,
                    internal=quiet,
                )

                marker_re = re.compile(rb"__SHX_E_" + nonce.encode() + rb"_(-?\d+)__")
                begin_re = re.compile(rb"__SHX_B_" + nonce.encode() + rb"__\r?\n")
                start = time.monotonic()
                last_data = start
                cursor = start_cursor
                buf = b""
                exit_code: int | None = None

                while True:
                    elapsed = time.monotonic() - start
                    if elapsed >= timeout:
                        break

                    events = await session.bus.wait_after(
                        cursor, timeout=min(0.05, timeout - elapsed)
                    )
                    if events:
                        for event in events:
                            if event.direction == "out":
                                buf += event.data
                        # A runaway command (`yes`, a huge build log) must not be
                        # able to pin the daemon's memory. The tail is what matters:
                        # the end marker and the final prompt are always there.
                        if len(buf) > MAX_CAPTURE:
                            buf = buf[-MAX_CAPTURE:]
                        cursor = events[-1].seq
                        last_data = time.monotonic()
                    else:
                        silence = time.monotonic() - last_data
                        tail = _tail_text(buf)
                        if buf and AWAITING_RE.search(tail) and silence >= settle:
                            state = "awaiting_input"
                            break
                        if buf and not marker and silence >= settle:
                            state = "idle"
                            break
                        if buf and marker and silence >= max(settle, 1.2):
                            state = "running"
                            break
                        if not buf and not marker and silence >= settle:
                            state = "idle"
                            break

                    match = marker_re.search(buf)
                    if match:
                        exit_code = int(match.group(1))
                        buf = buf[: match.start()]
                        state = "done"
                        break

                    if session.transport.at_eof():
                        state = "dead"
                        break
            finally:
                if quiet:
                    if state == "done":
                        await asyncio.sleep(0.10)
                    session.quiet_out = False

            begin = begin_re.search(buf)
            if begin is not None:
                buf = buf[begin.end() :]

            if exit_code is None and state == "running":
                tail = _tail_text(buf)
                if session.screen.is_tui or has_alt_screen(buf[-4000:]):
                    state = "tui"
                elif AWAITING_RE.search(tail):
                    state = "awaiting_input"
                elif PROMPT_RE.search(tail):
                    state = "idle"

            prompt_hint: str | None = None
            if state in {"awaiting_input", "tui"}:
                lines = [ln for ln in _tail_text(buf).splitlines() if ln.strip()]
                prompt_hint = lines[-1].strip() if lines else None

            # From here on, whatever the human types answers a secret prompt:
            # send it to the target, but never store or broadcast it.
            if prompt_hint and SECRET_PROMPT_RE.search(prompt_hint):
                session.arm_secret()

            text, meta = apply(
                decode(buf),
                budget,
                mode,
                strip=settings.strip_ansi,
            )

            session.store.touch_session(session.id)
            session.agent_bytes_sent += meta.bytes_shown
            return ExecResult(
                session=session.id,
                state=state,
                exit_code=exit_code,
                output=text,
                bytes_total=meta.bytes_total,
                lines_total=meta.lines_total,
                truncated=meta.truncated,
                cursor=cursor,
                duration_ms=int((time.monotonic() - start) * 1000),
                prompt_hint=prompt_hint,
                driver=holder,
            )
    finally:
        if acquired:
            session.leases.release(session.id, holder)


async def execute_many(
    session: Session,
    commands: list[str],
    *,
    timeout_ms: int | None = None,
    budget: int | None = None,
    holder: str = "agent",
) -> list[ExecResult]:
    results: list[ExecResult] = []
    for cmd in commands:
        results.append(
            await execute(session, cmd, timeout_ms=timeout_ms, budget=budget, holder=holder)
        )
    return results
