"""Run arsenal tools and query their output without flooding the agent."""

from __future__ import annotations

import shlex

from ..exec_engine import execute
from ..models import ExecResult
from ..session import Session
from .delivery import Delivery
from .registry import Registry, Tool


def output_path(tool: Tool, session_id: str) -> str:
    """Session-scoped remote output file so concurrent shells don't collide."""
    if tool.os == "windows":
        return f"%TEMP%\\shx-{session_id}-{tool.id}.out"
    return f"/tmp/.shx-{session_id}-{tool.id}.out"


def done_path(remote_path: str) -> str:
    return f"{remote_path}.done"


async def run_tool(
    session: Session,
    tool: Tool,
    registry: Registry,
    delivery: Delivery,
    args: str | None = None,
    budget: int | None = None,
) -> dict:
    info = await delivery.deliver(session, tool)
    dest = info["dest"]
    command = tool.default_cmd.format(path=dest)
    if args:
        command += " " + args

    if tool.background:
        output_file = output_path(tool, session.id)
        done_file = done_path(output_file)
        if tool.os == "windows":
            wrapped = (
                f'del /f /q "{done_file}" 2>nul & '
                f'start /b cmd /c "({command} > "{output_file}" 2>&1) '
                f'& echo %ERRORLEVEL% > "{done_file}""'
            )
        else:
            wrapped = (
                f"rm -f {shlex.quote(done_file)}; "
                f"chmod +x {shlex.quote(dest)} 2>/dev/null; "
                f"( {command} > {shlex.quote(output_file)} 2>&1; "
                f"printf '%s\\n' \"$?\" > {shlex.quote(done_file)} ) "
                f"</dev/null >/dev/null 2>&1 & echo shx_pid:$!"
            )
        result = await execute(
            session,
            wrapped,
            timeout_ms=8000,
            settle_ms=400,
            holder="shx",
            use_lease=False,
            quiet=True,
            budget=1024,
        )
        return {
            "state": "started",
            "artifact": output_file,
            "done_file": done_file,
            "delivery": info,
            "output": result.output,
            "hint": f"use shx_grep with artifact={output_file!r}",
        }

    if tool.os != "windows":
        command = f"chmod +x {shlex.quote(dest)} 2>/dev/null; {command}"

    result = await execute(
        session,
        command,
        timeout_ms=tool.timeout_ms,
        settle_ms=800,
        holder="shx",
        use_lease=False,
        budget=budget,
    )
    return {
        "state": result.state,
        "exit_code": result.exit_code,
        "output": result.output,
        "artifact": None,
        "delivery": info,
    }


async def artifact_status(session: Session, remote_path: str) -> dict:
    """Check whether a background arsenal job has finished and how much it wrote."""
    q_out = shlex.quote(remote_path)
    q_done = shlex.quote(done_path(remote_path))
    command = (
        f"if [ -f {q_done} ]; then "
        f"printf 'DONE:%s\\n' \"$(cat {q_done} 2>/dev/null | head -n 1)\"; "
        f"else echo RUNNING; fi; "
        f"wc -l -c {q_out} 2>/dev/null || echo '0 0'"
    )
    result = await execute(
        session,
        command,
        timeout_ms=8000,
        settle_ms=300,
        holder="shx",
        use_lease=False,
        quiet=True,
        budget=512,
    )
    done = False
    exit_code: int | None = None
    lines = 0
    num_bytes = 0
    for raw in result.output.splitlines():
        line = raw.strip()
        if line.startswith("DONE:"):
            done = True
            code_str = line[5:].strip()
            if code_str.lstrip("-").isdigit():
                exit_code = int(code_str)
        elif line and line != "RUNNING":
            parts = line.split()
            if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
                lines = int(parts[0])
                num_bytes = int(parts[1])
    return {
        "artifact": remote_path,
        "done": done,
        "exit_code": exit_code,
        "lines": lines,
        "bytes": num_bytes,
    }


async def grep_artifact(
    session: Session,
    remote_path: str,
    pattern: str,
    *,
    max_lines: int = 60,
    budget: int = 2048,
) -> ExecResult:
    command = (
        f"grep -nE {shlex.quote(pattern)} {shlex.quote(remote_path)} 2>/dev/null "
        f"| head -n {int(max_lines)}"
    )
    return await execute(
        session,
        command,
        timeout_ms=15_000,
        settle_ms=400,
        holder="shx",
        use_lease=False,
        quiet=True,
        budget=budget,
    )


async def summary_artifact(
    session: Session,
    remote_path: str,
    *,
    budget: int = 2048,
) -> ExecResult:
    quoted = shlex.quote(remote_path)
    command = (
        f"wc -l {quoted} 2>/dev/null; "
        f"grep -nEi 'error|denied|fail|password|suid|sudo|capabilit|cron|kernel|uid=' "
        f"{quoted} 2>/dev/null | head -n 40"
    )
    return await execute(
        session,
        command,
        timeout_ms=15_000,
        settle_ms=500,
        holder="shx",
        use_lease=False,
        quiet=True,
        budget=budget,
    )


# High-signal lines for the structured findings parser. One round-trip, hard
# capped, so the UI can render cards without pulling a 1 MB linpeas report.
FINDINGS_GREP = (
    "suid|cap_|nopasswd|sudoers|cron|linux version|kernel|password|"
    "docker|lxd|alwaysinstallelevated|seimpersonate|unquoted service|"
    "writable service|/bin/(ba|z|da|fi)?sh|cve-"
)


async def collect_findings(
    session: Session,
    remote_path: str,
    *,
    budget: int = 4096,
) -> ExecResult:
    quoted = shlex.quote(remote_path)
    command = (
        f"if [ -f {quoted} ]; then "
        f"wc -l {quoted}; "
        f"grep -nEi {shlex.quote(FINDINGS_GREP)} {quoted} 2>/dev/null | head -n 400; "
        f"else echo 'shx: artifact not found: {remote_path}'; fi"
    )
    return await execute(
        session,
        command,
        timeout_ms=20_000,
        settle_ms=500,
        holder="shx",
        use_lease=False,
        quiet=True,
        budget=budget,
    )
