"""Capability probing: what can this target actually do?"""

from __future__ import annotations

import os
import re

from .exec_engine import execute
from .models import Capabilities
from .session import Session

PROBE_CMD = (
    'echo __SHX_PROBE__; id 2>/dev/null; uname -s 2>/dev/null; uname -m 2>/dev/null; '
    'echo "SHELL:$SHELL"; echo "TERM:$TERM"; tty 2>&1; '
    'for b in python3 python perl socat script curl wget nc ncat base64 xxd openssl busybox; do '
    'command -v "$b" >/dev/null 2>&1 && echo "HAS:$b"; done; echo __SHX_PROBE_END__'
)

_OS_NAMES = {"linux", "darwin", "freebsd", "openbsd", "netbsd"}
_ARCH_RE = re.compile(r"^(x86_64|amd64|aarch64|arm64|armv7l|armv6l|i[3-6]86|mips|mips64|ppc64le)$")


async def probe(session: Session) -> Capabilities:
    result = await execute(
        session,
        PROBE_CMD,
        timeout_ms=6000,
        settle_ms=500,
        holder="shx",
        marker=False,
        use_lease=False,
        quiet=True,
        budget=8192,
        mode="raw",
    )
    caps = Capabilities()
    output = result.output

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("__SHX_"):
            continue
        if line.startswith("uid="):
            match = re.search(r"\(([^)]+)\)", line)
            caps.user = match.group(1) if match else line
        elif line.startswith("HAS:"):
            caps.has[line[4:].strip()] = True
        elif line.startswith("SHELL:"):
            caps.shell = os.path.basename(line[6:].strip())
        elif line.startswith("TERM:"):
            pass
        elif line.lower() in _OS_NAMES:
            caps.os = line
        elif _ARCH_RE.match(line):
            caps.arch = line
        elif "/dev/pts" in line or "/dev/tty" in line:
            caps.tty = True
        elif "not a tty" in line.lower():
            caps.tty = False

    caps.posix = caps.os.lower() != "windows_nt"
    caps.probed = True
    session.caps = caps
    return caps
