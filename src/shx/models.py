"""Core data models shared across the daemon, API and MCP server."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

TRUST = "untrusted-target-output"


@dataclass
class Capabilities:
    os: str = ""
    arch: str = ""
    shell: str = ""
    user: str = ""
    hostname: str = ""
    cwd: str = ""
    tty: bool = False
    posix: bool = True
    probed: bool = False
    has: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "os": self.os,
            "arch": self.arch,
            "shell": self.shell,
            "user": self.user,
            "hostname": self.hostname,
            "cwd": self.cwd,
            "tty": self.tty,
            "posix": self.posix,
            "probed": self.probed,
            "has": self.has,
        }

    def supports(self, tool: str) -> bool:
        return bool(self.has.get(tool))


@dataclass
class Event:
    seq: int
    ts: float
    direction: str  # out | in | sys
    actor: str
    data: bytes
    internal: bool = False


@dataclass
class Lease:
    session_id: str
    holder: str
    acquired_at: float
    ttl: float

    def alive(self, now: float | None = None) -> bool:
        now = now if now is not None else time.time()
        return (now - self.acquired_at) < self.ttl


class SessionInfo(BaseModel):
    id: str
    name: str
    port: int
    peer: str
    dialect: str
    state: str
    created_at: float
    last_activity: float
    driver: str | None = None
    caps: dict[str, Any] = {}
    bytes_out: int = 0
    bytes_in: int = 0
    secret_armed: bool = False


class ExecResult(BaseModel):
    session: str
    state: str
    exit_code: int | None = None
    output: str = ""
    bytes_total: int = 0
    lines_total: int = 0
    truncated: bool = False
    cursor: int = 0
    duration_ms: int = 0
    prompt_hint: str | None = None
    driver: str | None = None
    trust: str = TRUST


class ReadResult(BaseModel):
    session: str
    data: str
    cursor: int
    bytes_total: int = 0
    lines_total: int = 0
    truncated: bool = False
    gap: bool = False
    trust: str = TRUST


class LeaseResult(BaseModel):
    session: str
    ok: bool
    driver: str | None = None
    expires_in: float | None = None
    reason: str | None = None
