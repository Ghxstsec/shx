"""Shared fakes for tests."""

from __future__ import annotations

import asyncio
import re

from shx.bus import EventBus
from shx.config import Settings
from shx.lease import LeaseManager
from shx.session import Session


class DummyStore:
    def append_event(self, *args, **kwargs) -> None:
        pass

    def audit(self, *args, **kwargs) -> None:
        pass

    def touch_session(self, *args, **kwargs) -> None:
        pass

    def close_session(self, *args, **kwargs) -> None:
        pass

    def upsert_session(self, *args, **kwargs) -> None:
        pass


class FakeShell:
    """Minimal shell emulator: answers commands with a marker and fixed output."""

    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.peer = "10.0.0.1:4444"
        self.closed = False
        self.writes: list[str] = []

    async def read(self, n: int = 4096) -> bytes:
        return await self.queue.get()

    async def write(self, data: bytes) -> None:
        text = data.decode()
        self.writes.append(text)
        match = re.search(r"__SHX_B_([0-9a-f]+)__", text)
        if not match:
            return
        nonce = match.group(1)
        if "sudo" in text:
            await self.queue.put(b"[sudo] password for user: ")
            return
        await self.queue.put(f"\n__SHX_B_{nonce}__\n".encode())
        await self.queue.put(b"uid=0(root) gid=0(root) groups=0(root)\n")
        await self.queue.put(f"\n__SHX_E_{nonce}_0__\n".encode())

    def at_eof(self) -> bool:
        return self.closed

    async def close(self) -> None:
        self.closed = True
        await self.queue.put(b"")


def make_session(transport: FakeShell | None = None, **overrides) -> Session:
    settings = Settings(
        token="test-token",
        settle_ms=overrides.pop("settle_ms", 60),
        exec_timeout_ms=overrides.pop("exec_timeout_ms", 2500),
        budget=overrides.pop("budget", 2048),
        max_events=1000,
    )
    transport = transport or FakeShell()
    return Session(
        session_id="sh-test",
        name="test",
        port=4444,
        transport=transport,  # type: ignore[arg-type]
        settings=settings,
        store=DummyStore(),  # type: ignore[arg-type]
        bus=EventBus(1000),
        leases=LeaseManager(),
    )
