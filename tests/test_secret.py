from __future__ import annotations

import re
import time

import pytest

from shx.bus import EventBus
from shx.config import Settings
from shx.daemon import Daemon
from shx.exec_engine import MAX_CAPTURE, execute
from shx.lease import LeaseManager
from shx.session import REDACTED, Session

from .conftest import FakeShell


class RecordingStore:
    def __init__(self) -> None:
        self.events = []
        self.audits: list[tuple[str, str]] = []

    def append_event(self, session_id, event) -> None:
        self.events.append(event)

    def audit(self, session_id, actor, data) -> None:
        self.audits.append((actor, data))

    def touch_session(self, *args, **kwargs) -> None:
        pass

    def close_session(self, *args, **kwargs) -> None:
        pass


def make_recording_session(transport: FakeShell | None = None):
    settings = Settings(token="t", settle_ms=40, exec_timeout_ms=1500, budget=2048)
    transport = transport or FakeShell()
    store = RecordingStore()
    session = Session(
        session_id="sh-secret",
        name="secret",
        port=4444,
        transport=transport,  # type: ignore[arg-type]
        settings=settings,
        store=store,  # type: ignore[arg-type]
        bus=EventBus(100, 1024 * 1024),
        leases=LeaseManager(),
    )
    return session, store, transport


@pytest.mark.asyncio
async def test_explicit_secret_write_is_redacted_but_sent():
    session, store, transport = make_recording_session()
    await session.write("hunter2", actor="human:web", secret=True)

    assert transport.writes == ["hunter2"]
    assert [e.data for e in store.events] == [REDACTED]
    assert store.audits == [("human:web", "[redacted]")]


@pytest.mark.asyncio
async def test_password_prompt_arms_redaction_until_enter():
    session, store, transport = make_recording_session()
    await session.start()
    try:
        result = await execute(session, "sudo -l", settle_ms=40, timeout_ms=1500)
        assert result.state == "awaiting_input"
        assert session.info().secret_armed is True

        await session.write("s3cr3t", actor="human:web")
        assert session.info().secret_armed is True  # still typing, no Enter yet
        await session.write("\n", actor="human:web")
        assert session.info().secret_armed is False  # Enter disarms
    finally:
        await session.close()

    assert transport.writes[-2:] == ["s3cr3t", "\n"]
    human_in = [e.data for e in store.events if e.direction == "in" and e.actor.startswith("human")]
    assert human_in == [REDACTED, REDACTED]
    assert all(data == "[redacted]" for actor, data in store.audits if actor.startswith("human"))


@pytest.mark.asyncio
async def test_new_command_disarms_a_stale_secret_prompt():
    session, _store, _transport = make_recording_session()
    await session.start()
    try:
        await execute(session, "sudo -l", settle_ms=40, timeout_ms=1500)
        assert session.secret_armed
        await execute(session, "id", settle_ms=40, timeout_ms=1500)
        assert not session.secret_armed
    finally:
        await session.close()


@pytest.mark.asyncio
async def test_exec_capture_is_capped_but_keeps_the_end_marker():
    class FloodShell(FakeShell):
        async def write(self, data: bytes) -> None:
            text = data.decode()
            match = re.search(r"__SHX_B_([0-9a-f]+)__", text)
            if not match:
                return
            nonce = match.group(1)
            await self.queue.put(f"\n__SHX_B_{nonce}__\n".encode())
            for _ in range(5):
                await self.queue.put(b"x" * (1024 * 1024))
            await self.queue.put(f"\n__SHX_E_{nonce}_0__\n".encode())

    session = make_recording_session(FloodShell())[0]
    await session.start()
    try:
        result = await execute(session, "flood", budget=100, timeout_ms=8000)
    finally:
        await session.close()

    assert result.state == "done"
    assert result.exit_code == 0
    assert result.bytes_total <= MAX_CAPTURE + 64
    assert len(result.output) <= 100


@pytest.mark.asyncio
async def test_bus_is_bounded_by_event_count():
    bus = EventBus(maxlen=3, max_bytes=1024)
    for i in range(10):
        await bus.publish("out", "target", str(i).encode())

    events, gap = bus.since(0)
    assert [e.seq for e in events] == [8, 9, 10]
    assert gap is True
    assert bus.retained == 3


@pytest.mark.asyncio
async def test_bus_is_bounded_by_bytes():
    bus = EventBus(maxlen=1000, max_bytes=100)
    for _ in range(10):
        await bus.publish("out", "target", b"x" * 30)

    assert bus.bytes <= 100
    assert bus.retained == 3


def test_dead_sessions_are_garbage_collected(tmp_path, monkeypatch):
    monkeypatch.setenv("SHX_HOME", str(tmp_path))
    daemon = Daemon(Settings(token="t", dead_session_ttl=60))
    dead = Session(
        session_id="sh-dead",
        name="dead",
        port=4444,
        transport=FakeShell(),  # type: ignore[arg-type]
        settings=daemon.settings,
        store=daemon.store,  # type: ignore[arg-type]
        bus=EventBus(100),
        leases=LeaseManager(),
    )
    dead.state = "dead"
    dead.last_activity = time.time() - 120
    daemon.sessions[dead.id] = dead

    alive = Session(
        session_id="sh-alive",
        name="alive",
        port=4445,
        transport=FakeShell(),  # type: ignore[arg-type]
        settings=daemon.settings,
        store=daemon.store,  # type: ignore[arg-type]
        bus=EventBus(100),
        leases=LeaseManager(),
    )
    alive.last_activity = time.time() - 120
    daemon.sessions[alive.id] = alive

    daemon._gc_dead()

    assert "sh-dead" not in daemon.sessions
    assert "sh-alive" in daemon.sessions
    assert dead.bus.retained == 0
