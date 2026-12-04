from __future__ import annotations

import pytest

from shx.exec_engine import execute
from shx.lease import LeaseManager

from .conftest import FakeShell, make_session


@pytest.mark.asyncio
async def test_exec_returns_done_and_exit_code():
    session = make_session(FakeShell())
    await session.start()
    try:
        result = await execute(session, "id")
    finally:
        await session.close()

    assert result.state == "done"
    assert result.exit_code == 0
    assert "uid=0" in result.output
    assert "__SHX_" not in result.output


@pytest.mark.asyncio
async def test_exec_detects_password_prompt():
    session = make_session(FakeShell())
    await session.start()
    try:
        result = await execute(session, "sudo -l", settle_ms=60, timeout_ms=2000)
    finally:
        await session.close()

    assert result.state == "awaiting_input"
    assert result.prompt_hint is not None
    assert "password" in result.prompt_hint.lower()


@pytest.mark.asyncio
async def test_exec_is_busy_when_human_drives():
    session = make_session(FakeShell())
    await session.start()
    session.leases.acquire(session.id, "human:web", ttl=30)
    try:
        result = await execute(session, "id")
    finally:
        await session.close()

    assert result.state == "busy"
    assert result.driver == "human:web"


def test_human_can_steal_lease():
    leases = LeaseManager()
    ok, _ = leases.acquire("s1", "agent:mcp", ttl=30)
    assert ok

    ok, lease = leases.acquire("s1", "human:web", ttl=30, force=True)
    assert ok
    assert lease is not None
    assert lease.holder == "human:web"


def test_agent_cannot_steal_by_default():
    leases = LeaseManager()
    leases.acquire("s1", "human:web", ttl=30)

    ok, lease = leases.acquire("s1", "agent:mcp", ttl=30, force=True)
    assert not ok
    assert lease is not None
    assert lease.holder == "human:web"


def test_lease_expires():
    leases = LeaseManager()
    leases.acquire("s1", "agent:mcp", ttl=0.01)
    import time

    time.sleep(0.02)
    assert leases.get("s1") is None


@pytest.mark.asyncio
async def test_exec_quiet_marks_events_internal():
    session = make_session(FakeShell())
    await session.start()
    try:
        result = await execute(session, "id", quiet=True)
    finally:
        await session.close()

    assert result.state == "done"
    assert "uid=0" in result.output
    events, _ = session.bus.since(0)
    in_events = [e for e in events if e.direction == "in"]
    out_events = [e for e in events if e.direction == "out"]
    assert in_events and all(e.internal for e in in_events)
    assert out_events and all(e.internal for e in out_events)


@pytest.mark.asyncio
async def test_exec_logs_clean_command_without_markers():
    session = make_session(FakeShell())
    await session.start()
    try:
        result = await execute(session, "id")
    finally:
        await session.close()

    assert result.state == "done"
    events, _ = session.bus.since(0)
    in_events = [e for e in events if e.direction == "in"]
    assert len(in_events) == 1
    assert in_events[0].data == b"id"
    assert not in_events[0].internal
