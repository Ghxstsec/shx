"""Per-session event bus with monotonic cursors.

The session's socket is read by exactly one coroutine. Everything the daemon
needs to show (WebUI, agent reads, audit) subscribes to this bus instead of
touching the socket.

Memory is bounded twice: by event count and by payload bytes. A single noisy
command (linpeas, a build log) must not be able to pin gigabytes of scrollback.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque

from .models import Event


class EventBus:
    def __init__(
        self,
        maxlen: int = 20_000,
        max_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        self._events: deque[Event] = deque()
        self._maxlen = max(1, maxlen)
        self._max_bytes = max(1, max_bytes)
        self._bytes = 0
        self._seq = 0
        self._cond = asyncio.Condition()

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def bytes(self) -> int:
        """Payload bytes currently retained (approximate RSS contribution)."""
        return self._bytes

    @property
    def retained(self) -> int:
        return len(self._events)

    def cursor(self) -> int:
        return self._seq

    def first_seq(self) -> int:
        return self._events[0].seq if self._events else self._seq + 1

    def _evict(self) -> None:
        # Keep at least one event: a single oversized chunk is still readable.
        while self._events and (
            len(self._events) > self._maxlen or self._bytes > self._max_bytes
        ):
            if len(self._events) == 1:
                break
            old = self._events.popleft()
            self._bytes -= len(old.data)

    async def publish(
        self, direction: str, actor: str, data: bytes, *, internal: bool = False
    ) -> Event:
        async with self._cond:
            self._seq += 1
            event = Event(
                seq=self._seq,
                ts=time.time(),
                direction=direction,
                actor=actor,
                data=data,
                internal=internal,
            )
            self._events.append(event)
            self._bytes += len(data)
            self._evict()
            self._cond.notify_all()
            return event

    def clear(self) -> None:
        self._events.clear()
        self._bytes = 0

    def since(self, after: int) -> tuple[list[Event], bool]:
        """Events with seq > after. ``gap`` is true if some were evicted."""
        if not self._events:
            return [], False
        gap = after < self._events[0].seq - 1
        return [e for e in self._events if e.seq > after], gap

    async def wait_after(self, after: int, timeout: float) -> list[Event]:
        """Wait up to ``timeout`` for events after ``after``."""
        async with self._cond:
            if self._seq <= after:
                try:
                    await asyncio.wait_for(self._cond.wait(), timeout=max(0.001, timeout))
                except TimeoutError:
                    return []
            return self.since(after)[0]
