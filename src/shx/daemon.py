"""The daemon: owns sessions, listeners, leases and the arsenal."""

from __future__ import annotations

import asyncio
import time

from .arsenal.delivery import Delivery
from .arsenal.registry import Registry
from .bus import EventBus
from .config import Settings
from .lease import LeaseManager
from .listener import Listener
from .models import SessionInfo
from .probe import probe
from .session import Session
from .store import Store
from .transport import Transport
from .util import new_id


class Daemon:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.store = Store()
        self.leases = LeaseManager(settings.allow_agent_preempt)
        self.registry = Registry()
        self.delivery = Delivery(settings, self.registry)
        self.sessions: dict[str, Session] = {}
        self.listeners: dict[int, Listener] = {}
        self._lock = asyncio.Lock()
        self._gc_task: asyncio.Task | None = None

    async def start(self) -> None:
        self.store.init()
        if self.settings.dead_session_ttl > 0:
            self._gc_task = asyncio.create_task(self._gc_loop(), name="shx-gc")

    async def _gc_loop(self) -> None:
        interval = min(300.0, max(30.0, self.settings.dead_session_ttl / 4))
        while True:
            await asyncio.sleep(interval)
            try:
                self._gc_dead()
            except Exception:
                pass

    def _gc_dead(self) -> None:
        """Free memory for dead sessions; files and DB rows are kept."""
        ttl = self.settings.dead_session_ttl
        if ttl <= 0:
            return
        cutoff = time.time() - ttl
        for session_id, session in list(self.sessions.items()):
            if session.state != "dead" or session.last_activity >= cutoff:
                continue
            session.bus.clear()
            self.store.close_session(session_id)
            self.sessions.pop(session_id, None)

    # -- sessions ----------------------------------------------------------
    async def create_session(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        port: int,
        name: str | None = None,
    ) -> Session:
        transport = Transport(reader, writer)
        session_id = new_id()
        display = name or f"{port}-{session_id[-3:]}"
        bus = EventBus(self.settings.max_events, self.settings.max_bytes)
        session = Session(
            session_id=session_id,
            name=display,
            port=port,
            transport=transport,
            settings=self.settings,
            store=self.store,
            bus=bus,
            leases=self.leases,
        )
        async with self._lock:
            self.sessions[session_id] = session

        await session.start()
        self.store.upsert_session(session.info())
        await bus.publish(
            "sys",
            "shx",
            f"[shx: session {session_id} from {transport.peer} on :{port}]\n".encode(),
        )

        if self.settings.auto_probe:
            asyncio.create_task(self._auto_probe(session))
        return session

    async def _auto_probe(self, session: Session) -> None:
        try:
            await probe(session)
            self.store.upsert_session(session.info())
        except Exception:
            pass

    def resolve(self, key: str) -> Session:
        if key in self.sessions:
            return self.sessions[key]
        for session in self.sessions.values():
            if session.name == key:
                return session
        matches = [s for s in self.sessions.values() if s.id.startswith(key)]
        if len(matches) == 1:
            return matches[0]
        raise KeyError(key)

    def list_sessions(self) -> list[SessionInfo]:
        return [s.info() for s in sorted(self.sessions.values(), key=lambda s: s.created_at)]

    async def close_session(self, session_id: str) -> bool:
        session = self.sessions.get(session_id)
        if session is None:
            return False
        await session.close()
        self.store.touch_session(session_id, "dead")
        return True

    # -- listeners ---------------------------------------------------------
    async def listen(self, port: int, host: str = "0.0.0.0", name: str | None = None) -> Listener:
        if port in self.listeners:
            return self.listeners[port]
        listener = Listener(self, port, host, name)
        await listener.start()
        self.listeners[port] = listener
        return listener

    async def unlisten(self, port: int) -> bool:
        listener = self.listeners.pop(port, None)
        if listener is None:
            return False
        await listener.close()
        return True

    # -- lifecycle ---------------------------------------------------------
    async def close(self) -> None:
        if self._gc_task is not None:
            self._gc_task.cancel()
            try:
                await self._gc_task
            except (asyncio.CancelledError, Exception):
                pass
            self._gc_task = None
        for listener in list(self.listeners.values()):
            await listener.close()
        for session in list(self.sessions.values()):
            try:
                await asyncio.wait_for(session.close(), timeout=3.0)
            except Exception:
                pass
        try:
            await asyncio.wait_for(self.delivery.server.close(), timeout=2.0)
        except Exception:
            pass
        self.store.close()
