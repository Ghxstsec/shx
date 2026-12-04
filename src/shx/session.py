"""A live reverse-shell session: transport, event bus, screen, audit."""

from __future__ import annotations

import asyncio
import re
import time

from .bus import EventBus
from .config import Settings
from .lease import LeaseManager
from .models import Capabilities, SessionInfo
from .screen import ScreenEmulator
from .store import Store
from .transport import Transport
from .util import decode

# Prompts whose answer must never be persisted (passwords, passphrases, PINs).
SECRET_PROMPT_RE = re.compile(
    r"(?i)(password|passwd|passphrase|passcode|contraseña|pin\b|secret\s*[:>])"
)
REDACTED = b"[redacted]"


class Session:
    def __init__(
        self,
        session_id: str,
        name: str,
        port: int,
        transport: Transport,
        settings: Settings,
        store: Store,
        bus: EventBus,
        leases: LeaseManager,
    ) -> None:
        self.id = session_id
        self.name = name
        self.port = port
        self.transport = transport
        self.settings = settings
        self.store = store
        self.bus = bus
        self.leases = leases
        self.screen = ScreenEmulator()
        self.caps = Capabilities()
        self.dialect = "raw"
        self.state = "connected"
        self.created_at = time.time()
        self.last_activity = self.created_at
        self.bytes_out = 0
        self.bytes_in = 0
        self.agent_bytes_sent = 0
        self.secret_until = 0.0
        self.quiet_out: bool = False
        self.lock = asyncio.Lock()
        self._task: asyncio.Task | None = None

    async def start(self) -> None:
        self._task = asyncio.create_task(self._read_loop(), name=f"shx-read-{self.id}")

    async def _read_loop(self) -> None:
        try:
            while True:
                data = await self.transport.read(4096)
                if not data:
                    break
                self.bytes_out += len(data)
                self.last_activity = time.time()
                self.screen.feed(data)
                event = await self.bus.publish(
                    "out", "target", data, internal=self.quiet_out
                )
                self.store.append_event(self.id, event)
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            self.state = "dead"
            self.store.touch_session(self.id, "dead")
            try:
                event = await self.bus.publish("sys", "shx", b"\n[session closed]\n")
                self.store.append_event(self.id, event)
            except Exception:
                pass
            self.store.close_session(self.id)

    # -- secret input ------------------------------------------------------
    def arm_secret(self, ttl: float = 120.0) -> None:
        """Redact input until Enter or ``ttl`` seconds, whichever comes first."""
        self.secret_until = time.time() + ttl

    def disarm_secret(self) -> None:
        self.secret_until = 0.0

    @property
    def secret_armed(self) -> bool:
        return self.secret_until > time.time()

    async def write(
        self,
        data: str | bytes,
        actor: str = "human",
        *,
        secret: bool | None = None,
        display: str | bytes | None = None,
        internal: bool = False,
    ) -> None:
        raw = data.encode() if isinstance(data, str) else data
        redact = self.secret_armed if secret is None else secret

        await self.transport.write(raw)
        self.bytes_in += len(raw)
        self.last_activity = time.time()

        # The bytes reach the socket untouched; only the persisted/broadcast
        # copies are masked or replaced by a clean display string.
        if redact:
            shown = REDACTED
            audit_text = "[redacted]"
        elif display is not None:
            shown = display.encode() if isinstance(display, str) else display
            audit_text = decode(shown)
        else:
            shown = raw
            audit_text = decode(raw)
        event = await self.bus.publish("in", actor, shown, internal=internal)
        self.store.append_event(self.id, event)
        self.store.audit(self.id, actor, audit_text)
        self.store.touch_session(self.id)

        if b"\n" in raw or b"\r" in raw:
            self.disarm_secret()

    async def close(self) -> None:
        self.state = "dead"
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        await self.transport.close()
        self.store.close_session(self.id)

    def resize(self, cols: int, rows: int) -> None:
        self.screen.resize(cols, rows)

    def info(self) -> SessionInfo:
        lease = self.leases.get(self.id)
        return SessionInfo(
            id=self.id,
            name=self.name,
            port=self.port,
            peer=self.transport.peer,
            dialect=self.dialect,
            state=self.state,
            created_at=self.created_at,
            last_activity=self.last_activity,
            driver=lease.holder if lease else None,
            caps=self.caps.to_dict(),
            bytes_out=self.bytes_out,
            bytes_in=self.bytes_in,
            secret_armed=self.secret_armed,
        )
