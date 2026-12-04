"""TCP listener that turns every inbound connection into a session."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .daemon import Daemon


class Listener:
    def __init__(
        self,
        daemon: Daemon,
        port: int,
        host: str = "0.0.0.0",
        name: str | None = None,
    ) -> None:
        self.daemon = daemon
        self.port = port
        self.host = host
        self.name = name
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._on_client, self.host, self.port)

    async def _on_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        await self.daemon.create_session(reader, writer, self.port, self.name)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            # Python 3.12+ waits for every accepted connection here, and a live
            # reverse shell never disconnects on its own. Bound the wait.
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=0.5)
            except Exception:
                pass
            self._server = None
