"""Thin wrapper around the asyncio stream pair that owns a session socket."""

from __future__ import annotations

import asyncio


class Transport:
    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer
        peer = writer.get_extra_info("peername")
        self.peer = f"{peer[0]}:{peer[1]}" if peer else "unknown"

    async def read(self, n: int = 4096) -> bytes:
        return await self.reader.read(n)

    async def write(self, data: bytes) -> None:
        if not data:
            return
        self.writer.write(data)
        await self.writer.drain()

    def at_eof(self) -> bool:
        return self.reader.at_eof() or self.writer.is_closing()

    async def close(self) -> None:
        try:
            self.writer.close()
        except Exception:
            pass
        try:
            await asyncio.wait_for(self.writer.wait_closed(), timeout=2.0)
        except Exception:
            pass
