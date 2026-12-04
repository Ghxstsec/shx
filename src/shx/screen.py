"""Terminal screen emulation, used for TUIs and for ``shx_screen``."""

from __future__ import annotations

import time

import pyte

from .util import has_alt_screen


class ScreenEmulator:
    def __init__(self, cols: int = 160, rows: int = 40) -> None:
        self.cols = cols
        self.rows = rows
        self.screen = pyte.Screen(cols, rows)
        self.stream = pyte.ByteStream(self.screen)
        self._tui_until = 0.0

    def feed(self, data: bytes) -> None:
        if has_alt_screen(data):
            self._tui_until = time.time() + 3.0
        try:
            self.stream.feed(data)
        except Exception:
            # A broken escape sequence must never take the session down.
            pass

    def resize(self, cols: int, rows: int) -> None:
        self.cols, self.rows = cols, rows
        try:
            self.screen.resize(rows, cols)
        except Exception:
            self.screen = pyte.Screen(cols, rows)
            self.stream = pyte.ByteStream(self.screen)

    @property
    def is_tui(self) -> bool:
        return time.time() < self._tui_until

    def display(self) -> str:
        return "\n".join(self.screen.display).rstrip()
