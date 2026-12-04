"""Persistence: SQLite for metadata, JSONL + asciicast for the stream."""

from __future__ import annotations

import base64
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, TextIO

from .config import data_dir, session_dir
from .models import Event, SessionInfo


class Store:
    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = db_path or (data_dir() / "shx.db")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._files: dict[str, dict[str, TextIO]] = {}

    # -- lifecycle ---------------------------------------------------------
    def init(self) -> None:
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock, self._conn:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=NORMAL")
            # Keep the WAL bounded so a long-lived daemon cannot grow it forever.
            self._conn.execute("PRAGMA wal_autocheckpoint=1000")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY, name TEXT, port INTEGER, peer TEXT,
                    dialect TEXT, state TEXT, created_at REAL, last_activity REAL
                );
                CREATE TABLE IF NOT EXISTS marks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
                    ts REAL, label TEXT
                );
                CREATE TABLE IF NOT EXISTS artifacts (
                    id TEXT PRIMARY KEY, session_id TEXT, name TEXT, path TEXT,
                    bytes INTEGER, created_at REAL
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY, session_id TEXT, command TEXT,
                    created_at REAL, decision TEXT
                );
                CREATE TABLE IF NOT EXISTS audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT,
                    ts REAL, actor TEXT, data TEXT
                );
                """
            )

    def close(self) -> None:
        for files in self._files.values():
            for fh in files.values():
                try:
                    fh.close()
                except Exception:
                    pass
        self._files.clear()
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # -- sessions ----------------------------------------------------------
    def upsert_session(self, info: SessionInfo) -> None:
        if self._conn is None:
            return
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO sessions (
                    id, name, port, peer, dialect, state, created_at, last_activity
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name=excluded.name, dialect=excluded.dialect, state=excluded.state,
                    last_activity=excluded.last_activity
                """,
                (
                    info.id, info.name, info.port, info.peer, info.dialect,
                    info.state, info.created_at, info.last_activity,
                ),
            )

    def touch_session(self, session_id: str, state: str | None = None) -> None:
        if self._conn is None:
            return
        with self._lock, self._conn:
            if state is None:
                self._conn.execute(
                    "UPDATE sessions SET last_activity=? WHERE id=?", (time.time(), session_id)
                )
            else:
                self._conn.execute(
                    "UPDATE sessions SET last_activity=?, state=? WHERE id=?",
                    (time.time(), state, session_id),
                )

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        if self._conn is None:
            return None
        row = self._conn.execute("SELECT * FROM sessions WHERE id=?", (session_id,)).fetchone()
        return dict(row) if row else None

    def all_sessions(self) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        rows = self._conn.execute("SELECT * FROM sessions ORDER BY created_at").fetchall()
        return [dict(r) for r in rows]

    # -- audit / marks / artifacts ----------------------------------------
    def audit(self, session_id: str, actor: str, data: str) -> None:
        if self._conn is None:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO audit (session_id, ts, actor, data) VALUES (?, ?, ?, ?)",
                (session_id, time.time(), actor, data),
            )

    def add_mark(self, session_id: str, label: str) -> None:
        if self._conn is None:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO marks (session_id, ts, label) VALUES (?, ?, ?)",
                (session_id, time.time(), label),
            )

    def marks(self, session_id: str) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        rows = self._conn.execute(
            "SELECT ts, label FROM marks WHERE session_id=? ORDER BY ts", (session_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def add_artifact(
        self, artifact_id: str, session_id: str, name: str, path: str, size: int
    ) -> None:
        if self._conn is None:
            return
        with self._lock, self._conn:
            self._conn.execute(
                "INSERT OR REPLACE INTO artifacts (id, session_id, name, path, bytes, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (artifact_id, session_id, name, path, size, time.time()),
            )

    def artifacts(self, session_id: str) -> list[dict[str, Any]]:
        if self._conn is None:
            return []
        rows = self._conn.execute(
            "SELECT * FROM artifacts WHERE session_id=? ORDER BY created_at", (session_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    # -- stream ------------------------------------------------------------
    def _session_files(self, session_id: str) -> dict[str, TextIO]:
        if session_id not in self._files:
            d = session_dir(session_id)
            d.mkdir(parents=True, exist_ok=True)
            events = open(d / "events.jsonl", "a", encoding="utf-8")
            cast = open(d / "session.cast", "a", encoding="utf-8")
            if cast.tell() == 0:
                cast.write(
                    json.dumps(
                        {"version": 2, "width": 160, "height": 40, "timestamp": int(time.time())}
                    )
                    + "\n"
                )
                cast.flush()
            self._files[session_id] = {"events": events, "cast": cast}
        return self._files[session_id]

    def close_session(self, session_id: str) -> None:
        """Release the per-session file handles (dead sessions keep their data)."""
        files = self._files.pop(session_id, None)
        if not files:
            return
        for handle in files.values():
            try:
                handle.close()
            except Exception:
                pass

    def append_event(self, session_id: str, event: Event) -> None:
        try:
            files = self._session_files(session_id)
            files["events"].write(
                json.dumps(
                    {
                        "seq": event.seq,
                        "ts": event.ts,
                        "direction": event.direction,
                        "actor": event.actor,
                        "data_b64": base64.b64encode(event.data).decode("ascii"),
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
            files["events"].flush()
            if event.direction in {"in", "out"}:
                text = event.data.decode("utf-8", errors="replace")
                files["cast"].write(
                    json.dumps([round(event.ts, 6), "i" if event.direction == "in" else "o", text])
                    + "\n"
                )
                files["cast"].flush()
        except Exception:
            # Persistence must never break a live session.
            pass
