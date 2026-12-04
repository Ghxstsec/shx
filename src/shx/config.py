"""Configuration and on-disk discovery for the shx daemon."""

from __future__ import annotations

import json
import os
import secrets
from pathlib import Path

from pydantic import BaseModel


def data_dir() -> Path:
    return Path(os.environ.get("SHX_HOME", str(Path.home() / ".shx")))


def daemon_file() -> Path:
    return data_dir() / "daemon.json"


def session_dir(session_id: str) -> Path:
    return data_dir() / "sessions" / session_id


def uploads_dir() -> Path:
    return data_dir() / "uploads"


def arsenal_dir() -> Path:
    return data_dir() / "arsenal"


class Settings(BaseModel):
    host: str = "127.0.0.1"
    port: int = 7777
    token: str = ""
    lhost: str = ""
    budget: int = 2048
    settle_ms: int = 250
    exec_timeout_ms: int = 10_000
    max_events: int = 20_000
    max_bytes: int = 8 * 1024 * 1024
    dead_session_ttl: float = 3600.0
    approval_mode: str = "destructive"
    allow_agent_preempt: bool = False
    auto_probe: bool = False
    profile: str = "default"
    arsenal_port: int = 8899
    strip_ansi: bool = True

    @classmethod
    def load(cls) -> Settings:
        d = data_dir()
        d.mkdir(parents=True, exist_ok=True)
        cfg = d / "config.json"
        if cfg.exists():
            try:
                raw = json.loads(cfg.read_text(encoding="utf-8"))
                if raw.get("token"):
                    return cls(**raw)
            except Exception:
                pass
        settings = cls(token=secrets.token_hex(32))
        cfg.write_text(json.dumps(settings.model_dump(), indent=2), encoding="utf-8")
        cfg.chmod(0o600)
        return settings

    def save(self) -> None:
        d = data_dir()
        d.mkdir(parents=True, exist_ok=True)
        cfg = d / "config.json"
        cfg.write_text(json.dumps(self.model_dump(), indent=2), encoding="utf-8")
        cfg.chmod(0o600)

    def for_profile(self, profile: str) -> Settings:
        """Return a copy tuned for a given agent profile."""
        s = self.model_copy(deep=True)
        s.profile = profile
        if profile == "small":
            s.budget = min(s.budget, 1024)
            s.exec_timeout_ms = min(s.exec_timeout_ms, 5000)
            s.settle_ms = min(s.settle_ms, 400)
        return s


def write_daemon(info: dict) -> None:
    d = data_dir()
    d.mkdir(parents=True, exist_ok=True)
    path = daemon_file()
    path.write_text(json.dumps(info, indent=2), encoding="utf-8")
    path.chmod(0o600)


def read_daemon() -> dict | None:
    path = daemon_file()
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def remove_daemon() -> None:
    try:
        daemon_file().unlink()
    except FileNotFoundError:
        pass
