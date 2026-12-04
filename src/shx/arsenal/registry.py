"""Arsenal: manifest-driven registry of pre-built tools."""

from __future__ import annotations

import hashlib
import json
import shutil
import urllib.request
from dataclasses import dataclass
from pathlib import Path

import yaml

from ..config import arsenal_dir


@dataclass
class Tool:
    id: str
    name: str
    os: str = "linux"
    arch: str = "any"
    category: str = "enum"
    url: str = ""
    sha256: str | None = None
    default_cmd: str = "sh {path}"
    timeout_ms: int = 60_000
    background: bool = False
    output_file: str | None = None
    install_path: str | None = None
    notes: str = ""
    filename: str = ""

    @property
    def rel_path(self) -> str:
        name = self.filename or Path(self.url).name or self.id
        return f"{self.os}/{self.arch}/{name}"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "os": self.os,
            "arch": self.arch,
            "category": self.category,
            "default_cmd": self.default_cmd,
            "background": self.background,
            "notes": self.notes,
            "url": self.url,
            "timeout_ms": self.timeout_ms,
            "output_file": self.output_file,
            "pinned": bool(self.sha256),
        }


class Registry:
    def __init__(self, root: Path | None = None, manifest: Path | None = None) -> None:
        self.root = root or arsenal_dir()
        self.manifest = manifest or (Path(__file__).parent / "manifest.yaml")
        self.pins_path = self.root / "pins.json"
        self.tools: dict[str, Tool] = {}
        self.reload()

    def reload(self) -> None:
        if not self.manifest.exists():
            self.tools = {}
            return
        data = yaml.safe_load(self.manifest.read_text(encoding="utf-8")) or []
        self.tools = {item["id"]: Tool(**item) for item in data}

    def list(self, category: str | None = None) -> list[Tool]:
        tools = list(self.tools.values())
        if category:
            tools = [t for t in tools if t.category == category]
        return sorted(tools, key=lambda t: (t.category, t.id))

    def get(self, tool_id: str) -> Tool | None:
        return self.tools.get(tool_id)

    def local_path(self, tool: Tool) -> Path:
        return self.root / tool.rel_path

    def is_present(self, tool: Tool) -> bool:
        path = self.local_path(tool)
        return path.exists() and path.stat().st_size > 0

    # -- pins --------------------------------------------------------------
    def _load_pins(self) -> dict[str, str]:
        if not self.pins_path.exists():
            return {}
        try:
            return json.loads(self.pins_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _save_pins(self, pins: dict[str, str]) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        self.pins_path.write_text(json.dumps(pins, indent=2), encoding="utf-8")

    # -- sync --------------------------------------------------------------
    def sync(self, ids: list[str] | None = None) -> list[dict]:
        self.root.mkdir(parents=True, exist_ok=True)
        pins = self._load_pins()
        results: list[dict] = []
        selected = [self.tools[i] for i in ids] if ids else self.list()
        for tool in selected:
            dest = self.local_path(tool)
            dest.parent.mkdir(parents=True, exist_ok=True)
            expected = tool.sha256 or pins.get(tool.id)

            if dest.exists():
                digest = _sha256(dest)
                if expected and digest != expected:
                    dest.unlink()
                else:
                    results.append(
                        {"id": tool.id, "state": "cached", "sha256": digest, "path": str(dest)}
                    )
                    continue

            if not tool.url:
                results.append({"id": tool.id, "state": "no_url"})
                continue

            try:
                with urllib.request.urlopen(tool.url, timeout=60) as response:
                    with open(dest, "wb") as fh:
                        shutil.copyfileobj(response, fh)
            except Exception as exc:
                results.append({"id": tool.id, "state": "error", "error": str(exc)})
                continue

            digest = _sha256(dest)
            if expected and digest != expected:
                dest.unlink(missing_ok=True)
                results.append(
                    {
                        "id": tool.id,
                        "state": "checksum_mismatch",
                        "expected": expected,
                        "got": digest,
                    }
                )
                continue

            if not expected:
                pins[tool.id] = digest
                results.append(
                    {
                        "id": tool.id,
                        "state": "downloaded_unpinned",
                        "sha256": digest,
                        "path": str(dest),
                    }
                )
            else:
                results.append(
                    {"id": tool.id, "state": "downloaded", "sha256": digest, "path": str(dest)}
                )

        self._save_pins(pins)
        return results


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()
