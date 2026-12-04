"""Command line interface."""

from __future__ import annotations

import json
import re
import webbrowser
import zipfile
from pathlib import Path

import httpx
import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .config import Settings, read_daemon, session_dir

app = typer.Typer(help="shx — shared shell exchange", no_args_is_help=True)
arsenal_app = typer.Typer(help="Arsenal of pre-built tools")
app.add_typer(arsenal_app, name="arsenal")
console = Console()


class Client:
    def __init__(self) -> None:
        info = read_daemon()
        if not info:
            console.print("[red]daemon not running[/red]: start it with `shx serve`")
            raise typer.Exit(1)
        self.base = f"http://{info['host']}:{info['port']}"
        self.token = info["token"]

    def request(self, method: str, path: str, **kwargs) -> object:
        try:
            response = httpx.request(
                method,
                self.base + path,
                headers={"Authorization": f"Bearer {self.token}"},
                timeout=180,
                **kwargs,
            )
        except httpx.ConnectError as exc:
            console.print("[red]cannot reach the shx daemon[/red]")
            raise typer.Exit(1) from exc
        if response.status_code >= 400:
            console.print(f"[red]HTTP {response.status_code}[/red] {response.text[:500]}")
            raise typer.Exit(1)
        return response.json()


def _client() -> Client:
    return Client()


# --------------------------------------------------------------------------
# daemon
# --------------------------------------------------------------------------
@app.command()
def serve(
    host: str = typer.Option("127.0.0.1", help="control API bind address"),
    port: int = typer.Option(7777, help="control API port"),
    profile: str = typer.Option("default", help="default agent profile"),
) -> None:
    """Run the daemon and the local WebUI."""
    settings = Settings.load()
    settings.host = host
    settings.port = port
    settings.profile = profile
    settings.save()
    runtime = settings.for_profile(profile)

    if host not in {"127.0.0.1", "localhost", "::1"}:
        console.print(
            "[bold yellow]warning[/bold yellow]: the control API is not bound to localhost. "
            "This exposes root shells. Use a token and a firewall."
        )

    import uvicorn

    from .api import create_app

    console.print(f"[green]shx[/green] {__version__} → http://{host}:{port}")
    console.print(f"[dim]token: {settings.token}[/dim]")
    uvicorn.run(create_app(runtime), host=host, port=port, log_level="warning")


# --------------------------------------------------------------------------
# listeners / sessions
# --------------------------------------------------------------------------
@app.command()
def listen(
    port: int = typer.Argument(..., help="TCP port to listen on"),
    host: str = typer.Option("0.0.0.0", help="bind address for the reverse shell listener"),
    name: str | None = typer.Option(None, help="session name prefix"),
) -> None:
    """Open a reverse-shell listener."""
    client = _client()
    result = client.request("POST", "/api/listen", json={"port": port, "host": host, "name": name})
    console.print(f"[green]listening[/green] on {host}:{port}  [dim]{result}[/dim]")


@app.command("ls")
@app.command("sessions")
def sessions() -> None:
    """List sessions."""
    rows = _client().request("GET", "/api/sessions")
    if not rows:
        console.print("[dim]no sessions yet[/dim]")
        return
    table = Table(show_header=True, header_style="bold cyan")
    for column in ("id", "name", "peer", "dialect", "state", "driver", "tty"):
        table.add_column(column)
    for row in rows:  # type: ignore[union-attr]
        table.add_row(
            row["id"],
            row["name"],
            row["peer"],
            row["dialect"],
            row["state"],
            row.get("driver") or "-",
            "yes" if row.get("caps", {}).get("tty") else "no",
        )
    console.print(table)


@app.command()
def exec(
    session: str = typer.Argument(...),
    cmd: str = typer.Argument(...),
    timeout_ms: int = typer.Option(10_000),
    settle_ms: int | None = typer.Option(None),
    budget: int | None = typer.Option(None),
    mode: str = typer.Option("tail"),
) -> None:
    """Run a command in a session."""
    body = {
        "cmd": cmd,
        "timeout_ms": timeout_ms,
        "settle_ms": settle_ms,
        "budget": budget,
        "mode": mode,
        "holder": "human:cli",
    }
    result = _client().request("POST", f"/api/sessions/{session}/exec", json=body)
    console.print(
        f"[dim]state={result['state']} exit={result.get('exit_code')} "
        f"cursor={result['cursor']} bytes={result['bytes_total']}[/dim]"
    )
    if result.get("output"):
        console.print(result["output"])
    if result.get("prompt_hint"):
        console.print(f"[yellow]hint:[/yellow] {result['prompt_hint']}")


@app.command()
def read(
    session: str = typer.Argument(...),
    cursor: int = typer.Option(0),
    budget: int | None = typer.Option(None),
    mode: str = typer.Option("tail"),
    pattern: str | None = typer.Option(None),
) -> None:
    """Read output after a cursor."""
    params = {"cursor": cursor, "mode": mode}
    if budget is not None:
        params["budget"] = budget
    if pattern:
        params["pattern"] = pattern
    result = _client().request("GET", f"/api/sessions/{session}/read", params=params)
    console.print(f"[dim]cursor={result['cursor']} bytes={result['bytes_total']}[/dim]")
    console.print(result["data"])


@app.command()
def write(
    session: str = typer.Argument(...),
    data: str = typer.Argument(...),
    secret: bool = typer.Option(False, "--secret", help="redact this input from audit/recording"),
) -> None:
    """Write raw text to a session (for interactive prompts)."""
    body = {"data": data, "actor": "human:cli"}
    if secret:
        body["secret"] = True
    _client().request("POST", f"/api/sessions/{session}/write", json=body)
    console.print("[green]sent[/green]" + (" [dim](redacted)[/dim]" if secret else ""))


@app.command()
def findings(
    session: str = typer.Argument(...),
    artifact: str = typer.Argument(...),
    budget: int = typer.Option(4096),
) -> None:
    """Extract structured privesc findings from a remote artifact."""
    result = _client().request(
        "POST",
        f"/api/sessions/{session}/findings",
        json={"artifact": artifact, "budget": budget},
    )
    console.print_json(json.dumps(result))


@app.command()
def stats() -> None:
    """Show daemon memory: sessions and retained bus events."""
    console.print_json(json.dumps(_client().request("GET", "/api/stats")))


@app.command()
def screen(session: str = typer.Argument(...), lines: int = typer.Option(40)) -> None:
    """Render the current terminal viewport."""
    result = _client().request(
        "GET", f"/api/sessions/{session}/screen", params={"lines": lines}
    )
    console.print(result["screen"])


@app.command()
def probe(session: str = typer.Argument(...)) -> None:
    """Probe target capabilities."""
    console.print_json(json.dumps(_client().request("POST", f"/api/sessions/{session}/probe")))


@app.command()
def upgrade(session: str = typer.Argument(...), cols: int = 160, rows: int = 40) -> None:
    """Upgrade the shell to a real PTY."""
    result = _client().request(
        "POST", f"/api/sessions/{session}/upgrade", json={"cols": cols, "rows": rows}
    )
    console.print_json(json.dumps(result))


@app.command()
def upload(
    session: str = typer.Argument(...),
    path: Path = typer.Argument(..., exists=True, dir_okay=False),
    remote: str | None = typer.Option(None),
) -> None:
    """Upload a local file to the target."""
    with open(path, "rb") as fh:
        files = {"file": (path.name, fh.read())}
    data = {"remote": remote} if remote else {}
    result = _client().request(
        "POST", f"/api/sessions/{session}/upload", files=files, data=data
    )
    console.print_json(json.dumps(result))


@app.command()
def mark(session: str = typer.Argument(...), label: str = typer.Argument(...)) -> None:
    """Insert a timeline marker."""
    _client().request("POST", f"/api/sessions/{session}/mark", json={"label": label})
    console.print(f"[green]marked:[/green] {label}")


@app.command()
def grep(
    session: str = typer.Argument(...),
    artifact: str = typer.Argument(..., help="remote path, e.g. /tmp/.shx-linpeas.out"),
    pattern: str = typer.Argument(...),
    max_lines: int = typer.Option(60),
    budget: int = typer.Option(2048),
) -> None:
    """Grep a remote artifact and print only the matches."""
    result = _client().request(
        "POST",
        f"/api/sessions/{session}/grep",
        json={
            "artifact": artifact,
            "pattern": pattern,
            "max_lines": max_lines,
            "budget": budget,
        },
    )
    console.print(f"[dim]state={result['state']} bytes={result['bytes_total']}[/dim]")
    console.print(result["output"])


@app.command()
def summary(
    session: str = typer.Argument(...),
    artifact: str = typer.Argument(...),
    budget: int = typer.Option(2048),
) -> None:
    """Summarize a remote artifact instead of dumping it."""
    result = _client().request(
        "POST",
        f"/api/sessions/{session}/summary",
        json={"artifact": artifact, "budget": budget},
    )
    console.print(f"[dim]state={result['state']} bytes={result['bytes_total']}[/dim]")
    console.print(result["output"])


@app.command()
def artifacts(session: str = typer.Argument(...)) -> None:
    """List artifacts recorded for a session."""
    rows = _client().request("GET", f"/api/sessions/{session}/artifacts")
    if not rows:
        console.print("[dim]no artifacts[/dim]")
        return
    table = Table(show_header=True, header_style="bold cyan")
    for column in ("name", "path", "size", "created_at"):
        table.add_column(column)
    for row in rows:  # type: ignore[union-attr]
        table.add_row(
            str(row.get("name")),
            str(row.get("path")),
            str(row.get("size")),
            str(row.get("created_at")),
        )
    console.print(table)


@app.command()
def kill(session: str = typer.Argument(...)) -> None:
    """Close a session."""
    result = _client().request("DELETE", f"/api/sessions/{session}")
    console.print_json(json.dumps(result))


# --------------------------------------------------------------------------
# arsenal
# --------------------------------------------------------------------------
@arsenal_app.command("list")
def arsenal_list(category: str | None = typer.Option(None)) -> None:
    """List available tools."""
    params = {"category": category} if category else {}
    rows = _client().request("GET", "/api/arsenal", params=params)
    table = Table(show_header=True, header_style="bold cyan")
    for column in ("id", "name", "os", "arch", "category", "present"):
        table.add_column(column)
    for row in rows:  # type: ignore[union-attr]
        table.add_row(
            row["id"], row["name"], row["os"], row["arch"], row["category"],
            "yes" if row["present"] else "no",
        )
    console.print(table)


@arsenal_app.command("sync")
def arsenal_sync(
    tools: list[str] = typer.Argument(None, help="tool ids (default: all)"),
) -> None:
    """Download tools and verify checksums."""
    body = {"ids": tools or None}
    result = _client().request("POST", "/api/arsenal/sync", json=body)
    console.print_json(json.dumps(result))


@arsenal_app.command("run")
def arsenal_run(
    session: str = typer.Argument(...),
    tool: str = typer.Argument(...),
    args: str | None = typer.Option(None),
) -> None:
    """Upload and run a tool."""
    body = {"args": args} if args else {}
    result = _client().request("POST", f"/api/sessions/{session}/arsenal/{tool}", json=body)
    console.print_json(json.dumps(result))


# --------------------------------------------------------------------------
# misc
# --------------------------------------------------------------------------
@app.command()
def mcp(profile: str = typer.Option("default", help="default | small")) -> None:
    """Run the MCP stdio server (for OpenCode, Claude Code, ...)."""
    from .mcp_server import main as run_mcp

    run_mcp(profile)


@app.command()
def ui() -> None:
    """Open the WebUI in a browser."""
    info = read_daemon()
    if not info:
        console.print("[red]daemon not running[/red]")
        raise typer.Exit(1)
    webbrowser.open(f"http://{info['host']}:{info['port']}/?token={info['token']}")


@app.command()
def token() -> None:
    """Print the control API token."""
    info = read_daemon()
    if not info:
        console.print("[red]daemon not running[/red]")
        raise typer.Exit(1)
    console.print(info["token"])


_REDACT_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|authorization)\b(\s*[:=]\s*)\S+"
)


@app.command()
def export(
    session: str = typer.Argument(...),
    output: Path | None = typer.Option(None),
    redact: bool = typer.Option(False, help="mask secrets in text files"),
) -> None:
    """Export the recording, audit and marks as a zip."""
    info = read_daemon()
    if not info:
        console.print("[red]daemon not running[/red]")
        raise typer.Exit(1)
    directory = session_dir(session)
    if not directory.exists():
        console.print(f"[red]no data for session {session}[/red]")
        raise typer.Exit(1)
    target = output or Path(f"shx-{session}.zip")
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in directory.rglob("*"):
            if not path.is_file():
                continue
            if redact and path.suffix in {".jsonl", ".cast", ".txt", ".log"}:
                text = path.read_text(encoding="utf-8", errors="replace")
                text = _REDACT_RE.sub(r"\1\2***", text)
                archive.writestr(str(path.relative_to(directory)), text)
            else:
                archive.write(path, path.relative_to(directory))
    console.print(f"[green]exported[/green] {target} ({target.stat().st_size} bytes)")


@app.command()
def version() -> None:
    """Print the version."""
    console.print(__version__)


if __name__ == "__main__":
    app()
