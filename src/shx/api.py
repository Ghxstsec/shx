"""HTTP + WebSocket API for the shx daemon."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import (
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import __version__
from .arsenal.findings import parse as parse_findings
from .arsenal.runner import (
    artifact_status,
    collect_findings,
    grep_artifact,
    run_tool,
    summary_artifact,
)
from .config import Settings, remove_daemon, session_dir, uploads_dir, write_daemon
from .daemon import Daemon
from .exec_engine import execute
from .models import ExecResult, LeaseResult, ReadResult
from .probe import probe
from .security import needs_approval
from .tokenbudget import apply
from .tty_upgrade import upgrade
from .util import decode, safe_name

WEB_DIR = Path(__file__).parent / "web"


# --------------------------------------------------------------------------
# request bodies
# --------------------------------------------------------------------------
class ListenBody(BaseModel):
    port: int
    host: str = "0.0.0.0"
    name: str | None = None


class ExecBody(BaseModel):
    cmd: str
    timeout_ms: int | None = None
    settle_ms: int | None = None
    budget: int | None = None
    mode: str = "tail"
    holder: str = "agent"
    approved: bool = False


class WriteBody(BaseModel):
    data: str
    actor: str = "human:api"
    secret: bool | None = None


class LeaseBody(BaseModel):
    action: str = "acquire"
    holder: str = "human:api"
    ttl: float = 15.0


class UpgradeBody(BaseModel):
    cols: int = 160
    rows: int = 40


class ArsenalBody(BaseModel):
    args: str | None = None
    budget: int | None = None


class SyncBody(BaseModel):
    ids: list[str] | None = None


class ArtifactBody(BaseModel):
    artifact: str
    pattern: str | None = None
    max_lines: int = 60
    budget: int = 2048


class FindingsBody(BaseModel):
    artifact: str
    budget: int = 4096


class ArtifactStatusBody(BaseModel):
    artifact: str


class MarkBody(BaseModel):
    label: str


# --------------------------------------------------------------------------
# app factory
# --------------------------------------------------------------------------
def create_app(settings: Settings) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        daemon = Daemon(settings)
        await daemon.start()
        app.state.daemon = daemon
        write_daemon(
            {
                "host": settings.host,
                "port": settings.port,
                "token": settings.token,
                "pid": os.getpid(),
            }
        )
        try:
            yield
        finally:
            await daemon.close()
            remove_daemon()

    app = FastAPI(title="shx", version=__version__, lifespan=lifespan)

    @app.middleware("http")
    async def auth_middleware(request: Request, call_next):
        if request.url.path.startswith("/api"):
            auth = request.headers.get("authorization", "")
            token = (
                auth[7:]
                if auth.lower().startswith("bearer ")
                else request.query_params.get("token")
            )
            if not token or not secrets.compare_digest(token, settings.token):
                return JSONResponse({"detail": "unauthorized"}, status_code=401)
        return await call_next(request)

    def daemon_of(request: Request) -> Daemon:
        return request.app.state.daemon

    def session_of(request: Request, sid: str):
        try:
            return daemon_of(request).resolve(sid)
        except KeyError as exc:
            raise HTTPException(
                status_code=404, detail=f"session {sid!r} not found"
            ) from exc

    # -- health ------------------------------------------------------------
    @app.get("/api/health")
    async def health():
        return {"ok": True, "version": __version__}

    @app.get("/api/stats")
    async def stats(request: Request):
        daemon = daemon_of(request)
        sessions = list(daemon.sessions.values())
        return {
            "sessions": len(sessions),
            "live": sum(1 for s in sessions if s.state != "dead"),
            "bus_events": sum(s.bus.retained for s in sessions),
            "bus_bytes": sum(s.bus.bytes for s in sessions),
            "limits": {
                "max_events": settings.max_events,
                "max_bytes": settings.max_bytes,
                "dead_session_ttl": settings.dead_session_ttl,
            },
        }

    # -- listeners ---------------------------------------------------------
    @app.post("/api/listen")
    async def listen(body: ListenBody, request: Request):
        try:
            listener = await daemon_of(request).listen(body.port, body.host, body.name)
        except OSError as exc:
            raise HTTPException(
                status_code=400, detail=f"cannot bind :{body.port}: {exc}"
            ) from exc
        return {"port": listener.port, "host": listener.host, "name": listener.name}

    @app.delete("/api/listen/{port}")
    async def unlisten(port: int, request: Request):
        ok = await daemon_of(request).unlisten(port)
        return {"ok": ok}

    # -- sessions ----------------------------------------------------------
    @app.get("/api/sessions")
    async def list_sessions(request: Request):
        return [info.model_dump() for info in daemon_of(request).list_sessions()]

    @app.get("/api/sessions/{sid}")
    async def get_session(sid: str, request: Request):
        return session_of(request, sid).info().model_dump()

    @app.delete("/api/sessions/{sid}")
    async def close_session(sid: str, request: Request):
        session = session_of(request, sid)
        ok = await daemon_of(request).close_session(session.id)
        return {"ok": ok}

    # -- exec / read / write ----------------------------------------------
    @app.post("/api/sessions/{sid}/exec", response_model=ExecResult)
    async def exec_cmd(sid: str, body: ExecBody, request: Request):
        session = session_of(request, sid)
        reason = needs_approval(body.cmd, daemon_of(request).settings.approval_mode)
        if reason and not body.approved:
            payload = json.dumps({"cmd": body.cmd, "reason": reason}).encode()
            event = await session.bus.publish("sys", "shx:approval", payload)
            daemon_of(request).store.append_event(session.id, event)
            return ExecResult(
                session=session.id,
                state="awaiting_approval",
                prompt_hint=f"{reason}: {body.cmd}",
                cursor=session.bus.cursor(),
            )
        return await execute(
            session,
            body.cmd,
            timeout_ms=body.timeout_ms,
            settle_ms=body.settle_ms,
            budget=body.budget,
            mode=body.mode,
            holder=body.holder,
        )

    @app.post("/api/sessions/{sid}/write")
    async def write(sid: str, body: WriteBody, request: Request):
        session = session_of(request, sid)
        if body.actor.startswith("human"):
            session.leases.acquire(session.id, body.actor, ttl=6.0)
        # Resolve before writing: an Enter disarms the session inside write().
        redacted = body.secret if body.secret is not None else session.secret_armed
        await session.write(body.data, actor=body.actor, secret=redacted)
        return {"ok": True, "secret": redacted}

    @app.get("/api/sessions/{sid}/read", response_model=ReadResult)
    async def read(
        sid: str,
        request: Request,
        cursor: int = 0,
        budget: int | None = None,
        mode: str = "tail",
        pattern: str | None = None,
    ):
        session = session_of(request, sid)
        events, gap = session.bus.since(cursor)
        data = b"".join(e.data for e in events if e.direction == "out" and not e.internal)
        new_cursor = events[-1].seq if events else cursor
        text, meta = apply(
            decode(data),
            budget or daemon_of(request).settings.budget,
            mode,
            pattern,
        )
        session.agent_bytes_sent += meta.bytes_shown
        return ReadResult(
            session=session.id,
            data=text,
            cursor=new_cursor,
            bytes_total=meta.bytes_total,
            lines_total=meta.lines_total,
            truncated=meta.truncated,
            gap=gap,
        )

    @app.get("/api/sessions/{sid}/screen")
    async def screen(sid: str, request: Request, lines: int = 40):
        session = session_of(request, sid)
        text = session.screen.display()
        if lines > 0:
            text = "\n".join(text.splitlines()[-lines:])
        return {
            "screen": text,
            "tui": session.screen.is_tui,
            "cols": session.screen.cols,
            "rows": session.screen.rows,
        }

    @app.get("/api/sessions/{sid}/budget")
    async def budget(sid: str, request: Request):
        session = session_of(request, sid)
        return {
            "session": session.id,
            "sent_bytes": session.agent_bytes_sent,
            "est_tokens": session.agent_bytes_sent // 4,
            "bus_events": session.bus.retained,
            "bus_bytes": session.bus.bytes,
            "secret_armed": session.secret_armed,
        }

    # -- leases ------------------------------------------------------------
    @app.post("/api/sessions/{sid}/lease", response_model=LeaseResult)
    async def lease(sid: str, body: LeaseBody, request: Request):
        session = session_of(request, sid)
        if body.action == "release":
            ok = session.leases.release(session.id, body.holder)
            return LeaseResult(session=session.id, ok=ok)
        if body.action in {"acquire", "steal", "heartbeat"}:
            ok, current = session.leases.acquire(
                session.id,
                body.holder,
                ttl=body.ttl,
                force=(body.action == "steal"),
            )
            return LeaseResult(
                session=session.id,
                ok=ok,
                driver=current.holder if current else None,
                expires_in=body.ttl if ok else None,
                reason=None if ok else "another driver holds the lease",
            )
        raise HTTPException(
            status_code=400, detail="action must be acquire|release|steal|heartbeat"
        )

    # -- capabilities / tty ------------------------------------------------
    @app.post("/api/sessions/{sid}/probe")
    async def probe_session(sid: str, request: Request):
        session = session_of(request, sid)
        caps = await probe(session)
        return caps.to_dict()

    @app.post("/api/sessions/{sid}/upgrade")
    async def upgrade_session(sid: str, body: UpgradeBody, request: Request):
        session = session_of(request, sid)
        return await upgrade(session, body.cols, body.rows)

    # -- upload / arsenal --------------------------------------------------
    @app.post("/api/sessions/{sid}/upload")
    async def upload(
        sid: str,
        request: Request,
        file: UploadFile = File(...),
        remote: str | None = Form(None),
    ):
        session = session_of(request, sid)
        data = await file.read()
        uploads_dir().mkdir(parents=True, exist_ok=True)
        name = safe_name(file.filename or "upload")
        local = uploads_dir() / f"{session.id}-{name}"
        local.write_bytes(data)
        dest = remote or f"/tmp/{name}"
        try:
            info = await daemon_of(request).delivery.deliver_file(session, local, dest)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"local": str(local), **info}

    @app.get("/api/arsenal")
    async def arsenal_list(request: Request, category: str | None = None):
        registry = daemon_of(request).registry
        return [
            {**tool.to_dict(), "present": registry.is_present(tool)}
            for tool in registry.list(category)
        ]

    @app.post("/api/arsenal/sync")
    async def arsenal_sync(body: SyncBody, request: Request):
        registry = daemon_of(request).registry
        return await asyncio.to_thread(registry.sync, body.ids)

    @app.post("/api/sessions/{sid}/arsenal/{tool_id}")
    async def arsenal_run(sid: str, tool_id: str, body: ArsenalBody, request: Request):
        session = session_of(request, sid)
        daemon = daemon_of(request)
        tool = daemon.registry.get(tool_id)
        if tool is None:
            raise HTTPException(status_code=404, detail=f"unknown tool {tool_id!r}")
        try:
            result = await run_tool(
                session,
                tool,
                daemon.registry,
                daemon.delivery,
                args=body.args,
                budget=body.budget,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        artifact = result.get("artifact")
        if artifact:
            daemon.store.add_artifact(
                f"{session.id}:{tool_id}:{artifact}",
                session.id,
                tool_id,
                artifact,
                int(result.get("bytes_total") or 0),
            )
        return result

    @app.post("/api/sessions/{sid}/findings")
    async def findings(sid: str, body: FindingsBody, request: Request):
        session = session_of(request, sid)
        result = await collect_findings(session, body.artifact, budget=body.budget)
        return {
            "artifact": body.artifact,
            "state": result.state,
            "cursor": result.cursor,
            "bytes": result.bytes_total,
            "findings": parse_findings(result.output),
        }

    @app.post("/api/sessions/{sid}/grep")
    async def grep(sid: str, body: ArtifactBody, request: Request):
        session = session_of(request, sid)
        return await grep_artifact(
            session,
            body.artifact,
            body.pattern or ".",
            max_lines=body.max_lines,
            budget=body.budget,
        )

    @app.post("/api/sessions/{sid}/summary")
    async def summary(sid: str, body: ArtifactBody, request: Request):
        session = session_of(request, sid)
        return await summary_artifact(session, body.artifact, budget=body.budget)

    @app.post("/api/sessions/{sid}/artifact-status")
    async def check_artifact_status(
        sid: str, body: ArtifactStatusBody, request: Request
    ):
        session = session_of(request, sid)
        return await artifact_status(session, body.artifact)

    @app.get("/api/sessions/{sid}/artifacts")
    async def artifacts(sid: str, request: Request):
        session = session_of(request, sid)
        return daemon_of(request).store.artifacts(session.id)

    @app.post("/api/sessions/{sid}/mark")
    async def mark(sid: str, body: MarkBody, request: Request):
        session = session_of(request, sid)
        daemon_of(request).store.add_mark(session.id, body.label)
        await session.bus.publish("sys", "shx", f"\n[shx mark: {body.label}]\n".encode())
        return {"ok": True}

    @app.get("/api/sessions/{sid}/marks")
    async def marks(sid: str, request: Request):
        session = session_of(request, sid)
        return daemon_of(request).store.marks(session.id)

    @app.get("/api/sessions/{sid}/cast")
    async def cast(sid: str, request: Request):
        session = session_of(request, sid)
        path = session_dir(session.id) / "session.cast"
        if not path.exists():
            raise HTTPException(status_code=404, detail="no recording yet")
        return FileResponse(
            path, media_type="application/x-asciicast", filename=f"{session.id}.cast"
        )

    # -- websocket ---------------------------------------------------------
    @app.websocket("/ws/{sid}")
    async def ws(websocket: WebSocket, sid: str):
        daemon: Daemon = websocket.app.state.daemon
        supplied = websocket.query_params.get("token") or ""
        if not supplied or not secrets.compare_digest(supplied, daemon.settings.token):
            await websocket.close(code=4401)
            return
        try:
            session = daemon.resolve(sid)
        except KeyError:
            await websocket.close(code=4404)
            return

        await websocket.accept()
        holder = websocket.query_params.get("holder") or f"human:web-{id(websocket) % 10000}"
        try:
            cursor = int(websocket.query_params.get("cursor") or 0)
        except ValueError:
            cursor = 0
        if cursor <= 0:
            cursor = max(0, session.bus.seq - 200)

        await websocket.send_json({"type": "info", "session": session.info().model_dump()})

        async def sender() -> None:
            nonlocal cursor
            while True:
                events = await session.bus.wait_after(cursor, timeout=1.0)
                for event in events:
                    cursor = event.seq
                    if event.internal:
                        continue
                    await websocket.send_json(
                        {
                            "type": "event",
                            "seq": event.seq,
                            "ts": event.ts,
                            "direction": event.direction,
                            "actor": event.actor,
                            "data": decode(event.data),
                            "secret": session.secret_armed,
                        }
                    )

        async def receiver() -> None:
            while True:
                msg: dict[str, Any] = await websocket.receive_json()
                kind = msg.get("type")
                if kind == "write":
                    session.leases.acquire(session.id, holder, ttl=6.0)
                    await session.write(
                        msg.get("data", ""),
                        actor=holder,
                        secret=msg.get("secret"),
                    )
                elif kind == "lease":
                    action = msg.get("action", "acquire")
                    if action == "release":
                        session.leases.release(session.id, holder)
                        await websocket.send_json({"type": "lease", "ok": True, "driver": None})
                    else:
                        ok, current = session.leases.acquire(
                            session.id,
                            holder,
                            ttl=float(msg.get("ttl", 15)),
                            force=(action == "steal"),
                        )
                        await websocket.send_json(
                            {
                                "type": "lease",
                                "ok": ok,
                                "driver": current.holder if current else None,
                            }
                        )
                elif kind == "resize":
                    session.resize(int(msg.get("cols", 160)), int(msg.get("rows", 40)))
                elif kind == "secret":
                    if msg.get("armed"):
                        session.arm_secret()
                    else:
                        session.disarm_secret()
                    await websocket.send_json(
                        {"type": "secret", "armed": session.secret_armed}
                    )
                elif kind == "ping":
                    await websocket.send_json({"type": "pong"})

        tasks = [asyncio.create_task(sender()), asyncio.create_task(receiver())]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        except WebSocketDisconnect:
            pass
        finally:
            for task in tasks:
                task.cancel()
            try:
                await websocket.close()
            except Exception:
                pass

    # -- static UI ---------------------------------------------------------
    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/")
    async def index():
        index_file = WEB_DIR / "index.html"
        if index_file.exists():
            return FileResponse(index_file)
        return JSONResponse({"detail": "web assets missing"}, status_code=500)

    @app.get("/favicon.ico")
    async def favicon():
        return JSONResponse({}, status_code=204)

    return app
