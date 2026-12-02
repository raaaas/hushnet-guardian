"""FastAPI application: static HUSH//NET pages + REST + WebSocket."""
from __future__ import annotations

import asyncio
import mimetypes
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from .api import build_router
from .runtime import Runtime

PAGES = {
    "dashboard.html": "/",
    "connection.html": "/connection",
    "threats.html": "/threats",
    "response.html": "/response",
    "mobile.html": "/mobile",
}
ROUTE_FILES = {route: name for name, route in PAGES.items()}


def default_ui_dir() -> Path:
    return Path(__file__).resolve().parents[3] / "ui"


def create_app(runtime: Runtime, ui_dir: Optional[Path | str] = None,
               start_runtime: bool = True) -> FastAPI:
    ui = Path(ui_dir) if ui_dir else default_ui_dir()
    static_dir = ui / "static"

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if start_runtime:
            await runtime.start()
        try:
            yield
        finally:
            if start_runtime:
                await runtime.stop()

    app = FastAPI(title="HUSH//NET Guardian",
                  description="Local defensive 802.11 monitor",
                  version="0.1.0", lifespan=lifespan)
    app.state.runtime = runtime
    app.state.ui_dir = ui

    app.include_router(build_router(runtime))

    if static_dir.is_dir():
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    def page(name: str):
        path = ui / name
        if not path.is_file():
            return Response(f"UI page missing: {name}", status_code=500,
                            media_type="text/plain")
        return FileResponse(path, media_type="text/html",
                            headers={"Cache-Control": "no-store"})

    @app.get("/")
    async def dashboard():
        return page("dashboard.html")

    @app.get("/connection")
    async def connection():
        return page("connection.html")

    @app.get("/threats")
    async def threats():
        return page("threats.html")

    @app.get("/response")
    async def response():
        return page("response.html")

    @app.get("/mobile")
    async def mobile():
        return page("mobile.html")

    @app.get("/favicon.ico")
    async def favicon():
        icon = ui.parent / "assets" / "favicon.ico"
        if icon.is_file():
            return FileResponse(icon, media_type="image/x-icon",
                                headers={"Cache-Control": "public, max-age=86400"})
        return Response(status_code=204)

    @app.get("/assets/{asset_path:path}")
    async def brand_asset(asset_path: str):
        """Serve files from the project's brand-asset directory (read-only)."""
        root = (ui.parent / "assets").resolve()
        target = (root / asset_path).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise HTTPException(status_code=404, detail="Asset not found")
        media = mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        return FileResponse(target, media_type=media,
                            headers={"Cache-Control": "public, max-age=86400"})

    @app.websocket("/ws")
    async def websocket(ws: WebSocket):
        await runtime.ws.connect(ws)
        try:
            await ws.send_json({"type": "status", "data": runtime.status()})
            await ws.send_json({"type": "stats", "data": runtime.stats()})
            while True:
                try:
                    msg = await asyncio.wait_for(ws.receive_text(), timeout=30.0)
                except asyncio.TimeoutError:
                    await ws.send_json({"type": "ping", "ts": runtime.status()["server_time"]})
                    continue
                if msg.strip().lower() in ("ping", '{"type":"ping"}'):
                    await ws.send_json({"type": "pong"})
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            await runtime.ws.disconnect(ws)

    return app
