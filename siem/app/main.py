"""Точка входа SIEM (FastAPI).

Запуск: uvicorn app.main:app --host 0.0.0.0 --port 8000
"""
import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from . import auth, config, db, geoip, incidents, pipeline, retention
from .api import bans_ui, events, incidents as incidents_api, ingest, integration, metrics, rules, session
from .correlation.engine import Engine
from .hub import hub
from .playbooks.runner import Playbooks

logging.basicConfig(level=config.LOG_LEVEL, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("siem")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await db.connect()
    await auth.ensure_admin()
    geoip.open_db()

    eng = Engine(config.RULES_DIR)
    for r in await db.pool.fetch("SELECT rule_id, enabled, hits FROM rule_state"):
        eng.enabled_overrides[r["rule_id"]] = r["enabled"]
    eng.reload()
    pipeline.engine = eng
    pb = Playbooks(config.PLAYBOOKS_DIR)
    pb.reload()
    incidents.playbooks = pb
    log.info("SIEM запущена: правил %d, плейбуков %d", len(eng.rules), len(pb.items))

    async def pb_watch():
        while True:
            await asyncio.sleep(5)
            pb.reload()

    async def rules_changed():
        await hub.send("rules_reloaded", {"count": len(eng.rules)})

    tasks = [asyncio.create_task(t) for t in (
        eng.watch(rules_changed), pb_watch(), pipeline.gc_loop(), retention.loop(), stats_loop(), metrics.metrics_loop())]
    yield
    for t in tasks:
        t.cancel()
    await db.close()


async def stats_loop():
    """Раз в 5 секунд — счётчики и состояние сенсора во все вкладки (таймер, онлайн/офлайн)."""
    while True:
        await asyncio.sleep(5)
        try:
            if hub.clients:
                await pipeline.push_stats()
                await hub.send("sensor", await pipeline.sensor_state())
        except Exception:
            log.exception("stats_loop")


app = FastAPI(title="SOC-лаборатория: SIEM", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)

for r in (ingest.router, session.router, events.router, incidents_api.router, rules.router,
          bans_ui.router, metrics.router, integration.router):
    app.include_router(r)


@app.get("/healthz")
async def healthz():
    """Проверка живости для Docker/Angie: приложение отвечает и БД доступна."""
    try:
        await db.pool.fetchval("SELECT 1")
    except Exception as e:
        return JSONResponse({"ok": False, "db": str(e)}, status_code=503)
    return {"ok": True, "rules": len(pipeline.engine.rules) if pipeline.engine else 0}


@app.websocket("/ws")
async def ws(websocket: WebSocket):
    user = await auth.user_by_token(websocket.cookies.get(auth.COOKIE))
    if not user:
        await websocket.close(code=4401)
        return
    await websocket.accept()
    await hub.join(websocket)
    try:
        while True:
            await websocket.receive_text()  # клиент шлёт ping; содержимое не важно
    except WebSocketDisconnect:
        pass
    finally:
        hub.leave(websocket)


# --- статика интерфейса ----------------------------------------------------
app.mount("/static", StaticFiles(directory=config.WEB_DIR), name="static")


@app.get("/login")
async def login_page():
    return FileResponse(config.WEB_DIR / "login.html")


@app.get("/")
async def index_page():
    return FileResponse(config.WEB_DIR / "index.html", headers={"Cache-Control": "no-cache"})
