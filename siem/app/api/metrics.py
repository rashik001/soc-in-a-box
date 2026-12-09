"""Обзор, метрики (MTTD/MTTR/время до первой атаки, топы) и экспорт CSV."""
import time
import logging
import asyncio
import csv
import decimal
import io
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import StreamingResponse

from .. import auth, db, pipeline
from ..hub import hub
from .events import LIST_COLS, build_where

router = APIRouter(prefix="/api")

EPOCH0 = datetime(1970, 1, 1, tzinfo=timezone.utc)
MSK = ZoneInfo("Europe/Moscow")


def _cell(v):
    """Значение ячейки CSV в «русском» виде: время по Москве, десятичная запятая."""
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.astimezone(MSK).strftime("%d.%m.%Y %H:%M:%S")
    if isinstance(v, (float, decimal.Decimal)):
        return f"{float(v):.1f}".replace(".", ",")
    return v


async def scope_since(scope: str) -> datetime:
    now = datetime.now(timezone.utc)
    if scope == "epoch":
        ep = await pipeline.current_epoch()
        return ep["started_at"] if ep else EPOCH0
    if scope == "1h":
        return now - timedelta(hours=1)
    if scope == "24h":
        return now - timedelta(hours=24)
    if scope == "7d":
        return now - timedelta(days=7)
    return EPOCH0


def bucket_for(since: datetime) -> int:
    span = (datetime.now(timezone.utc) - since).total_seconds()
    if span <= 3 * 3600:
        return 60
    if span <= 24 * 3600:
        return 600
    if span <= 7 * 86400:
        return 3600
    return 86400


async def series(since: datetime, bucket: int) -> list[dict]:
    """События по источникам во времени (корзины по bucket секунд)."""
    since = max(since, datetime.now(timezone.utc) - timedelta(days=30))
    rows = await db.pool.fetch(
        """SELECT date_bin(make_interval(secs => $2), ts, timestamptz '2000-01-01') AS t, source, count(*) AS n
           FROM events WHERE ts >= $1 AND source <> 'system' GROUP BY 1,2 ORDER BY 1""",
        since, float(bucket))
    return db.rows(rows)


_countries_cache: dict = {"at": 0.0, "since": None, "rows": None}


async def _countries(since):
    """Карта стран: тяжёлый подсчёт по всей таблице — кэш на 30 с."""
    c = _countries_cache
    if c["rows"] is None or c["since"] != since or time.monotonic() - c["at"] > 30:
        c["rows"] = await db.pool.fetch(
            """SELECT country, count(*) AS n, count(DISTINCT src_ip) AS ips FROM events
               WHERE ts >= $1 AND country IS NOT NULL GROUP BY 1 ORDER BY 2 DESC""", since)
        c.update(at=time.monotonic(), since=since)
    return c["rows"]


@router.get("/overview")
async def overview(_: dict = Depends(auth.current_user)):
    stats = await pipeline.live_stats()
    since = stats["epoch"]["started_at"] if stats["epoch"] else EPOCH0
    chart_since = max(since, datetime.now(timezone.utc) - timedelta(minutes=60))
    recent = await db.pool.fetch(
        f"SELECT {LIST_COLS} FROM events WHERE source <> 'system' ORDER BY ts DESC, id DESC LIMIT 50")
    countries = await _countries(since)
    hot = await db.pool.fetch(
        """SELECT * FROM incidents WHERE status IN ('new','in_progress')
           ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, id DESC
           LIMIT 10""")
    return {
        "stats": stats,
        "sensors": await pipeline.sensor_state(),
        "series": await series(chart_since, 60),
        "recent": db.rows(recent),
        "countries": db.rows(countries),
        "hot_incidents": db.rows(hot),
        "server_time": datetime.now(timezone.utc),
    }


async def compute_metrics(since: datetime) -> dict:
    kpi = await db.pool.fetchrow(
        """SELECT count(*) AS incidents,
             extract(epoch FROM avg(created_at - first_event_at)) AS mttd_avg,
             extract(epoch FROM percentile_cont(0.5) WITHIN GROUP (ORDER BY created_at - first_event_at)) AS mttd_median,
             extract(epoch FROM avg(closed_at - created_at)) AS mttr_avg,
             extract(epoch FROM percentile_cont(0.5) WITHIN GROUP (ORDER BY closed_at - created_at)) AS mttr_median,
             extract(epoch FROM avg(taken_at - created_at)) AS mtta_avg,
             count(*) FILTER (WHERE closed_at IS NOT NULL) AS closed,
             count(*) FILTER (WHERE status = 'false_positive') AS false_positive
           FROM incidents WHERE created_at >= $1""", since)

    # MTTD состоит из доставки с сенсора и обработки в SIEM; второе — собственная скорость SIEM
    siem = await db.pool.fetchrow(
        """SELECT avg(x) AS avg, percentile_cont(0.5) WITHIN GROUP (ORDER BY x) AS median FROM (
             SELECT GREATEST(0, extract(epoch FROM i.created_at - (
               SELECT max(e.received_at) FROM incident_events ie JOIN events e ON e.id=ie.event_id
               WHERE ie.incident_id=i.id AND e.received_at <= i.created_at + interval '1 second'))) AS x
             FROM incidents i WHERE i.created_at >= $1) t""", since)
    kpi = dict(kpi)
    kpi["siem_avg"], kpi["siem_median"] = siem["avg"], siem["median"]

    async def group(col: str) -> list[dict]:
        return db.rows(await db.pool.fetch(
            f"SELECT {col} AS k, count(*) AS n FROM incidents WHERE created_at >= $1 GROUP BY 1 ORDER BY 2 DESC", since))

    async def top(expr: str, where: str = "") -> list[dict]:
        return db.rows(await db.pool.fetch(
            f"""SELECT {expr} AS k, count(*) AS n FROM events
                WHERE ts >= $1 AND source <> 'system' AND {expr} IS NOT NULL {where}
                GROUP BY 1 ORDER BY 2 DESC LIMIT 10""", since))

    top_ips = db.rows(await db.pool.fetch(
        """SELECT host(src_ip) AS k, max(country) AS country, count(*) AS n FROM events
           WHERE ts >= $1 AND src_ip IS NOT NULL GROUP BY 1 ORDER BY 3 DESC LIMIT 10""", since))
    sources = db.rows(await db.pool.fetch(
        "SELECT source AS k, count(*) AS n FROM events WHERE ts >= $1 GROUP BY 1 ORDER BY 2 DESC", since))

    return {
        "since": since if since != EPOCH0 else None,
        "kpi": kpi,
        "by_severity": await group("severity"),
        "by_rule": await group("rule_id"),
        "by_status": await group("status"),
        "by_source": sources,
        "series": await series(since, bucket_for(since)),
        "bucket": bucket_for(since),
        "top": {
            "ip": top_ips,
            "country": await top("country"),
            "username": await top("username"),
            "password": await top("password"),
            "command": await top("command"),
            "uri": await top("uri", "AND source='angie'"),
            "user_agent": await top("user_agent"),
            "dst_port": await top("dst_port"),
        },
        "epochs": await epochs_history(),
    }


async def epochs_history() -> list[dict]:
    """Каждый запуск сенсора: когда включили и через сколько пришла первая атака."""
    rows = await db.pool.fetch(
        """WITH s AS (
             SELECT id, started_at, sensor,
                    lead(started_at) OVER (ORDER BY started_at) AS next_at
             FROM epochs WHERE kind='sensor_started')
           SELECT s.id, s.started_at, s.sensor,
             (SELECT min(ts) FROM events e WHERE e.ts >= s.started_at
                AND (s.next_at IS NULL OR e.ts < s.next_at) AND e.source IN ('cowrie','angie')) AS first_attack,
             (SELECT min(ts) FROM events e WHERE e.ts >= s.started_at
                AND (s.next_at IS NULL OR e.ts < s.next_at) AND e.source = 'nftables') AS first_packet
           FROM s ORDER BY s.started_at DESC LIMIT 50""")
    out = []
    for r in rows:
        d = dict(r)
        d["first_attack_sec"] = (d["first_attack"] - d["started_at"]).total_seconds() if d["first_attack"] else None
        d["first_packet_sec"] = (d["first_packet"] - d["started_at"]).total_seconds() if d["first_packet"] else None
        out.append(d)
    return out


_metrics_cache: dict = {}            # scope → (monotonic time, data)
_metrics_locks: dict = {}


async def cached_metrics(scope: str, max_age: float = 120.0) -> dict:
    """Метрики по всей базе считаются десятки секунд — отдаём из кэша, его греет metrics_loop."""
    hit = _metrics_cache.get(scope)
    if hit and time.monotonic() - hit[0] < max_age:
        return hit[1]
    lock = _metrics_locks.setdefault(scope, asyncio.Lock())
    async with lock:
        hit = _metrics_cache.get(scope)
        if hit and time.monotonic() - hit[0] < max_age:
            return hit[1]
        data = await compute_metrics(await scope_since(scope))
        _metrics_cache[scope] = (time.monotonic(), data)
        return data


async def metrics_loop() -> None:
    """Фоном пересчитываем основные срезы, чтобы страница «Метрики» открывалась сразу."""
    while True:
        for scope in ("epoch", "24h", "1h"):
            try:
                await cached_metrics(scope, max_age=0)
            except Exception:
                logging.getLogger("siem.metrics").exception("metrics_loop")
        await asyncio.sleep(90)


@router.get("/metrics")
async def metrics(scope: str = Query("epoch", pattern="^(epoch|1h|24h|7d|all)$"), _: dict = Depends(auth.current_user)):
    return await cached_metrics(scope)


# ---------------------------------------------------------------------------
# Экспорт CSV. Кодировка UTF-8 с BOM — Excel откроет без кракозябр.
# ---------------------------------------------------------------------------
def csv_response(name: str, header: list[str], rows) -> StreamingResponse:
    def gen():
        buf = io.StringIO()
        w = csv.writer(buf, delimiter=";")
        buf.write("﻿")
        w.writerow(header)
        for r in rows:
            w.writerow([_cell(v) for v in r])
            if buf.tell() > 64 * 1024:
                yield buf.getvalue()
                buf.seek(0)
                buf.truncate()
        yield buf.getvalue()
    return StreamingResponse(gen(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/export/incidents.csv")
async def export_incidents(request: Request, scope: str = "all", user: dict = Depends(auth.current_user)):
    since = await scope_since(scope)
    rows = await db.pool.fetch(
        """SELECT i.id, i.rule_id, i.title, i.severity, i.status, host(i.src_ip), i.country, i.event_count, i.hit_count,
                  i.first_event_at, i.created_at, i.taken_at, i.closed_at,
                  round(extract(epoch FROM i.created_at - i.first_event_at)::numeric, 1) AS mttd_sec,
                  round(extract(epoch FROM i.closed_at - i.created_at)::numeric, 1) AS mttr_sec,
                  u.login, i.resolution
           FROM incidents i LEFT JOIN users u ON u.id=i.assignee_id
           WHERE i.created_at >= $1 ORDER BY i.id""", since)
    await auth.audit(user, "Экспорт инцидентов CSV", "export", scope, request=request)
    return csv_response("incidents.csv",
                        ["id", "правило", "название", "критичность", "статус", "src_ip", "страна", "событий",
                         "срабатываний", "первое событие", "создан", "взят в работу", "закрыт",
                         "MTTD, с", "MTTR, с", "ответственный", "решение"],
                        [tuple(r) for r in rows])


@router.get("/export/metrics.csv")
async def export_metrics(request: Request, scope: str = "all", user: dict = Depends(auth.current_user)):
    m = await compute_metrics(await scope_since(scope))
    out = [("Период с", m["since"] or "всё время", "")]
    names = {"incidents": "Инцидентов", "mttd_avg": "MTTD среднее, с", "mttd_median": "MTTD медиана, с",
             "mttr_avg": "MTTR среднее, с", "mttr_median": "MTTR медиана, с", "mtta_avg": "Время реакции (взят в работу), с",
             "closed": "Закрыто", "false_positive": "Ложных срабатываний"}
    for k, v in m["kpi"].items():
        out.append(("KPI", names.get(k, k), round(v, 1) if isinstance(v, float) else v))
    for sect, title in (("by_severity", "Инциденты по критичности"), ("by_rule", "Инциденты по правилам"),
                        ("by_status", "Инциденты по статусам"), ("by_source", "События по источникам")):
        for r in m[sect]:
            out.append((title, r["k"], r["n"]))
    for k, items in m["top"].items():
        for r in items:
            out.append((f"Топ: {k}", r["k"], r["n"]))
    for e in m["epochs"]:
        out.append(("Время до первой атаки, с", e["started_at"], e["first_attack_sec"]))
    await auth.audit(user, "Экспорт метрик CSV", "export", scope, request=request)
    return csv_response("metrics.csv", ["раздел", "показатель", "значение"], out)


@router.get("/export/events.csv")
async def export_events(request: Request, source: str | None = None, event_type: str | None = None, src_ip: str | None = None,
                        q: str | None = None, scope: str = "24h",
                        user: dict = Depends(auth.current_user)):
    where, args = build_where(source, event_type, src_ip, None, None, q, await scope_since(scope), None)
    rows = await db.pool.fetch(f"SELECT {LIST_COLS} FROM events {where} ORDER BY ts LIMIT 100000", *args)
    await auth.audit(user, "Экспорт событий CSV", "export", scope, {"rows": len(rows)}, request)
    cols = [c.strip() for c in LIST_COLS.replace("\n", " ").split(",")]
    return csv_response("events.csv", cols, [tuple(r) for r in rows])


# ---------------------------------------------------------------------------
# Администрирование: режим демо, журнал аудита
# ---------------------------------------------------------------------------
@router.post("/admin/demo-reset")
async def demo_reset(request: Request, admin: dict = Depends(auth.admin_user)):
    """Новая точка отсчёта для счётчиков и таймера. Данные не удаляются."""
    ep = db.row(await db.pool.fetchrow(
        "INSERT INTO epochs(kind, user_id) VALUES ('demo_reset', $1) RETURNING *", admin["id"]))
    await auth.audit(admin, "Режим демо: сброс точки отсчёта", "epoch", ep["id"], request=request)
    await hub.send("demo_reset", ep)
    await pipeline.push_stats(force=True)
    return ep


@router.get("/admin/audit")
async def audit_log(page: int = Query(1, ge=1), _: dict = Depends(auth.admin_user)):
    rows = await db.pool.fetch(
        f"""SELECT a.*, u.login FROM audit_log a LEFT JOIN users u ON u.id=a.user_id
            ORDER BY a.ts DESC LIMIT 100 OFFSET {(page - 1) * 100}""")
    return db.rows(rows)


@router.get("/status")
async def status(_: dict = Depends(auth.current_user)):
    eng = pipeline.engine
    return {"sensors": await pipeline.sensor_state(), "rules": len(eng.rules), "rule_errors": len(eng.errors),
            "ws_clients": len(hub.clients), "epoch": await pipeline.current_epoch()}
