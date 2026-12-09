"""Конвейер приёма: записи агента → нормализация → БД → корреляция → инциденты → WebSocket."""
from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone

from . import config, db, geoip, incidents
from .correlation.engine import Engine
from .hub import hub
from .parsers import FIELDS, Event, parse_record

log = logging.getLogger("siem.pipeline")

engine: Engine | None = None  # заполняет main.py
_last_stats = 0.0

# Счётчики конвейера с момента запуска SIEM — для страницы «Интеграция»
FLOW = {
    "started_at": datetime.now(timezone.utc),
    "batches": 0, "records": 0, "events": 0, "hits": 0, "last_batch_at": None, "last_batch_size": 0,
    "sources": {},   # source → {received, parsed, skipped, last_at, delay_ms}
}


def _flow_source(src: str) -> dict:
    return FLOW["sources"].setdefault(src, {"received": 0, "parsed": 0, "skipped": 0, "last_at": None, "delay_ms": None})

COLUMNS = ["id", "received_at", *FIELDS]


def _no_nul(v):
    """PostgreSQL не хранит символ U+0000 ни в text, ни в jsonb, а боты шлют его нарочно.
    Без очистки одна такая запись отвергает всю пачку, и агент повторяет её бесконечно."""
    if isinstance(v, str):
        return v.replace("\x00", "") if "\x00" in v else v
    if isinstance(v, dict):
        return {_no_nul(k): _no_nul(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_no_nul(x) for x in v]
    return v


async def ingest(sensor: str, records: list[dict], sensor_ip: str | None) -> dict:
    now = datetime.now(timezone.utc)
    events: list[Event] = []
    heartbeat = None
    FLOW["batches"] += 1
    FLOW["records"] += len(records)
    FLOW["last_batch_at"] = now
    FLOW["last_batch_size"] = len(records)
    for rec in records:
        if rec.get("source") == "system" and (rec.get("data") or {}).get("event") == "heartbeat":
            heartbeat = rec["data"]
            continue
        fs = _flow_source(str(rec.get("source")))
        fs["received"] += 1
        ev = parse_record(rec, sensor)
        if ev:
            for k, v in list(vars(ev).items()):  # NUL появляется уже после разбора JSON-строки журнала
                if isinstance(v, (str, dict, list)):
                    setattr(ev, k, _no_nul(v))
            ev.received_at = now
            ev.country = geoip.country(ev.src_ip)
            events.append(ev)
            fs["parsed"] += 1
            fs["last_at"] = now
            # задержка доставки: от записи в лог на сенсоре до приёма SIEM
            fs["delay_ms"] = max(0, int((now - ev.ts).total_seconds() * 1000))
        else:
            fs["skipped"] += 1  # служебная/шумная запись или битая строка
    FLOW["events"] += len(events)

    await _touch_sensor(sensor, sensor_ip, heartbeat, events)
    if not events:
        return {"accepted": 0}

    # Заранее берём id из последовательности и пишем пачку через COPY — быстро и с id для корреляции
    ids = await db.pool.fetch("SELECT nextval('events_id_seq') AS id FROM generate_series(1, $1)", len(events))
    for ev, r in zip(events, ids):
        ev.id = r["id"]
    async with db.pool.acquire() as conn:
        await conn.copy_records_to_table(
            "events", columns=COLUMNS,
            records=[(ev.id, ev.received_at, *ev.as_row()) for ev in events])
        await _artifacts(conn, events)

    events.sort(key=lambda e: e.ts)
    hits = engine.process(events) if engine else []
    FLOW["hits"] += len(hits)
    await incidents.handle_hits(hits)

    await hub.send("events", [_slim(e) for e in events[-100:]])
    # счётчики шлёт stats_loop раз в 5 с: на большой базе их подсчёт занимает секунды,
    # и ждать его здесь — значит тормозить приём (агент копит очередь)
    return {"accepted": len(events), "hits": len(hits)}


def _slim(e: Event) -> dict:
    d = e.to_dict()
    d.pop("raw", None)
    return d


async def _touch_sensor(sensor: str, ip: str | None, hb: dict | None, events: list[Event]) -> None:
    started = [e for e in events if e.event_type == "sensor_started"]
    stopped = [e for e in events if e.event_type == "sensor_stopped"]
    baits = None
    if started or stopped:
        last = max(started + stopped, key=lambda e: e.ts)
        baits = last.event_type == "sensor_started"
    elif hb is not None and "baits_up" in hb:
        baits = bool(hb["baits_up"])
    await db.pool.execute(
        """INSERT INTO sensors(name, ip, last_heartbeat, baits_up, info) VALUES ($1,$2,now(),coalesce($3,false),$4)
           ON CONFLICT (name) DO UPDATE SET ip=excluded.ip, last_heartbeat=now(),
             baits_up=coalesce($3, sensors.baits_up), info=CASE WHEN $5 THEN excluded.info ELSE sensors.info END""",
        sensor, ip, baits, hb or {}, hb is not None)
    for e in started:
        # новая точка отсчёта: таймер и «время до первой атаки»
        await db.pool.execute("INSERT INTO epochs(started_at, kind, sensor) VALUES ($1,'sensor_started',$2)",
                              e.ts, sensor)
    if started or stopped or hb is not None:
        await hub.send("sensor", await sensor_state())


async def _artifacts(conn, events: list[Event]) -> None:
    rows = [(e.raw.get("shasum"), e.uri, e.raw.get("size") or e.raw.get("filesize"), e.src_ip, e.id, e.ts)
            for e in events if e.event_type in ("file.download", "file.upload") and e.raw.get("shasum")]
    for r in rows:
        await conn.execute(
            """INSERT INTO artifacts(sha256, url, size, src_ip, event_id, first_seen, last_seen) VALUES ($1,$2,$3,$4,$5,$6,$6)
               ON CONFLICT (sha256) DO UPDATE SET times_seen=artifacts.times_seen+1, last_seen=excluded.last_seen""",
            *r)


async def sensor_state() -> list[dict]:
    return db.rows(await db.pool.fetch(
        """SELECT name, ip, last_heartbeat, baits_up, info,
                  (last_heartbeat > now() - make_interval(secs => $1)) AS online
           FROM sensors ORDER BY name""", float(config.SENSOR_ONLINE_SEC)))


async def current_epoch() -> dict | None:
    return db.row(await db.pool.fetchrow("SELECT * FROM epochs ORDER BY started_at DESC, id DESC LIMIT 1"))


_stats_cache: dict = {"at": 0.0, "epoch_id": None, "data": None}
_stats_lock = asyncio.Lock()


async def live_stats(max_age: float = 8.0) -> dict:
    """Счётчики «Обзора» из памяти: на большой базе подсчёт идёт секунды, поэтому
    его делает фоновый stats_loop, а страницы и WebSocket берут готовый результат."""
    ep = await current_epoch()
    c = _stats_cache
    fresh = c["data"] is not None and c["epoch_id"] == (ep or {}).get("id") and time.monotonic() - c["at"] < max_age
    if fresh:
        return c["data"]
    async with _stats_lock:   # одновременно считает только один запрос, остальные ждут его результат
        if c["data"] is not None and c["epoch_id"] == (ep or {}).get("id") and time.monotonic() - c["at"] < max_age:
            return c["data"]
        d = await _compute_stats(ep)
        c.update(at=time.monotonic(), epoch_id=(ep or {}).get("id"), data=d)
        return d


async def _compute_stats(ep) -> dict:
    """Живые счётчики «Обзора» от текущей точки отсчёта."""
    since = ep["started_at"] if ep else datetime(1970, 1, 1, tzinfo=timezone.utc)
    r = await db.pool.fetchrow(
        """SELECT
             (SELECT count(*) FROM events WHERE ts >= $1 AND source <> 'system') AS events,
             (SELECT count(*) FROM incidents WHERE created_at >= $1) AS incidents,
             (SELECT count(*) FROM incidents WHERE status IN ('new','in_progress')) AS open_incidents,
             (SELECT count(*) FROM bans WHERE created_at >= $1) AS bans,
             (SELECT count(*) FROM bans WHERE revoked_at IS NULL AND expires_at > now()) AS active_bans,
             (SELECT count(DISTINCT src_ip) FROM events WHERE ts >= $1 AND source <> 'system') AS unique_ips,
             (SELECT min(ts) FROM events WHERE ts >= $1 AND source IN ('cowrie','angie')) AS first_attack""",
        since)
    d = dict(r)
    d["epoch"] = ep
    d["first_attack_sec"] = (d["first_attack"] - since).total_seconds() if d["first_attack"] and ep else None
    return d


async def push_stats(force: bool = False) -> None:
    """Счётчики в WebSocket не чаще раза в 2 секунды."""
    global _last_stats
    if not force and time.monotonic() - _last_stats < 2:
        return
    _last_stats = time.monotonic()
    if hub.clients:
        # force — после действий аналитика (бан, статус): считаем заново; иначе берём из кэша
        await hub.send("stats", await live_stats(0 if force else 8.0))


async def gc_loop() -> None:
    """Раз в минуту чистим устаревшие окна корреляции."""
    while True:
        await asyncio.sleep(60)
        if engine:
            engine.gc(datetime.now(timezone.utc))
