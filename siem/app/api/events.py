"""Просмотр событий: таблица с фильтрами, поиском и пагинацией."""
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query

from .. import auth, db

router = APIRouter(prefix="/api/events", dependencies=[Depends(auth.current_user)])

LIST_COLS = """id, ts, received_at, sensor, source, event_type, src_ip, src_port, dst_port, country,
               username, password, command, http_method, uri, status, user_agent, session_id"""


def build_where(source=None, event_type=None, src_ip=None, country=None, session_id=None,
                q=None, ts_from=None, ts_to=None) -> tuple[str, list]:
    """Собирает WHERE из фильтров. Используется и в экспорте CSV."""
    conds, args = [], []

    def add(sql, val):
        args.append(val)
        conds.append(sql.replace("?", f"${len(args)}"))

    if source:
        add("source = ?", source)
    if event_type:
        add("event_type = ?", event_type)
    if src_ip:
        add("src_ip <<= ?::inet", src_ip)  # можно и подсеть: 1.2.3.0/24
    if country:
        add("country = ?", country.upper())
    if session_id:
        add("session_id = ?", session_id)
    if ts_from:
        add("ts >= ?", ts_from)
    if ts_to:
        add("ts <= ?", ts_to)
    if q:
        add("""(username ILIKE ? OR password ILIKE $X OR command ILIKE $X OR uri ILIKE $X
                OR user_agent ILIKE $X OR host(src_ip) LIKE $X)""", f"%{q}%")
        conds[-1] = conds[-1].replace("$X", f"${len(args)}")
    return ("WHERE " + " AND ".join(conds)) if conds else "", args


@router.get("")
async def list_events(
    source: str | None = None, event_type: str | None = None, src_ip: str | None = None,
    country: str | None = None, session_id: str | None = None, q: str | None = Query(None, max_length=200),
    ts_from: datetime | None = None, ts_to: datetime | None = None,
    page: int = Query(1, ge=1), per_page: int = Query(50, ge=10, le=200),
):
    where, args = build_where(source, event_type, src_ip, country, session_id, q, ts_from, ts_to)
    try:
        items = await db.pool.fetch(
            f"SELECT {LIST_COLS} FROM events {where} ORDER BY ts DESC, id DESC LIMIT {per_page} OFFSET {(page - 1) * per_page}",
            *args)
        # Точный подсчёт до 10 000, дальше «10 000+» — чтобы не сканировать всю таблицу
        total = await db.pool.fetchval(f"SELECT count(*) FROM (SELECT 1 FROM events {where} LIMIT 10001) t", *args)
    except Exception as e:
        raise HTTPException(400, f"Ошибка фильтра: {e}")
    return {"items": db.rows(items), "total": total, "total_capped": total > 10000, "page": page, "per_page": per_page}


@router.get("/facets")
async def facets():
    """Значения для выпадающих фильтров."""
    rows = await db.pool.fetch(
        "SELECT source, event_type, count(*) AS n FROM events WHERE ts > now() - interval '30 days' GROUP BY 1,2 ORDER BY 1, 3 DESC")
    return db.rows(rows)


@router.get("/{event_id}")
async def get_event(event_id: int):
    r = await db.pool.fetchrow("SELECT * FROM events WHERE id=$1", event_id)
    if not r:
        raise HTTPException(404, "Событие не найдено")
    inc = await db.pool.fetch(
        "SELECT i.id, i.title, i.severity, i.status FROM incident_events ie JOIN incidents i ON i.id=ie.incident_id WHERE ie.event_id=$1",
        event_id)
    return {**dict(r), "incidents": db.rows(inc)}
