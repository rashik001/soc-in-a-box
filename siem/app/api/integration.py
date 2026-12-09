"""Страница «Интеграция»: состояние конвейера сенсор → агент → SIEM → реагирование.

Нужна для демонстрации: видно, что происходит на каждом этапе прямо сейчас,
и можно проследить путь одного события от сырой строки лога до инцидента и бана.
"""
from fastapi import APIRouter, Depends, HTTPException

from .. import auth, db, pipeline
from ..hub import hub

router = APIRouter(prefix="/api/integration", dependencies=[Depends(auth.current_user)])


@router.get("")
async def state():
    by_source = db.rows(await db.pool.fetch(
        """SELECT source, count(*) AS n5, max(ts) AS last_ts,
                  count(DISTINCT src_ip) AS ips5
           FROM events WHERE ts > now() - interval '5 minutes' GROUP BY source"""))
    r = await db.pool.fetchrow(
        """SELECT
             (SELECT count(*) FROM incidents WHERE created_at > now() - interval '5 minutes') AS incidents5,
             (SELECT count(*) FROM incidents WHERE status IN ('new','in_progress')) AS open,
             (SELECT count(*) FROM bans WHERE created_at > now() - interval '5 minutes') AS bans5,
             (SELECT count(*) FROM bans WHERE revoked_at IS NULL AND expires_at > now()) AS bans_active,
             (SELECT count(*) FROM incident_steps WHERE auto IS NOT NULL AND done
                AND done_at > now() - interval '5 minutes') AS auto_steps5,
             (SELECT max(last_hit_at) FROM rule_state) AS last_hit_at""")
    eng = pipeline.engine
    return {
        "flow": pipeline.FLOW,
        "sensors": await pipeline.sensor_state(),
        "by_source": by_source,
        "db": dict(r),
        "rules": {"total": len(eng.rules), "enabled": sum(1 for x in eng.rules.values() if x.enabled),
                  "errors": len(eng.errors),
                  "windows": sum(len(getattr(x.condition, "state", {}) or {}) for x in eng.rules.values())},
        "ws_clients": len(hub.clients),
    }


@router.get("/trace")
async def trace(event_id: int | None = None):
    """Путь события: сырая запись → нормализованное событие → правила/инциденты → бан.
    Без event_id берётся самое свежее событие, которое привело к инциденту."""
    if event_id is None:
        event_id = await db.pool.fetchval(
            """SELECT ie.event_id FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id
               ORDER BY i.created_at DESC, ie.event_id DESC LIMIT 1""")
        if event_id is None:
            raise HTTPException(404, "Инцидентов ещё нет")
    ev = await db.pool.fetchrow("SELECT * FROM events WHERE id=$1", event_id)
    if not ev:
        raise HTTPException(404, "Событие не найдено (возможно, удалено ретеншном)")
    incs = db.rows(await db.pool.fetch(
        """SELECT i.id, i.rule_id, i.title, i.severity, i.status, i.created_at, i.first_event_at
           FROM incident_events ie JOIN incidents i ON i.id = ie.incident_id
           WHERE ie.event_id = $1 ORDER BY i.id""", event_id))
    for i in incs:
        rule = pipeline.engine.rules.get(i["rule_id"]) if pipeline.engine else None
        i["rule"] = rule.meta() if rule else None
        i["steps"] = db.rows(await db.pool.fetch(
            "SELECT step_no, title, auto, done, result FROM incident_steps WHERE incident_id=$1 AND auto IS NOT NULL ORDER BY step_no",
            i["id"]))
    bans = db.rows(await db.pool.fetch(
        "SELECT id, ip, reason, created_at, expires_at, revoked_at FROM bans WHERE ip=$1 ORDER BY id DESC LIMIT 3",
        ev["src_ip"])) if ev["src_ip"] else []
    e = dict(ev)
    raw = e.pop("raw")
    return {"event": e, "raw": raw, "incidents": incs, "bans": bans}
