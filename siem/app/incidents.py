"""Создание инцидентов по срабатываниям правил, дедупликация, смена статусов."""
from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from . import db
from .correlation.engine import Hit
from .hub import hub
from .playbooks import runner

log = logging.getLogger("siem.incidents")
_lock = asyncio.Lock()

STATUS_RU = {"new": "новый", "in_progress": "в работе", "closed": "закрыт", "false_positive": "ложное срабатывание"}

# Ссылки на загруженные плейбуки (заполняет main.py)
playbooks: runner.Playbooks | None = None


async def timeline(incident_id: int, action: str, details: dict | None = None,
                   user: dict | None = None, conn=None) -> None:
    await (conn or db.pool).execute(
        "INSERT INTO incident_timeline(incident_id, user_id, action, details) VALUES ($1,$2,$3,$4)",
        incident_id, user["id"] if user else None, action, details or {})


async def summary(incident_id: int) -> dict:
    """Краткое представление инцидента для списков и WebSocket."""
    return db.row(await db.pool.fetchrow(
        """SELECT i.*, u.login AS assignee_login FROM incidents i
           LEFT JOIN users u ON u.id = i.assignee_id WHERE i.id=$1""", incident_id))


async def handle_hits(hits: list[Hit]) -> None:
    if not hits:
        return
    async with _lock:  # последовательно, чтобы дедупликация видела только что созданные тикеты
        for hit in hits:
            try:
                await _handle(hit)
            except Exception:
                log.exception("Не удалось обработать срабатывание %s", hit.rule.id)


async def _handle(hit: Hit) -> None:
    rule = hit.rule
    await db.pool.execute(
        """INSERT INTO rule_state(rule_id, hits, last_hit_at) VALUES ($1, 1, now())
           ON CONFLICT (rule_id) DO UPDATE SET hits = rule_state.hits + 1, last_hit_at = now()""",
        rule.id)
    rule.hits += 1

    # Дедупликация: открытый инцидент того же правила по тому же ключу, активный в окне
    existing = await db.pool.fetchrow(
        """SELECT id FROM incidents WHERE rule_id=$1 AND src_ip=$2 AND status IN ('new','in_progress')
             AND greatest(last_event_at, created_at) > now() - $3::interval
           ORDER BY id DESC LIMIT 1""",
        rule.id, hit.key, timedelta(seconds=rule.dedup_window))

    async with db.pool.acquire() as conn, conn.transaction():
        if existing:
            iid = existing["id"]
            added = await conn.fetchval(
                """WITH ins AS (INSERT INTO incident_events SELECT $1, unnest($2::bigint[])
                               ON CONFLICT DO NOTHING RETURNING 1) SELECT count(*) FROM ins""",
                iid, hit.event_ids)
            await conn.execute(
                """UPDATE incidents SET hit_count = hit_count + 1,
                     event_count = event_count + $2,
                     last_event_at = greatest(last_event_at, $3),
                     first_event_at = least(first_event_at, $4)
                   WHERE id=$1""", iid, added, hit.last_ts, hit.first_ts)
            created = False
        else:
            iid = await conn.fetchval(
                """INSERT INTO incidents(rule_id, title, severity, src_ip, first_event_at, last_event_at, event_count)
                   VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id""",
                rule.id, f"{rule.name} — {hit.key}", rule.severity, hit.key,
                hit.first_ts, hit.last_ts, len(set(hit.event_ids)))
            await conn.execute(
                "INSERT INTO incident_events SELECT $1, unnest($2::bigint[]) ON CONFLICT DO NOTHING",
                iid, hit.event_ids)
            await timeline(iid, "Инцидент создан правилом", {
                "rule": rule.id, "events": len(set(hit.event_ids)),
                "trigger": hit.trigger.event_type}, conn=conn)
            await runner.attach(conn, iid, playbooks.get(rule.playbook) if playbooks else None)
            created = True

    if created:
        await run_auto_steps(iid, rule)
        await hub.send("incident_new", await summary(iid))
    else:
        # Атака продолжается, а бана нет (истёк или его сняли) — блокируем снова
        if rule.auto_ban and not await db.pool.fetchval(
                "SELECT 1 FROM bans WHERE ip=$1 AND revoked_at IS NULL AND expires_at > now()", hit.key):
            inc = await summary(iid)
            res = await runner.run_action("ban", inc, rule)
            await timeline(iid, "Повторный автобан: атака продолжается", res)
        await hub.send("incident_update", await summary(iid))


async def run_auto_steps(iid: int, rule) -> None:
    inc = await summary(iid)
    steps = await db.pool.fetch(
        "SELECT * FROM incident_steps WHERE incident_id=$1 AND auto IS NOT NULL ORDER BY step_no", iid)
    for s in steps:
        if s["auto"] == "ban" and not rule.auto_ban:
            continue  # бан без auto_ban — только по кнопке аналитика
        res = await runner.run_action(s["auto"], inc, rule)
        await db.pool.execute(
            """UPDATE incident_steps SET done=$3, done_at=now(), result=$4
               WHERE incident_id=$1 AND step_no=$2""", iid, s["step_no"], bool(res.get("ok")), res)
        await timeline(iid, f"Автошаг: {s['title']}", res)


async def set_status(iid: int, status: str, user: dict, resolution: str | None = None) -> dict | None:
    inc = await db.pool.fetchrow("SELECT * FROM incidents WHERE id=$1", iid)
    if not inc:
        return None
    sets = ["status=$2"]
    args = [iid, status]
    if status == "in_progress":
        sets += ["taken_at=coalesce(taken_at, now())", "assignee_id=coalesce(assignee_id, $3)"]
        args.append(user["id"])
    elif status in ("closed", "false_positive"):
        sets += ["closed_at=now()", "resolution=$3", "taken_at=coalesce(taken_at, now())"]
        args.append(resolution)
    elif status == "new":
        sets += ["closed_at=NULL", "resolution=NULL"]
    await db.pool.execute(f"UPDATE incidents SET {', '.join(sets)} WHERE id=$1", *args)
    await timeline(iid, f"Статус: {STATUS_RU[inc['status']]} → {STATUS_RU[status]}",
                   {"resolution": resolution} if resolution else {}, user)
    s = await summary(iid)
    await hub.send("incident_update", s)
    return s
