"""Блокировки IP. Сенсор раз в несколько секунд забирает активные через GET /api/bans."""
import ipaddress
from datetime import datetime, timedelta, timezone

from . import config, db
from .hub import hub


def is_safelisted(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True  # мусор не баним
    return any(addr in net for net in config.BAN_SAFELIST)


async def ban(ip: str, seconds: int, reason: str, incident_id: int | None = None,
              user: dict | None = None) -> dict:
    """Ставит бан (или продлевает активный). Возвращает {ok, ban|error}."""
    if is_safelisted(ip):
        return {"ok": False, "error": f"{ip} в белом списке (BAN_SAFELIST) — не блокируется"}
    until = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    active = await db.pool.fetchrow(
        "SELECT * FROM bans WHERE ip=$1 AND revoked_at IS NULL AND expires_at > now()", ip)
    if active:
        if active["expires_at"] < until:
            active = await db.pool.fetchrow(
                "UPDATE bans SET expires_at=$2 WHERE id=$1 RETURNING *", active["id"], until)
        result = dict(active)
        result["extended"] = True
    else:
        result = dict(await db.pool.fetchrow(
            """INSERT INTO bans(ip, reason, incident_id, created_by, expires_at)
               VALUES ($1,$2,$3,$4,$5) RETURNING *""",
            ip, reason, incident_id, user["id"] if user else None, until))
    await hub.send("ban", {"action": "add", "ban": result})
    return {"ok": True, "ban": result}


async def unban(ban_id: int, user: dict | None) -> dict | None:
    r = await db.pool.fetchrow(
        "UPDATE bans SET revoked_at=now(), revoked_by=$2 WHERE id=$1 AND revoked_at IS NULL RETURNING *",
        ban_id, user["id"] if user else None)
    if r:
        await hub.send("ban", {"action": "remove", "ban": dict(r)})
    return dict(r) if r else None


async def active() -> list[dict]:
    return db.rows(await db.pool.fetch(
        """SELECT b.*, i.rule_id, u.login AS created_by_login FROM bans b
           LEFT JOIN incidents i ON i.id = b.incident_id
           LEFT JOIN users u ON u.id = b.created_by
           WHERE b.revoked_at IS NULL AND b.expires_at > now() ORDER BY b.created_at DESC"""))
