"""Блокировки для интерфейса: активные, история, ручной бан и разбан."""
import ipaddress

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import auth, bans, db, pipeline

router = APIRouter(prefix="/api/ui/bans")


@router.get("")
async def list_bans(_: dict = Depends(auth.current_user)):
    history = await db.pool.fetch(
        """SELECT b.*, u.login AS created_by_login, r.login AS revoked_by_login FROM bans b
           LEFT JOIN users u ON u.id=b.created_by LEFT JOIN users r ON r.id=b.revoked_by
           WHERE b.revoked_at IS NOT NULL OR b.expires_at <= now()
           ORDER BY b.created_at DESC LIMIT 100""")
    return {"active": await bans.active(), "history": db.rows(history)}


class BanIn(BaseModel):
    ip: str
    minutes: int = Field(60, ge=1, le=60 * 24 * 30)
    reason: str = Field("Ручная блокировка", max_length=500)


@router.post("")
async def manual_ban(data: BanIn, request: Request, user: dict = Depends(auth.current_user)):
    try:
        ip = str(ipaddress.ip_address(data.ip.strip()))
    except ValueError:
        raise HTTPException(400, "Некорректный IP")
    res = await bans.ban(ip, data.minutes * 60, data.reason, None, user)
    if not res["ok"]:
        raise HTTPException(400, res["error"])
    await auth.audit(user, "Ручной бан", "ban", res["ban"]["id"], {"ip": ip, "minutes": data.minutes}, request)
    await pipeline.push_stats(force=True)
    return res["ban"]


@router.delete("/{ban_id}")
async def unban(ban_id: int, request: Request, user: dict = Depends(auth.current_user)):
    r = await bans.unban(ban_id, user)
    if not r:
        raise HTTPException(404, "Активный бан не найден")
    await auth.audit(user, "Разбан", "ban", ban_id, {"ip": r["ip"]}, request)
    await pipeline.push_stats(force=True)
    return r
