"""API для агента сенсора: приём событий и выдача списка банов.

Доступ: заголовок X-Ingest-Token + (на уровне Angie) только с IP сенсора.
"""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from .. import auth, db, pipeline

router = APIRouter(prefix="/api", dependencies=[Depends(auth.check_ingest_token)])


class Batch(BaseModel):
    sensor: str = Field(min_length=1, max_length=64)
    records: list[dict] = Field(max_length=5000)


@router.post("/ingest")
async def ingest(batch: Batch, request: Request):
    try:
        return await pipeline.ingest(batch.sensor, batch.records, auth.client_ip(request))
    except Exception as e:  # агент повторит пачку позже — главное не потерять её
        raise HTTPException(503, f"Ошибка приёма: {e}")


@router.get("/bans")
async def bans_for_sensor():
    """Активные баны: [{ip, expires_in}] — агент кладёт их в nftables-set с таймаутом."""
    rows = await db.pool.fetch(
        """SELECT DISTINCT ON (ip) host(ip) AS ip,
                  ceil(extract(epoch FROM expires_at - now()))::int AS expires_in
           FROM bans WHERE revoked_at IS NULL AND expires_at > now()
           ORDER BY ip, expires_at DESC""")
    return {"bans": db.rows(rows)}
