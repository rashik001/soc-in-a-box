"""Ретеншн: удаление старых событий и истёкших сессий (раз в час)."""
import asyncio
import logging

from . import config, db

log = logging.getLogger("siem.retention")


async def run_once() -> int:
    # Удаляем порциями, чтобы не держать долгую блокировку на большой таблице
    total = 0
    while True:
        n = await db.pool.fetchval(
            """WITH d AS (DELETE FROM events WHERE id IN (
                   SELECT id FROM events WHERE ts < now() - make_interval(days => $1) LIMIT 20000)
                 RETURNING 1) SELECT count(*) FROM d""", config.RETENTION_DAYS)
        total += n
        if n < 20000:
            break
    await db.pool.execute("DELETE FROM sessions WHERE expires_at < now()")
    if total:
        log.info("Ретеншн: удалено событий старше %d дн.: %d", config.RETENTION_DAYS, total)
    return total


async def loop() -> None:
    await asyncio.sleep(30)
    while True:
        try:
            await run_once()
        except Exception:
            log.exception("Ошибка ретеншна")
        await asyncio.sleep(3600)
