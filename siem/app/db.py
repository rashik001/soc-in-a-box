"""Подключение к PostgreSQL (asyncpg) и применение миграций."""
import json
import logging

import asyncpg

from . import config

log = logging.getLogger("siem.db")
pool: asyncpg.Pool | None = None


async def _init_conn(conn: asyncpg.Connection) -> None:
    # jsonb ↔ dict. inet остаётся в бинарном формате (нужен для COPY) и приходит как
    # ipaddress.IPv4Address — FastAPI и hub сериализуют его в строку сами.
    # jsonb — в бинарном формате (байт версии 1 + текст JSON), чтобы работал COPY
    await conn.set_type_codec(
        "jsonb", schema="pg_catalog", format="binary",
        encoder=lambda v: b"\x01" + json.dumps(v, ensure_ascii=False, default=str).encode(),
        decoder=lambda b: json.loads(b[1:]))
    await conn.set_type_codec("json", schema="pg_catalog", encoder=json.dumps, decoder=json.loads)


async def connect() -> None:
    global pool
    pool = await asyncpg.create_pool(config.DATABASE_URL, min_size=2, max_size=10, init=_init_conn)
    await migrate()


async def close() -> None:
    if pool:
        await pool.close()


async def migrate() -> None:
    """Применяет по порядку все sql/NNN_*.sql, которых ещё нет в schema_migrations."""
    async with pool.acquire() as conn:
        await conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        done = {r["name"] for r in await conn.fetch("SELECT name FROM schema_migrations")}
        for f in sorted(config.SQL_DIR.glob("*.sql")):
            if f.name in done:
                continue
            log.info("Применяю миграцию %s", f.name)
            async with conn.transaction():
                await conn.execute(f.read_text(encoding="utf-8"))
                await conn.execute("INSERT INTO schema_migrations(name) VALUES ($1) ON CONFLICT DO NOTHING", f.name)


def rows(records) -> list[dict]:
    return [dict(r) for r in records]


def row(record) -> dict | None:
    return dict(record) if record else None
