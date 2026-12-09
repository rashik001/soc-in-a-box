"""Базовые типы нормализации.

Агент присылает «сырые» записи вида {"source": "cowrie", "line": "<строка лога>"}
(или {"source": "system", "data": {...}}). Каждый источник разбирается своим
модулем-парсером, который превращает запись в одно нормализованное событие Event
(или None, если запись неинтересна).

Чтобы добавить новый источник: создать parsers/<имя>.py с функцией
parse(record: dict) -> Event | None и декоратором @register("<имя>").
"""
from __future__ import annotations

import dataclasses
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

# Поля единой схемы события (порядок = порядок колонок в INSERT)
FIELDS = [
    "ts", "sensor", "source", "event_type", "src_ip", "src_port", "dst_port", "country",
    "username", "password", "command", "http_method", "uri", "status", "user_agent",
    "session_id", "raw",
]


@dataclass
class Event:
    source: str
    event_type: str
    ts: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    sensor: str = ""
    src_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    country: str | None = None
    username: str | None = None
    password: str | None = None
    command: str | None = None
    http_method: str | None = None
    uri: str | None = None
    status: int | None = None
    user_agent: str | None = None
    session_id: str | None = None
    raw: dict = field(default_factory=dict)
    # Заполняются после записи в БД
    id: int | None = None
    received_at: datetime | None = None

    def as_row(self) -> tuple:
        return tuple(getattr(self, f) for f in FIELDS)

    def to_dict(self) -> dict:
        d = dataclasses.asdict(self)
        for k in ("ts", "received_at"):
            if d[k]:
                d[k] = d[k].isoformat()
        return d

    def get(self, name: str):
        if name.startswith("raw."):          # поле исходной записи, например raw.body (тело POST)
            return self.raw.get(name[4:]) if isinstance(self.raw, dict) else None
        return getattr(self, name, None)


PARSERS: dict[str, Callable[[dict], Event | None]] = {}


def register(source: str):
    def deco(fn):
        PARSERS[source] = fn
        return fn
    return deco


def parse_ts(value: str | None) -> datetime:
    """ISO-время из лога → aware datetime (UTC, если зона не указана)."""
    if not value:
        return datetime.now(timezone.utc)
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def clip(value, limit: int = 2000):
    """Обрезает длинные строки (боты любят присылать мегабайтные команды)."""
    if value is None:
        return None
    s = str(value).replace("\x00", "")
    return s if len(s) <= limit else s[:limit] + "…"


def to_int(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None
