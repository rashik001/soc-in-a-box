"""Реестр парсеров: импорт модулей регистрирует их в PARSERS."""
from . import angie, auth, cowrie, nftables, system  # noqa: F401
from .base import FIELDS, PARSERS, Event

__all__ = ["PARSERS", "FIELDS", "Event", "parse_record"]


def parse_record(record: dict, sensor: str) -> Event | None:
    """Разбирает одну запись агента. Ошибки парсинга не роняют приём пачки."""
    fn = PARSERS.get(record.get("source", ""))
    if not fn:
        return None
    try:
        ev = fn(record)
    except Exception:  # битая строка лога — просто пропускаем
        return None
    if ev:
        ev.sensor = sensor
    return ev
