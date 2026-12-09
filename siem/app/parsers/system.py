"""Служебные события агента: sensor_started / sensor_stopped / agent_started.

heartbeat событием не сохраняется — он только обновляет таблицу sensors
(это делает api/ingest.py до вызова парсеров).
"""
from .base import Event, parse_ts, register

ALLOWED = {"sensor_started", "sensor_stopped", "agent_started", "agent_stopped"}


@register("system")
def parse(record: dict) -> Event | None:
    data = record.get("data") or {}
    etype = data.get("event")
    if etype not in ALLOWED:
        return None
    return Event(source="system", event_type=etype, ts=parse_ts(data.get("ts")), raw=data)
