"""Парсер журнала аутентификации сенсора (настоящий sshd на порту 22022).

Агент присылает либо строку из /var/log/auth.log, либо запись journald
({"data": {"MESSAGE": ..., "__REALTIME_TIMESTAMP": ...}}).
"""
import re
from datetime import datetime, timezone

from .base import Event, clip, parse_ts, register, to_int

PATTERNS = [
    # (регулярка, event_type)
    (re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "auth.success"),
    (re.compile(r"Failed (?P<method>\S+) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"), "auth.failed"),
    (re.compile(r"Invalid user (?P<user>\S*) from (?P<ip>\S+) port (?P<port>\d+)"), "auth.invalid_user"),
    (re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+) port (?P<port>\d+)"), "auth.failed"),
    (re.compile(r"pam_unix\(sudo:session\): session opened for user (?P<user>\S+)"), "auth.sudo"),
]
# Начало строки syslog в формате ISO (rsyslog на Astra) или классическом
SYSLOG_ISO = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT[\d:.]+(?:[+-]\d\d:?\d\d|Z)?)\s")


@register("auth")
def parse(record: dict) -> Event | None:
    if record.get("data"):
        j = record["data"]
        msg = j.get("MESSAGE", "")
        us = to_int(j.get("__REALTIME_TIMESTAMP"))
        ts = datetime.fromtimestamp(us / 1e6, timezone.utc) if us else parse_ts(None)
    else:
        msg = record.get("line", "")
        m = SYSLOG_ISO.match(msg)
        ts = parse_ts(m.group("ts") if m else None)

    for rx, etype in PATTERNS:
        m = rx.search(msg)
        if m:
            g = m.groupdict()
            return Event(
                source="auth",
                event_type=etype,
                ts=ts,
                src_ip=g.get("ip"),
                src_port=to_int(g.get("port")),
                dst_port=22022 if g.get("ip") else None,
                username=clip(g.get("user"), 200),
                raw={"message": clip(msg, 1000), "method": g.get("method")},
            )
    return None
