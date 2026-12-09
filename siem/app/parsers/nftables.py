"""Парсер журнала nftables сенсора.

Правило в sensor/nft/soclab.nft логирует новые входящие TCP-соединения
с префиксом «SOCLAB-NEW ». Строка ядра выглядит так:
  SOCLAB-NEW IN=eth0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=51234 DPT=23 ...
"""
import re
from datetime import datetime, timezone

from .base import Event, parse_ts, register, to_int

KV = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|TTL|IN)=(\S+)")


@register("nftables")
def parse(record: dict) -> Event | None:
    if record.get("data"):
        j = record["data"]
        msg = j.get("MESSAGE", "")
        us = to_int(j.get("__REALTIME_TIMESTAMP"))
        ts = datetime.fromtimestamp(us / 1e6, timezone.utc) if us else parse_ts(None)
    else:
        msg = record.get("line", "")
        ts = parse_ts(record.get("ts"))
    if "SOCLAB-" not in msg:
        return None
    kv = dict(KV.findall(msg))
    if "SRC" not in kv:
        return None
    return Event(
        source="nftables",
        event_type="net.blocked" if "SOCLAB-DROP" in msg else "net.connect",
        ts=ts,
        src_ip=kv["SRC"],
        src_port=to_int(kv.get("SPT")),
        dst_port=to_int(kv.get("DPT")),
        raw={"proto": kv.get("PROTO"), "ttl": to_int(kv.get("TTL")), "iface": kv.get("IN")},
    )
