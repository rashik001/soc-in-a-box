"""Офлайн-определение страны по IP (база DB-IP Lite Country, формат mmdb).

База — вспомогательный компонент вне контура (CC BY 4.0, https://db-ip.com).
Если файла нет, страна просто не заполняется.
"""
import ipaddress
import logging
from functools import lru_cache

from . import config

log = logging.getLogger("siem.geoip")
_reader = None


def open_db() -> None:
    global _reader
    try:
        import maxminddb
        _reader = maxminddb.open_database(str(config.GEOIP_DB))
        log.info("GeoIP: база %s загружена", config.GEOIP_DB.name)
    except Exception as e:
        _reader = None
        log.warning("GeoIP недоступен (%s) — страны не будут определяться", e)


@lru_cache(maxsize=50000)
def country(ip: str | None) -> str | None:
    if not ip or not _reader:
        return None
    try:
        addr = ipaddress.ip_address(ip)
        if addr.is_private or addr.is_loopback:
            return None
        rec = _reader.get(ip)
    except ValueError:
        return None
    if not rec:
        return None
    return (rec.get("country") or {}).get("iso_code")
