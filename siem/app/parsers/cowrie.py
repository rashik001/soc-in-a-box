"""Парсер JSON-лога ханипота Cowrie (SSH/Telnet)."""
import json
from collections import OrderedDict

from .base import Event, clip, parse_ts, register, to_int

# eventid Cowrie → нормализованный event_type
TYPES = {
    "cowrie.session.connect": "session.connect",
    "cowrie.session.closed": "session.closed",
    "cowrie.login.failed": "login.failed",
    "cowrie.login.success": "login.success",
    "cowrie.command.input": "command.input",
    "cowrie.command.failed": "command.failed",
    "cowrie.session.file_download": "file.download",
    "cowrie.session.file_download.failed": "file.download_failed",
    "cowrie.session.file_upload": "file.upload",
    "cowrie.client.version": "client.version",
    "cowrie.client.kex": None,            # шумные служебные записи — пропускаем
    "cowrie.client.size": None,
    "cowrie.session.params": None,
    "cowrie.log.closed": None,
    "cowrie.direct-tcpip.request": "tcpip.request",
    "cowrie.direct-tcpip.data": None,
}

# Порты, которые наружу публикуются для протоколов Cowrie
PORTS = {"ssh": 22, "telnet": 23}

# session → внешний порт (в connect есть протокол, в остальных записях — нет)
_sessions: "OrderedDict[str, int]" = OrderedDict()


def _remember(session: str, port: int) -> None:
    _sessions[session] = port
    _sessions.move_to_end(session)
    while len(_sessions) > 20000:
        _sessions.popitem(last=False)


@register("cowrie")
def parse(record: dict) -> Event | None:
    data = record.get("data") or json.loads(record["line"])
    eid = data.get("eventid", "")
    if eid in TYPES and TYPES[eid] is None:
        return None
    etype = TYPES.get(eid, eid.removeprefix("cowrie."))
    session = data.get("session")

    # Новые версии Cowrie пишут protocol в каждую запись, старые — только в session.connect
    port = PORTS.get(data.get("protocol") or "")
    if port and session and eid == "cowrie.session.connect":
        _remember(session, port)
    elif not port and session:
        port = _sessions.get(session)

    ev = Event(
        source="cowrie",
        event_type=etype,
        ts=parse_ts(data.get("timestamp")),
        src_ip=data.get("src_ip"),
        src_port=to_int(data.get("src_port")),
        dst_port=port,
        username=clip(data.get("username"), 200),
        password=clip(data.get("password"), 200),
        session_id=session,
        raw=data,
    )
    if etype in ("command.input", "command.failed"):
        ev.command = clip(data.get("input"))
    elif etype in ("file.download", "file.download_failed", "file.upload"):
        ev.uri = clip(data.get("url") or data.get("filename"), 1000)
    elif etype == "client.version":
        ev.user_agent = clip(data.get("version"), 300)
    return ev
