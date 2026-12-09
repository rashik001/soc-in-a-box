"""Парсер JSON access-лога Angie (сайт-приманка).

Формат задаётся в sensor/angie/angie.conf (log_format soc_json).
Для POST на формы входа в лог пишется тело запроса — из него достаём
логин и пароль, которые подбирают боты.
"""
import json
from urllib.parse import parse_qs

from .base import Event, clip, parse_ts, register, to_int

# Имена полей логина/пароля в формах приманки (WordPress, phpMyAdmin, «портал»)
USER_KEYS = ("log", "pma_username", "username", "login", "user", "email")
PASS_KEYS = ("pwd", "pma_password", "password", "pass", "passwd")


def _creds(body: str) -> tuple[str | None, str | None]:
    if not body or body == "-":
        return None, None
    try:
        form = parse_qs(body, keep_blank_values=True)
    except ValueError:
        return None, None
    user = next((form[k][0] for k in USER_KEYS if k in form), None)
    pwd = next((form[k][0] for k in PASS_KEYS if k in form), None)
    return user, pwd


@register("angie")
def parse(record: dict) -> Event | None:
    data = record.get("data") or json.loads(record["line"])
    method = data.get("method")
    user, pwd = _creds(data.get("body", "")) if method == "POST" else (None, None)
    return Event(
        source="angie",
        event_type="http.login_attempt" if (user or pwd) else "http.request",
        ts=parse_ts(data.get("ts")),
        src_ip=data.get("ip"),
        src_port=to_int(data.get("port")),
        dst_port=to_int(data.get("server_port")),
        http_method=clip(method, 20),
        uri=clip(data.get("uri"), 2000),
        status=to_int(data.get("status")),
        user_agent=clip(data.get("ua"), 500),
        username=clip(user, 200),
        password=clip(pwd, 200),
        raw=data,
    )
