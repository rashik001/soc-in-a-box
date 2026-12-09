"""Вход, сессии, роли и журнал аудита."""
import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import Depends, HTTPException, Request

from . import config, db

COOKIE = "soc_session"


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()


def check_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode(), hashed.encode())
    except ValueError:
        return False


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str | None:
    # Angie передаёт реальный адрес в X-Real-IP; напрямую к приложению снаружи не попасть
    return request.headers.get("x-real-ip") or (request.client.host if request.client else None)


async def ensure_admin() -> None:
    """При первом запуске создаёт администратора из .env."""
    n = await db.pool.fetchval("SELECT count(*) FROM users")
    if n == 0 and config.ADMIN_PASSWORD:
        await db.pool.execute(
            "INSERT INTO users(login, display_name, password_hash, role) VALUES ($1, $2, $3, 'admin')",
            config.ADMIN_LOGIN, "Администратор", hash_password(config.ADMIN_PASSWORD),
        )


async def login(login_: str, password: str, request: Request) -> tuple[str, dict] | None:
    u = await db.pool.fetchrow("SELECT * FROM users WHERE login=$1 AND active", login_)
    if not u or not check_password(password, u["password_hash"]):
        # сравнение «вхолостую», чтобы время ответа не выдавало существование логина
        if not u:
            check_password(password, "$2b$12$" + "a" * 53)
        return None
    token = secrets.token_urlsafe(32)
    await db.pool.execute(
        "INSERT INTO sessions(token_hash, user_id, expires_at, ip, user_agent) VALUES ($1,$2,$3,$4,$5)",
        _sha(token), u["id"], datetime.now(timezone.utc) + timedelta(hours=config.SESSION_TTL_HOURS),
        client_ip(request), (request.headers.get("user-agent") or "")[:300],
    )
    return token, dict(u)


async def logout(token: str) -> None:
    await db.pool.execute("DELETE FROM sessions WHERE token_hash=$1", _sha(token))


async def user_by_token(token: str | None) -> dict | None:
    if not token:
        return None
    r = await db.pool.fetchrow(
        """SELECT u.id, u.login, u.display_name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash=$1 AND s.expires_at > now() AND u.active""",
        _sha(token),
    )
    return dict(r) if r else None


async def current_user(request: Request) -> dict:
    user = await user_by_token(request.cookies.get(COOKIE))
    if not user:
        raise HTTPException(401, "Требуется вход")
    # Защита от CSRF: изменяющие запросы принимаем только из нашего фронтенда (fetch с заголовком)
    if request.method not in ("GET", "HEAD") and request.headers.get("x-requested-with") != "soc":
        raise HTTPException(403, "Запрос отклонён")
    return user


async def admin_user(user: dict = Depends(current_user)) -> dict:
    if user["role"] != "admin":
        raise HTTPException(403, "Только для администратора")
    return user


def check_ingest_token(request: Request) -> None:
    token = request.headers.get("x-ingest-token", "")
    if not config.INGEST_TOKEN or not hmac.compare_digest(token, config.INGEST_TOKEN):
        raise HTTPException(401, "Неверный токен")


async def audit(user: dict | None, action: str, object_type: str | None = None,
                object_id=None, details: dict | None = None, request: Request | None = None) -> None:
    await db.pool.execute(
        "INSERT INTO audit_log(user_id, action, object_type, object_id, details, ip) VALUES ($1,$2,$3,$4,$5,$6)",
        user["id"] if user else None, action, object_type,
        str(object_id) if object_id is not None else None, details or {},
        client_ip(request) if request else None,
    )
