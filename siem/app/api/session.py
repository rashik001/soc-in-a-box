"""Вход и выход аналитиков, управление пользователями."""
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from .. import auth, config, db

router = APIRouter(prefix="/api/auth")


class LoginIn(BaseModel):
    login: str = Field(max_length=64)
    password: str = Field(max_length=200)


@router.post("/login")
async def login(data: LoginIn, request: Request, response: Response):
    res = await auth.login(data.login, data.password, request)
    if not res:
        await auth.audit(None, "Неудачный вход", "user", data.login, request=request)
        raise HTTPException(401, "Неверный логин или пароль")
    token, user = res
    response.set_cookie(auth.COOKIE, token, httponly=True, secure=config.COOKIE_SECURE,
                        samesite="strict", max_age=config.SESSION_TTL_HOURS * 3600)
    await auth.audit(user, "Вход в систему", "user", user["id"], request=request)
    return {"login": user["login"], "role": user["role"], "display_name": user["display_name"]}


@router.post("/logout")
async def logout(request: Request, response: Response, user: dict = Depends(auth.current_user)):
    token = request.cookies.get(auth.COOKIE)
    if token:
        await auth.logout(token)
    response.delete_cookie(auth.COOKIE)
    await auth.audit(user, "Выход из системы", "user", user["id"], request=request)
    return {"ok": True}


@router.get("/me")
async def me(user: dict = Depends(auth.current_user)):
    return user


class UserIn(BaseModel):
    login: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    display_name: str = Field(default="", max_length=100)
    password: str = Field(min_length=8, max_length=200)
    role: str = Field(pattern="^(analyst|admin)$")


@router.get("/users")
async def users(_: dict = Depends(auth.current_user)):
    return db.rows(await db.pool.fetch(
        "SELECT id, login, display_name, role, active, created_at FROM users ORDER BY id"))


@router.post("/users")
async def create_user(data: UserIn, request: Request, admin: dict = Depends(auth.admin_user)):
    try:
        uid = await db.pool.fetchval(
            "INSERT INTO users(login, display_name, password_hash, role) VALUES ($1,$2,$3,$4) RETURNING id",
            data.login, data.display_name, auth.hash_password(data.password), data.role)
    except Exception:
        raise HTTPException(409, "Такой логин уже есть")
    await auth.audit(admin, "Создан пользователь", "user", uid, {"login": data.login, "role": data.role}, request)
    return {"id": uid}
