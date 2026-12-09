"""Инциденты: список, карточка, статусы, комментарии, шаги плейбука."""
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from .. import auth, db, incidents, pipeline
from ..hub import hub
from ..playbooks import runner

router = APIRouter(prefix="/api/incidents")


@router.get("")
async def list_incidents(
    status: str | None = None, severity: str | None = None, rule_id: str | None = None,
    src_ip: str | None = None, page: int = Query(1, ge=1), per_page: int = Query(50, ge=10, le=200),
    _: dict = Depends(auth.current_user),
):
    conds, args = [], []
    if status == "open":  # специальное значение: все незакрытые
        conds.append("i.status IN ('new','in_progress')")
        status = None
    for col, val in (("i.status", status), ("i.severity", severity), ("i.rule_id", rule_id)):
        if val:
            args.append(val)
            conds.append(f"{col} = ${len(args)}")
    if src_ip:
        args.append(src_ip)
        conds.append(f"i.src_ip = ${len(args)}::inet")
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    items = await db.pool.fetch(
        f"""SELECT i.*, u.login AS assignee_login,
                   -- сколько SIEM думала после получения события (без времени доставки с сенсора)
                   GREATEST(0, extract(epoch FROM i.created_at - (SELECT max(e.received_at) FROM incident_events ie JOIN events e ON e.id=ie.event_id
                     WHERE ie.incident_id=i.id AND e.received_at <= i.created_at + interval '1 second'))) AS siem_sec
            FROM incidents i LEFT JOIN users u ON u.id=i.assignee_id
            {where} ORDER BY i.id DESC LIMIT {per_page} OFFSET {(page - 1) * per_page}""", *args)
    total = await db.pool.fetchval(f"SELECT count(*) FROM incidents i {where}", *args)
    return {"items": db.rows(items), "total": total, "page": page, "per_page": per_page}


@router.get("/{iid}")
async def card(iid: int, _: dict = Depends(auth.current_user)):
    inc = await incidents.summary(iid)
    if not inc:
        raise HTTPException(404, "Инцидент не найден")
    inc = dict(inc)
    inc["siem_sec"] = await db.pool.fetchval(
        """SELECT GREATEST(0, extract(epoch FROM i.created_at - (SELECT max(e.received_at) FROM incident_events ie JOIN events e ON e.id=ie.event_id
                     WHERE ie.incident_id=i.id AND e.received_at <= i.created_at + interval '1 second'))) FROM incidents i WHERE i.id=$1""", iid)
    events = await db.pool.fetch(
        """SELECT e.id, e.ts, e.source, e.event_type, e.src_ip, e.dst_port, e.username, e.password,
                  e.command, e.http_method, e.uri, e.status, e.user_agent, e.session_id
           FROM incident_events ie JOIN events e ON e.id = ie.event_id
           WHERE ie.incident_id=$1 ORDER BY e.ts DESC LIMIT 500""", iid)
    steps = await db.pool.fetch(
        """SELECT s.*, u.login AS done_by_login FROM incident_steps s LEFT JOIN users u ON u.id=s.done_by
           WHERE incident_id=$1 ORDER BY step_no""", iid)
    comments = await db.pool.fetch(
        """SELECT c.*, u.login, u.display_name FROM incident_comments c LEFT JOIN users u ON u.id=c.user_id
           WHERE incident_id=$1 ORDER BY created_at""", iid)
    tl = await db.pool.fetch(
        """SELECT t.*, u.login FROM incident_timeline t LEFT JOIN users u ON u.id=t.user_id
           WHERE incident_id=$1 ORDER BY ts, id""", iid)
    artifacts = await db.pool.fetch(
        """SELECT DISTINCT a.sha256, a.url, a.size, a.first_seen, a.times_seen
           FROM artifacts a WHERE a.src_ip=$1::inet OR a.event_id IN
             (SELECT event_id FROM incident_events WHERE incident_id=$2)""", inc["src_ip"], iid)
    bans = await db.pool.fetch(
        "SELECT * FROM bans WHERE ip=$1::inet ORDER BY created_at DESC LIMIT 10", inc["src_ip"])
    # для блока «Что делал атакующий»: чем вошёл и сколько раз ошибся (по всем событиям IP, не только последним 500)
    logins = await db.pool.fetch(
        """SELECT event_type, username, password, count(*) AS n FROM events
           WHERE src_ip=$1::inet AND event_type IN ('login.success','login.failed')
           GROUP BY 1,2,3 ORDER BY n DESC LIMIT 200""", inc["src_ip"])
    rule = pipeline.engine.rules.get(inc["rule_id"]) if pipeline.engine else None
    return {
        "incident": inc, "events": db.rows(events), "steps": db.rows(steps), "comments": db.rows(comments),
        "timeline": db.rows(tl), "artifacts": db.rows(artifacts), "bans": db.rows(bans),
        "creds": [f"{r['username']} / {r['password']}" for r in logins if r["event_type"] == "login.success"][:5],
        "failed_logins": sum(r["n"] for r in logins if r["event_type"] == "login.failed"),
        "rule": rule.meta() if rule else {"id": inc["rule_id"], "name": "(правило удалено)"},
    }


class StatusIn(BaseModel):
    status: str = Field(pattern="^(new|in_progress|closed|false_positive)$")
    resolution: str | None = Field(default=None, max_length=2000)


@router.post("/{iid}/status")
async def change_status(iid: int, data: StatusIn, request: Request, user: dict = Depends(auth.current_user)):
    res = await incidents.set_status(iid, data.status, user, data.resolution)
    if not res:
        raise HTTPException(404, "Инцидент не найден")
    await auth.audit(user, f"Статус инцидента → {data.status}", "incident", iid,
                     {"resolution": data.resolution}, request)
    await pipeline.push_stats(force=True)
    return res


class AssignIn(BaseModel):
    user_id: int | None = None  # None — снять ответственного


@router.post("/{iid}/assign")
async def assign(iid: int, data: AssignIn, request: Request, user: dict = Depends(auth.current_user)):
    login = None
    if data.user_id:
        login = await db.pool.fetchval("SELECT login FROM users WHERE id=$1", data.user_id)
        if not login:
            raise HTTPException(404, "Пользователь не найден")
    await db.pool.execute("UPDATE incidents SET assignee_id=$2 WHERE id=$1", iid, data.user_id)
    await incidents.timeline(iid, f"Ответственный: {login or '—'}", {}, user)
    await auth.audit(user, "Назначен ответственный", "incident", iid, {"assignee": login}, request)
    s = await incidents.summary(iid)
    await hub.send("incident_update", s)
    return s


class CommentIn(BaseModel):
    text: str = Field(min_length=1, max_length=5000)


@router.post("/{iid}/comments")
async def comment(iid: int, data: CommentIn, request: Request, user: dict = Depends(auth.current_user)):
    if not await db.pool.fetchval("SELECT 1 FROM incidents WHERE id=$1", iid):
        raise HTTPException(404, "Инцидент не найден")
    cid = await db.pool.fetchval(
        "INSERT INTO incident_comments(incident_id, user_id, text) VALUES ($1,$2,$3) RETURNING id",
        iid, user["id"], data.text)
    await incidents.timeline(iid, "Комментарий", {"text": data.text[:200]}, user)
    await auth.audit(user, "Комментарий к инциденту", "incident", iid, {"comment_id": cid}, request)
    return {"id": cid}


class StepIn(BaseModel):
    done: bool
    run: bool = False  # для автошага: выполнить действие (например, бан по кнопке)


@router.post("/{iid}/steps/{step_no}")
async def step(iid: int, step_no: int, data: StepIn, request: Request, user: dict = Depends(auth.current_user)):
    s = await db.pool.fetchrow("SELECT * FROM incident_steps WHERE incident_id=$1 AND step_no=$2", iid, step_no)
    if not s:
        raise HTTPException(404, "Шаг не найден")
    result = s["result"]
    done = data.done
    if data.run and s["auto"]:
        inc = await incidents.summary(iid)
        rule = pipeline.engine.rules.get(inc["rule_id"]) if pipeline.engine else None
        result = await runner.run_action(s["auto"], inc, rule, user)
        done = bool(result.get("ok"))
    await db.pool.execute(
        """UPDATE incident_steps SET done=$3, done_by=CASE WHEN $3 THEN $4::int END,
             done_at=CASE WHEN $3 THEN now() END, result=$5 WHERE incident_id=$1 AND step_no=$2""",
        iid, step_no, done, user["id"], result)
    await incidents.timeline(iid, f"Шаг {step_no} {'выполнен' if done else 'снят'}: {s['title']}",
                             result if data.run else {}, user)
    await auth.audit(user, "Шаг плейбука", "incident", iid, {"step": step_no, "done": done, "run": data.run}, request)
    await hub.send("incident_update", await incidents.summary(iid))
    return {"done": done, "result": result}
