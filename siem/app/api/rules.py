"""Правила корреляции: список, вкл/выкл, просмотр YAML."""
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import auth, db, pipeline

router = APIRouter(prefix="/api/rules")


@router.get("")
async def list_rules(_: dict = Depends(auth.current_user)):
    eng = pipeline.engine
    state = {r["rule_id"]: dict(r) for r in await db.pool.fetch("SELECT * FROM rule_state")}
    inc = {r["rule_id"]: dict(r) for r in await db.pool.fetch(
        """SELECT rule_id, count(*) AS incidents,
                  count(*) FILTER (WHERE status IN ('new','in_progress')) AS open
           FROM incidents GROUP BY rule_id""")}
    items = []
    for r in sorted(eng.rules.values(), key=lambda r: r.file):
        st = state.get(r.id, {})
        items.append({**r.meta(), "hits": st.get("hits", 0), "last_hit_at": st.get("last_hit_at"),
                      "incidents": inc.get(r.id, {}).get("incidents", 0),
                      "open": inc.get(r.id, {}).get("open", 0)})
    errors = [{"file": f, "error": e[0]} for f, e in eng.errors.items()]
    return {"rules": items, "errors": errors}


@router.get("/{rule_id}/yaml")
async def rule_yaml(rule_id: str, _: dict = Depends(auth.current_user)):
    r = pipeline.engine.rules.get(rule_id)
    if not r:
        raise HTTPException(404, "Правило не найдено")
    return {"file": r.file, "yaml": r.yaml_text}


class ToggleIn(BaseModel):
    enabled: bool


@router.post("/{rule_id}/toggle")
async def toggle(rule_id: str, data: ToggleIn, request: Request, admin: dict = Depends(auth.admin_user)):
    if rule_id not in pipeline.engine.rules:
        raise HTTPException(404, "Правило не найдено")
    await db.pool.execute(
        """INSERT INTO rule_state(rule_id, enabled) VALUES ($1,$2)
           ON CONFLICT (rule_id) DO UPDATE SET enabled=excluded.enabled""", rule_id, data.enabled)
    pipeline.engine.set_enabled(rule_id, data.enabled)
    await auth.audit(admin, "Правило " + ("включено" if data.enabled else "выключено"), "rule", rule_id,
                     request=request)
    return {"ok": True}
