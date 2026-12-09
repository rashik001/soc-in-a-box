"""Плейбуки: загрузка playbooks/*.yml и выполнение автоматических шагов.

Шаг плейбука:
  - title: Текст шага
    hint: Подсказка аналитику (необязательно)
    auto: geoip | collect | ban | artifacts   (необязательно — тогда шаг ручной)

Автошаги выполняются сразу при создании инцидента. Шаг «ban» выполняется
автоматически, только если у правила auto_ban: enabled; иначе аналитик
нажимает кнопку «Выполнить» в карточке.
"""
from __future__ import annotations

import logging
from pathlib import Path

import yaml

from .. import bans, db, geoip

log = logging.getLogger("siem.playbooks")

AUTO_ACTIONS = ("geoip", "collect", "ban", "artifacts")


class Playbooks:
    def __init__(self, path: Path):
        self.dir = path
        self.items: dict[str, dict] = {}
        self.mtimes: dict[str, float] = {}

    def reload(self) -> bool:
        changed = False
        files = {p.name: p for p in self.dir.glob("*.yml")}
        for name, p in files.items():
            mt = p.stat().st_mtime
            if self.mtimes.get(name) == mt:
                continue
            self.mtimes[name] = mt
            try:
                d = yaml.safe_load(p.read_text(encoding="utf-8"))
                for s in d.get("steps", []):
                    if s.get("auto") and s["auto"] not in AUTO_ACTIONS:
                        raise ValueError(f"неизвестное автодействие {s['auto']}")
                d["file"] = name
                self.items[d["id"]] = d
                changed = True
            except Exception as e:
                log.error("Плейбук %s не загружен: %s", name, e)
        for pid in [k for k, v in self.items.items() if v["file"] not in files]:
            del self.items[pid]
            changed = True
        return changed

    def get(self, pid: str | None) -> dict | None:
        return self.items.get(pid) if pid else None


async def attach(conn, incident_id: int, playbook: dict | None) -> None:
    """Копирует шаги плейбука в incident_steps (чтобы правка YAML не меняла старые тикеты)."""
    if not playbook:
        return
    await conn.executemany(
        "INSERT INTO incident_steps(incident_id, step_no, title, hint, auto) VALUES ($1,$2,$3,$4,$5)",
        [(incident_id, i + 1, s["title"], s.get("hint"), s.get("auto"))
         for i, s in enumerate(playbook.get("steps", []))],
    )


async def run_action(action: str, incident: dict, rule, user: dict | None = None) -> dict:
    """Выполняет одно автодействие. Возвращает результат для incident_steps.result."""
    ip = incident["src_ip"]
    if action == "geoip":
        c = geoip.country(ip)
        if c:
            await db.pool.execute("UPDATE incidents SET country=$2 WHERE id=$1", incident["id"], c)
        return {"ok": True, "country": c}

    if action == "collect":
        # Привязываем к инциденту все события этого IP за сутки (до 500 шт.)
        n = await db.pool.fetchval(
            """WITH ins AS (
                 INSERT INTO incident_events(incident_id, event_id)
                 SELECT $1, id FROM events WHERE src_ip=$2 AND ts > now() - interval '24 hours'
                 ORDER BY ts DESC LIMIT 500
                 ON CONFLICT DO NOTHING RETURNING 1)
               SELECT count(*) FROM ins""", incident["id"], ip)
        by_type = db.rows(await db.pool.fetch(
            """SELECT source, event_type, count(*) AS n FROM events
               WHERE src_ip=$1 AND ts > now() - interval '24 hours'
               GROUP BY 1,2 ORDER BY n DESC LIMIT 20""", ip))
        await db.pool.execute(
            "UPDATE incidents SET event_count=(SELECT count(*) FROM incident_events WHERE incident_id=$1) WHERE id=$1",
            incident["id"])
        return {"ok": True, "linked": n, "by_type": by_type}

    if action == "ban":
        seconds = rule.ban_seconds if rule else 3600
        res = await bans.ban(ip, seconds, f"Инцидент #{incident['id']}: {incident['title']}",
                             incident["id"], user)
        if res["ok"]:
            b = res["ban"]
            return {"ok": True, "ban_id": b["id"], "until": b["expires_at"].isoformat()}
        return res

    if action == "artifacts":
        arts = db.rows(await db.pool.fetch(
            """SELECT a.sha256, a.url, a.size FROM artifacts a
               WHERE a.src_ip=$1 ORDER BY a.first_seen DESC LIMIT 20""", ip))
        return {"ok": True, "artifacts": arts}

    return {"ok": False, "error": "неизвестное действие"}
