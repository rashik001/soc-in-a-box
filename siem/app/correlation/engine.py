"""Движок корреляции.

Правила лежат в rules/*.yml и перечитываются «на лету» (раз в несколько секунд
проверяется время изменения файлов). Состояние окон (пороги, последовательности)
хранится в памяти процесса: после перезапуска SIEM окна начинаются заново,
уже созданные инциденты остаются в БД.

Типы условий (condition.type):
  single     — одиночное событие по фильтру
  threshold  — N событий (или N разных значений поля distinct) за window секунд по ключу group_by
  sequence   — события steps[0], затем steps[1], ... от одного ключа за window секунд
  multi      — все фильтры parts встретились (в любом порядке) от одного ключа за window секунд
"""
from __future__ import annotations

import asyncio
import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

import yaml

from .. import config
from ..parsers.base import Event
from .conditions import compile_filter

log = logging.getLogger("siem.correlation")

SEVERITIES = ("low", "medium", "high", "critical")
MAX_IDS = 200  # сколько id событий максимум прикладываем к одному срабатыванию


@dataclass
class Hit:
    """Срабатывание правила."""
    rule: "Rule"
    key: str                 # значение group_by (обычно src_ip)
    event_ids: list[int]
    first_ts: datetime
    last_ts: datetime
    trigger: Event           # событие, на котором сработало


# ---------------------------------------------------------------------------
# Условия
# ---------------------------------------------------------------------------
class Single:
    def __init__(self, c: dict):
        self.match = compile_filter(c.get("filter"))
        self.group_by = c.get("group_by", "src_ip")

    def feed(self, ev: Event):
        if self.match(ev):
            return [(ev.ts, ev.id)]
        return None

    def gc(self, now: datetime):
        pass


class Threshold:
    def __init__(self, c: dict):
        self.match = compile_filter(c.get("filter"))
        self.count = int(c["count"])
        self.window = timedelta(seconds=int(c["window"]))
        self.group_by = c.get("group_by", "src_ip")
        self.distinct = c.get("distinct")  # поле, по которому считаем уникальные значения
        self.state: dict[str, deque] = defaultdict(deque)

    def feed(self, ev: Event):
        if not self.match(ev):
            return None
        key = ev.get(self.group_by)
        q = self.state[key]
        q.append((ev.ts, ev.id, ev.get(self.distinct) if self.distinct else None))
        edge = max(t for t, _, _ in q) - self.window
        while q and q[0][0] < edge:
            q.popleft()
        while len(q) > MAX_IDS * 5:
            q.popleft()
        n = len({v for _, _, v in q}) if self.distinct else len(q)
        if n >= self.count:
            return [(t, i) for t, i, _ in q]
        return None

    def gc(self, now: datetime):
        for k in [k for k, q in self.state.items() if not q or q[-1][0] < now - self.window]:
            del self.state[k]


class Sequence:
    def __init__(self, c: dict):
        self.steps = [compile_filter(s) for s in c["steps"]]
        self.window = timedelta(seconds=int(c["window"]))
        self.group_by = c.get("group_by", "src_ip")
        # state[key][k] = список (ts, id) — пройдены шаги 0..k-1
        self.state: dict[str, dict[int, list]] = defaultdict(dict)

    def feed(self, ev: Event):
        key = ev.get(self.group_by)
        st = self.state[key]
        fired = None
        # Сначала продолжаем уже начатые цепочки (от длинных к коротким),
        # чтобы одно и то же событие не было и «A», и «B» одновременно.
        for k in sorted(st.keys(), reverse=True):
            chain = st[k]
            if ev.ts - chain[0][0] > self.window:
                del st[k]
                continue
            if self.steps[k](ev):
                new = (chain + [(ev.ts, ev.id)])[-MAX_IDS:]
                if k + 1 == len(self.steps):
                    fired = new
                else:
                    st[k + 1] = new
        if self.steps[0](ev):
            # начинаем новую цепочку (или освежаем существующую)
            if len(self.steps) == 1:
                fired = [(ev.ts, ev.id)]
            elif 1 not in st:
                st[1] = [(ev.ts, ev.id)]
        return fired

    def gc(self, now: datetime):
        for key in list(self.state):
            st = self.state[key]
            for k in [k for k, ch in st.items() if now - ch[0][0] > self.window]:
                del st[k]
            if not st:
                del self.state[key]


class Multi:
    def __init__(self, c: dict):
        self.parts = [compile_filter(p) for p in c["parts"]]
        self.window = timedelta(seconds=int(c["window"]))
        self.group_by = c.get("group_by", "src_ip")
        # state[key][i] = deque (ts, id) событий, подошедших под часть i
        self.state: dict[str, list[deque]] = {}

    def feed(self, ev: Event):
        matched = [i for i, p in enumerate(self.parts) if p(ev)]
        if not matched:
            return None
        key = ev.get(self.group_by)
        st = self.state.setdefault(key, [deque(maxlen=50) for _ in self.parts])
        for i in matched:
            st[i].append((ev.ts, ev.id))
        edge = ev.ts - self.window
        for q in st:
            while q and q[0][0] < edge:
                q.popleft()
        if all(st):
            return sorted(x for q in st for x in q)
        return None

    def gc(self, now: datetime):
        for k in [k for k, st in self.state.items() if all(not q or q[-1][0] < now - self.window for q in st)]:
            del self.state[k]


CONDITIONS = {"single": Single, "threshold": Threshold, "sequence": Sequence, "multi": Multi}


# ---------------------------------------------------------------------------
# Правило
# ---------------------------------------------------------------------------
@dataclass
class Rule:
    id: str
    name: str
    description: str
    severity: str
    mitre: list[str]
    bdu: list[str]
    playbook: str | None
    auto_ban: bool
    ban_seconds: int
    dedup_window: int
    condition: "Single | Threshold | Sequence | Multi"
    cond_type: str
    yaml_text: str
    file: str
    enabled_default: bool = True
    enabled: bool = True
    mtime: float = 0.0
    hits: int = field(default=0)

    @classmethod
    def from_file(cls, path: Path) -> "Rule":
        text = path.read_text(encoding="utf-8")
        d = yaml.safe_load(text)
        for req in ("id", "name", "severity", "condition"):
            if req not in d:
                raise ValueError(f"нет обязательного поля {req}")
        if d["severity"] not in SEVERITIES:
            raise ValueError(f"severity должна быть одной из {SEVERITIES}")
        c = d["condition"]
        if c.get("type") not in CONDITIONS:
            raise ValueError(f"condition.type должен быть одним из {list(CONDITIONS)}")
        ab = d.get("auto_ban") or {}
        if isinstance(ab, bool):
            ab = {"enabled": ab}
        return cls(
            id=str(d["id"]),
            name=d["name"],
            description=d.get("description", ""),
            severity=d["severity"],
            mitre=list(d.get("mitre") or []),
            bdu=list(d.get("bdu") or []),
            playbook=d.get("playbook"),
            auto_ban=bool(ab.get("enabled", False)),
            ban_seconds=int(ab.get("duration", 3600)),
            dedup_window=int(d.get("dedup_window", config.DEDUP_WINDOW_SEC)),
            condition=CONDITIONS[c["type"]](c),
            cond_type=c["type"],
            yaml_text=text,
            file=path.name,
            enabled_default=bool(d.get("enabled", True)),
            mtime=path.stat().st_mtime,
        )

    def meta(self) -> dict:
        return {
            "id": self.id, "name": self.name, "description": self.description,
            "severity": self.severity, "mitre": self.mitre, "bdu": self.bdu,
            "playbook": self.playbook, "auto_ban": self.auto_ban, "ban_seconds": self.ban_seconds,
            "dedup_window": self.dedup_window, "type": self.cond_type, "file": self.file,
            "enabled": self.enabled,
        }


class Engine:
    def __init__(self, rules_dir: Path):
        self.dir = rules_dir
        self.rules: dict[str, Rule] = {}
        self.errors: dict[str, tuple] = {}    # файл → (текст ошибки, mtime)
        self.enabled_overrides: dict[str, bool] = {}

    # --- загрузка ---------------------------------------------------------
    def reload(self) -> bool:
        """Перечитывает изменённые файлы. Возвращает True, если что-то поменялось."""
        changed = False
        seen = set()
        for path in sorted(self.dir.glob("*.yml")):
            seen.add(path.name)
            mtime = path.stat().st_mtime
            old = next((r for r in self.rules.values() if r.file == path.name), None)
            if old and old.mtime == mtime:
                continue
            if not old and self.errors.get(path.name, ("", 0))[1] == mtime:
                continue
            try:
                rule = Rule.from_file(path)
            except Exception as e:  # ошибка в YAML не должна ронять SIEM
                self.errors[path.name] = (str(e), mtime)
                log.error("Правило %s не загружено: %s", path.name, e)
                continue
            self.errors.pop(path.name, None)
            if old and old.id != rule.id:
                self.rules.pop(old.id, None)
            rule.enabled = self.enabled_overrides.get(rule.id, rule.enabled_default)
            self.rules[rule.id] = rule
            changed = True
            log.info("Правило загружено: %s (%s)", rule.id, path.name)
        for rid in [r.id for r in self.rules.values() if r.file not in seen]:
            log.info("Правило удалено: %s", rid)
            del self.rules[rid]
            changed = True
        return changed

    def set_enabled(self, rule_id: str, enabled: bool) -> None:
        self.enabled_overrides[rule_id] = enabled
        if rule_id in self.rules:
            self.rules[rule_id].enabled = enabled

    # --- обработка --------------------------------------------------------
    def process(self, events: list[Event]) -> list[Hit]:
        hits: list[Hit] = []
        for ev in events:
            for rule in self.rules.values():
                if not rule.enabled:
                    continue
                cond = rule.condition
                key = ev.get(cond.group_by)
                if key is None:
                    continue
                try:
                    res = cond.feed(ev)
                except Exception:
                    log.exception("Ошибка правила %s", rule.id)
                    continue
                if res:
                    res = res[-MAX_IDS:]
                    hits.append(Hit(rule, str(key), [i for _, i in res],
                                    min(t for t, _ in res), max(t for t, _ in res), ev))
        return hits

    def gc(self, now: datetime) -> None:
        for r in self.rules.values():
            r.condition.gc(now)

    async def watch(self, on_change=None, interval: float = 3.0) -> None:
        """Фоновая задача горячей перезагрузки правил."""
        while True:
            await asyncio.sleep(interval)
            try:
                if self.reload() and on_change:
                    await on_change()
            except Exception:
                log.exception("Ошибка перезагрузки правил")
