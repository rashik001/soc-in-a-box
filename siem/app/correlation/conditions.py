"""Фильтры событий для правил корреляции.

Фильтр — это словарь «поле: условие», все условия должны выполниться (И).
Условие может быть:
  значение            — точное совпадение:            source: cowrie
  список              — одно из значений:             event_type: [login.failed, auth.failed]
  {re: "..."}         — регулярное выражение (поиск, без учёта регистра)
  {contains: "..."}   — подстрока (без учёта регистра)
  {contains_any: [...]}
  {gte: N} / {lte: N} — числовые сравнения
  {exists: true/false}
  {not: <условие>}    — отрицание
Специальные ключи фильтра:
  any_of: [фильтр, фильтр, ...] — хотя бы один подфильтр (ИЛИ)
  all_of: [фильтр, ...]         — все подфильтры (И)
"""
from __future__ import annotations

import re
from typing import Any, Callable

Predicate = Callable[[Any], bool]


def _cond(spec: Any) -> Predicate:
    if isinstance(spec, list):
        allowed = set(spec)
        return lambda v: v in allowed
    if not isinstance(spec, dict):
        return lambda v: v == spec

    checks: list[Predicate] = []
    for op, arg in spec.items():
        if op == "re":
            rx = re.compile(arg, re.IGNORECASE)
            checks.append(lambda v, rx=rx: v is not None and rx.search(str(v)) is not None)
        elif op == "contains":
            low = str(arg).lower()
            checks.append(lambda v, low=low: v is not None and low in str(v).lower())
        elif op == "contains_any":
            lows = [str(a).lower() for a in arg]
            checks.append(lambda v, lows=lows: v is not None and any(x in str(v).lower() for x in lows))
        elif op == "gte":
            checks.append(lambda v, a=arg: v is not None and v >= a)
        elif op == "lte":
            checks.append(lambda v, a=arg: v is not None and v <= a)
        elif op == "exists":
            checks.append(lambda v, a=bool(arg): (v not in (None, "")) == a)
        elif op == "not":
            inner = _cond(arg)
            checks.append(lambda v, inner=inner: not inner(v))
        elif op == "in":
            allowed = set(arg)
            checks.append(lambda v, allowed=allowed: v in allowed)
        else:
            raise ValueError(f"неизвестный оператор условия: {op}")
    return lambda v: all(c(v) for c in checks)


def compile_filter(spec: dict | None) -> Callable[[Any], bool]:
    """Компилирует фильтр в функцию event -> bool (event должен иметь .get(поле))."""
    if not spec:
        return lambda ev: True
    parts: list[Callable] = []
    for key, val in spec.items():
        if key == "any_of":
            subs = [compile_filter(s) for s in val]
            parts.append(lambda ev, subs=subs: any(s(ev) for s in subs))
        elif key == "all_of":
            subs = [compile_filter(s) for s in val]
            parts.append(lambda ev, subs=subs: all(s(ev) for s in subs))
        else:
            pred = _cond(val)
            parts.append(lambda ev, key=key, pred=pred: pred(ev.get(key)))
    return lambda ev: all(p(ev) for p in parts)
