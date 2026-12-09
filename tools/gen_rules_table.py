#!/usr/bin/env python3
"""Таблица правил для docs/rules.md из siem/rules/*.yml → docs/rules.md (Markdown).

  python3 tools/gen_rules_table.py      (нужен PyYAML: pip3 install pyyaml)
"""
import glob
import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SEV = {"low": "низкая", "medium": "средняя", "high": "высокая", "critical": "критическая"}
TYPES = {"single": "одиночное событие", "threshold": "порог", "sequence": "последовательность", "multi": "комбинация источников"}


def logic(c):
    t = c["type"]
    if t == "threshold":
        what = "разных значений %s" % c["distinct"] if c.get("distinct") else "событий"
        return "≥%d %s за %d с по %s" % (c["count"], what, c["window"], c.get("group_by", "src_ip"))
    if t == "sequence":
        return "%d шага подряд за %d с" % (len(c["steps"]), c["window"])
    if t == "multi":
        return "%d источника за %d с" % (len(c["parts"]), c["window"])
    return "по фильтру"


rows = []
for f in sorted(glob.glob(os.path.join(ROOT, "siem", "rules", "*.yml"))):
    d = yaml.safe_load(open(f, encoding="utf-8"))
    ab = d.get("auto_ban") or {}
    ban = ("да, %d мин" % (ab.get("duration", 3600) // 60)) if ab.get("enabled") else "нет"
    rows.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
        d["id"], d["name"], TYPES[d["condition"]["type"]], logic(d["condition"]), SEV[d["severity"]],
        ", ".join(d.get("mitre") or []) or "—", "; ".join(d.get("bdu") or []) or "—", ban))

out = ["# Правила корреляции", "",
       "Сгенерировано `tools/gen_rules_table.py` из `siem/rules/*.yml`. Поле БДУ — заготовки: номера угроз сверяются вручную по bdu.fstec.ru.", "",
       "| ID | Правило | Тип условия | Логика | Критичность | MITRE ATT&CK | БДУ ФСТЭК | Автобан |",
       "|---|---|---|---|---|---|---|---|"] + rows
open(os.path.join(ROOT, "docs", "rules.md"), "w", encoding="utf-8").write("\n".join(out) + "\n")
print("docs/rules.md: правил", len(rows))
