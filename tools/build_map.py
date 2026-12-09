#!/usr/bin/env python3
"""Собирает офлайн-карту мира для «Обзора»: GeoJSON Natural Earth 110m → SVG-пути.

  python3 tools/build_map.py ne_110m_admin_0_countries.geojson siem/web/geo/world.json

Natural Earth — общественное достояние (public domain). Проекция — равнопромежуточная.
"""
import json
import sys

K = 1000 / 360          # пикселей на градус
TOP, BOTTOM = 84, -58   # обрезаем полярные области


def xy(lon, lat):
    return round((lon + 180) * K, 1), round((TOP - lat) * K, 1)


def ring_path(ring):
    pts = [xy(*p[:2]) for p in ring]
    out, last = [], None
    for p in pts:  # выбрасываем совпадающие подряд точки
        if p != last:
            out.append(p)
            last = p
    return "M" + "L".join("%g,%g" % p for p in out) + "Z"


def main(src, dst):
    gj = json.load(open(src, encoding="utf-8"))
    countries, centroids = [], {}
    for f in gj["features"]:
        pr = f["properties"]
        iso = pr.get("ISO_A2_EH") or pr.get("ISO_A2")
        if not iso or iso == "-99":
            iso = None
        g = f["geometry"]
        polys = g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]
        d = "".join(ring_path(r) for poly in polys for r in poly)
        countries.append({"iso": iso, "name": pr.get("NAME_RU") or pr.get("NAME"), "d": d})
        if iso:
            centroids[iso] = list(xy(pr["LABEL_X"], pr["LABEL_Y"]))
    out = {"width": 1000, "height": round((TOP - BOTTOM) * K, 1), "countries": countries, "centroids": centroids,
           "names": {c["iso"]: c["name"] for c in countries if c["iso"]}}
    json.dump(out, open(dst, "w", encoding="utf-8"), ensure_ascii=False, separators=(",", ":"))
    print("стран:", len(countries))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
