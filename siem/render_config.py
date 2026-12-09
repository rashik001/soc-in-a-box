#!/usr/bin/env python3
"""Генерирует конфиг Angie (reverse proxy SIEM) из siem/.env.

  cd siem && python3 render_config.py

Результат: angie/generated/siem.conf (+ самоподписанный сертификат, если TLS_MODE=selfsigned).
Переменные .env:
  SIEM_DOMAIN  — имя сервера (например 203-0-113-20.sslip.io — резолвится в IP без своего домена)
  TLS_MODE     — acme (Let's Encrypt силами Angie) | selfsigned
  SENSOR_IPS   — откуда разрешены /api/ingest и /api/bans
  ADMIN_ALLOW  — откуда разрешён веб-интерфейс (IP/подсети через запятую)
Только стандартная библиотека.
"""
import ipaddress
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env(path):
    env = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                env[k.strip()] = v.split(" #")[0].strip().strip('"').strip("'")
    return env


def nets(value):
    out = []
    for x in (value or "").split(","):
        x = x.strip()
        if x:
            out.append(str(ipaddress.ip_network(x, strict=False)))  # заодно проверка корректности
    return out


TEMPLATE = """# Сгенерировано render_config.py — правьте siem/.env, а не этот файл.
map $http_upgrade $connection_upgrade {{ default upgrade; '' close; }}

# Кому можно в веб-интерфейс (allowlist аналитиков)
geo $admin_ok {{
    default 0;
{admin_geo}
}}
# Кому можно присылать события (сенсоры)
geo $sensor_ok {{
    default 0;
{sensor_geo}
}}

limit_req_zone $binary_remote_addr zone=login:10m rate=10r/m;
server_tokens off;
client_max_body_size 1m;

upstream siem_app {{
    server app:8000;
    keepalive 8;
}}
{acme_global}
server {{
    listen 80;
    server_name {domain} _;
    # Порт 80 открыт только для проверки Let's Encrypt (/.well-known/acme-challenge/
    # Angie обслуживает сам) — всё остальное уводим на HTTPS.
    location / {{ return 301 https://{domain}$request_uri; }}
}}

server {{
    listen 443 ssl;
    http2 on;
    server_name {domain} _;
{tls}
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_session_cache shared:SSL:5m;

    # Заголовки безопасности. 'unsafe-eval' нужен Alpine.js (вычисляет выражения в разметке).
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" always;
    add_header X-Content-Type-Options nosniff always;
    add_header Referrer-Policy no-referrer always;
    add_header Strict-Transport-Security "max-age=31536000" always;

    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Connection "";

    # --- API приёма: только сенсоры ---
    location = /api/ingest {{
        if ($sensor_ok = 0) {{ return 403; }}
        client_max_body_size 20m;
        proxy_pass http://siem_app;
    }}
    location = /api/bans {{
        if ($sensor_ok = 0) {{ return 403; }}
        proxy_pass http://siem_app;
    }}

    # --- проверка живости: только изнутри ---
    location = /healthz {{
        allow 127.0.0.1;
        deny all;
        proxy_pass http://siem_app;
    }}

    # --- вход: allowlist + ограничение частоты попыток ---
    location = /api/auth/login {{
        if ($admin_ok = 0) {{ return 403; }}
        limit_req zone=login burst=5 nodelay;
        limit_req_status 429;
        proxy_pass http://siem_app;
    }}

    # --- WebSocket реального времени ---
    location = /ws {{
        if ($admin_ok = 0) {{ return 403; }}
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 1h;
        proxy_pass http://siem_app;
    }}

    # --- интерфейс и API аналитиков ---
    location / {{
        if ($admin_ok = 0) {{ return 403; }}
        proxy_pass http://siem_app;
    }}
}}
"""


def main():
    env_path = os.path.join(HERE, ".env")
    if not os.path.exists(env_path):
        sys.exit("Нет siem/.env — скопируйте .env.example и заполните")
    env = load_env(env_path)
    domain = env.get("SIEM_DOMAIN", "_")
    mode = env.get("TLS_MODE", "selfsigned")
    admin = nets(env.get("ADMIN_ALLOW"))
    sensors = nets(env.get("SENSOR_IPS"))
    if not admin:
        print("ВНИМАНИЕ: ADMIN_ALLOW пуст — веб-интерфейс будет недоступен ни с одного адреса")

    certs = os.path.join(HERE, "angie", "certs")
    os.makedirs(certs, exist_ok=True)
    if mode == "acme":
        acme_global = ("\n# Let's Encrypt силами Angie (модуль ACME). DNS — встроенный резолвер Docker.\n"
                       "resolver 127.0.0.11 ipv6=off;\n"
                       "acme_client le https://acme-v02.api.letsencrypt.org/directory;\n")
        tls = ("    acme le;\n"
               "    ssl_certificate $acme_cert_le;\n"
               "    ssl_certificate_key $acme_cert_key_le;")
    else:
        acme_global = ""
        crt, key = os.path.join(certs, "siem.crt"), os.path.join(certs, "siem.key")
        if not os.path.exists(crt):
            ip_san = ""
            try:
                ipaddress.ip_address(domain)
                ip_san = ",IP:" + domain
            except ValueError:
                pass
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "825",
                            "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain + ip_san,
                            "-keyout", key, "-out", crt], check=True, stderr=subprocess.DEVNULL)
            print("Создан самоподписанный сертификат", crt, "— скопируйте его на сенсор (SIEM_CA_FILE)")
        tls = ("    ssl_certificate /etc/angie/certs/siem.crt;\n"
               "    ssl_certificate_key /etc/angie/certs/siem.key;")

    conf = TEMPLATE.format(
        domain=domain, tls=tls, acme_global=acme_global,
        admin_geo="\n".join("    %s 1;" % n for n in admin) or "    # (пусто)",
        sensor_geo="\n".join("    %s 1;" % n for n in sensors) or "    # (пусто)",
    )
    out_dir = os.path.join(HERE, "angie", "generated")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "siem.conf"), "w", encoding="utf-8") as f:
        f.write(conf)
    print("Готово: angie/generated/siem.conf (TLS: %s, домен: %s, админов: %d, сенсоров: %d)"
          % (mode, domain, len(admin), len(sensors)))


if __name__ == "__main__":
    main()
