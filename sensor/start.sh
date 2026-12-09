#!/usr/bin/env bash
# Включить приманки (для демо). Отправляет на SIEM событие sensor_started — от него
# считается «время до первой атаки».
set -euo pipefail
cd "$(dirname "$0")"
systemctl is-active --quiet soclab-nft || systemctl start soclab-nft
docker compose up -d
echo "Приманки запущены: SSH 22, Telnet 23, HTTP 80/443"
python3 agent/agent.py notify sensor_started
