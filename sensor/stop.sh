#!/usr/bin/env bash
# Выключить приманки. Агент продолжает работать (heartbeat, журнал nftables).
set -euo pipefail
cd "$(dirname "$0")"
python3 agent/agent.py notify sensor_stopped || true
docker compose stop
echo "Приманки остановлены"
