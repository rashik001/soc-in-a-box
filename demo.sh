#!/usr/bin/env bash
# Демо на своём компьютере за 2 минуты: SIEM + имитация атак из интернета.
#   ./demo.sh          запустить (интерфейс: http://127.0.0.1:8000, admin / demo)
#   ./demo.sh stop     остановить
#   ./demo.sh clean    остановить и удалить данные
# Нужны только Docker и python3.
set -euo pipefail
cd "$(dirname "$0")/siem"
export SOCLAB_ENV_FILE=.env.demo
pid_file=.env.demo.pid
DC=(docker compose --env-file "$SOCLAB_ENV_FILE" -p soclab-demo -f docker-compose.yml -f docker-compose.dev.yml)

stop_generator() {
    if [ -f "$pid_file" ]; then
        local pid
        read -r pid < "$pid_file"
        if ps -p "$pid" -o args= 2>/dev/null | grep -q 'python3 ../tools/fake_logs.py --scenario live'; then
            kill "$pid" 2>/dev/null || true
        fi
        rm -f "$pid_file"
    fi
}

case "${1:-up}" in
    stop|clean)
        stop_generator
        [ -f "$SOCLAB_ENV_FILE" ] || exit 0
        if [ "$1" = stop ]; then "${DC[@]}" stop; else "${DC[@]}" down -v; fi
        exit 0 ;;
    up) ;;
    *) echo "Использование: ./demo.sh [up|stop|clean]" >&2; exit 2 ;;
esac

if [ ! -f "$SOCLAB_ENV_FILE" ]; then
    (umask 077; cat > "$SOCLAB_ENV_FILE" <<ENV
DB_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
INGEST_TOKEN=$(python3 -c 'import secrets; print(secrets.token_hex(24))')
ADMIN_LOGIN=admin
ADMIN_PASSWORD=demo
COOKIE_SECURE=0
ENV
    )
fi
export INGEST_TOKEN
INGEST_TOKEN="$(sed -n 's/^INGEST_TOKEN=//p' "$SOCLAB_ENV_FILE")"
stop_generator

echo "==> Собираю и запускаю SIEM (первый раз 1–3 минуты)…"
"${DC[@]}" up -d --build db app
for _ in $(seq 1 60); do curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1 && break; sleep 2; done

echo "==> Отправляю пакет атак (сработают все правила)…"
python3 ../tools/fake_logs.py --scenario all --delay 0.1 >/dev/null
echo "==> Включаю «живой интернет» в фоне (боты, сканеры, веб-разведка)…"
nohup python3 ../tools/fake_logs.py --scenario live </dev/null >.env.demo.log 2>&1 &
printf "%s\n" "$!" > "$pid_file"

cat <<'MSG'

  Готово! Откройте http://127.0.0.1:8000   логин admin, пароль demo

  Остановить:  ./demo.sh stop      Удалить данные:  ./demo.sh clean
MSG
command -v open >/dev/null && open http://127.0.0.1:8000 >/dev/null 2>&1 || true
