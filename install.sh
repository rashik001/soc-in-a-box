#!/usr/bin/env bash
# =====================================================================
#  SOC in a Box — установка одной командой.
#
#  1) Всё на одном сервере (SIEM + приманки):
#       curl -fsSL https://raw.githubusercontent.com/rashik001/soc-in-a-box/main/install.sh | sudo bash
#
#  2) Подключить свой сервер / сайт к уже установленной SIEM (агент):
#       curl -fsSL https://raw.githubusercontent.com/rashik001/soc-in-a-box/main/install.sh \
#         | sudo bash -s -- --agent --siem https://SIEM_IP:8443 --token ТОКЕН
#
#  Опции режима «всё на одном»:
#    --allow IP[,IP]   с каких адресов открыт веб-интерфейс (по умолчанию — ваш текущий SSH-адрес)
#    --ui-port N       порт веб-интерфейса SIEM (по умолчанию 8443)
#    --ssh-trap N      порт SSH-приманки (по умолчанию 22, если он свободен, иначе 2222)
#    --no-start        поставить, но приманки не включать
#  Опции агента:
#    --siem URL --token T [--name имя] [--web-log /var/log/nginx/soc.json]
#  Общие:
#    --dir /opt/soclab   куда ставить        --branch main   ветка репозитория
#
#  Поддерживаются Ubuntu 20.04+, Debian 11+ (и производные, в т.ч. Astra Linux CE).
# =====================================================================
set -euo pipefail

REPO="${SOCLAB_REPO:-https://github.com/rashik001/soc-in-a-box.git}"
BRANCH="main"
DIR="/opt/soclab"
MODE="allinone"
ALLOW=""
CERT_SHA256=""
UI_PORT=8443
TRAP_SSH=""
START=1
SIEM_URL=""
TOKEN=""
NAME="$(hostname -s 2>/dev/null || echo sensor)"
WEB_LOG=""

c() { printf '\033[1;36m==>\033[0m %s\n' "$*"; }
ok() { printf '\033[1;32m ✓\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m !\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m ✗ %s\033[0m\n' "$*" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --cert-sha256) CERT_SHA256="$2"; shift ;;
        --agent) MODE="agent" ;;
        --allow) ALLOW="$2"; shift ;;
        --ui-port) UI_PORT="$2"; shift ;;
        --ssh-trap) TRAP_SSH="$2"; shift ;;
        --no-start) START=0 ;;
        --siem) SIEM_URL="${2%/}"; shift ;;
        --token) TOKEN="$2"; shift ;;
        --name) NAME="$2"; shift ;;
        --web-log) WEB_LOG="$2"; shift ;;
        --dir) DIR="$2"; shift ;;
        --branch) BRANCH="$2"; shift ;;
        -h|--help) sed -n '2,24p' "$0" 2>/dev/null || true; exit 0 ;;
        *) die "Неизвестный параметр: $1 (см. --help)" ;;
    esac
    shift
done

[ "$(id -u)" = 0 ] || die "Запустите от root: curl … | sudo bash"
command -v apt-get >/dev/null || die "Нужен Debian/Ubuntu (apt-get)"
[[ "$DIR" =~ ^/opt/[a-zA-Z0-9._-]+$ && "$DIR" != /opt/. && "$DIR" != /opt/.. ]] || die "Укажите отдельный каталог внутри /opt"
for port in "$UI_PORT" ${TRAP_SSH:+"$TRAP_SSH"}; do
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ ]] && (( port <= 65535 )) || die "Некорректный TCP-порт"
done

port_busy() { ss -Hltn "sport = :$1" 2>/dev/null | grep -q .; }
rand() { openssl rand -hex "$1"; }

# Реальный SSH-порт сервера (его никогда не трогаем и не баним)
ssh_port() {
    local p
    p="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"
    echo "${p:-22}"
}

# IP, с которого вы сейчас подключены по SSH (для allowlist веб-интерфейса)
my_ssh_ip() {
    local ip="${SSH_CLIENT-}"
    ip="${ip%% *}"
    if [ -z "$ip" ]; then
        ip="$(ss -Htn state established "( sport = :$(ssh_port) )" 2>/dev/null \
              | awk '{print $4}' | sed -E 's/:[0-9]+$//; s/^\[//; s/\]$//; s/^::ffff://' | head -1)"
    fi
    echo "$ip"
}

public_ip() {
    curl -fsS4 --max-time 5 https://api.ipify.org 2>/dev/null \
        || hostname -I 2>/dev/null | awk '{print $1}'
}

install_base() {
    c "Пакеты: git, python3, nftables, openssl, curl"
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq git python3 nftables openssl curl ca-certificates iproute2 >/dev/null
    ok "пакеты установлены"
}

install_docker() {
    if command -v docker >/dev/null && docker compose version >/dev/null 2>&1; then
        ok "Docker уже есть: $(docker --version | cut -d, -f1)"
        return
    fi
    c "Docker (официальный скрипт get.docker.com)"
    curl -fsSL https://get.docker.com | sh >/dev/null
    systemctl enable --now docker >/dev/null
    ok "$(docker --version | cut -d, -f1)"
}

fetch_repo() {
    if [ -d "$DIR/.git" ]; then
        c "Обновляю $DIR"
        git -C "$DIR" fetch -q origin "$BRANCH" && git -C "$DIR" reset -q --hard "origin/$BRANCH"
    else
        c "Скачиваю проект в $DIR"
        git clone -q --depth 1 -b "$BRANCH" "$REPO" "$DIR"
    fi
    ok "код на месте"
}

install_cli() {
    sed "s#SOCLAB_DIR:-/opt/soclab#SOCLAB_DIR:-$DIR#" "$DIR/soclab" > /usr/local/bin/soclab
    chmod 0755 /usr/local/bin/soclab
}

# ---------------------------------------------------------------- nftables сенсора
# $1 — порты приманок/защищаемых сервисов через запятую, $2 — порты, которые не журналируем
write_nft() {
    local bait="$1" quiet="$2" out="$DIR/sensor/nft/soclab.local.nft"
    cat > "$out" <<EOF
#!/usr/sbin/nft -f
# Сгенерировано install.sh. Баны с SIEM + журнал новых соединений (для «сканирования портов»).
# Входящую политику хоста НЕ меняет — сервер остаётся доступен как раньше.
table inet soclab
delete table inet soclab

table inet soclab {
    set banned4 { type ipv4_addr; flags timeout; }
    set banned6 { type ipv6_addr; flags timeout; }
    set bait_ports { type inet_service; elements = { $bait } }

    chain ban {
        type filter hook prerouting priority -300; policy accept;
        ip  saddr @banned4 tcp dport @bait_ports limit rate 5/second log prefix "SOCLAB-DROP " level info
        ip  saddr @banned4 tcp dport @bait_ports drop
        ip6 saddr @banned6 tcp dport @bait_ports drop
    }

    chain logconn {
        type filter hook prerouting priority -150; policy accept;
        iif "lo" return
        fib daddr type != local return
        tcp dport { $quiet } return
        tcp flags & (syn | ack) == syn ct state new limit rate 100/second burst 200 packets log prefix "SOCLAB-NEW " level info
    }
EOF
    if [ "$MODE" = allinone ]; then
        cat >> "$out" <<'EOF'

    # Ханипоту наружу можно только DNS и HTTP(S) (скачать «загрузку» бота), в частные сети — нельзя
    chain cowrie_egress {
        type filter hook forward priority -10; policy accept;
        ip saddr != 172.30.10.0/24 return
        ct state established,related accept
        meta l4proto { tcp, udp } th dport 53 accept
        ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10, 127.0.0.0/8 } counter drop
        tcp dport { 80, 443 } accept
        counter drop
    }
EOF
    fi
    echo "}" >> "$out"
    sed "s#/opt/soclab/sensor/nft/soclab.nft#$out#" \
        "$DIR/sensor/nft/soclab-nft.service" > /etc/systemd/system/soclab-nft.service
    systemctl daemon-reload
    systemctl enable -q soclab-nft
    systemctl restart soclab-nft
    ok "nftables: таблица inet soclab загружена (баны на портах: $bait)"
}

install_agent_unit() {
    sed "s#/opt/soclab#$DIR#g" "$DIR/sensor/agent/soclab-agent.service" > /etc/systemd/system/soclab-agent.service
    systemctl daemon-reload
    systemctl enable -q soclab-agent
    systemctl restart soclab-agent
    ok "агент запущен (journalctl -u soclab-agent -f)"
}

# =============================================================== режим «всё на одном»
allinone() {
    local sshp pub allow trap_ssh trap_tel=23
    sshp="$(ssh_port)"
    for p in 80 443 "$UI_PORT"; do
        if port_busy "$p" && ! docker ps --format '{{.Names}}' 2>/dev/null | grep -qE '^(soclab-angie|siem-angie-1)$'; then
            die "Порт $p занят (на сервере уже есть сайт?). Для сервера с сайтом используйте режим агента: --agent (см. README)"
        fi
    done
    if [ -n "$TRAP_SSH" ]; then trap_ssh="$TRAP_SSH"
    elif [ "$sshp" = 22 ]; then trap_ssh=2222; trap_tel=2323
    else trap_ssh=22; fi

    install_base
    install_docker
    fetch_repo
    install_cli

    pub="$(public_ip)"
    allow="${ALLOW:-$(my_ssh_ip)}"
    if [ -z "$allow" ]; then
        die "Укажите адрес администратора через --allow IP/32"
    fi

    # ---------- SIEM
    c "SIEM: настройки и секреты"
    local env="$DIR/siem/.env"
    if [ ! -f "$env" ]; then
        docker volume inspect soclab-pgdata >/dev/null 2>&1 && die "Найден том soclab-pgdata без настроек. Восстановите файл настроек SIEM из резервной копии."
        local token pass
        token="$(rand 24)"; pass="$(rand 8)"
        umask 077
        cat > "$env" <<EOF
DB_PASSWORD=$(rand 16)
INGEST_TOKEN=$token
ADMIN_LOGIN=admin
ADMIN_PASSWORD=$pass
SESSION_TTL_HOURS=12
RETENTION_DAYS=30
BAN_SAFELIST=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,${pub}/32
SIEM_DOMAIN=${pub}
TLS_MODE=selfsigned
SENSOR_IPS=127.0.0.1
ADMIN_ALLOW=${allow}
UI_PORT=${UI_PORT}
EOF
        umask 022
        ok "секреты сгенерированы → $env"
    else
        ok "существующий $env сохранён"
    fi
    # Порт интерфейса + приложение на localhost для агента этого же сервера
    cat > "$DIR/siem/docker-compose.override.yml" <<EOF
# Сгенерировано install.sh (режим «всё на одном сервере»)
volumes:
  pgdata:
    name: soclab-pgdata
services:
  app:
    ports: ["127.0.0.1:8000:8000"]
  angie:
    ports: !override ["${UI_PORT}:443"]
EOF
    (cd "$DIR/siem" && python3 render_config.py >/dev/null)
    c "SIEM: сборка и запуск (первый раз 2–4 минуты)"
    (cd "$DIR/siem" && docker compose up -d --build --quiet-pull >/dev/null 2>&1) \
        || (cd "$DIR/siem" && docker compose up -d --build)
    for _ in $(seq 1 60); do
        curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1 && break
        sleep 3
    done
    curl -fsS http://127.0.0.1:8000/healthz >/dev/null || die "SIEM не поднялась: cd $DIR/siem && docker compose logs app"
    ok "SIEM работает"

    # ---------- сенсор
    c "Сенсор: приманки Cowrie (SSH $trap_ssh, Telnet $trap_tel) и сайт-ловушка (80/443)"
    mkdir -p "$DIR/sensor/data/cowrie/log" "$DIR/sensor/data/cowrie/downloads" "$DIR/sensor/data/angie" "$DIR/sensor/angie/certs"
    chown -R 999:999 "$DIR/sensor/data/cowrie"
    if [ ! -f "$DIR/sensor/angie/certs/portal.crt" ]; then
        openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=portal.local" \
            -keyout "$DIR/sensor/angie/certs/portal.key" -out "$DIR/sensor/angie/certs/portal.crt" 2>/dev/null
        chmod 644 "$DIR/sensor/angie/certs/portal.key"
    fi
    python3 "$DIR/sensor/angie/build_site.py" >/dev/null
    cat > "$DIR/sensor/docker-compose.override.yml" <<EOF
# Сгенерировано install.sh
services:
  cowrie:
    ports: !override ["${trap_ssh}:2222", "${trap_tel}:2223"]
EOF
    local token safe_extra=""
    [ "$allow" = "0.0.0.0/0" ] || safe_extra=",$allow"
    token="$(sed -n 's/^INGEST_TOKEN=//p' "$env")"
    umask 077
    cat > "$DIR/sensor/.env" <<EOF
SIEM_URL=http://127.0.0.1:8000
INGEST_TOKEN=$token
SENSOR_NAME=$NAME
AGENT_STATE_DIR=/var/lib/soclab-agent
SENSOR_DATA_DIR=$DIR/sensor/data
AGENT_SAFELIST=127.0.0.0/8,${pub}/32${safe_extra}
COMPOSE_PROJECT=soclab-sensor
EOF
    umask 022
    write_nft "$trap_ssh, $trap_tel, 80, 443" "$sshp"
    (cd "$DIR/sensor" && docker compose pull -q >/dev/null 2>&1 || true)
    install_agent_unit
    if [ "$START" = 1 ]; then
        (cd "$DIR/sensor" && docker compose up -d --wait && python3 agent/agent.py notify sensor_started >/dev/null)
        ok "приманки включены — первые боты обычно приходят за 1–15 минут"
    fi

    local pass
    pass="$(sed -n 's/^ADMIN_PASSWORD=//p' "$env")"
    printf '\n\033[1;32m  Готово!\033[0m\n\n'
    printf '  Интерфейс SIEM:  https://%s:%s   (сертификат самоподписанный — браузер предупредит)\n' "$pub" "$UI_PORT"
    printf '  Логин / пароль:  admin / %s\n' "$pass"
    printf '  Доступ открыт с: %s        (добавить адрес: soclab allow <IP>)\n' "$allow"
    printf '  Приманки:        SSH %s, Telnet %s, сайт 80/443; ваш настоящий SSH — порт %s (не банится)\n' "$trap_ssh" "$trap_tel" "$sshp"
    printf '  Подключить свой сервер/сайт: soclab connect <IP сервера>\n'
    printf '  Управление:      soclab status | start | stop | logs | password | uninstall\n\n'
}

# =============================================================== режим агента (свой сервер/сайт)
agent() {
    [ -n "$SIEM_URL" ] && [ -n "$TOKEN" ] || die "Нужны --siem https://IP:8443 и --token (на сервере с SIEM: soclab connect <IP этого сервера>)"
    local sshp
    sshp="$(ssh_port)"
    install_base
    fetch_repo
    install_cli

    # Самоподписанный сертификат SIEM: сверяем SHA-256 с отпечатком сервера
    local ca=""
    case "$SIEM_URL" in https://*)
        local hp="${SIEM_URL#https://}"; hp="${hp%%/*}"
        if [ -n "$CERT_SHA256" ]; then
            ca="$DIR/sensor/siem-ca.crt"
            echo | openssl s_client -connect "$hp" -servername "${hp%%:*}" 2>/dev/null \
                | openssl x509 > "$ca" || die "Не удалось получить сертификат $SIEM_URL"
            local fingerprint
            fingerprint="$(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)"
            [ "$fingerprint" = "$CERT_SHA256" ] || { rm -f "$ca"; die "Отпечаток сертификата SIEM не совпал"; }
            ok "отпечаток сертификата SIEM подтверждён"
        fi ;;
        *) die "Для удалённого агента требуется HTTPS" ;;
    esac

    # Лог веб-сервера в JSON (формат как у сайта-приманки)
    local web="${WEB_LOG}"
    if [ -z "$web" ] && [ -d /etc/nginx/conf.d ]; then
        web=/var/log/nginx/soc.json
        if [ ! -f /etc/nginx/conf.d/soclab-log.conf ]; then
            cp "$DIR/sensor/integrations/nginx-soclab-log.conf" /etc/nginx/conf.d/soclab-log.conf
            if nginx -t >/dev/null 2>&1 && systemctl reload nginx; then
                ok "nginx: формат soc_json доступен в конфиге"
                printf '%s {\n  daily\n  rotate 14\n  compress\n  missingok\n  notifempty\n  copytruncate\n}\n' "$web" \
                    > /etc/logrotate.d/soclab-nginx
            else
                rm -f /etc/nginx/conf.d/soclab-log.conf
                die "Не удалось загрузить формат nginx. Проверьте конфигурацию."
            fi
        fi
    fi
    [ -n "$web" ] || web=/nonexistent
    [ "$web" != /var/log/nginx/soc.json ] || warn "Добавьте access_log $web soc_json; в нужный server {} (см. README)"
    [ -d /etc/nginx ] || [ -n "$WEB_LOG" ] || warn "nginx не найден — собираю только SSH и сканирование портов"

    umask 077
    cat > "$DIR/sensor/.env" <<EOF
SIEM_URL=$SIEM_URL
INGEST_TOKEN=$TOKEN
SENSOR_NAME=$NAME
${ca:+SIEM_CA_FILE=$ca}
AGENT_STATE_DIR=/var/lib/soclab-agent
COWRIE_LOG=/nonexistent
ANGIE_LOG=$web
AGENT_SAFELIST=127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16
COMPOSE_PROJECT=none
APPLY_BANS=0
EOF
    umask 022
    python3 "$DIR/sensor/agent/agent.py" check >/dev/null || die "Проверьте HTTPS, токен и IP в списке сенсоров"
    install_agent_unit
    printf '\n\033[1;32m  Сервер подключён к SIEM как «%s».\033[0m\n' "$NAME"
    printf '  Агент работает в режиме мониторинга.\n'
    printf '  Если агент пишет 403 — на SIEM выполните: soclab add-sensor %s\n\n' "$(public_ip)"
}

case "$MODE" in
    allinone) allinone ;;
    agent) agent ;;
esac
