#!/usr/bin/env python3
"""Агент сенсора SOC-лаборатории.

Что делает:
  * читает хвосты логов Cowrie и Angie (JSON), журнала аутентификации (auth.log или journald)
    и журнала ядра (строки nftables с префиксом SOCLAB-);
  * пачками отправляет их на SIEM (POST /api/ingest, заголовок X-Ingest-Token);
    если SIEM недоступна — складывает пачки на диск и досылает позже;
  * раз в несколько секунд забирает список банов (GET /api/bans) и применяет его
    в nftables-set с таймаутом. Бан закрывает ТОЛЬКО порты приманки (22, 23, 80, 443) —
    это задано в самом правиле nftables (sensor/nft/soclab.nft), порт 22022 не затрагивается;
  * шлёт heartbeat и служебные события agent_started / sensor_started / sensor_stopped.

Только стандартная библиотека Python 3.5+ (на Astra Linux ничего ставить не нужно).

Запуск:   python3 agent.py run                      (так его запускает systemd)
Команды:  python3 agent.py notify sensor_started    (вызывают start.sh / stop.sh)
          python3 agent.py check                    (проверка связи с SIEM)
"""
import ipaddress
import json
import logging
import os
import queue
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
log = logging.getLogger("soc-agent")


# --------------------------------------------------------------------------- настройки
def load_env(path):
    """Простейший разбор .env (KEY=VALUE, комментарии #)."""
    env = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env[k.strip()] = v.split(" #")[0].strip().strip('"').strip("'")
    return env


ENV_FILE = os.environ.get("SOC_ENV", os.path.join(HERE, "..", ".env"))
_env = load_env(ENV_FILE)


def cfg(name, default=None):
    return os.environ.get(name) or _env.get(name) or default


SIEM_URL = (cfg("SIEM_URL") or "").rstrip("/")
TOKEN = cfg("INGEST_TOKEN", "")
SENSOR = cfg("SENSOR_NAME", socket.gethostname())
CA_FILE = cfg("SIEM_CA_FILE")                     # для самоподписанного сертификата SIEM
STATE_DIR = cfg("AGENT_STATE_DIR", "/var/lib/soclab-agent")
DATA_DIR = cfg("SENSOR_DATA_DIR", os.path.normpath(os.path.join(HERE, "..", "data")))
COWRIE_LOG = cfg("COWRIE_LOG", os.path.join(DATA_DIR, "cowrie", "log", "cowrie.json"))
ANGIE_LOG = cfg("ANGIE_LOG", os.path.join(DATA_DIR, "angie", "access.json"))
AUTH_LOG = cfg("AUTH_LOG", "/var/log/auth.log")
BAN_INTERVAL = float(cfg("BAN_INTERVAL", "4"))
HEARTBEAT_INTERVAL = float(cfg("HEARTBEAT_INTERVAL", "15"))
BATCH_MAX = 500
BATCH_WAIT = 1.5                                  # секунд копим пачку
SPOOL_MAX_MB = 200
# Эти адреса никогда не попадут в бан-set, даже если SIEM их пришлёт
SAFE = [ipaddress.ip_network(x.strip(), strict=False)
        for x in cfg("AGENT_SAFELIST", "127.0.0.0/8").split(",") if x.strip()]
NFT = cfg("NFT_BIN", "/usr/sbin/nft")
COMPOSE_PROJECT = cfg("COMPOSE_PROJECT", "soclab-sensor")

STOP = threading.Event()
Q = queue.Queue(maxsize=100000)


def now_iso():
    return datetime.now(timezone.utc).isoformat()


# --------------------------------------------------------------------------- HTTP
def _ssl_ctx():
    if CA_FILE:
        return ssl.create_default_context(cafile=CA_FILE)
    return ssl.create_default_context()


SSL_CTX = None


def http(method, path, body=None, timeout=15):
    global SSL_CTX
    if SSL_CTX is None and SIEM_URL.startswith("https"):
        SSL_CTX = _ssl_ctx()
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(SIEM_URL + path, data=data, method=method, headers={
        "Content-Type": "application/json", "X-Ingest-Token": TOKEN, "User-Agent": "soclab-agent/1.0"})
    with urllib.request.urlopen(req, timeout=timeout, context=SSL_CTX) as r:
        return json.loads(r.read().decode() or "{}")


def send_batch(records):
    return http("POST", "/api/ingest", {"sensor": SENSOR, "records": records})


# --------------------------------------------------------------------------- состояние (смещения в файлах)
class State:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        try:
            with open(path) as f:
                self.data = json.load(f)
        except Exception:
            self.data = {}

    def get(self, key, default=None):
        with self.lock:
            return self.data.get(key, default)

    def set(self, key, value):
        with self.lock:
            self.data[key] = value

    def save(self):
        with self.lock:
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(self.data, f)
            os.replace(tmp, self.path)


STATE = None


def put(record):
    try:
        Q.put(record, timeout=5)
    except queue.Full:
        log.warning("Очередь переполнена — запись отброшена")


# --------------------------------------------------------------------------- источники
class FileTail(threading.Thread):
    """Читает новые строки файла, переживает ротацию и усечение. Смещение сохраняется в State."""

    def __init__(self, path, source):
        super().__init__(daemon=True, name="tail-" + source)
        self.path, self.source = path, source
        self.key = "file:" + path

    def run(self):
        f, ino = None, None
        while not STOP.is_set():
            try:
                if f is None:
                    if not os.path.exists(self.path):
                        STOP.wait(2)
                        continue
                    f = open(self.path, "rb")  # бинарный режим: tell()/seek() — честные байты
                    st = os.fstat(f.fileno())
                    ino = st.st_ino
                    saved = STATE.get(self.key)
                    if saved and saved.get("ino") == ino and saved.get("pos", 0) <= st.st_size:
                        f.seek(saved["pos"])
                    elif saved is None:
                        f.seek(0, os.SEEK_END)  # первый запуск — старую историю не шлём
                    log.info("Читаю %s (%s) с позиции %d", self.path, self.source, f.tell())
                line = f.readline()
                if line:
                    if not line.endswith(b"\n"):     # строка ещё дописывается — перечитаем позже
                        f.seek(-len(line), os.SEEK_CUR)
                        STOP.wait(0.3)
                        continue
                    text = line.decode("utf-8", "replace").strip()
                    if text:
                        put({"source": self.source, "line": text})
                    STATE.set(self.key, {"ino": ino, "pos": f.tell()})
                    continue
                # конец файла: проверяем ротацию/усечение
                try:
                    st = os.stat(self.path)
                    if st.st_ino != ino or st.st_size < f.tell():
                        log.info("Файл %s ротирован", self.path)
                        f.close()
                        f = None
                        STATE.set(self.key, {"ino": st.st_ino, "pos": 0})
                        continue
                except FileNotFoundError:
                    pass
                STOP.wait(0.5)
            except Exception:
                log.exception("Ошибка чтения %s", self.path)
                if f:
                    f.close()
                f = None
                STOP.wait(3)


class JournalTail(threading.Thread):
    """Читает journald (journalctl -f -o json), отбирает нужные записи, помнит курсор."""

    def __init__(self, source, args, match=None):
        super().__init__(daemon=True, name="journal-" + source)
        self.source, self.args, self.match = source, args, match
        self.key = "journal:" + source

    def run(self):
        while not STOP.is_set():
            cursor = STATE.get(self.key)
            cmd = ["journalctl", "-f", "-o", "json", "--no-pager"] + self.args
            cmd += ["--after-cursor", cursor] if cursor else ["-n", "0"]
            try:
                p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                for raw in p.stdout:
                    if STOP.is_set():
                        break
                    try:
                        j = json.loads(raw.decode("utf-8", "replace"))
                    except ValueError:
                        continue
                    msg = j.get("MESSAGE")
                    if isinstance(msg, list):  # journald отдаёт байты массивом, если не UTF-8
                        msg = bytes(msg).decode("utf-8", "replace")
                    STATE.set(self.key, j.get("__CURSOR"))
                    if not msg or (self.match and self.match not in msg):
                        continue
                    put({"source": self.source, "data": {
                        "MESSAGE": msg, "__REALTIME_TIMESTAMP": j.get("__REALTIME_TIMESTAMP")}})
                p.kill()
            except Exception:
                log.exception("journalctl (%s)", self.source)
            STOP.wait(3)


# --------------------------------------------------------------------------- отправка
class Sender(threading.Thread):
    """Копит записи в пачки и шлёт на SIEM; при ошибке — в спул на диск."""

    def __init__(self):
        super().__init__(daemon=True, name="sender")
        self.spool = os.path.join(STATE_DIR, "spool")
        os.makedirs(self.spool, exist_ok=True)
        self.sent = 0
        self.failures = 0

    def spool_size(self):
        try:
            return sum(os.path.getsize(os.path.join(self.spool, f)) for f in os.listdir(self.spool))
        except OSError:
            return 0

    def spool_files(self):
        return sorted(f for f in os.listdir(self.spool) if f.endswith(".json"))

    def to_spool(self, batch):
        if self.spool_size() > SPOOL_MAX_MB * 1024 * 1024:
            old = self.spool_files()
            if old:
                os.remove(os.path.join(self.spool, old[0]))  # выкидываем самое старое
        name = "%d-%06d.json" % (time.time() * 1000, len(batch))
        with open(os.path.join(self.spool, name), "w") as f:
            json.dump(batch, f)

    def flush_spool(self):
        """Досылаем отложенное (по одному файлу за раз, от старых к новым)."""
        for name in self.spool_files()[:20]:
            path = os.path.join(self.spool, name)
            try:
                with open(path) as f:
                    batch = json.load(f)
                send_batch(batch)
                os.remove(path)
                self.sent += len(batch)
                log.info("Дослан отложенный файл %s (%d записей)", name, len(batch))
            except (urllib.error.URLError, socket.timeout, ConnectionError, OSError) as e:
                if isinstance(e, urllib.error.HTTPError) and e.code in (400, 422):
                    os.remove(path)  # битая пачка — не застреваем на ней навсегда
                    log.error("SIEM отклонила %s (%s) — удалено", name, e)
                    continue
                return False
            except ValueError:
                os.remove(path)
        return True

    def run(self):
        last_spool_try = 0
        while not STOP.is_set() or not Q.empty():
            batch = []
            deadline = time.time() + BATCH_WAIT
            while len(batch) < BATCH_MAX:
                left = deadline - time.time()
                if left <= 0:
                    break
                try:
                    batch.append(Q.get(timeout=left))
                except queue.Empty:
                    break
            if self.spool_files() and time.time() - last_spool_try > 5:
                last_spool_try = time.time()
                self.flush_spool()
            if not batch:
                continue
            try:
                if self.spool_files():
                    raise ConnectionError("есть недосланное — сохраняем порядок")
                send_batch(batch)
                self.sent += len(batch)
                self.failures = 0
            except Exception as e:
                self.failures += 1
                if self.failures in (1, 10, 100) or self.failures % 1000 == 0:
                    log.warning("SIEM недоступна (%s) — пачка из %d записей сохранена на диск", e, len(batch))
                self.to_spool(batch)
            STATE.save()


# --------------------------------------------------------------------------- баны → nftables
DUR_RX = re.compile(r"(\d+)(d|h|m|s|ms)")


def nft_duration(s):
    mult = {"d": 86400, "h": 3600, "m": 60, "s": 1, "ms": 0.001}
    return sum(int(n) * mult[u] for n, u in DUR_RX.findall(s))


def nft_current(setname):
    """Текущие элементы set: {ip: секунд до истечения}. Разбираем текстовый вывод (работает на старых nft)."""
    out = subprocess.run([NFT, "list", "set", "inet", "soclab", setname],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, check=True).stdout
    body = out.split("elements = {", 1)[1].split("}", 1)[0] if "elements = {" in out else ""
    res = {}
    for item in body.replace("\n", " ").split(","):
        item = item.strip()
        if not item:
            continue
        ip = item.split()[0]
        m = re.search(r"expires (\S+)", item)
        res[ip] = nft_duration(m.group(1)) if m else 0
    return res


def nft_apply(lines):
    if not lines:
        return
    p = subprocess.run([NFT, "-f", "-"], input="\n".join(lines) + "\n", universal_newlines=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if p.returncode != 0:
        # пачка не применилась целиком — пробуем построчно, чтобы одна ошибка не мешала остальным
        for ln in lines:
            subprocess.run([NFT, "-f", "-"], input=ln + "\n", universal_newlines=True,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def is_safe(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a in n for n in SAFE)


class BanSync(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True, name="bans")
        self.active = 0
        self.last_ok = None

    def sync(self):
        want = {}
        for b in http("GET", "/api/bans").get("bans", []):
            ip, ttl = b["ip"], int(b["expires_in"])
            if ttl > 0 and not is_safe(ip):
                want[ip] = ttl
        lines = []
        for fam, setname in ((4, "banned4"), (6, "banned6")):
            cur = nft_current(setname)
            mine = {ip: t for ip, t in want.items() if ipaddress.ip_address(ip).version == fam}
            for ip, ttl in mine.items():
                if ip not in cur:
                    lines.append("add element inet soclab %s { %s timeout %ds }" % (setname, ip, ttl))
                elif abs(cur[ip] - ttl) > 30:  # бан продлили/сократили на SIEM — переустанавливаем
                    lines.append("delete element inet soclab %s { %s }" % (setname, ip))
                    lines.append("add element inet soclab %s { %s timeout %ds }" % (setname, ip, ttl))
            for ip in cur:
                if ip not in mine:   # разбан на SIEM
                    lines.append("delete element inet soclab %s { %s }" % (setname, ip))
        nft_apply(lines)
        if lines:
            log.info("Баны: применено изменений %d, активно %d", len(lines), len(want))
        self.active = len(want)
        self.last_ok = now_iso()

    def run(self):
        while not STOP.is_set():
            try:
                self.sync()
            except subprocess.CalledProcessError as e:
                log.error("nftables: %s (загружена ли таблица inet soclab?)", e.stderr.strip() if e.stderr else e)
            except Exception as e:
                log.debug("Синхронизация банов: %s", e)
            STOP.wait(BAN_INTERVAL)


# --------------------------------------------------------------------------- heartbeat
def baits_up():
    """Приманки считаем включёнными, если контейнеры cowrie и angie запущены."""
    try:
        out = subprocess.run(["docker", "ps", "--filter", "label=com.docker.compose.project=" + COMPOSE_PROJECT,
                              "--format", "{{.Names}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                             universal_newlines=True, timeout=10).stdout
        return "cowrie" in out and "angie" in out
    except Exception:
        return None


class Heartbeat(threading.Thread):
    def __init__(self, sender, bans):
        super().__init__(daemon=True, name="heartbeat")
        self.sender, self.bans = sender, bans
        self.started = time.time()

    def run(self):
        while not STOP.is_set():
            hb = {"event": "heartbeat", "ts": now_iso(), "baits_up": baits_up(),
                  "uptime": int(time.time() - self.started), "queue": Q.qsize(),
                  "spool_bytes": self.sender.spool_size(), "sent": self.sender.sent,
                  "bans_active": self.bans.active, "bans_synced_at": self.bans.last_ok,
                  "load": os.getloadavg()[0]}
            try:
                send_batch([{"source": "system", "data": hb}])  # heartbeat не спулим — он нужен только «сейчас»
            except Exception:
                pass
            STOP.wait(HEARTBEAT_INTERVAL)


# --------------------------------------------------------------------------- команды
def cmd_run():
    global STATE
    os.makedirs(STATE_DIR, exist_ok=True)
    STATE = State(os.path.join(STATE_DIR, "state.json"))
    if not SIEM_URL or not TOKEN:
        log.error("Не заданы SIEM_URL и INGEST_TOKEN (%s)", ENV_FILE)
        sys.exit(2)

    def stop(*_):
        STOP.set()
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    threads = [FileTail(COWRIE_LOG, "cowrie"), FileTail(ANGIE_LOG, "angie")]
    if os.path.exists(AUTH_LOG):
        threads.append(FileTail(AUTH_LOG, "auth"))
    else:  # нет rsyslog — читаем sshd из journald
        threads.append(JournalTail("auth", ["SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"]))
    threads.append(JournalTail("nftables", ["-k"], match="SOCLAB-"))
    sender, bans = Sender(), BanSync()
    threads += [sender, Heartbeat(sender, bans)]
    if cfg("APPLY_BANS", "1") == "1":
        threads.append(bans)
    put({"source": "system", "data": {"event": "agent_started", "ts": now_iso(), "sensor": SENSOR}})
    for t in threads:
        t.start()
    log.info("Агент запущен: сенсор %s → %s", SENSOR, SIEM_URL)
    while not STOP.is_set():
        STOP.wait(5)
        STATE.save()
    log.info("Остановка: досылаю очередь…")
    put({"source": "system", "data": {"event": "agent_stopped", "ts": now_iso()}})
    sender.join(timeout=10)
    STATE.save()


def cmd_notify(event):
    """Разовое служебное событие (из start.sh/stop.sh). Если SIEM недоступна — кладём в спул агента."""
    rec = [{"source": "system", "data": {"event": event, "ts": now_iso(), "sensor": SENSOR}}]
    try:
        print(send_batch(rec))
    except Exception as e:
        spool = os.path.join(STATE_DIR, "spool")
        os.makedirs(spool, exist_ok=True)
        with open(os.path.join(spool, "%d-notify.json" % (time.time() * 1000)), "w") as f:
            json.dump(rec, f)
        print("SIEM недоступна (%s) — событие отложено, агент дошлёт" % e)


def cmd_check():
    print("SIEM:", SIEM_URL, "сенсор:", SENSOR)
    print("баны:", http("GET", "/api/bans"))
    print("приём:", send_batch([{"source": "system", "data": {"event": "heartbeat", "baits_up": baits_up()}}]))


if __name__ == "__main__":
    logging.basicConfig(level=cfg("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(threadName)s: %(message)s")
    cmd = sys.argv[1] if len(sys.argv) > 1 else "run"
    if cmd == "run":
        cmd_run()
    elif cmd == "notify" and len(sys.argv) > 2:
        cmd_notify(sys.argv[2])
    elif cmd == "check":
        cmd_check()
    else:
        print(__doc__)
        sys.exit(1)
