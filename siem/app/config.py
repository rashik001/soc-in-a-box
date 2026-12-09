"""Настройки SIEM. Всё читается из переменных окружения (.env)."""
import ipaddress
import os
from pathlib import Path


def _list(name: str, default: str = "") -> list[str]:
    return [x.strip() for x in os.getenv(name, default).split(",") if x.strip()]


def _nets(name: str, default: str = "") -> list:
    return [ipaddress.ip_network(x, strict=False) for x in _list(name, default)]


BASE_DIR = Path(__file__).resolve().parent.parent

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://siem:siem@db:5432/siem")

# Токен, с которым агент сенсора ходит в /api/ingest и /api/bans
INGEST_TOKEN = os.getenv("INGEST_TOKEN", "")

# Начальный администратор (создаётся при первом старте, если пользователей нет)
ADMIN_LOGIN = os.getenv("ADMIN_LOGIN", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

SESSION_TTL_HOURS = int(os.getenv("SESSION_TTL_HOURS", "12"))
# Secure-cookie: включено за HTTPS-прокси; для локальной разработки по http — 0
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "1") == "1"

RETENTION_DAYS = int(os.getenv("RETENTION_DAYS", "30"))

RULES_DIR = Path(os.getenv("RULES_DIR", BASE_DIR / "rules"))
PLAYBOOKS_DIR = Path(os.getenv("PLAYBOOKS_DIR", BASE_DIR / "playbooks"))
WEB_DIR = Path(os.getenv("WEB_DIR", BASE_DIR / "web"))
SQL_DIR = Path(os.getenv("SQL_DIR", BASE_DIR / "sql"))
GEOIP_DB = Path(os.getenv("GEOIP_DB", BASE_DIR / "data" / "dbip-country-lite.mmdb"))

# Адреса, которые никогда не банятся (SIEM, админские и т.п.)
BAN_SAFELIST = _nets("BAN_SAFELIST", "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16")

# Окно дедупликации по умолчанию: повторные срабатывания по тому же IP
# в течение этого времени добавляются в открытый инцидент
DEDUP_WINDOW_SEC = int(os.getenv("DEDUP_WINDOW_SEC", "3600"))

# Сенсор считается онлайн, если heartbeat был не позже N секунд назад
SENSOR_ONLINE_SEC = int(os.getenv("SENSOR_ONLINE_SEC", "45"))

LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
