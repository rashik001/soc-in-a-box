-- =====================================================================
-- SOC-лаборатория: схема БД SIEM (PostgreSQL 16, совместимо с Postgres Pro)
-- Применяется автоматически при старте приложения (app/db.py → migrate()).
-- =====================================================================

-- Служебная таблица: какие миграции уже применены
CREATE TABLE IF NOT EXISTS schema_migrations (
    name        text PRIMARY KEY,
    applied_at  timestamptz NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------
-- Пользователи и сессии
-- ---------------------------------------------------------------------
CREATE TABLE users (
    id             serial PRIMARY KEY,
    login          text UNIQUE NOT NULL,
    display_name   text NOT NULL DEFAULT '',
    password_hash  text NOT NULL,                      -- bcrypt
    role           text NOT NULL CHECK (role IN ('analyst', 'admin')),
    active         boolean NOT NULL DEFAULT true,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sessions (
    token_hash   text PRIMARY KEY,                     -- sha256 от токена из cookie
    user_id      int NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           inet,
    user_agent   text
);
CREATE INDEX sessions_expires_idx ON sessions (expires_at);

-- ---------------------------------------------------------------------
-- Сенсоры и «эпохи» (точки отсчёта для таймера / режима демо)
-- ---------------------------------------------------------------------
CREATE TABLE sensors (
    name            text PRIMARY KEY,
    ip              inet,
    last_heartbeat  timestamptz,
    baits_up        boolean NOT NULL DEFAULT false,    -- приманки включены
    info            jsonb NOT NULL DEFAULT '{}'        -- последнее содержимое heartbeat
);

CREATE TABLE epochs (
    id          serial PRIMARY KEY,
    started_at  timestamptz NOT NULL DEFAULT now(),
    kind        text NOT NULL CHECK (kind IN ('sensor_started', 'demo_reset')),
    sensor      text,
    user_id     int REFERENCES users(id)
);

-- ---------------------------------------------------------------------
-- События (единая нормализованная схема)
-- ---------------------------------------------------------------------
CREATE TABLE events (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL,                 -- время события по источнику
    received_at  timestamptz NOT NULL DEFAULT now(),   -- время приёма SIEM
    sensor       text NOT NULL,
    source       text NOT NULL CHECK (source IN ('cowrie', 'angie', 'auth', 'nftables', 'system')),
    event_type   text NOT NULL,
    src_ip       inet,
    src_port     int,
    dst_port     int,
    country      char(2),
    username     text,
    password     text,
    command      text,
    http_method  text,
    uri          text,
    status       int,
    user_agent   text,
    session_id   text,
    raw          jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX events_ts_brin   ON events USING brin (ts);
CREATE INDEX events_ts_idx    ON events (ts DESC);
-- покрывающий индекс для счётчиков «Обзора»: подсчёт без чтения тяжёлой таблицы (raw jsonb)
CREATE INDEX events_ts_cover  ON events (ts) INCLUDE (source, src_ip, country);
CREATE INDEX events_ip_ts_idx ON events (src_ip, ts DESC);
CREATE INDEX events_type_idx  ON events (source, event_type, ts DESC);
CREATE INDEX events_sess_idx  ON events (session_id) WHERE session_id IS NOT NULL;

-- Файлы, которые атакующие скачали в ханипот (сами файлы не исполняются)
CREATE TABLE artifacts (
    sha256      char(64) PRIMARY KEY,
    url         text,
    size        bigint,
    first_seen  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    times_seen  int NOT NULL DEFAULT 1,
    src_ip      inet,
    event_id    bigint
);

-- ---------------------------------------------------------------------
-- Правила: сами правила лежат в rules/*.yml, здесь — состояние
-- ---------------------------------------------------------------------
CREATE TABLE rule_state (
    rule_id      text PRIMARY KEY,
    enabled      boolean NOT NULL DEFAULT true,
    hits         bigint NOT NULL DEFAULT 0,
    last_hit_at  timestamptz
);

-- ---------------------------------------------------------------------
-- Инциденты (тикеты)
-- ---------------------------------------------------------------------
CREATE TABLE incidents (
    id              serial PRIMARY KEY,
    rule_id         text NOT NULL,
    title           text NOT NULL,
    severity        text NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    status          text NOT NULL DEFAULT 'new'
                    CHECK (status IN ('new', 'in_progress', 'closed', 'false_positive')),
    src_ip          inet,
    country         char(2),
    first_event_at  timestamptz NOT NULL,              -- время первого связанного события (для MTTD)
    last_event_at   timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    taken_at        timestamptz,                       -- взят в работу
    closed_at       timestamptz,                       -- закрыт / ложное (для MTTR)
    assignee_id     int REFERENCES users(id),
    resolution      text,
    event_count     int NOT NULL DEFAULT 0,
    hit_count       int NOT NULL DEFAULT 1             -- сколько раз сработало правило (дедупликация)
);
CREATE INDEX incidents_open_idx   ON incidents (rule_id, src_ip) WHERE status IN ('new', 'in_progress');
CREATE INDEX incidents_created_idx ON incidents (created_at DESC);

CREATE TABLE incident_events (
    incident_id  int    NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    event_id     bigint NOT NULL,                      -- без FK: события чистятся ретеншном
    PRIMARY KEY (incident_id, event_id)
);
CREATE INDEX incident_events_event_idx ON incident_events (event_id);

-- Шаги плейбука, прикреплённого к инциденту
CREATE TABLE incident_steps (
    incident_id  int  NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    step_no      int  NOT NULL,
    title        text NOT NULL,
    hint         text,
    auto         text,                                 -- имя автодействия или NULL для ручного шага
    done         boolean NOT NULL DEFAULT false,
    done_by      int REFERENCES users(id),
    done_at      timestamptz,
    result       jsonb,
    PRIMARY KEY (incident_id, step_no)
);

CREATE TABLE incident_comments (
    id           serial PRIMARY KEY,
    incident_id  int  NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    user_id      int  REFERENCES users(id),
    text         text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now()
);

-- Таймлайн инцидента: всё, что с ним происходило (система и люди)
CREATE TABLE incident_timeline (
    id           bigserial PRIMARY KEY,
    incident_id  int  NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    ts           timestamptz NOT NULL DEFAULT now(),
    user_id      int REFERENCES users(id),             -- NULL = система
    action       text NOT NULL,
    details      jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX incident_timeline_idx ON incident_timeline (incident_id, ts);

-- ---------------------------------------------------------------------
-- Блокировки (сенсор забирает активные через GET /api/bans)
-- ---------------------------------------------------------------------
CREATE TABLE bans (
    id           serial PRIMARY KEY,
    ip           inet NOT NULL,
    reason       text NOT NULL,
    incident_id  int REFERENCES incidents(id) ON DELETE SET NULL,
    created_by   int REFERENCES users(id),             -- NULL = автобан правилом
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    revoked_at   timestamptz,
    revoked_by   int REFERENCES users(id)
);
CREATE INDEX bans_active_idx ON bans (ip) WHERE revoked_at IS NULL;

-- ---------------------------------------------------------------------
-- Журнал аудита действий аналитиков
-- ---------------------------------------------------------------------
CREATE TABLE audit_log (
    id           bigserial PRIMARY KEY,
    ts           timestamptz NOT NULL DEFAULT now(),
    user_id      int REFERENCES users(id),
    action       text NOT NULL,
    object_type  text,
    object_id    text,
    details      jsonb NOT NULL DEFAULT '{}',
    ip           inet
);
CREATE INDEX audit_log_ts_idx ON audit_log (ts DESC);
