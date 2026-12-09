# Архитектура SOC-лаборатории

## Схема инфраструктуры

```mermaid
flowchart LR
    subgraph NET["Интернет"]
        BOTS["Боты и сканеры"]
        KALI["ATTACKER<br/>Kali Linux"]
        ANALYST["Аналитик<br/>браузер"]
    end

    subgraph SENSOR["SENSOR — Astra Linux CE (1 vCPU / 1 ГБ)"]
        NFT["nftables<br/>таблица inet soclab<br/>бан · журнал SYN · фаервол"]
        COWRIE["Cowrie (Docker)<br/>SSH :22 · Telnet :23"]
        ANGIE_S["Angie (Docker)<br/>сайт-приманка :80/:443"]
        AGENT["Агент (Python, systemd)<br/>хвосты логов → пачки<br/>баны → nftables-set"]
        SSHD["sshd :22022<br/>только ключ"]
    end

    subgraph SIEM["SIEM — Astra Linux CE (1 vCPU / 2 ГБ)"]
        ANGIE["Angie<br/>HTTPS, allowlist, ACME"]
        APP["SIEM (FastAPI)<br/>нормализация · корреляция<br/>инциденты · метрики · WebSocket"]
        PG[("PostgreSQL 16")]
        RULES["rules/*.yml<br/>playbooks/*.yml"]
    end

    BOTS -->|22,23,80,443| NFT
    KALI -->|сценарии атак| NFT
    NFT --> COWRIE & ANGIE_S
    COWRIE -->|cowrie.json| AGENT
    ANGIE_S -->|access.json| AGENT
    NFT -->|журнал ядра SOCLAB-| AGENT
    SSHD -->|auth.log| AGENT
    AGENT -->|"HTTPS POST /api/ingest<br/>X-Ingest-Token"| ANGIE
    AGENT -->|"GET /api/bans (каждые 4 с)"| ANGIE
    ANGIE --> APP
    APP --> PG
    RULES -.горячая перезагрузка.-> APP
    ANALYST -->|"HTTPS + WebSocket<br/>(только allowlist)"| ANGIE
```

## Поток данных

```mermaid
sequenceDiagram
    autonumber
    participant A as Атакующий
    participant N as nftables
    participant C as Cowrie / Angie
    participant G as Агент
    participant S as SIEM
    participant DB as PostgreSQL
    participant UI as Аналитик (браузер)

    A->>N: SYN на 22/23/80/443
    N->>G: строка «SOCLAB-NEW … DPT=22» (journald)
    N->>C: соединение (DNAT Docker)
    A->>C: логин/пароль, команды, HTTP-запросы
    C->>G: JSON-строка лога
    G->>S: POST /api/ingest (пачка до 500 записей, ~1,5 с)
    S->>S: парсер источника → единая схема события, GeoIP
    S->>DB: COPY events
    S->>S: корреляция (окна в памяти) → срабатывание
    S->>DB: инцидент (или дописать в открытый — дедупликация)
    S->>S: автошаги плейбука: GeoIP, сбор событий, бан, SHA-256
    S-->>UI: WebSocket: events / incident_new / stats
    G->>S: GET /api/bans
    S-->>G: [{ip, expires_in}]
    G->>N: add element banned4 { ip timeout N s }
    A--xN: дальнейшие пакеты на порты приманки отбрасываются
```

## Почему так

| Решение | Причина |
|---|---|
| Своя SIEM на FastAPI + PostgreSQL вместо ELK | Ресурсы 1–2 ГБ ОЗУ: Elasticsearch не поместится. PostgreSQL держит десятки тысяч событий в сутки без настройки; BRIN-индекс по времени почти ничего не весит. |
| Сырые строки логов парсит SIEM, а не агент | Агент простой (только стандартная библиотека Python), новый источник = новый модуль-парсер на SIEM, без обновления сенсора. |
| Пачки + спул на диск у агента | Если SIEM недоступна, события не теряются; порядок сохраняется. |
| Бан в nftables-set с таймаутом, хук prerouting priority −300 | Срабатывает раньше DNAT Docker (иначе бан не закрыл бы порты контейнеров); истечение бана — силами ядра, даже если агент упал. В правиле перечислены только порты приманки, поэтому 22022 недосягаем для бана по построению. |
| Корреляция в памяти процесса | Простота и скорость (MTTD — доли секунды после приёма). Цена: окна сбрасываются при перезапуске SIEM; созданные инциденты остаются в БД. |
| Angie перед SIEM | Отечественный веб-сервер; TLS (встроенный ACME-клиент Let's Encrypt), allowlist по IP, ограничение частоты входа, CSP. |
| Карта мира — локальный SVG | Интерфейс работает без интернета: никаких тайлов и CDN. |
