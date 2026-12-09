# Схема событий и инцидентов

Полная схема БД — `siem/sql/001_init.sql`.

## Единая схема события (`events`)

| Поле | Тип | Описание |
|---|---|---|
| id | bigserial | Номер события |
| ts | timestamptz | Время события по источнику (по логу) |
| received_at | timestamptz | Время приёма SIEM (ts → received_at = задержка доставки) |
| sensor | text | Имя сенсора |
| source | text | `cowrie` · `angie` · `auth` · `nftables` · `system` |
| event_type | text | Нормализованный тип (таблица ниже) |
| src_ip, src_port | inet, int | Источник |
| dst_port | int | Порт назначения на сенсоре (22/23/80/443/…) |
| country | char(2) | Страна по офлайн-базе DB-IP Lite |
| username, password | text | Логин/пароль (SSH/Telnet ханипота или веб-форм) |
| command | text | Команда в сессии ханипота |
| http_method, uri, status, user_agent | text, text, int, text | Поля HTTP-запроса; для SSH в user_agent — версия клиента |
| session_id | text | Сессия Cowrie — связывает вход, команды и загрузки |
| raw | jsonb | Исходная запись целиком |

### Типы событий

| Источник | event_type | Что означает |
|---|---|---|
| cowrie | session.connect / session.closed | Подключение к SSH/Telnet ханипоту и его завершение |
| cowrie | login.failed / login.success | Попытка входа (логин и пароль сохраняются) |
| cowrie | command.input | Команда, введённая атакующим |
| cowrie | file.download / file.download_failed / file.upload | Загрузка файла; SHA-256 → таблица `artifacts` |
| cowrie | client.version, client.var, tcpip.request | Версия SSH-клиента, переменные окружения, попытка туннеля |
| angie | http.request | Любой HTTP-запрос к сайту-приманке |
| angie | http.login_attempt | POST формы входа (WordPress, phpMyAdmin, портал) с логином/паролем |
| nftables | net.connect | Новое входящее TCP-соединение (SYN) на любой порт, кроме 22022 |
| nftables | net.blocked | Пакет от забаненного IP отброшен |
| auth | auth.failed / auth.invalid_user / auth.success | Попытки входа в настоящий SSH сенсора (22022) |
| system | sensor_started / sensor_stopped / agent_started | Служебные события; `sensor_started` — точка отсчёта «времени до первой атаки» |

## Инцидент (`incidents` и связанные таблицы)

| Таблица | Содержимое |
|---|---|
| incidents | правило, критичность, статус (`new` → `in_progress` → `closed`/`false_positive`), src_ip, страна, `first_event_at`, `created_at`, `taken_at`, `closed_at`, ответственный, вывод, число событий и срабатываний |
| incident_events | связь инцидента с событиями |
| incident_steps | шаги плейбука (копия на момент создания), отметки «выполнено», результат автошагов |
| incident_comments | комментарии аналитиков |
| incident_timeline | таймлайн: создание, автошаги, смена статусов, комментарии — кто и когда |
| bans | блокировки: IP, причина, инцидент, кто поставил, срок, кто снял |
| audit_log | журнал аудита всех действий аналитиков (вход, статусы, баны, экспорт, правила) |

**Дедупликация.** Если по тому же правилу и тому же IP уже есть открытый инцидент, активный в окне `dedup_window` (по умолчанию 1 ч), новое срабатывание не создаёт тикет, а добавляет события в существующий (`hit_count + 1`).

## Метрики

| Метрика | Формула |
|---|---|
| MTTD (время обнаружения) | `created_at − first_event_at`: от первого связанного события до создания инцидента |
| MTTR (время реагирования) | `closed_at − created_at`: от создания до закрытия (или «ложное») |
| Время взятия в работу | `taken_at − created_at` |
| Время до первой атаки | первое событие Cowrie/Angie после `sensor_started` − время `sensor_started` |
