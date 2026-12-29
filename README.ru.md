# raddy-agent

[English](README.md) | **Русский**

Легковесный непривилегированный агент узла с обязательным **mutual TLS (mTLS) на базе TLS 1.3** для централизованного управления парком серверов [Raddy](https://github.com/raddyserver/raddy) через панель управления [Raddy Panel (`raddyserver/panel`)](https://github.com/raddyserver/panel).

`raddy-agent` работает рядом с `raddy` на каждом прокси-узле и предоставляет защищённый API управления (`Panel -> Node`) для изолированной проверки конфигурации (`raddy validate`), атомарного развёртывания файлов с чистого листа, бесшовной перезагрузки по `SIGUSR1` с проверкой состояния и автоматическим откатом, а также сбора телеметрии узла с минимальными накладными расходами.

---

## Ключевые возможности

- **Строгий TLS 1.3 Mutual TLS (`Panel -> Node`) и независимость от IP/имени хоста:** Слушает `AGENT_LISTEN` (по умолчанию `0.0.0.0:8481`) на базе `rustls` (криптопровайдер `ring`), принимает **только TLS 1.3** и требует клиентский сертификат, подписанный корневым УЦ панели (Panel Root CA) из бандла `NODE_CERT`. Сам `NODE_CERT` использует внутренний идентификатор (`raddy-agent.internal`), привязанный в `raddy-panel` по точному SHA-256 отпечатку сертификата, поэтому смена IP-адреса, DNS-имени или названия узла в `raddy-panel` не требует перевыпуска `NODE_CERT` или перезапуска агента.
- **Отсутствие секретов панели на узлах:** Прокси-узлы **не хранят** IP-адрес или домен панели, ключи базы данных или закрытый ключ корневого УЦ панели. Компрометация отдельного узла не даёт учётных данных для доступа к панели или другим узлам.
- **Работа без `root` по принципу наименьших привилегий (`User=raddy` и `10001:10001`):**
  - **Docker Compose:** Контейнеры `raddy` и `raddy-agent` работают от непривилегированного пользователя `10001:10001` **без проброса `docker.sock`**.
  - **Bare-Metal `systemd`:** Работает от `User=raddy`, `Group=raddy` (`UMask=0027`, `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy -/run/raddy`, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`) в полной согласованности с `raddy.service` (`ReadOnlyPaths=/etc/raddy`, `RuntimeDirectory=raddy`). Если `raddy-agent` всё же запущен от `root`, он автоматически определяет владельца `/etc/raddy` или системного пользователя `raddy` (`getpwnam_r`) и выполняет `chown` для подготавливаемых каталогов (`0750`), конфигураций (`0644`) и секретов (`0600`), не нарушая доступ для `User=raddy`.
- **Атомарная подмена `managed/` с чистого листа и затирание секретов:** Каталог `<stage_dir>/managed` формируется строго из файлов текущей ревизии (откреплённые, переименованные или отозванные TLS-ключи `.key` никогда не переносятся из прошлых ревизий), каждый файл и каталог синхронизируется на диск через `fsync`, подмена `managed/` выполняется одной атомарной операцией VFS через Linux `renameat2(RENAME_EXCHANGE)` (с переносимым резервным механизмом), а после успешной перезагрузки старые файлы секретов перезаписываются нулями (`fsync`) перед удалением.
- **Проверка перезагрузки `SIGUSR1` и автоматический откат:** После отправки `SIGUSR1` агент опрашивает локальные эндпоинты `/metrics?format=json` (`reloads.ok` / `reloads.error`) и `/healthz`. Если метрики недоступны, счётчик `reloads.error` увеличился или `/healthz` вернул ошибку, `raddy-agent` атомарно возвращает предыдущую конфигурацию и дерево `managed/`, после чего повторно отправляет сигнал `raddy`.
- **Автообнаружение Unix-сокета метрик без ручной настройки:** При значении по умолчанию `RADDY_METRICS_URL=unix/metrics.sock` агент автоматически проверяет `/etc/raddy/metrics.sock` (общий том в Docker) и `/run/raddy/metrics.sock` (`RuntimeDirectory=raddy` в `systemd`), пропуская отсутствующие или устаревшие (`ECONNREFUSED`) сокеты.
- **Нативная поддержка HTTPS/L4 ACME, `tls internal`, Unix-сокетов сайтов и управляемых TLS-сертификатов:** Бесшовно проверяет и развёртывает профили с нативным HTTPS и Layer 4 `tls_terminate` ACME в Raddy `v0.6.1` (`tls acme`, HTTP-01, Cloudflare/HostUp DNS-01 и горячее автопродление без разрыва соединений), локальным УЦ `tls internal` (именованные домены, wildcard-хосты, IP-литералы, catch-all on-demand SNI и Layer 4 терминация TLS), HTTP/HTTPS-сайтами на Unix-сокетах (`unix//...`, `bind unix//...`, `proxy_protocol`), а также ACME и самоподписанными сертификатами из `raddy-panel`. Изолированный `raddy validate` выполняется полностью автономно без обращения к диску и сети, а рабочий процесс `raddy` сохраняет состояние ACME и двухзвенного локального УЦ в `/data` (Docker) или `/var/lib/raddy` (`systemd`).
- **Защита от гонок и переполнения диска:** Неблокирующий мьютекс развёртывания/перезагрузки мгновенно возвращает `HTTP 409 Conflict` (`stage: "busy"`) при параллельных запросах; предварительная проверка `statvfs` убеждается в наличии свободного места на диске (`2× размер полезной нагрузки + 4 МиБ` запаса); дочерние процессы (`raddy validate`, `pkill`) запускаются с `env_clear()`, исключая утечку `NODE_CERT` через переменные окружения.

---

## Архитектура и жизненный цикл развёртывания

```text
  raddy-panel (плоскость управления)
       │
       │  TLS 1.3 mTLS (клиентский сертификат, подписанный Panel Root CA)
       ▼
  raddy-agent (:8481, UID 10001 / User=raddy)
       │
       ├─ 1. try_lock() мьютекса деплоя (возвращает 409 Conflict, если занят)
       ├─ 2. Проверка относительных путей, формата конфига и свободного места (statvfs)
       ├─ 3. Чистый 0700 staging-каталог (.ras-<pid>-<seq>/):
       │       ├─ Raddyfile / raddy.json (0644, fsync)
       │       └─ managed/...            (0750 каталоги, 0600 секреты, 0644 файлы, fsync)
       ├─ 4. Изолированный `raddy validate --config Raddyfile` внутри stage-каталога (env_clear)
       ├─ 5. Атомарный `renameat2(RENAME_EXCHANGE)` для managed/ + rename конфига
       ├─ 6. Сигнал `SIGUSR1` -> опрос `/metrics?format=json` и `/healthz` через Unix-сокет
       │       ├─ Успех  -> затирание нулями и удаление предыдущего снимка
       │       └─ Ошибка -> атомарный откат managed/ и конфига + повторный SIGUSR1
       ▼
  raddy (плоскость данных: /etc/raddy/metrics.sock или /run/raddy/metrics.sock)
```

---

## Быстрый старт — Docker Compose (`raddy` + `raddy-agent`)

`deploy/docker-compose.yml` запускает `raddy` (`v0.6.1`) и `raddy-agent` (`v0.1.0-rc.9`) в сетевом режиме хоста (`network_mode: host`) для сохранения реальных клиентских IPv4/IPv6-адресов и нулевых накладных расходов Docker NAT:

1. **`raddy-init`** однократно выполняется при старте и инициализирует `/etc/raddy`, `/etc/raddy/managed` (`0750`, `10001:10001`), `/data` (`0700`, `10001:10001`) и стартовый `Raddyfile` (`:80 { respond "Hello world from Raddy!" }`), если том `raddy_etc` пуст.
2. **`raddy`** работает от `10001:10001` с `cap_add: [NET_BIND_SERVICE]`, сохраняет состояние ACME и локального УЦ `tls internal` в `/data` (`RADDY_DATA_DIR=/data`) и публикует метрики и `/healthz` на Unix-сокете `/etc/raddy/metrics.sock` (`0600`) в общем томе `raddy_etc` — открывать TCP-порт метрик или указывать `metrics_addr` в `Raddyfile` не требуется.
3. **`agent`** работает от `10001:10001`, разделяет пространство PID с `raddy` (`pid: "service:raddy"`) для прямой отправки `SIGUSR1`, автоматически находит `/etc/raddy/metrics.sock` и принимает mTLS-соединения панели на порту `:8481`.

```sh
cd deploy
cp -n agent.env.example agent.env
chmod 0600 agent.env

# Вставьте NODE_CERT, выданный при добавлении узла в raddy-panel, в файл agent.env
$EDITOR agent.env

docker compose up -d
docker compose ps
```

Проверка версий бинарных файлов внутри контейнера агента:

```sh
docker compose exec agent raddy-agent --version
docker compose exec agent raddy --version
```

---

## Быстрый старт — Bare-Metal Linux (`systemd`)

Юнит `deploy/raddy-agent.service` спроектирован для совместной работы с [`raddy.service`](https://github.com/raddyserver/raddy/blob/v0.6.1/deploy/raddy.service):

- `raddy.service` работает от `User=raddy`, `Group=raddy` с `ReadOnlyPaths=/etc/raddy`, `ReadWritePaths=/var/lib/raddy` (сохраняя состояние ACME и локального УЦ `tls internal` в `/var/lib/raddy/pki/local`) и `RuntimeDirectory=raddy` (создаёт сокет `/run/raddy/metrics.sock` с правами `0660`).
- `raddy-agent.service` работает от `User=raddy`, `Group=raddy` с `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy -/run/raddy` и `UMask=0027`.
- Файл `/etc/raddy/agent.env` принадлежит `root:root` (`0600`): `systemd` (PID 1) считывает `EnvironmentFile=/etc/raddy/agent.env` до сброса привилегий на `User=raddy`, поэтому `NODE_CERT` на диске недоступен для чтения даже процессу `raddy`, а сам `raddy-agent` очищает окружение перед запуском дочерних команд.

### 1. Установка бинарных файлов и подготовка `/etc/raddy`

```sh
# Создайте системного пользователя `raddy`, если он ещё не создан
id -u raddy >/dev/null 2>&1 || sudo useradd --system --user-group \
  --home-dir /var/lib/raddy --no-create-home --shell /usr/sbin/nologin raddy

# Установите бинарные файлы
sudo install -o root -g root -m 0755 raddy /usr/local/bin/raddy
sudo install -o root -g root -m 0755 raddy-agent /usr/local/bin/raddy-agent

# Создайте каталоги конфигурации и данных с владельцем raddy:raddy
sudo install -d -o raddy -g raddy -m 0750 /etc/raddy /etc/raddy/managed /var/lib/raddy

# Создайте стартовый Raddyfile, если конфигурация ещё отсутствует
if [ ! -s /etc/raddy/Raddyfile ]; then
  printf ':80 {\n    respond "Hello world from Raddy!"\n}\n' | sudo tee /etc/raddy/Raddyfile >/dev/null
  sudo chown raddy:raddy /etc/raddy/Raddyfile
  sudo chmod 0644 /etc/raddy/Raddyfile
fi
```

### 2. Настройка `/etc/raddy/agent.env` (`0600 root:root`)

```sh
sudo install -o root -g root -m 0600 /dev/null /etc/raddy/agent.env
sudo tee /etc/raddy/agent.env >/dev/null <<'EOF'
AGENT_LISTEN=0.0.0.0:8481
NODE_CERT=<вставьте-base64-NODE_CERT-из-raddy-panel>
RADDY_BIN=/usr/local/bin/raddy
RADDY_CONFIG_PATH=/etc/raddy/Raddyfile
EOF
```

> **Примечание:** Оставьте `RADDY_METRICS_URL` не заданным (или равным значению по умолчанию `unix/metrics.sock`). `raddy-agent` автоматически обнаружит `/run/raddy/metrics.sock`, созданный `raddy.service`.
> Для управления Raddy в нативном JSON-формате вместо `Raddyfile` укажите `RADDY_CONFIG_PATH=/etc/raddy/raddy.json` в `/etc/raddy/agent.env` и обновите флаг `--config` в `raddy.service`.

### 3. Включение и запуск сервисов

```sh
sudo cp deploy/raddy-agent.service /etc/systemd/system/raddy-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now raddy.service raddy-agent.service
sudo systemctl status raddy-agent.service
```

---

## Справочник параметров конфигурации

Все параметры поддерживаются как через флаги командной строки, так и через переменные окружения:

| Переменная окружения | CLI-флаг | По умолчанию | Описание |
|---|---|---|---|
| `AGENT_LISTEN` | `--listen` | `0.0.0.0:8481` | Адрес и порт (`IP:PORT`) для входящих TLS 1.3 mTLS-запросов от `raddy-panel`. |
| `AGENT_PORT` | `--port` | *(не задано)* | Необязательный TCP-порт (`1..=65535`), переопределяющий порт из `AGENT_LISTEN` (пустая строка игнорируется). |
| `NODE_CERT` | `--node-cert` | *(обязательно\*)* | Base64-кодированный JSON-бандл (`{"ca_cert_pem","server_cert_pem","server_key_pem"}`), выданный `raddy-panel`. |
| `AGENT_CA_CERT` | `--ca-cert` | *(опционально\*)* | Путь к PEM-сертификату корневого УЦ панели (файловая альтернатива `NODE_CERT`). |
| `AGENT_SERVER_CERT` | `--server-cert` | *(опционально\*)* | Путь к PEM-сертификату сервера узла (требует `--ca-cert` и `--server-key`). |
| `AGENT_SERVER_KEY` | `--server-key` | *(опционально\*)* | Путь к закрытому PEM-ключу сервера узла (требует `--ca-cert` и `--server-cert`). |
| `RADDY_BIN` | `--raddy-bin` | `/usr/local/bin/raddy` | Путь к исполняемому файлу `raddy` для изолированного `raddy validate` и резервной проверки `--version`. |
| `RADDY_CONFIG_PATH` | `--config-path` | `/etc/raddy/Raddyfile` | Путь к активному файлу конфигурации Raddy (`Raddyfile` для формата Caddyfile или `*.json`, например `/etc/raddy/raddy.json`, для формата JSON). |
| `RADDY_MANAGED_DIR` | `--managed-dir` | `managed` | Имя подкаталога (относительно родительского каталога `RADDY_CONFIG_PATH`), в котором размещаются управляемые файлы и секреты. |
| `RADDY_METRICS_URL` | `--metrics-url` | `unix/metrics.sock` | Локальный эндпоинт метрик и `/healthz` Raddy. Поддерживает `unix/metrics.sock` (автообнаружение `<config_dir>/metrics.sock` и `/run/raddy/metrics.sock`), `unix:///abs/path.sock`, `http://127.0.0.1:9100`, а также `off`/`none`/`disabled`, если метрики в Raddy намеренно отключены. |
| `RADDY_PID_FILE` | `--raddy-pid-file` | *(не задано)* | Необязательный путь к PID-файлу Raddy для прямой отправки `kill -USR1 <pid>` и проверки живости процесса после перезагрузки (отклоняет небезопасные PID `<= 1` и собственный PID). |
| `RADDY_RELOAD_CMD` | `--reload-cmd` | *(не задано)* | Необязательная пользовательская команда перезагрузки (`sh -c` в очищенном окружении). Если не задана: без `root` выполняется `pkill -USR1 -x raddy` (резерв — `systemctl --no-ask-password reload raddy`), от `root` — `systemctl --no-ask-password reload raddy` (резерв — `pkill -USR1 -x raddy`). |
| `RUST_LOG` | — | `raddy_agent=info` | Фильтр уровня логирования (`error`, `warn`, `info`, `debug`, `trace`). |

*\* Должен быть задан либо `NODE_CERT`, либо все три пути `AGENT_CA_CERT`, `AGENT_SERVER_CERT` и `AGENT_SERVER_KEY`.*

---

## Справочник mTLS HTTP API (`/v1/*`)

Все эндпоинты требуют валидный клиентский TLS 1.3 сертификат, подписанный корневым УЦ панели. Размер тела запроса ограничен **10 МиБ** (`413 Payload Too Large` при превышении), число одновременных соединений ограничено `256` со строгими таймаутами рукопожатия и чтения заголовков.

| Метод и путь | Успех | Коды ошибок | Описание |
|---|---|---|---|
| `GET /v1/health` | `200 OK` | — | Возвращает версию и git-коммит агента, версию запущенного `raddy`, статус `/healthz`, SHA-256 активного конфига и аптайм агента. |
| `GET /v1/status` | `200 OK` | — | Псевдоним для `GET /v1/health`. |
| `GET /v1/metrics` | `200 OK` | — | Считывает `/metrics?format=json` у локального Raddy (включая lock-free счётчики запросов и трафика по сайтам `http_bytes_in_total` / `http_bytes_out_total`, телеметрию Layer 4 потоков и метрики безопасности) и объединяет с фоновыми метриками хоста (CPU, RAM, load average, аптайм, hostname). |
| `GET /v1/config` | `200 OK` | — | Возвращает путь, флаг существования, содержимое и SHA-256 активного файла конфигурации (для импорта и контроля расхождения на диске). |
| `POST /v1/validate` | `200 OK` | `409`, `413`, `422` | Принудительно устанавливает `dry_run: true`, записывает конфиг и `files` в изолированный `0700` каталог, запускает `raddy validate` и удаляет временные файлы без изменения рабочей конфигурации. |
| `POST /v1/deploy` | `200 OK` | `409`, `413`, `422` | Проверяет конфигурацию в чистом `0700` staging-каталоге (поддерживает `dry_run: true`); при `dry_run: false` атомарно подменяет `managed/` и конфиг, отправляет `SIGUSR1`, проверяет метрики и `/healthz`, автоматически откатывает при сбое и затирает нулями удалённые секреты при успехе. |
| `POST /v1/reload` | `200 OK` | `409`, `500` | Отправляет `SIGUSR1` для перезагрузки текущей конфигурации на диске и проверяет метрики и `/healthz`. |

### Примеры запросов и ответов

#### `GET /v1/status` (`GET /v1/health`)

```json
{
  "ok": true,
  "agent_version": "0.1.0-rc.9",
  "agent_commit": "4f0e39131543",
  "raddy_version": "raddy 0.6.0-rc.17",
  "raddy_healthy": true,
  "active_config_sha256": "e3c766081e8d27a36b79b41a710f243d98f64d5fe77a16e475ac25e077a772e6",
  "uptime_secs": 86400
}
```

> **Определение версии запущенного Raddy:** `raddy-agent` отдаёт приоритет полю `"version"` из JSON-ответа `/metrics?format=json` живого процесса `raddy` (обновляя кэш при каждом опросе) и обращается к `RADDY_BIN --version` только в том случае, если эндпоинт метрик недоступен или не содержит поля `"version"`.

#### `POST /v1/deploy` (и `POST /v1/validate`)

Запрос:

```json
{
  "revision_id": "rev-42",
  "format": "caddyfile",
  "content": "example.com {\n    tls managed/certs/site.crt managed/certs/site.key\n    reverse_proxy 127.0.0.1:8080\n}\n",
  "files": [
    {
      "rel_path": "certs/site.crt",
      "content": "-----BEGIN CERTIFICATE-----\n...",
      "is_secret": false
    },
    {
      "rel_path": "certs/site.key",
      "content": "-----BEGIN PRIVATE KEY-----\n...",
      "is_secret": true
    }
  ],
  "dry_run": false
}
```

Ответ (`200 OK` при успехе, `422 Unprocessable Entity` при ошибке на этапе `prepare` / `validate` / `swap` / `reload`, `409 Conflict` при `stage == "busy"`):

```json
{
  "ok": true,
  "stage": "reload",
  "dry_run": false,
  "rolled_back": false,
  "active_config_sha256": "d17c79b0d67cc1206810e9c78c24d6be3ab51e9201026b823662b91c892a7543",
  "stdout": "",
  "stderr": "",
  "error": null
}
```

---

## Диагностика и устранение неполадок

- **`could not verify reload: raddy metrics endpoint (unix/metrics.sock) is unreachable` (выполнен автоматический откат):**
  - Когда метрики включены (режим по умолчанию), `raddy-agent` требует подтверждения успешной перезагрузки от `/metrics?format=json` и `/healthz` перед фиксацией деплоя.
  - Убедитесь, что `raddy` запущен, метрики не отключены директивой `metrics_addr off`, а `raddy-agent` работает под тем же пользователем/группой (`User=raddy` в `systemd`, `10001:10001` в Docker) и имеет доступ к `/run/raddy/metrics.sock` (`0660`) или `/etc/raddy/metrics.sock` (`0600`).
  - Устанавливайте `RADDY_METRICS_URL=off` только если метрики в `raddy` отключены намеренно.
- **Узел отображается как `offline` в `raddy-panel` после ручной ротации сертификата узла:**
  - `NODE_CERT` не привязан к IP-адресу или имени хоста (`raddy-agent.internal`) и проверяется по SHA-256 отпечатку, поэтому смена IP-адреса, DNS-имени или названия узла в `raddy-panel` работает прозрачно без изменения `agent.env`. Однако если администратор явно выполнил ротацию сертификата (**Rotate certificate**) в `raddy-panel`, старый отпечаток отзывается — скопируйте новый `NODE_CERT` из вкладки **Установка / Конфиг** узла в `agent.env` и перезапустите `raddy-agent`.
- **`config format "json" requires RADDY_CONFIG_PATH to end with .json` (или наоборот):**
  - `raddy` выбирает парсер JSON или `Raddyfile` по расширению файла `--config`. Согласуйте формат профиля в `raddy-panel` с `RADDY_CONFIG_PATH` (`/etc/raddy/Raddyfile` для `caddyfile`, `/etc/raddy/raddy.json` для `json`).
- **`HTTP 409 Conflict` (`"stage": "busy"`):**
  - На узле уже выполняется другой запрос `/v1/deploy`, `/v1/validate` или `/v1/reload`. Повторите запрос после завершения текущей операции.

---

## Сборка из исходного кода

Требуется Rust **1.94+** (edition 2024):

```sh
cargo build --locked --release
./target/release/raddy-agent --version
```

Мультиархитектурная сборка Docker-образа (`linux/amd64` и `linux/arm64`):

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg RADDY_IMAGE=ghcr.io/raddyserver/raddy:v0.6.1 \
  --build-arg GIT_COMMIT="$(git rev-parse --short=12 HEAD)" \
  -t ghcr.io/raddyserver/agent:v0.1.0-rc.9 .
```

## Лицензия

Распространяется под лицензией [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). Архитектура безопасности и порядок сообщения об уязвимостях описаны в [SECURITY.md](SECURITY.md).
