# raddy-agent

**English** | [Русский](README.ru.md)

Lightweight, zero-root **TLS 1.3 mutual TLS (mTLS)** node agent for centralized fleet management of [Raddy](https://github.com/raddyserver/raddy) via [Raddy Panel (`raddyserver/panel`)](https://github.com/raddyserver/panel).

`raddy-agent` runs alongside `raddy` on each edge proxy node, exposing an authenticated `Panel -> Node` control API for isolated configuration validation, clean-slate atomic file deployment, zero-downtime `SIGUSR1` reloads with post-reload health verification and automatic rollback, and low-overhead node telemetry.

---

## Highlights

- **Strict TLS 1.3 Mutual TLS (`Panel -> Node`) & Address-Independent Identity:** Listens on `AGENT_LISTEN` (default `0.0.0.0:8481`) using `rustls` (`ring` crypto provider) restricted exclusively to **TLS 1.3** with mandatory client-certificate verification pinned to the Panel Root CA inside `NODE_CERT`. `NODE_CERT` uses an address-independent internal certificate identity (`raddy-agent.internal`) pinned in `raddy-panel` by its exact SHA-256 certificate fingerprint — so changing a node's IP address, DNS hostname, or display name in `raddy-panel` requires zero certificate re-issuance or agent restarts.
- **Zero Panel Credentials on Edge Nodes:** Edge nodes store **zero** knowledge of the control panel's IP address, hostname, database, or Root CA private key. Compromising an edge node yields no credentials capable of authenticating to the panel or other nodes.
- **Zero-Root Least Privilege (`User=raddy` & `10001:10001`):**
  - **Docker Compose:** Both `raddy` and `raddy-agent` run non-root as UID/GID `10001:10001` with **no `docker.sock` mount**.
  - **Bare-Metal `systemd`:** Runs as `User=raddy`, `Group=raddy` (`UMask=0027`, `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy -/run/raddy`, `NoNewPrivileges=true`, `MemoryDenyWriteExecute=true`) in harmony with `raddy.service` (`ReadOnlyPaths=/etc/raddy`, `RuntimeDirectory=raddy`). If `raddy-agent` is ever run as `root`, it automatically detects `/etc/raddy` ownership or the `raddy` system user (`getpwnam_r`) and `chown`s staged directories (`0750`), configs (`0644`), and secrets (`0600`) so `User=raddy` is never broken.
- **Clean-Slate Atomic Swap & Zero-Scrubbing:** Builds `<stage_dir>/managed` strictly from the active revision's file payload (detached, renamed, or revoked TLS `.key` files are never carried forward), `fsync`s every file and directory, swaps `managed/` atomically in a single VFS operation via Linux `renameat2(RENAME_EXCHANGE)` (with portable fallback), and overwrites old snapshot files with zero bytes (`fsync`) before unlinking once reload succeeds.
- **Verified `SIGUSR1` Reload & Automatic Rollback:** Polls Raddy's local `/metrics?format=json` (`reloads.ok` / `reloads.error`) and `/healthz` after signaling `SIGUSR1`. If metrics are unreachable, `reloads.error` increments, or `/healthz` fails, `raddy-agent` atomically restores the previous configuration and `managed/` tree and re-signals `raddy`.
- **Zero-Config Unix Metrics Socket Auto-Discovery:** With default `RADDY_METRICS_URL=unix/metrics.sock`, automatically discovers both `/etc/raddy/metrics.sock` (Docker shared volume) and `/run/raddy/metrics.sock` (`systemd` `RuntimeDirectory=raddy`), skipping absent or stale (`ECONNREFUSED`) sockets.
- **Native HTTPS/L4 ACME, `tls internal`, Unix Socket Listeners & Managed TLS Support:** Seamlessly validates and deploys profiles using Raddy `v0.6.1`'s native HTTPS and Layer 4 `tls_terminate` ACME (`tls acme`, HTTP-01, Cloudflare/HostUp DNS-01, and zero-drop hot auto-renewal), `tls internal` Local Authority (named hosts, wildcards, IP literals, catch-all on-demand SNI, and Layer 4 TLS termination), HTTP/HTTPS Unix domain socket site listeners (`unix//...`, `bind unix//...`, `proxy_protocol`), and panel-managed ACME or self-signed TLS certificate/key pairs. Isolated `raddy validate` runs completely offline without touching persistent PKI/ACME storage, while live `raddy` persists ACME and 2-tier Local Authority state under `/data` (Docker) or `/var/lib/raddy` (`systemd`).
- **Concurrency & Disk Safety:** Non-blocking deploy/reload mutex returns `HTTP 409 Conflict` (`stage: "busy"`) to concurrent mutations; pre-flight `statvfs` check verifies free disk space (`2× payload + 4 MiB` headroom) before staging; child subprocesses (`raddy validate`, `pkill`) run with `env_clear()` so `NODE_CERT` never leaks into child environments.

---

## Architecture & Deployment Lifecycle

```text
  raddy-panel (Control Plane)
       │
       │  TLS 1.3 mTLS (Client Cert signed by Panel Root CA)
       ▼
  raddy-agent (:8481, UID 10001 / User=raddy)
       │
       ├─ 1. try_lock() deploy mutex (returns 409 Conflict if busy)
       ├─ 2. Pre-flight path validation, format check & statvfs disk budget
       ├─ 3. Clean-slate 0700 stage (.ras-<pid>-<seq>/):
       │       ├─ Raddyfile / raddy.json (0644, fsync)
       │       └─ managed/...            (0750 dirs, 0600 secrets, 0644 files, fsync)
       ├─ 4. Isolated `raddy validate --config Raddyfile` inside stage dir (env_clear)
       ├─ 5. Atomic `renameat2(RENAME_EXCHANGE)` on managed/ + atomic rename on config
       ├─ 6. Signal `SIGUSR1` -> poll `/metrics?format=json` & `/healthz` over Unix socket
       │       ├─ Success -> zero-overwrite & unlink previous snapshot
       │       └─ Failure -> atomic rollback of managed/ + config & re-signal Raddy
       ▼
  raddy (Data Plane: /etc/raddy/metrics.sock or /run/raddy/metrics.sock)
```

---

## Quick Start — Docker Compose (`raddy` + `raddy-agent`)

`deploy/docker-compose.yml` runs `raddy` (`v0.6.1`) and `raddy-agent` (`v0.1.0-rc.9`) in host network mode (`network_mode: host`) for native client IPv4/IPv6 preservation and zero NAT overhead:

1. **`raddy-init`** runs once at startup to initialize `/etc/raddy`, `/etc/raddy/managed` (`0750`, `10001:10001`), `/data` (`0700`, `10001:10001`), and a minimal starter `Raddyfile` (`:80 { respond "Hello world from Raddy!" }`) when `raddy_etc` is empty.
2. **`raddy`** runs as `10001:10001` with `cap_add: [NET_BIND_SERVICE]`, persists ACME and `tls internal` Local Authority state in `/data` (`RADDY_DATA_DIR=/data`), and exposes its metrics/health endpoint on `/etc/raddy/metrics.sock` (`0600`) inside the shared `raddy_etc` volume — no TCP metrics port or `metrics_addr` directive in `Raddyfile` is required.
3. **`agent`** runs as `10001:10001`, shares `pid: "service:raddy"` for direct same-UID `SIGUSR1` reloads, scrapes `/etc/raddy/metrics.sock` automatically, and listens on `:8481` (TLS 1.3 mTLS).

```sh
cd deploy
cp -n agent.env.example agent.env
chmod 0600 agent.env

# Paste NODE_CERT issued when creating the node in raddy-panel into agent.env
$EDITOR agent.env

docker compose up -d
docker compose ps
```

Verify the bundled versions inside the agent image:

```sh
docker compose exec agent raddy-agent --version
docker compose exec agent raddy --version
```

---

## Quick Start — Bare-Metal Linux (`systemd`)

`deploy/raddy-agent.service` is designed to pair directly with [`raddy.service`](https://github.com/raddyserver/raddy/blob/v0.6.1/deploy/raddy.service):

- `raddy.service` runs as `User=raddy`, `Group=raddy` with `ReadOnlyPaths=/etc/raddy`, `ReadWritePaths=/var/lib/raddy` (persisting ACME and `tls internal` Local Authority state under `/var/lib/raddy/pki/local`), and `RuntimeDirectory=raddy` (binding `/run/raddy/metrics.sock` with mode `0660`).
- `raddy-agent.service` runs as `User=raddy`, `Group=raddy` with `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy -/run/raddy`, and `UMask=0027`.
- `/etc/raddy/agent.env` is owned `root:root` (`0600`): `systemd` (PID 1) loads `EnvironmentFile=/etc/raddy/agent.env` before dropping privileges to `User=raddy`, keeping `NODE_CERT` unreadable on disk even to the `raddy` worker user, while `raddy-agent` scrubs its environment before spawning any child process.

### 1. Install binaries and prepare `/etc/raddy`

```sh
# Ensure the unprivileged `raddy` system user exists
id -u raddy >/dev/null 2>&1 || sudo useradd --system --user-group \
  --home-dir /var/lib/raddy --no-create-home --shell /usr/sbin/nologin raddy

# Install binaries
sudo install -o root -g root -m 0755 raddy /usr/local/bin/raddy
sudo install -o root -g root -m 0755 raddy-agent /usr/local/bin/raddy-agent

# Create config & state directories owned by raddy:raddy
sudo install -d -o raddy -g raddy -m 0750 /etc/raddy /etc/raddy/managed /var/lib/raddy

# Seed a starter Raddyfile if none exists yet
if [ ! -s /etc/raddy/Raddyfile ]; then
  printf ':80 {\n    respond "Hello world from Raddy!"\n}\n' | sudo tee /etc/raddy/Raddyfile >/dev/null
  sudo chown raddy:raddy /etc/raddy/Raddyfile
  sudo chmod 0644 /etc/raddy/Raddyfile
fi
```

### 2. Configure `/etc/raddy/agent.env` (`0600 root:root`)

```sh
sudo install -o root -g root -m 0600 /dev/null /etc/raddy/agent.env
sudo tee /etc/raddy/agent.env >/dev/null <<'EOF'
AGENT_LISTEN=0.0.0.0:8481
NODE_CERT=<paste-base64-NODE_CERT-from-raddy-panel>
RADDY_BIN=/usr/local/bin/raddy
RADDY_CONFIG_PATH=/etc/raddy/Raddyfile
EOF
```

> **Note:** Leave `RADDY_METRICS_URL` unset (or at its default `unix/metrics.sock`). `raddy-agent` automatically discovers `/run/raddy/metrics.sock` created by `raddy.service`.
> To manage Raddy in native JSON mode instead of `Raddyfile`, set `RADDY_CONFIG_PATH=/etc/raddy/raddy.json` in `/etc/raddy/agent.env` and update `raddy.service`'s `--config` flag accordingly.

### 3. Enable and start services

```sh
sudo cp deploy/raddy-agent.service /etc/systemd/system/raddy-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now raddy.service raddy-agent.service
sudo systemctl status raddy-agent.service
```

---

## Configuration Reference

All settings can be passed via CLI flags or environment variables:

| Environment Variable | CLI Flag | Default | Description |
|---|---|---|---|
| `AGENT_LISTEN` | `--listen` | `0.0.0.0:8481` | Socket address (`IP:PORT`) for incoming TLS 1.3 mTLS connections from `raddy-panel`. |
| `AGENT_PORT` | `--port` | *(unset)* | Optional TCP port (`1..=65535`) overriding the port component of `AGENT_LISTEN` (empty string is ignored). |
| `NODE_CERT` | `--node-cert` | *(required\*)* | Base64-encoded JSON bundle (`{"ca_cert_pem","server_cert_pem","server_key_pem"}`) issued by `raddy-panel`. |
| `AGENT_CA_CERT` | `--ca-cert` | *(optional\*)* | Path to Panel Root CA certificate PEM file (file-based alternative to `NODE_CERT`). |
| `AGENT_SERVER_CERT` | `--server-cert` | *(optional\*)* | Path to node server TLS certificate PEM file (requires `--ca-cert` and `--server-key`). |
| `AGENT_SERVER_KEY` | `--server-key` | *(optional\*)* | Path to node server private key PEM file (requires `--ca-cert` and `--server-cert`). |
| `RADDY_BIN` | `--raddy-bin` | `/usr/local/bin/raddy` | Path to the `raddy` executable used for isolated `raddy validate` and fallback `--version` checks. |
| `RADDY_CONFIG_PATH` | `--config-path` | `/etc/raddy/Raddyfile` | Active Raddy configuration file (`Raddyfile` for Caddyfile format, or `*.json` such as `/etc/raddy/raddy.json` for JSON format). |
| `RADDY_MANAGED_DIR` | `--managed-dir` | `managed` | Single safe subdirectory name (relative to `RADDY_CONFIG_PATH`'s parent directory) where managed files and secrets are staged and swapped. |
| `RADDY_METRICS_URL` | `--metrics-url` | `unix/metrics.sock` | Local Raddy metrics/health endpoint. Supports `unix/metrics.sock` (auto-discovers `<config_dir>/metrics.sock` and `/run/raddy/metrics.sock`), `unix:///abs/path.sock`, `http://127.0.0.1:9100`, or `off`/`none`/`disabled` when Raddy metrics are intentionally disabled. |
| `RADDY_PID_FILE` | `--raddy-pid-file` | *(unset)* | Optional path to Raddy's PID file for direct `kill -USR1 <pid>` reload and post-reload process liveness checks (rejects unsafe PIDs `<= 1` or own PID). |
| `RADDY_RELOAD_CMD` | `--reload-cmd` | *(unset)* | Optional custom reload command executed via `sh -c` in a scrubbed environment. When unset, non-root runs `pkill -USR1 -x raddy` (fallback `systemctl --no-ask-password reload raddy`) and root runs `systemctl --no-ask-password reload raddy` (fallback `pkill -USR1 -x raddy`). |
| `RUST_LOG` | — | `raddy_agent=info` | Structured log filter (`error`, `warn`, `info`, `debug`, `trace`). |

*\* Either `NODE_CERT` or all three of `AGENT_CA_CERT`, `AGENT_SERVER_CERT`, and `AGENT_SERVER_KEY` must be provided.*

---

## mTLS HTTP API Reference (`/v1/*`)

Every endpoint requires a valid TLS 1.3 client certificate signed by the configured Panel Root CA. Request bodies are capped at **10 MiB** (`413 Payload Too Large` when exceeded), and simultaneous connections are bounded to `256` with handshake and header-read timeouts.

| Method & Path | Success | Error Codes | Description |
|---|---|---|---|
| `GET /v1/health` | `200 OK` | — | Returns agent version + git commit, live Raddy version, `/healthz` status, active config SHA-256, and agent uptime. |
| `GET /v1/status` | `200 OK` | — | Alias for `GET /v1/health`. |
| `GET /v1/metrics` | `200 OK` | — | Scrapes Raddy's `/metrics?format=json` (including lock-free per-site HTTP request/byte counters `http_bytes_in_total` / `http_bytes_out_total`, Layer 4 stream telemetry, and security metrics) and combines it with background-sampled host CPU, memory, load average, uptime, and hostname. |
| `GET /v1/config` | `200 OK` | — | Returns the active configuration file path, existence flag, raw text content, and SHA-256 digest (for config import and disk-drift detection). |
| `POST /v1/validate` | `200 OK` | `409`, `413`, `422` | Forces `dry_run: true`, stages config + `files` in an isolated `0700` staging directory, runs `raddy validate`, and cleans up without touching live files. |
| `POST /v1/deploy` | `200 OK` | `409`, `413`, `422` | Validates in a clean-slate `0700` staging directory (honoring `dry_run: true`); when `dry_run: false`, atomically swaps `managed/` and config, triggers `SIGUSR1`, verifies post-reload metrics & `/healthz`, rolls back automatically on failure, and zero-scrubs detached secrets on success. |
| `POST /v1/reload` | `200 OK` | `409`, `500` | Triggers `SIGUSR1` reload of the existing on-disk configuration and verifies post-reload metrics & `/healthz`. |

### Example Payloads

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

> **Live version detection:** `raddy-agent` prefers the `"version"` field reported directly by the running `raddy` process via `/metrics?format=json` (cached and updated on every scrape), falling back to `RADDY_BIN --version` only if `/metrics` is unreachable or omits `"version"`.

#### `POST /v1/deploy` (and `POST /v1/validate`)

Request:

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

Response (`200 OK` on success, `422 Unprocessable Entity` on `prepare` / `validate` / `swap` / `reload` failure, `409 Conflict` when `stage == "busy"`):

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

## Troubleshooting

- **`could not verify reload: raddy metrics endpoint (unix/metrics.sock) is unreachable` (deploy rolled back):**
  - When metrics are enabled (default), `raddy-agent` requires post-reload confirmation from Raddy's `/metrics?format=json` and `/healthz` before committing a deployment.
  - Ensure `raddy` is running and has not disabled metrics (`metrics_addr off`), and that `raddy-agent` runs under the same user/group (`User=raddy` on `systemd`, `10001:10001` in Docker) so it has read/write permission on `/run/raddy/metrics.sock` (`0660`) or `/etc/raddy/metrics.sock` (`0600`).
  - Only set `RADDY_METRICS_URL=off` if you intentionally run `raddy` with metrics disabled.
- **Node shows `offline` in `raddy-panel` after rotating the node certificate:**
  - `NODE_CERT` is address-independent (`raddy-agent.internal`) and SHA-256 fingerprint-pinned, so editing a node's IP address, DNS hostname, or name in `raddy-panel` works without touching `agent.env`. However, if an administrator explicitly clicks **Rotate certificate** for a node in `raddy-panel`, the old fingerprint is revoked — copy the newly generated `NODE_CERT` from the node's **Setup / Config** tab into `agent.env` and restart `raddy-agent`.
- **`config format "json" requires RADDY_CONFIG_PATH to end with .json` (or vice versa):**
  - Raddy selects its JSON vs `Raddyfile` parser based on whether `--config` ends with `.json`. Match the profile format in `raddy-panel` to `RADDY_CONFIG_PATH` (`/etc/raddy/Raddyfile` for `caddyfile`, `/etc/raddy/raddy.json` for `json`).
- **`HTTP 409 Conflict` (`"stage": "busy"`):**
  - Another `/v1/deploy`, `/v1/validate`, or `/v1/reload` request is currently holding the node's deploy lock. Retry once the in-flight operation finishes.

---

## Building from Source

Requires Rust **1.94+** (edition 2024):

```sh
cargo build --locked --release
./target/release/raddy-agent --version
```

Multi-architecture Docker build (`linux/amd64` and `linux/arm64`):

```sh
docker buildx build \
  --platform linux/amd64,linux/arm64 \
  --build-arg RADDY_IMAGE=ghcr.io/raddyserver/raddy:v0.6.1 \
  --build-arg GIT_COMMIT="$(git rev-parse --short=12 HEAD)" \
  -t ghcr.io/raddyserver/agent:v0.1.0-rc.9 .
```

## License

Licensed under the [Apache License, Version 2.0](https://www.apache.org/licenses/LICENSE-2.0). See [SECURITY.md](SECURITY.md) for security architecture and vulnerability reporting.
