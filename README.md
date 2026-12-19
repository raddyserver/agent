# raddy-agent

Lightweight TLS 1.3 mTLS node agent for centralized management of [Raddy](https://github.com/raddyserver/raddy) via [`raddyserver/panel`](https://github.com/raddyserver/panel).

## Security model (`Panel -> Node` mTLS)

- Runs alongside `raddy` on each proxy node and listens on `AGENT_LISTEN` (default `0.0.0.0:8481`) using mandatory **TLS 1.3 mutual TLS**.
- Only accepts requests presenting a client certificate signed by the Panel Root CA inside `NODE_CERT`.
- Stores **zero** knowledge of the panel's IP, domain, or CA private key.
- Validates every staged configuration (`Raddyfile` or `raddy.json` + relative managed files) inside a private `0700` staging directory via isolated `raddy validate` before touching live files, swaps atomically (`0600` for secret files/keys without TOCTOU), reloads via `SIGUSR1`, and automatically rolls back if swap fails or Raddy rejects the reload.

## Quick start (Docker Compose: `raddy` + `raddy-agent`)

Both containers run non-root as `10001:10001` without `docker.sock`:

- `raddy` runs with `network_mode: host` (native IPv4/IPv6 client IPs, zero Docker NAT overhead, direct access to host backends) and exposes its metrics/health API only on a `0600` Unix domain socket (`metrics_addr unix:///etc/raddy/metrics.sock`) inside the shared `/etc/raddy` volume — no TCP metrics port is opened.
- `agent` runs with `network_mode: host`, listens on `AGENT_PORT` (default `8481`, TLS 1.3 mTLS), shares `pid: "service:raddy"` for native `SIGUSR1` reloads, and scrapes `raddy` over `unix:///etc/raddy/metrics.sock`.

```sh
cd deploy
cp -n agent.env.example agent.env
# Paste NODE_CERT from raddy-panel into agent.env
docker compose up -d
```

When deploying a `Raddyfile` profile to Docker nodes, keep `metrics_addr unix:///etc/raddy/metrics.sock` inside the global `{ ... }` block.

## Quick start (bare-metal systemd)

Create `/etc/raddy/agent.env` using the `NODE_CERT` generated when adding the node in `raddy-panel`:

```dotenv
AGENT_LISTEN=0.0.0.0:8481
NODE_CERT=<base64-bundle-from-panel>
RADDY_BIN=/usr/local/bin/raddy
RADDY_CONFIG_PATH=/etc/raddy/Raddyfile
RADDY_METRICS_URL=http://127.0.0.1:9100
```

Install the hardened systemd unit from `deploy/raddy-agent.service` (uses `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy`, `PrivateTmp=true`, `NoNewPrivileges=true`, and `UMask=0027`; ensure the agent runs with permission to write `/etc/raddy` and signal `SIGUSR1` to `raddy`):

```sh
sudo cp deploy/raddy-agent.service /etc/systemd/system/raddy-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now raddy-agent
```

## API (`/v1/*`, mTLS required)

- `GET /v1/health` — agent/Raddy versions (cached 60s, invalidated on deploy/reload), `/healthz` status, active config SHA-256.
- `GET /v1/metrics` — local Raddy `/metrics?format=json` + background-sampled host CPU/RAM/load/uptime.
- `GET /v1/config` — active config content + SHA-256 (for import & drift checks).
- `POST /v1/deploy` — staged `raddy validate` (supports `dry_run: true`), atomic swap, `SIGUSR1` reload, and automatic rollback.
- `POST /v1/reload` — trigger `SIGUSR1` reload and verify health.
