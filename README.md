# raddy-agent

Lightweight TLS 1.3 mTLS node agent for centralized management of [Raddy](https://github.com/raddyserver/raddy) via [`raddyserver/panel`](https://github.com/raddyserver/panel).

## Security model (`Panel -> Node` mTLS)

- Runs alongside `raddy` on each proxy node and listens on `AGENT_LISTEN` (default `0.0.0.0:2222`) using mandatory **TLS 1.3 mutual TLS**.
- Only accepts requests presenting a client certificate signed by the Panel Root CA inside `NODE_CERT`.
- Stores **zero** knowledge of the panel's IP, domain, or CA private key.
- Validates every staged configuration (`Raddyfile` or `raddy.json` + relative managed files) with `raddy validate` before touching live files, swaps atomically, reloads via `SIGUSR1`, and automatically rolls back if Raddy rejects the reload.

## Quick start (bare-metal systemd)

Create `/etc/raddy/agent.env` using the `NODE_CERT` generated when adding the node in `raddy-panel`:

```dotenv
AGENT_LISTEN=0.0.0.0:2222
NODE_CERT=<base64-bundle-from-panel>
RADDY_BIN=/usr/local/bin/raddy
RADDY_CONFIG_PATH=/etc/raddy/Raddyfile
RADDY_METRICS_URL=http://127.0.0.1:9100
```

Install the systemd unit from `deploy/raddy-agent.service`:

```sh
sudo cp deploy/raddy-agent.service /etc/systemd/system/raddy-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now raddy-agent
```

## API (`/v1/*`, mTLS required)

- `GET /v1/health` — agent/Raddy versions, `/healthz` status, active config SHA-256.
- `GET /v1/metrics` — local Raddy `/metrics?format=json` + host CPU/RAM/load/uptime.
- `GET /v1/config` — active config content + SHA-256 (for import & drift checks).
- `POST /v1/deploy` — staged `raddy validate` (supports `dry_run: true`), atomic swap, `SIGUSR1` reload, and automatic rollback.
- `POST /v1/reload` — trigger `SIGUSR1` reload and verify health.
