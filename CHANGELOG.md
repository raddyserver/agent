# Changelog

All notable changes to `raddy-agent` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-rc.9] - 2026-12-23

### Added
- **Bundled `raddy v0.6.0-rc.17` (`udp://`, `quic://`, port ranges & wildcard ACME deduplication):** Container images (`Dockerfile`), `deploy/docker-compose.yml`, and `deploy/agent.env.example` now bundle and target `ghcr.io/raddyserver/raddy:v0.6.0-rc.17` (and mirror multi-arch images automatically to Docker Hub `raddyserver/agent:v0.1.0-rc.9`).
- **ACME-aware reload verification & `SO_PEERCRED` exact PID signaling (`src/deploy.rs`, `src/metrics.rs`, `src/types.rs`):** Detects the live `raddy` PID directly via Linux `SO_PEERCRED` on `metrics.sock` before falling back to `systemctl` / `pkill`, extends the post-`SIGUSR1` verification window up to `90s` while `raddy` reports `reloads.in_progress == true` (preventing false auto-rollbacks during initial DNS-01 ACME certificate issuance), and surfaces `reloads.last_error` directly from `metrics.sock` in Docker and unprivileged `systemd` environments.
- **Pre-TLS mTLS handshake rate & concurrency guards (`src/lib.rs`):** Enforces per-IP (`16`) and global (`64`) concurrent TLS handshake limits with a `5s` handshake timeout prior to acquiring main HTTP connection permits, and zero-scrubs leftover `.raddy-agent-stage-*` / `.*.raddy-tmp-*` artifacts on startup.

### Changed
- **Large port-range telemetry & validation hardening (`src/metrics.rs`, `src/api.rs`, `src/deploy.rs`, `Dockerfile`, `deploy/raddy-agent.service`):** Raised `MAX_RADDY_METRICS_BYTES` to `16 MiB` for wide port-range deployments, bounded `GET /v1/config` reads to `10 MiB`, tuned background host `sysinfo` sampling to `3s`, checked live `raddy` process liveness when `RADDY_METRICS_URL=off`, set `.current_dir(stage_dir)` on `raddy validate` with lazy validator version-skew diagnostics on failure, removed pre-baked `:80` config files from `Dockerfile` so `raddy-init` `RADDY_BOOTSTRAP_ADDR` works on fresh volumes, and raised `LimitNOFILE=262144`.

## [0.1.0-rc.8] - 2026-12-22

### Changed
- **Bundled `raddy v0.6.0-rc.16` with native Layer 4 `tls_terminate` ACME & hot auto-renewal:** Container images (`Dockerfile`), `.github/workflows/release.yml`, `deploy/docker-compose.yml`, and `deploy/agent.env.example` now bundle and target `ghcr.io/raddyserver/raddy:v0.6.0-rc.16`. Isolated `raddy validate` validates Layer 4 `tls_terminate` ACME configurations (`tls acme`, `tls <email>`, `tls { dns cloudflare|hostup ... }` inside `tls://host:port` and `layer4` blocks, as well as JSON `"tls_acme": true`) completely offline with zero filesystem or network side effects, while runtime `raddy` persists ACME state under `/data` (Docker) or `/var/lib/raddy` (`systemd`) and hot-renews certificates without dropping active streams.

## [0.1.0-rc.7] - 2026-12-21

### Changed
- **Bundled `raddy v0.6.0-rc.15` with per-site, Layer 4 stream & HTTP traffic byte telemetry:** Container images (`Dockerfile`), `.github/workflows/release.yml`, `deploy/docker-compose.yml`, and `deploy/agent.env.example` now bundle and target `ghcr.io/raddyserver/raddy:v0.6.0-rc.15`. `GET /v1/metrics` forwards `raddy v0.6.0-rc.15`'s lock-free per-site HTTP request/status/byte counters (`http_bytes_in_total`, `http_bytes_out_total`) and per-Layer-4-stream connection/byte telemetry directly to `raddy-panel` (`v0.1.0-rc.9+`) for real-time and historical analytics.

## [0.1.0-rc.6] - 2026-12-20

### Added
- **Bundled `raddy v0.6.0-rc.14` with `tls internal` Local PKI support:** Container images and `deploy/docker-compose.yml` now bundle and target `ghcr.io/raddyserver/raddy:v0.6.0-rc.14`, enabling Caddy-style `tls internal` across named hosts, wildcards, IP literals, catch-all on-demand SNI listeners, and Layer 4 TLS termination. Isolated `raddy validate` validates `tls internal` profiles offline with zero filesystem side effects, while runtime `raddy` persists its 2-tier Local Authority under `/data/pki/local` (`RADDY_DATA_DIR=/data` in Docker) or `/var/lib/raddy/pki/local` (`systemd`).
- **Address-independent `NODE_CERT` mTLS test & documentation:** Added test coverage and operational documentation for `raddy-panel` `v0.1.0-rc.6`'s fingerprint-pinned, address-independent `NODE_CERT` (`raddy-agent.internal`), allowing node IP addresses, DNS hostnames, and display names to change without re-enrolling or restarting `raddy-agent`.

### Changed
- **Simplified starter configuration:** Updated `Dockerfile`, `deploy/docker-compose.yml` (`raddy-init`), and documentation starter `Raddyfile` / `raddy.json` templates to `:80 { respond "Hello world from Raddy!" }`, matching `raddy-panel` `v0.1.0-rc.6` while continuing to probe `/healthz` over the local Unix metrics socket.

## [0.1.0-rc.5] - 2026-12-20

### Added
- **Zero-config Unix metrics socket auto-discovery:** With default `RADDY_METRICS_URL=unix/metrics.sock` (or `<config_dir>/metrics.sock`), `raddy-agent` automatically probes `<config_dir>/metrics.sock` (Docker `/etc/raddy/metrics.sock`) and falls back to `/run/raddy/metrics.sock` (`systemd` `RuntimeDirectory=raddy`), skipping absent or stale (`ECONNREFUSED`) sockets while distinguishing post-connect HTTP protocol errors.
- **Explicit metrics opt-out (`RADDY_METRICS_URL=off`):** Accepts `off`, `none`, `disabled`, or `false` when Raddy is intentionally operated without a metrics endpoint.
- **`GET /v1/status` and `POST /v1/validate` endpoints:** Added `/v1/status` as an alias for `/v1/health` and `/v1/validate` as a dedicated validation route that enforces `dry_run: true` under the `10 MiB` body limit.
- **Build commit metadata (`build.rs`):** Embeds the short Git commit SHA and working-tree dirty indicator (with `GIT_COMMIT` build-arg fallback) into `raddy-agent --version` and `agent_commit` in `/v1/health`, `/v1/status`, and `/v1/metrics`.
- **Non-blocking deploy/reload mutex (`HTTP 409 Conflict`):** Concurrent requests to `/v1/deploy`, `/v1/validate`, or `/v1/reload` immediately return `409 Conflict` with structured JSON (`stage: "busy"`) instead of queuing or racing on staging files.
- **Crash-consistent filesystem durability & pre-flight disk budget:** Calls `sync_all()` (`fsync`) on every written file and modified directory tree before and after atomic rename, enforces `MAX_MANAGED_FILES = 1024`, rejects duplicate or file/directory-conflicting relative paths, and checks free disk space via `statvfs` (`2× payload + 4 MiB` headroom) before staging.
- **Fresh empty-volume Docker Compose bootstrap (`raddy-init`):** `deploy/docker-compose.yml` now includes a one-shot `raddy-init` container that initializes `/etc/raddy`, `/etc/raddy/managed` (`0750`, `10001:10001`), `/data` (`0700`, `10001:10001`), and a starter `Raddyfile` so empty volumes and host bind mounts boot cleanly on first run.
- **Bilingual documentation & policies:** Added full English (`README.md`) and Russian (`README.ru.md`) documentation, `CHANGELOG.md`, and `SECURITY.md`.

### Changed
- **Live Raddy version detection:** `TelemetryCollector` now prefers the `"version"` field reported directly by the running `raddy` process via `/metrics?format=json` (updating the version cache on every scrape), falling back to `RADDY_BIN --version` only when `/metrics` is unreachable or omits `"version"`.
- **Multi-architecture Docker packaging (`Dockerfile` & `.dockerignore`):** Added `# syntax=docker/dockerfile:1` and `.dockerignore`, sourced `/usr/local/bin/raddy` directly from `ARG RADDY_IMAGE=ghcr.io/raddyserver/raddy:v0.6.0-rc.13` (`COPY --from=raddy_bin`), and added bidirectional native cross-compilation for both `amd64 -> arm64` and `arm64 -> amd64`.
- **Systemd least-privilege alignment (`deploy/raddy-agent.service`):** Updated unit to run as `User=raddy`, `Group=raddy` (`UMask=0027`, `ProtectSystem=strict`, `ReadWritePaths=/etc/raddy -/run/raddy`, `PrivateDevices=true`, `MemoryDenyWriteExecute=true`, `LimitNOFILE=65535`) matching `raddy.service`, and updated non-root `trigger_reload` to signal same-UID `raddy` via `pkill -USR1 -x raddy` without triggering interactive Polkit prompts.

### Fixed
- **Strict post-reload verification & auto-rollback (`verify_reload`):** Never silently reports `ok: true` when pre-reload metrics are `None` while metrics are enabled; unreachable metrics endpoints, `reloads.error` increments, `/healthz` failures, or exited `RADDY_PID_FILE` processes fail verification and trigger automatic rollback of both the main configuration and `managed/`.
- **Root-run ownership harmony:** When `raddy-agent` is executed as `root`, it detects `/etc/raddy` ownership or looks up the `raddy` system user (`getpwnam_r`), repairs directory traversal bits when needed, and `fchown`/`chown`s staged directories (`0750`), configuration files (`0644`), and secrets (`0600` `raddy:raddy` or `0640` `root:raddy`) so `User=raddy` `raddy.service` can always read deployed TLS keys.

### Security
- **Clean-slate atomic `managed/` swap & detached secret zero-scrubbing:** `<stage_dir>/managed` is built strictly from `req.files` so detached, renamed, or deleted files and revoked TLS `.key` files are never carried forward across deployments. Directory replacement uses atomic Linux `renameat2(RENAME_EXCHANGE)` (with portable fallback), preserves the previous snapshot inside `0700` staging until `verify_reload` passes (restoring atomically on rollback), and overwrites old snapshot files with zero bytes (`fsync`) before unlinking.

## [0.1.0-rc.4] - 2026-12-19

### Added
- Native Unix domain socket scraping (`unix/metrics.sock`, `unix:///path/to/metrics.sock`) for local Raddy `/metrics?format=json` and `/healthz` with strict header and body size caps.
- `AGENT_PORT` (`--port`) override for overriding the TCP port component of `AGENT_LISTEN` while ignoring empty strings and rejecting port `0`.
- Host-network (`network_mode: host`) `deploy/docker-compose.yml` and `deploy/agent.env.example` sharing `/etc/raddy` and `pid: "service:raddy"` for zero-NAT proxy deployments.

## [0.1.0-rc.3] - 2026-12-19

### Added
- Bundled `/usr/local/bin/raddy` inside the `raddy-agent` container image so isolated `raddy validate` runs without mounting `docker.sock`.
- Non-root container user alignment (`10001:10001`) across `raddy` and `raddy-agent`.
- Combined `raddy` + `raddy-agent` Docker Compose deployment template.

## [0.1.0-rc.2] - 2026-12-19

### Changed
- Changed default `AGENT_LISTEN` port to `0.0.0.0:8481` to avoid port collisions with common application upstreams.

## [0.1.0-rc.1] - 2026-12-19

### Added
- Initial release candidate of `raddy-agent`:
  - Mandatory TLS 1.3 mutual TLS (`rustls` + `ring`) server pinned to the Panel Root CA via `NODE_CERT` or PEM file flags.
  - Private `0700` staging directory with `0600` secret creation, scrubbed child-process environments (`env_clear()`), isolated `raddy validate`, atomic swap, `SIGUSR1` reload, `journalctl -u raddy.service` reload error extraction, and automatic rollback.
  - Cached Raddy version detection and background-sampled host CPU, memory, load average, and uptime telemetry.
  - Hardened `systemd` service unit (`deploy/raddy-agent.service`) and multi-arch (`linux/amd64`, `linux/arm64`) GitHub Actions CI & Release workflows.

[0.1.0-rc.8]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.7...v0.1.0-rc.8
[0.1.0-rc.7]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.6...v0.1.0-rc.7
[0.1.0-rc.6]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.5...v0.1.0-rc.6
[0.1.0-rc.5]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.4...v0.1.0-rc.5
[0.1.0-rc.4]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.3...v0.1.0-rc.4
[0.1.0-rc.3]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.2...v0.1.0-rc.3
[0.1.0-rc.2]: https://github.com/raddyserver/agent/compare/v0.1.0-rc.1...v0.1.0-rc.2
[0.1.0-rc.1]: https://github.com/raddyserver/agent/releases/tag/v0.1.0-rc.1
