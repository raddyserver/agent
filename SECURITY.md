# Security Policy

## Supported Versions

`raddy-agent` is currently in pre-1.0 release-candidate stabilization alongside `raddy` (`v0.6.x`) and `raddy-panel` (`v0.1.x`). Security fixes are developed on `main` and released for the latest version; older release candidates are not patched separately.

| Version | Supported |
|---|---|
| `0.1.0-rc.7` (latest `main`) | Yes |
| `< 0.1.0-rc.7` | No — upgrade to `0.1.0-rc.7` or newer |

## Security Architecture

- **Mandatory TLS 1.3 Mutual TLS (`Panel -> Node`) & Fingerprint Pinning:** `raddy-agent` rejects TLS 1.2 and unauthenticated clients at the TLS handshake layer (`WebPkiClientVerifier` over `rustls` + `ring`). Every API call must present a client certificate chained to the Panel Root CA embedded in `NODE_CERT` (or `--ca-cert`). Conversely, `raddy-panel` verifies each node's address-independent `NODE_CERT` (`CN=raddy-node`, `SAN=raddy-agent.internal`) against both the Panel Root CA signature chain and the node's exact SHA-256 certificate fingerprint pin, enabling node IP/hostname changes without weakening mTLS authentication or requiring certificate re-issuance.
- **Zero Control-Plane Blast Radius on Edge Nodes:** Edge nodes hold only the Panel Root CA *public* certificate and their own node server certificate/key. No panel admin tokens, database credentials, or Root CA private keys ever leave `raddy-panel`.
- **Zero-Root Execution (`User=raddy` & UID `10001`):** Both the container image (`USER 10001:10001`, no `docker.sock`) and the `systemd` unit (`User=raddy`, `Group=raddy`, `NoNewPrivileges=true`, `ProtectSystem=strict`, `PrivateTmp=true`, `PrivateDevices=true`, `MemoryDenyWriteExecute=true`, `UMask=0027`) run unprivileged. Under `systemd`, `/etc/raddy/agent.env` can remain `0600 root:root` (loaded by PID 1 prior to privilege drop), and child processes (`raddy validate`, `pkill`, `systemctl`, `journalctl`) run with `env_clear()` and a fixed `PATH` so `NODE_CERT` is never exposed to subprocesses.
- **TOCTOU-Free Secret Creation & Zero-Scrubbing:** Staging directories are created with mode `0700` and secret files (`is_secret: true`) are opened directly with mode `0600` (`fchown` + `fchmod` + `fsync` on the open descriptor before atomic swap). Clean-slate `managed/` staging ensures detached or revoked TLS private keys are never carried forward; once post-reload verification succeeds, previous snapshot files are overwritten with zero bytes (`fsync`) before `unlink`.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use **Security -> Advisories -> Report a vulnerability** in this repository (`https://github.com/raddyserver/agent/security/advisories/new`) when GitHub private vulnerability reporting is enabled.
2. Alternatively, email **security@rawtls.dev** (or `358998566+rawtls@users.noreply.github.com`). If you cannot reach the maintainers privately, open a minimal issue requesting a private contact channel without disclosing vulnerability details.

Include the affected `raddy-agent` and `raddy` versions, deployment mode (Docker Compose or `systemd`), sanitized configuration (`NODE_CERT` and private keys redacted), expected vs. observed behavior, and minimal reproduction steps. Test only systems you own or are explicitly authorized to test.
