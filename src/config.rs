use std::{net::SocketAddr, path::PathBuf, str::FromStr};

use anyhow::{Context, Result, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Parser;
use serde::{Deserialize, Serialize};

/// Optional TCP port parsed from `AGENT_PORT` (treats empty string as unset and rejects port `0`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OptionalPort(pub Option<u16>);

impl FromStr for OptionalPort {
    type Err = String;

    fn from_str(raw: &str) -> std::result::Result<Self, Self::Err> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Self(None));
        }
        let port: u16 = trimmed
            .parse()
            .map_err(|_| format!("invalid port {trimmed:?}; expected an integer in 1..=65535"))?;
        if port == 0 {
            return Err("AGENT_PORT must be in 1..=65535".to_owned());
        }
        Ok(Self(Some(port)))
    }
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "raddy-agent",
    version = env!("RADDY_AGENT_LONG_VERSION"),
    about = "Lightweight mTLS node agent for Raddy reverse proxy"
)]
pub struct AgentConfig {
    /// Listen address for incoming mTLS requests from raddy-panel.
    #[arg(long, env = "AGENT_LISTEN", default_value = "0.0.0.0:8481")]
    pub listen: SocketAddr,

    /// Optional port override for incoming mTLS requests (overrides the port in `AGENT_LISTEN`).
    #[arg(long, env = "AGENT_PORT", default_value = "")]
    pub port: OptionalPort,

    /// Base64-encoded JSON certificate bundle issued by raddy-panel (NODE_CERT).
    #[arg(long, env = "NODE_CERT")]
    pub node_cert: Option<String>,

    /// Path to Panel Root CA certificate PEM (alternative to NODE_CERT).
    #[arg(long, env = "AGENT_CA_CERT")]
    pub ca_cert: Option<PathBuf>,

    /// Path to node server certificate PEM (alternative to NODE_CERT).
    #[arg(long, env = "AGENT_SERVER_CERT")]
    pub server_cert: Option<PathBuf>,

    /// Path to node server private key PEM (alternative to NODE_CERT).
    #[arg(long, env = "AGENT_SERVER_KEY")]
    pub server_key: Option<PathBuf>,

    /// Path to the `raddy` binary used for `validate` and fallback version checks.
    #[arg(long, env = "RADDY_BIN", default_value = "/usr/local/bin/raddy")]
    pub raddy_bin: PathBuf,

    /// Path to the active Raddy configuration file (`Raddyfile` or `raddy.json`).
    #[arg(
        long,
        env = "RADDY_CONFIG_PATH",
        default_value = "/etc/raddy/Raddyfile"
    )]
    pub config_path: PathBuf,

    /// Subdirectory name (relative to config_path's parent) where managed files are stored.
    #[arg(long, env = "RADDY_MANAGED_DIR", default_value = "managed")]
    pub managed_dir: String,

    /// Local Raddy metrics/health HTTP endpoint (e.g. `unix/metrics.sock`, `unix:///run/raddy/metrics.sock`,
    /// `http://127.0.0.1:9100`, or `off` to disable metrics verification).
    /// With default `unix/metrics.sock`, both `<config_dir>/metrics.sock` and `/run/raddy/metrics.sock`
    /// are auto-discovered so Docker and systemd deployments work without extra configuration.
    #[arg(long, env = "RADDY_METRICS_URL", default_value = "unix/metrics.sock")]
    pub metrics_url: String,

    /// Fallback runtime Unix domain socket checked when `RADDY_METRICS_URL` resolves to
    /// `<config_dir>/metrics.sock` and that socket is absent or stale (systemd `RuntimeDirectory=raddy`).
    #[arg(
        long,
        env = "RADDY_RUNTIME_METRICS_SOCKET",
        default_value = "/run/raddy/metrics.sock",
        hide = true
    )]
    pub runtime_metrics_socket: PathBuf,

    /// Optional PID file of the running Raddy process (for direct SIGUSR1 reload).
    #[arg(long, env = "RADDY_PID_FILE")]
    pub raddy_pid_file: Option<PathBuf>,

    /// Optional custom reload command executed via `sh -c` (defaults to PID SIGUSR1, `pkill -USR1`, or `systemctl reload raddy`).
    #[arg(long, env = "RADDY_RELOAD_CMD")]
    pub reload_cmd: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeCertBundle {
    pub ca_cert_pem: String,
    pub server_cert_pem: String,
    pub server_key_pem: String,
}

impl AgentConfig {
    pub fn effective_listen(&self) -> SocketAddr {
        match self.port.0 {
            Some(port) => SocketAddr::new(self.listen.ip(), port),
            None => self.listen,
        }
    }

    pub fn is_metrics_disabled(&self) -> bool {
        let trimmed = self.metrics_url.trim();
        trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("disabled")
            || trimmed.eq_ignore_ascii_case("false")
    }

    pub fn load_cert_bundle(&self) -> Result<NodeCertBundle> {
        if let Some(raw) = &self.node_cert {
            let trimmed = raw.trim();
            let decoded = STANDARD
                .decode(trimmed)
                .context("NODE_CERT must be valid base64")?;
            let bundle: NodeCertBundle =
                serde_json::from_slice(&decoded).context("NODE_CERT payload must be valid JSON")?;
            return Ok(bundle);
        }
        let (Some(ca), Some(cert), Some(key)) =
            (&self.ca_cert, &self.server_cert, &self.server_key)
        else {
            bail!(
                "either NODE_CERT (--node-cert) or all of --ca-cert, --server-cert, --server-key must be set"
            );
        };
        Ok(NodeCertBundle {
            ca_cert_pem: std::fs::read_to_string(ca)
                .with_context(|| format!("could not read CA cert {}", ca.display()))?,
            server_cert_pem: std::fs::read_to_string(cert)
                .with_context(|| format!("could not read server cert {}", cert.display()))?,
            server_key_pem: std::fs::read_to_string(key)
                .with_context(|| format!("could not read server key {}", key.display()))?,
        })
    }

    pub fn config_dir(&self) -> Result<PathBuf> {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .context("RADDY_CONFIG_PATH must have a parent directory")
    }

    pub fn managed_dir_path(&self) -> Result<PathBuf> {
        let dir = self.config_dir()?;
        if self.managed_dir.is_empty()
            || self.managed_dir.contains('/')
            || self.managed_dir.contains('\\')
            || self.managed_dir == "."
            || self.managed_dir == ".."
        {
            bail!(
                "RADDY_MANAGED_DIR must be a single safe directory name, got {:?}",
                self.managed_dir
            );
        }
        Ok(dir.join(&self.managed_dir))
    }
}
