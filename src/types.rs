use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub ok: bool,
    pub agent_version: String,
    #[serde(default)]
    pub agent_commit: String,
    pub raddy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_raddy_version: Option<String>,
    pub raddy_healthy: bool,
    pub active_config_sha256: Option<String>,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostMetrics {
    pub cpu_usage_percent: f32,
    pub memory_used_bytes: u64,
    pub memory_total_bytes: u64,
    pub load_avg_1m: f64,
    pub load_avg_5m: f64,
    pub load_avg_15m: f64,
    pub host_uptime_secs: u64,
    pub hostname: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsResponse {
    pub agent_version: String,
    #[serde(default)]
    pub agent_commit: String,
    pub raddy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validator_raddy_version: Option<String>,
    pub raddy_healthy: bool,
    pub active_config_sha256: Option<String>,
    pub agent_uptime_secs: u64,
    pub host: HostMetrics,
    pub raddy: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigResponse {
    pub path: String,
    pub exists: bool,
    pub content: String,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagedFilePayload {
    pub rel_path: String,
    pub content: String,
    #[serde(default)]
    pub is_secret: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployRequest {
    #[serde(default)]
    pub revision_id: Option<String>,
    #[serde(default = "default_format")]
    pub format: String,
    pub content: String,
    #[serde(default)]
    pub files: Vec<ManagedFilePayload>,
    #[serde(default)]
    pub dry_run: bool,
}

fn default_format() -> String {
    "caddyfile".to_owned()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployResponse {
    pub ok: bool,
    pub stage: String,
    pub dry_run: bool,
    pub rolled_back: bool,
    pub active_config_sha256: Option<String>,
    pub stdout: String,
    pub stderr: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReloadResponse {
    pub ok: bool,
    pub raddy_healthy: bool,
    pub error: Option<String>,
    #[serde(skip)]
    pub busy: bool,
}
