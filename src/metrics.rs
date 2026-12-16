use std::{
    path::Path,
    sync::Mutex,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use sysinfo::System;

use crate::{
    config::AgentConfig,
    types::{HostMetrics, MetricsResponse},
};

pub struct TelemetryCollector {
    http: reqwest::Client,
    sys: Mutex<System>,
    started_at: Instant,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("reqwest client builds");
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        Self {
            http,
            sys: Mutex::new(sys),
            started_at: Instant::now(),
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn fetch_raddy_metrics(&self, config: &AgentConfig) -> Option<serde_json::Value> {
        let base = config.metrics_url.trim_end_matches('/');
        let url = format!("{base}/metrics?format=json");
        let resp = self.http.get(url).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        resp.json::<serde_json::Value>().await.ok()
    }

    pub async fn check_raddy_healthz(&self, config: &AgentConfig) -> bool {
        let base = config.metrics_url.trim_end_matches('/');
        let url = format!("{base}/healthz");
        match self.http.get(url).send().await {
            Ok(resp) => resp.status().is_success(),
            Err(_) => false,
        }
    }

    pub async fn detect_raddy_version(config: &AgentConfig) -> Option<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::process::Command::new(&config.raddy_bin)
                .arg("--version")
                .output(),
        )
        .await
        .ok()?
        .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        (!text.is_empty()).then_some(text)
    }

    pub fn host_metrics(&self) -> HostMetrics {
        let mut sys = self.sys.lock().unwrap_or_else(|e| e.into_inner());
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        let load = System::load_average();
        HostMetrics {
            cpu_usage_percent: sys.global_cpu_usage(),
            memory_used_bytes: sys.used_memory(),
            memory_total_bytes: sys.total_memory(),
            load_avg_1m: load.one,
            load_avg_5m: load.five,
            load_avg_15m: load.fifteen,
            host_uptime_secs: System::uptime(),
            hostname: System::host_name(),
        }
    }

    pub async fn collect(&self, config: &AgentConfig) -> MetricsResponse {
        let (raddy_metrics, raddy_healthy, raddy_version, active_config_sha256) = tokio::join!(
            self.fetch_raddy_metrics(config),
            self.check_raddy_healthz(config),
            Self::detect_raddy_version(config),
            sha256_file(&config.config_path),
        );
        MetricsResponse {
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            raddy_version,
            raddy_healthy,
            active_config_sha256,
            agent_uptime_secs: self.uptime_secs(),
            host: self.host_metrics(),
            raddy: raddy_metrics,
        }
    }
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub async fn sha256_file(path: &Path) -> Option<String> {
    let bytes = tokio::fs::read(path).await.ok()?;
    Some(sha256_bytes(&bytes))
}
