use std::{
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use sysinfo::System;
use tokio::{sync::RwLock, task::JoinHandle, time::MissedTickBehavior};
use tracing::warn;

use crate::{
    config::AgentConfig,
    deploy::isolated_command,
    types::{HostMetrics, MetricsResponse},
};

const VERSION_CACHE_TTL: Duration = Duration::from_secs(60);
const HOST_METRICS_REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const RADDY_VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RADDY_METRICS_BYTES: usize = 4 * 1024 * 1024;
const MAX_RADDY_HEALTHZ_BYTES: usize = 64 * 1024;

type CachedVersion = Option<(Option<String>, Instant)>;

pub struct TelemetryCollector {
    http: reqwest::Client,
    started_at: Instant,
    version_cache: RwLock<CachedVersion>,
    version_ttl: Duration,
    host_metrics: Arc<RwLock<HostMetrics>>,
    host_refresh_task: Option<JoinHandle<()>>,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        Self::with_intervals(VERSION_CACHE_TTL, HOST_METRICS_REFRESH_INTERVAL)
    }

    pub(crate) fn with_intervals(version_ttl: Duration, host_refresh_interval: Duration) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("reqwest client builds");

        let mut sys = System::new();
        let initial_host_metrics = sample_host_metrics(&mut sys);
        let host_metrics = Arc::new(RwLock::new(initial_host_metrics));

        let snapshot = Arc::clone(&host_metrics);
        let host_refresh_task = tokio::runtime::Handle::try_current().ok().map(|handle| {
            handle.spawn(async move {
                let mut sys_state = Some(sys);
                let mut interval = tokio::time::interval(host_refresh_interval);
                interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                // First tick fires immediately; consume it since we already sampled at startup.
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let Some(mut s) = sys_state.take() else {
                        break;
                    };
                    match tokio::task::spawn_blocking(move || {
                        let metrics = sample_host_metrics(&mut s);
                        (s, metrics)
                    })
                    .await
                    {
                        Ok((s, metrics)) => {
                            sys_state = Some(s);
                            *snapshot.write().await = metrics;
                        }
                        Err(_) => break,
                    }
                }
            })
        });

        Self {
            http,
            started_at: Instant::now(),
            version_cache: RwLock::new(None),
            version_ttl,
            host_metrics,
            host_refresh_task,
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
        let bytes = read_capped_body(resp, MAX_RADDY_METRICS_BYTES).await?;
        serde_json::from_slice::<serde_json::Value>(&bytes).ok()
    }

    pub async fn check_raddy_healthz(&self, config: &AgentConfig) -> bool {
        let base = config.metrics_url.trim_end_matches('/');
        let url = format!("{base}/healthz");
        match self.http.get(url).send().await {
            Ok(resp) => {
                let ok = resp.status().is_success();
                // Drain small body within a strict cap so HTTP keep-alive connections can be reused.
                let _ = read_capped_body(resp, MAX_RADDY_HEALTHZ_BYTES).await;
                ok
            }
            Err(_) => false,
        }
    }

    pub async fn detect_raddy_version(config: &AgentConfig) -> Option<String> {
        let output = tokio::time::timeout(
            RADDY_VERSION_TIMEOUT,
            isolated_command(&config.raddy_bin)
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

    pub async fn raddy_version(&self, config: &AgentConfig) -> Option<String> {
        {
            let guard = self.version_cache.read().await;
            if let Some((version, fetched_at)) = guard.as_ref()
                && fetched_at.elapsed() < self.version_ttl
            {
                return version.clone();
            }
        }

        let mut guard = self.version_cache.write().await;
        if let Some((version, fetched_at)) = guard.as_ref()
            && fetched_at.elapsed() < self.version_ttl
        {
            return version.clone();
        }

        let version = Self::detect_raddy_version(config).await;
        *guard = Some((version.clone(), Instant::now()));
        version
    }

    pub async fn invalidate_version_cache(&self) {
        *self.version_cache.write().await = None;
    }

    pub async fn host_metrics(&self) -> HostMetrics {
        self.host_metrics.read().await.clone()
    }

    pub async fn collect(&self, config: &AgentConfig) -> MetricsResponse {
        let (raddy_metrics, raddy_healthy, raddy_version, active_config_sha256, host) = tokio::join!(
            self.fetch_raddy_metrics(config),
            self.check_raddy_healthz(config),
            self.raddy_version(config),
            sha256_file(&config.config_path),
            self.host_metrics(),
        );
        MetricsResponse {
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            raddy_version,
            raddy_healthy,
            active_config_sha256,
            agent_uptime_secs: self.uptime_secs(),
            host,
            raddy: raddy_metrics,
        }
    }
}

impl Drop for TelemetryCollector {
    fn drop(&mut self) {
        if let Some(handle) = self.host_refresh_task.take() {
            handle.abort();
        }
    }
}

impl Default for TelemetryCollector {
    fn default() -> Self {
        Self::new()
    }
}

fn sample_host_metrics(sys: &mut System) -> HostMetrics {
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

async fn read_capped_body(mut resp: reqwest::Response, max_bytes: usize) -> Option<Vec<u8>> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        warn!(
            content_length = len,
            max_bytes, "local raddy response exceeded size cap"
        );
        return None;
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            warn!(max_bytes, "local raddy streamed response exceeded size cap");
            return None;
        }
        buf.extend_from_slice(&chunk);
    }
    Some(buf)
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
