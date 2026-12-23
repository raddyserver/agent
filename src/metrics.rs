use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use sha2::{Digest, Sha256};
use sysinfo::System;
#[cfg(unix)]
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};
use tokio::{sync::RwLock, task::JoinHandle, time::MissedTickBehavior};
use tracing::warn;

use crate::{
    config::AgentConfig,
    deploy::isolated_command,
    types::{HostMetrics, MetricsResponse},
};

const VERSION_CACHE_TTL: Duration = Duration::from_secs(60);
const HOST_METRICS_REFRESH_INTERVAL: Duration = Duration::from_secs(3);
const RADDY_VERSION_TIMEOUT: Duration = Duration::from_secs(5);
const RADDY_SCRAPE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RADDY_METRICS_BYTES: usize = 16 * 1024 * 1024;
const MAX_RADDY_HEALTHZ_BYTES: usize = 64 * 1024;
#[cfg(unix)]
const MAX_UNIX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

type CachedVersion = Option<(Option<String>, Instant)>;

pub struct TelemetryCollector {
    http: reqwest::Client,
    started_at: Instant,
    version_cache: RwLock<CachedVersion>,
    validator_version_cache: RwLock<CachedVersion>,
    version_ttl: Duration,
    host_metrics: Arc<RwLock<HostMetrics>>,
    host_refresh_task: Option<JoinHandle<()>>,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        Self::with_intervals(VERSION_CACHE_TTL, HOST_METRICS_REFRESH_INTERVAL)
    }

    pub(crate) fn with_intervals(version_ttl: Duration, host_refresh_interval: Duration) -> Self {
        let http = build_http_client();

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
            validator_version_cache: RwLock::new(None),
            version_ttl,
            host_metrics,
            host_refresh_task,
        }
    }

    pub fn uptime_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    pub async fn fetch_raddy_metrics(&self, config: &AgentConfig) -> Option<serde_json::Value> {
        fetch_raddy_metrics_with_client(&self.http, config).await
    }

    pub async fn check_raddy_healthz(&self, config: &AgentConfig) -> bool {
        if config.is_metrics_disabled() {
            return crate::deploy::is_raddy_process_alive(config).await;
        }
        #[cfg(unix)]
        if is_unix_metrics_scheme(&config.metrics_url) {
            let Some(candidates) = resolve_unix_metrics_candidates(&config.metrics_url, config)
            else {
                warn!(
                    metrics_url = %config.metrics_url,
                    "invalid Unix domain socket RADDY_METRICS_URL"
                );
                return false;
            };
            return matches!(
                unix_http_get_candidates(&candidates, "/healthz", MAX_RADDY_HEALTHZ_BYTES).await,
                Some((status, _)) if (200..300).contains(&status)
            );
        }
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

    /// Detects the active Raddy daemon version, preferring the live `version` reported by Raddy's
    /// JSON `/metrics` endpoint and falling back to `RADDY_BIN --version` only if unreachable or omitted.
    pub async fn detect_raddy_version(config: &AgentConfig) -> Option<String> {
        if !config.is_metrics_disabled() {
            let http = build_http_client();
            if let Some(metrics) = fetch_raddy_metrics_with_client(&http, config).await
                && let Some(live_ver) = extract_raddy_version_from_metrics(&metrics)
            {
                return Some(live_ver);
            }
        }
        Self::detect_raddy_binary_version(config).await
    }

    pub(crate) async fn detect_raddy_binary_version(config: &AgentConfig) -> Option<String> {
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

        let version = if let Some(metrics) = self.fetch_raddy_metrics(config).await
            && let Some(live_ver) = extract_raddy_version_from_metrics(&metrics)
        {
            Some(live_ver)
        } else {
            Self::detect_raddy_binary_version(config).await
        };
        *guard = Some((version.clone(), Instant::now()));
        version
    }

    async fn raddy_version_from_scraped_metrics(
        &self,
        config: &AgentConfig,
        raddy_metrics: Option<&serde_json::Value>,
    ) -> Option<String> {
        if let Some(live_ver) = raddy_metrics.and_then(extract_raddy_version_from_metrics) {
            *self.version_cache.write().await = Some((Some(live_ver.clone()), Instant::now()));
            return Some(live_ver);
        }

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

        let version = Self::detect_raddy_binary_version(config).await;
        *guard = Some((version.clone(), Instant::now()));
        version
    }

    pub async fn cached_validator_raddy_version(&self) -> Option<String> {
        let guard = self.validator_version_cache.read().await;
        guard.as_ref().and_then(|(ver, _)| ver.clone())
    }

    pub async fn cache_validator_version(&self, version: Option<String>) {
        *self.validator_version_cache.write().await = Some((version, Instant::now()));
    }

    pub async fn invalidate_version_cache(&self) {
        *self.version_cache.write().await = None;
        *self.validator_version_cache.write().await = None;
    }

    pub async fn host_metrics(&self) -> HostMetrics {
        self.host_metrics.read().await.clone()
    }

    pub async fn collect(&self, config: &AgentConfig) -> MetricsResponse {
        let (raddy_metrics, raddy_healthy, validator_raddy_version, active_config_sha256, host) = tokio::join!(
            self.fetch_raddy_metrics(config),
            self.check_raddy_healthz(config),
            self.cached_validator_raddy_version(),
            sha256_file(&config.config_path),
            self.host_metrics(),
        );
        let raddy_version = self
            .raddy_version_from_scraped_metrics(config, raddy_metrics.as_ref())
            .await;
        MetricsResponse {
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            agent_commit: env!("RADDY_AGENT_GIT_COMMIT").to_owned(),
            raddy_version,
            validator_raddy_version,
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

fn build_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(RADDY_SCRAPE_TIMEOUT)
        .build()
        .expect("reqwest client builds")
}

async fn fetch_raddy_metrics_with_client(
    http: &reqwest::Client,
    config: &AgentConfig,
) -> Option<serde_json::Value> {
    if config.is_metrics_disabled() {
        return None;
    }
    #[cfg(unix)]
    if is_unix_metrics_scheme(&config.metrics_url) {
        let Some(candidates) = resolve_unix_metrics_candidates(&config.metrics_url, config) else {
            warn!(
                metrics_url = %config.metrics_url,
                "invalid Unix domain socket RADDY_METRICS_URL"
            );
            return None;
        };
        let (status, bytes) =
            unix_http_get_candidates(&candidates, "/metrics?format=json", MAX_RADDY_METRICS_BYTES)
                .await?;
        if !(200..300).contains(&status) {
            return None;
        }
        return serde_json::from_slice::<serde_json::Value>(&bytes).ok();
    }
    let base = config.metrics_url.trim_end_matches('/');
    let url = format!("{base}/metrics?format=json");
    let resp = http.get(url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = read_capped_body(resp, MAX_RADDY_METRICS_BYTES).await?;
    serde_json::from_slice::<serde_json::Value>(&bytes).ok()
}

pub(crate) fn extract_raddy_version_from_metrics(metrics: &serde_json::Value) -> Option<String> {
    let raw = metrics
        .get("version")
        .and_then(serde_json::Value::as_str)
        .or_else(|| {
            metrics
                .get("raddy_version")
                .and_then(serde_json::Value::as_str)
        })
        .or_else(|| {
            metrics
                .get("build_info")
                .and_then(|b| b.get("version"))
                .and_then(serde_json::Value::as_str)
        })?;
    normalize_raddy_version(raw)
}

pub(crate) fn normalize_raddy_version(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() >= 6 && trimmed[..6].eq_ignore_ascii_case("raddy ") {
        let rest = trimmed[6..].trim();
        if rest.is_empty() {
            return None;
        }
        let rest = rest
            .strip_prefix('v')
            .or_else(|| rest.strip_prefix('V'))
            .unwrap_or(rest)
            .trim();
        return (!rest.is_empty()).then(|| format!("raddy {rest}"));
    }
    let ver = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed)
        .trim();
    (!ver.is_empty()).then(|| format!("raddy {ver}"))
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

#[cfg(unix)]
fn is_unix_metrics_scheme(url: &str) -> bool {
    let trimmed = url.trim();
    trimmed.starts_with("unix:") || trimmed.starts_with("unix/")
}

/// Parses a Unix domain socket metrics URL into its filesystem path:
/// - `unix:///etc/raddy/metrics.sock` -> `Some("/etc/raddy/metrics.sock")`
/// - `unix//etc/raddy/metrics.sock` -> `Some("/etc/raddy/metrics.sock")`
/// - `unix:/etc/raddy/metrics.sock` -> `Some("/etc/raddy/metrics.sock")`
/// - `unix/metrics.sock` -> `Some("metrics.sock")`
#[cfg(unix)]
pub(crate) fn parse_unix_metrics_path(url: &str) -> Option<&Path> {
    let trimmed = url.trim();
    let raw = if let Some(rest) = trimmed.strip_prefix("unix://") {
        rest.starts_with('/').then_some(rest)?
    } else if let Some(rest) = trimmed.strip_prefix("unix:") {
        (rest.starts_with('/') || rest.starts_with("./") || rest.starts_with("../"))
            .then_some(rest)?
    } else {
        trimmed.strip_prefix("unix/")?
    };
    if raw.is_empty()
        || raw.ends_with('/')
        || raw.contains('\0')
        || matches!(raw.rsplit('/').next(), None | Some("" | "." | ".."))
    {
        return None;
    }
    Some(Path::new(raw))
}

/// Resolves a Unix metrics socket URL, interpreting relative paths against the parent
/// directory of `RADDY_CONFIG_PATH` (matching `raddy`'s relative `metrics_addr` resolution).
#[cfg(unix)]
pub(crate) fn resolve_unix_metrics_path(url: &str, config: &AgentConfig) -> Option<PathBuf> {
    let path = parse_unix_metrics_path(url)?;
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    if let Ok(dir) = config.config_dir() {
        return Some(dir.join(path));
    }
    Some(path.to_path_buf())
}

/// Resolves candidate Unix metrics socket paths in priority order.
/// When `RADDY_METRICS_URL` is at its default (`unix/metrics.sock`) or points to
/// `<config_dir>/metrics.sock`, `<config_dir>/metrics.sock` is checked first (Docker)
/// and `config.runtime_metrics_socket` (`/run/raddy/metrics.sock`, systemd `RuntimeDirectory=raddy`)
/// is checked automatically if the primary socket is absent or stale.
#[cfg(unix)]
pub(crate) fn resolve_unix_metrics_candidates(
    url: &str,
    config: &AgentConfig,
) -> Option<Vec<PathBuf>> {
    let primary = resolve_unix_metrics_path(url, config)?;
    let mut candidates = vec![primary.clone()];
    let is_default_config_sock = url.trim() == "unix/metrics.sock"
        || config
            .config_dir()
            .ok()
            .is_some_and(|dir| primary == dir.join("metrics.sock"));
    if is_default_config_sock
        && !config.runtime_metrics_socket.as_os_str().is_empty()
        && config.runtime_metrics_socket != primary
    {
        candidates.push(config.runtime_metrics_socket.clone());
    }
    Some(candidates)
}

/// Discovers the exact PID of the live `raddy` daemon listening on `metrics.sock` via `SO_PEERCRED`,
/// enabling targeted `kill(pid, SIGUSR1)` without `pkill` ambiguity during `SIGUSR2` drain.
#[cfg(target_os = "linux")]
pub(crate) async fn detect_unix_metrics_peer_pid(config: &AgentConfig) -> Option<u32> {
    if config.is_metrics_disabled() || !is_unix_metrics_scheme(&config.metrics_url) {
        return None;
    }
    let candidates = resolve_unix_metrics_candidates(&config.metrics_url, config)?;
    for sock_path in &candidates {
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(sock_path)).await
            && let Ok(cred) = stream.peer_cred()
            && let Some(raw_pid) = cred.pid()
            && let Ok(pid) = u32::try_from(raw_pid)
            && pid > 1
            && pid != std::process::id()
        {
            return Some(pid);
        }
    }
    None
}

#[cfg(unix)]
enum UnixHttpError {
    Connect,
    Protocol,
}

#[cfg(unix)]
async fn unix_http_get_candidates(
    candidates: &[PathBuf],
    target: &str,
    max_body_bytes: usize,
) -> Option<(u16, Vec<u8>)> {
    for sock_path in candidates {
        match tokio::time::timeout(
            RADDY_SCRAPE_TIMEOUT,
            unix_http_get_inner(sock_path, target, max_body_bytes),
        )
        .await
        {
            Ok(Ok(resp)) => return Some(resp),
            Ok(Err(UnixHttpError::Connect)) => continue,
            Ok(Err(UnixHttpError::Protocol)) | Err(_) => return None,
        }
    }
    None
}

#[cfg(unix)]
async fn unix_http_get_inner(
    sock_path: &Path,
    target: &str,
    max_body_bytes: usize,
) -> Result<(u16, Vec<u8>), UnixHttpError> {
    let mut stream = UnixStream::connect(sock_path)
        .await
        .map_err(|_| UnixHttpError::Connect)?;
    let request = format!("GET {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|_| UnixHttpError::Protocol)?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| UnixHttpError::Protocol)?;
        if n == 0 {
            return Err(UnixHttpError::Protocol);
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > MAX_UNIX_RESPONSE_HEADER_BYTES {
            warn!(
                max_bytes = MAX_UNIX_RESPONSE_HEADER_BYTES,
                "local raddy Unix socket response headers exceeded size cap"
            );
            return Err(UnixHttpError::Protocol);
        }
    };

    let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| UnixHttpError::Protocol)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(UnixHttpError::Protocol)?;
    let mut status_parts = status_line.split_whitespace();
    let version = status_parts.next().ok_or(UnixHttpError::Protocol)?;
    if !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err(UnixHttpError::Protocol);
    }
    let status: u16 = status_parts
        .next()
        .ok_or(UnixHttpError::Protocol)?
        .parse()
        .map_err(|_| UnixHttpError::Protocol)?;

    let mut content_length: Option<usize> = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.eq_ignore_ascii_case("content-length") {
            let parsed: usize = value.trim().parse().map_err(|_| UnixHttpError::Protocol)?;
            if let Some(prev) = content_length
                && prev != parsed
            {
                return Err(UnixHttpError::Protocol);
            }
            content_length = Some(parsed);
        } else if name.eq_ignore_ascii_case("transfer-encoding")
            && value.to_ascii_lowercase().contains("chunked")
        {
            warn!("local raddy Unix socket returned unsupported chunked transfer-encoding");
            return Err(UnixHttpError::Protocol);
        }
    }

    let body_start = header_end + 4;
    let mut body = raw.split_off(body_start);

    if let Some(expected) = content_length {
        if expected > max_body_bytes {
            warn!(
                content_length = expected,
                max_bytes = max_body_bytes,
                "local raddy Unix socket response exceeded size cap"
            );
            return Err(UnixHttpError::Protocol);
        }
        if body.len() > expected {
            body.truncate(expected);
            return Ok((status, body));
        }
        body.reserve(expected - body.len());
        while body.len() < expected {
            let remaining = expected - body.len();
            let to_read = remaining.min(chunk.len());
            let n = stream
                .read(&mut chunk[..to_read])
                .await
                .map_err(|_| UnixHttpError::Protocol)?;
            if n == 0 {
                return Err(UnixHttpError::Protocol);
            }
            body.extend_from_slice(&chunk[..n]);
        }
        return Ok((status, body));
    }

    if body.len() > max_body_bytes {
        warn!(
            max_bytes = max_body_bytes,
            "local raddy Unix socket streamed response exceeded size cap"
        );
        return Err(UnixHttpError::Protocol);
    }
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|_| UnixHttpError::Protocol)?;
        if n == 0 {
            break;
        }
        if body.len().saturating_add(n) > max_body_bytes {
            warn!(
                max_bytes = max_body_bytes,
                "local raddy Unix socket streamed response exceeded size cap"
            );
            return Err(UnixHttpError::Protocol);
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((status, body))
}
