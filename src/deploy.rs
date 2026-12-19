use std::{
    ffi::OsStr,
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{io::AsyncWriteExt, process::Command, sync::Mutex};
use tracing::{error, info, warn};

use crate::{
    config::AgentConfig,
    metrics::{TelemetryCollector, sha256_bytes, sha256_file},
    types::{DeployRequest, DeployResponse, ManagedFilePayload, ReloadResponse},
};

pub const SAFE_SUBPROCESS_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

const VALIDATE_TIMEOUT: Duration = Duration::from_secs(15);
const RELOAD_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const JOURNALCTL_TIMEOUT: Duration = Duration::from_secs(2);
const RELOAD_VERIFY_TIMEOUT: Duration = Duration::from_secs(3);
const RELOAD_POLL_DELAYS_MS: &[u64] = &[5, 10, 15, 25, 50, 100];

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Builds a subprocess `Command` with a scrubbed environment (`env_clear()` + minimal safe `PATH`)
/// and `kill_on_drop(true)` so parent secrets such as `NODE_CERT` can never leak to child processes
/// and timed-out children are terminated automatically.
pub(crate) fn isolated_command(program: impl AsRef<OsStr>) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .env("PATH", SAFE_SUBPROCESS_PATH)
        .kill_on_drop(true);
    cmd
}

struct ConfigSnapshot {
    bytes: Vec<u8>,
    mode: u32,
}

struct FileSnapshot {
    path: PathBuf,
    existing: Option<Vec<u8>>,
    mode: u32,
}

pub struct DeployManager {
    lock: Mutex<()>,
}

impl DeployManager {
    pub fn new() -> Self {
        Self {
            lock: Mutex::new(()),
        }
    }

    pub async fn deploy(
        &self,
        config: &AgentConfig,
        telemetry: &TelemetryCollector,
        req: DeployRequest,
    ) -> DeployResponse {
        let _guard = self.lock.lock().await;
        let dry_run = req.dry_run;
        match self.deploy_locked(config, telemetry, req).await {
            Ok(resp) => resp,
            Err(err) => DeployResponse {
                ok: false,
                stage: "prepare".to_owned(),
                dry_run,
                rolled_back: false,
                active_config_sha256: sha256_file(&config.config_path).await,
                stdout: String::new(),
                stderr: String::new(),
                error: Some(format!("{err:#}")),
            },
        }
    }

    pub async fn reload_only(
        &self,
        config: &AgentConfig,
        telemetry: &TelemetryCollector,
    ) -> ReloadResponse {
        let _guard = self.lock.lock().await;
        let before = extract_reload_counts(telemetry.fetch_raddy_metrics(config).await.as_ref());
        if let Err(err) = trigger_reload(config).await {
            return ReloadResponse {
                ok: false,
                raddy_healthy: telemetry.check_raddy_healthz(config).await,
                error: Some(format!("{err:#}")),
            };
        }
        let outcome = match verify_reload(config, telemetry, before).await {
            Ok(()) => ReloadResponse {
                ok: true,
                raddy_healthy: true,
                error: None,
            },
            Err(err) => ReloadResponse {
                ok: false,
                raddy_healthy: telemetry.check_raddy_healthz(config).await,
                error: Some(format!("{err:#}")),
            },
        };
        telemetry.invalidate_version_cache().await;
        outcome
    }

    async fn deploy_locked(
        &self,
        config: &AgentConfig,
        telemetry: &TelemetryCollector,
        req: DeployRequest,
    ) -> Result<DeployResponse> {
        // 1. Validate every relative file path strictly before touching disk.
        for file in &req.files {
            validate_rel_path(&file.rel_path)?;
        }

        // 2. Validate that requested format matches the active config_path extension so dry-run
        //    validation and live reload always parse with the exact same parser.
        if let Err(msg) = validate_config_format(config, &req.format) {
            return Ok(DeployResponse {
                ok: false,
                stage: "validate".to_owned(),
                dry_run: req.dry_run,
                rolled_back: false,
                active_config_sha256: sha256_file(&config.config_path).await,
                stdout: String::new(),
                stderr: msg.clone(),
                error: Some(msg),
            });
        }

        let config_dir = config.config_dir()?;
        let live_managed_dir = config.managed_dir_path()?;
        tokio::fs::create_dir_all(&config_dir)
            .await
            .with_context(|| format!("could not create config dir {}", config_dir.display()))?;

        // 3. Build an isolated 0o700 staging directory under config_dir so `raddy validate`
        //    resolves relative paths (`managed/...`) identically to live execution.
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = config_dir.join(format!(".raddy-agent-stage-{}-{seq}", std::process::id()));
        create_dir_private(&stage_dir).await?;
        let stage_cleanup = RemoveDirGuard::new(stage_dir.clone());

        let result = deploy_in_stage(config, telemetry, req, &live_managed_dir, &stage_dir).await;
        stage_cleanup.cleanup().await;
        result
    }
}

async fn deploy_in_stage(
    config: &AgentConfig,
    telemetry: &TelemetryCollector,
    req: DeployRequest,
    live_managed_dir: &Path,
    stage_dir: &Path,
) -> Result<DeployResponse> {
    let stage_managed_dir = stage_dir.join(&config.managed_dir);
    if live_managed_dir.exists() {
        copy_dir_recursive(live_managed_dir, &stage_managed_dir).await?;
    }
    for file in &req.files {
        write_managed_file(&stage_managed_dir, file).await?;
    }

    let staged_config_path = stage_dir.join(staged_config_filename(config));
    write_bytes_with_mode(&staged_config_path, req.content.as_bytes(), 0o644)
        .await
        .with_context(|| {
            format!(
                "could not write staged config {}",
                staged_config_path.display()
            )
        })?;

    // Validate staged config with the local `raddy` binary (scrubbed env, never mutates live files).
    let validation = tokio::time::timeout(
        VALIDATE_TIMEOUT,
        isolated_command(&config.raddy_bin)
            .arg("validate")
            .arg("--config")
            .arg(&staged_config_path)
            .output(),
    )
    .await
    .context("raddy validate timed out")?
    .with_context(|| format!("could not execute {}", config.raddy_bin.display()))?;

    let stdout = String::from_utf8_lossy(&validation.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&validation.stderr).into_owned();
    if !validation.status.success() {
        warn!(
            revision = ?req.revision_id,
            stderr = %stderr.trim(),
            "raddy validate rejected staged configuration"
        );
        return Ok(DeployResponse {
            ok: false,
            stage: "validate".to_owned(),
            dry_run: req.dry_run,
            rolled_back: false,
            active_config_sha256: sha256_file(&config.config_path).await,
            stdout,
            stderr: stderr.clone(),
            error: Some(if stderr.trim().is_empty() {
                format!("raddy validate exited with {}", validation.status)
            } else {
                stderr.trim().to_owned()
            }),
        });
    }

    if req.dry_run {
        return Ok(DeployResponse {
            ok: true,
            stage: "validate".to_owned(),
            dry_run: true,
            rolled_back: false,
            active_config_sha256: sha256_file(&config.config_path).await,
            stdout,
            stderr,
            error: None,
        });
    }

    // Snapshot current live config & touched managed files for automatic rollback.
    let prev_config = match tokio::fs::read(&config.config_path).await {
        Ok(bytes) => {
            let mode = file_mode_or_default(&config.config_path, 0o644).await;
            Some(ConfigSnapshot { bytes, mode })
        }
        Err(_) => None,
    };
    let mut prev_files: Vec<FileSnapshot> = Vec::with_capacity(req.files.len());
    for file in &req.files {
        let live_path = live_managed_dir.join(&file.rel_path);
        let existing = tokio::fs::read(&live_path).await.ok();
        let mode = if file.is_secret {
            0o600
        } else {
            file_mode_or_default(&live_path, 0o644).await
        };
        prev_files.push(FileSnapshot {
            path: live_path,
            existing,
            mode,
        });
    }

    // Atomically swap managed files and main config into live paths, rolling back any partial swap on error.
    let swap_result: Result<()> = async {
        if !req.files.is_empty() {
            tokio::fs::create_dir_all(live_managed_dir).await?;
            for file in &req.files {
                let staged_file = stage_managed_dir.join(&file.rel_path);
                let live_file = live_managed_dir.join(&file.rel_path);
                if let Some(parent) = live_file.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::rename(staged_file, &live_file)
                    .await
                    .with_context(|| {
                        format!("could not swap managed file {}", live_file.display())
                    })?;
            }
        }
        tokio::fs::rename(staged_config_path, &config.config_path)
            .await
            .with_context(|| {
                format!(
                    "could not atomically replace {}",
                    config.config_path.display()
                )
            })?;
        Ok(())
    }
    .await;

    if let Err(err) = swap_result {
        warn!(
            revision = ?req.revision_id,
            error = %format!("{err:#}"),
            "live swap failed; rolling back partially applied files"
        );
        let (rolled_back, error_msg) = match rollback(config, prev_config, prev_files).await {
            Ok(()) => (true, format!("{err:#}")),
            Err(rb_err) => {
                error!(
                    revision = ?req.revision_id,
                    rollback_error = %format!("{rb_err:#}"),
                    "rollback after swap failure failed"
                );
                (false, format!("{err:#}; rollback failed: {rb_err:#}"))
            }
        };
        return Ok(DeployResponse {
            ok: false,
            stage: "swap".to_owned(),
            dry_run: false,
            rolled_back,
            active_config_sha256: sha256_file(&config.config_path).await,
            stdout,
            stderr,
            error: Some(error_msg),
        });
    }

    let new_sha256 = sha256_bytes(req.content.as_bytes());

    // Trigger SIGUSR1 reload and verify Raddy accepted the reload cleanly.
    let before_counts = extract_reload_counts(telemetry.fetch_raddy_metrics(config).await.as_ref());
    let reload_result = async {
        trigger_reload(config).await?;
        verify_reload(config, telemetry, before_counts).await
    }
    .await;

    if let Err(err) = reload_result {
        warn!(
            revision = ?req.revision_id,
            error = %format!("{err:#}"),
            "reload failed; rolling back live configuration"
        );
        let had_prev_config = prev_config.is_some();
        let (rolled_back, error_msg) = match rollback(config, prev_config, prev_files).await {
            Ok(()) => {
                if had_prev_config && let Err(reload_err) = trigger_reload(config).await {
                    warn!(
                        revision = ?req.revision_id,
                        error = %format!("{reload_err:#}"),
                        "post-rollback reload trigger failed"
                    );
                }
                (true, format!("{err:#}"))
            }
            Err(rb_err) => {
                error!(
                    revision = ?req.revision_id,
                    rollback_error = %format!("{rb_err:#}"),
                    "rollback after reload failure failed"
                );
                (false, format!("{err:#}; rollback failed: {rb_err:#}"))
            }
        };
        telemetry.invalidate_version_cache().await;
        return Ok(DeployResponse {
            ok: false,
            stage: "reload".to_owned(),
            dry_run: false,
            rolled_back,
            active_config_sha256: sha256_file(&config.config_path).await,
            stdout,
            stderr,
            error: Some(error_msg),
        });
    }

    telemetry.invalidate_version_cache().await;
    info!(
        revision = ?req.revision_id,
        sha256 = %new_sha256,
        files = req.files.len(),
        "deployed and reloaded Raddy configuration"
    );
    Ok(DeployResponse {
        ok: true,
        stage: "reload".to_owned(),
        dry_run: false,
        rolled_back: false,
        active_config_sha256: Some(new_sha256),
        stdout,
        stderr,
        error: None,
    })
}

impl Default for DeployManager {
    fn default() -> Self {
        Self::new()
    }
}

struct RemoveDirGuard(Option<PathBuf>);

impl RemoveDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    async fn cleanup(mut self) {
        if let Some(path) = self.0.take() {
            let _ = tokio::fs::remove_dir_all(path).await;
        }
    }
}

impl Drop for RemoveDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    let _ = std::fs::remove_dir_all(path);
                });
            } else {
                let _ = std::fs::remove_dir_all(path);
            }
        }
    }
}

pub fn validate_rel_path(rel: &str) -> Result<()> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
        bail!("invalid managed file relative path: {rel:?}");
    }
    let path = Path::new(rel);
    let mut normal_count = 0usize;
    for comp in path.components() {
        match comp {
            Component::Normal(seg) if !seg.is_empty() => normal_count += 1,
            _ => bail!("unsafe path component in managed file path: {rel:?}"),
        }
    }
    if normal_count == 0 {
        bail!("managed file path must not be empty");
    }
    Ok(())
}

pub(crate) fn validate_config_format(
    config: &AgentConfig,
    format: &str,
) -> std::result::Result<(), String> {
    let normalized = format.trim().to_ascii_lowercase();
    let is_json_path = config
        .config_path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    match normalized.as_str() {
        "json" if !is_json_path => Err(format!(
            "config format \"json\" requires RADDY_CONFIG_PATH to end with .json, but agent is configured with {}",
            config.config_path.display()
        )),
        "caddyfile" if is_json_path => Err(format!(
            "config format \"caddyfile\" is incompatible with .json RADDY_CONFIG_PATH ({}); configure a non-.json path such as Raddyfile",
            config.config_path.display()
        )),
        "json" | "caddyfile" => Ok(()),
        _ => Err(format!(
            "unsupported config format {format:?}; expected \"caddyfile\" or \"json\""
        )),
    }
}

fn staged_config_filename(config: &AgentConfig) -> String {
    config
        .config_path
        .file_name()
        .and_then(|n| n.to_str())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| "Raddyfile".to_owned())
}

async fn create_dir_private(path: &Path) -> Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        builder.mode(0o700);
    }
    builder
        .create(path)
        .await
        .with_context(|| format!("could not create staging dir {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .await
            .with_context(|| format!("could not set 0700 mode on {}", path.display()))?;
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn file_mode_or_default(path: &Path, default_mode: u32) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = tokio::fs::metadata(path).await {
            return meta.permissions().mode() & 0o777;
        }
    }
    default_mode
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn write_bytes_with_mode(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        opts.mode(mode);
    }
    let mut file = opts
        .open(path)
        .await
        .with_context(|| format!("could not open {} for writing", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(mode))
            .await
            .with_context(|| format!("could not set permissions on {}", path.display()))?;
    }
    file.write_all(bytes)
        .await
        .with_context(|| format!("could not write {}", path.display()))?;
    file.flush()
        .await
        .with_context(|| format!("could not flush {}", path.display()))?;
    Ok(())
}

async fn atomic_write_file(target: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .with_context(|| format!("path has no parent directory: {}", target.display()))?;
    tokio::fs::create_dir_all(parent)
        .await
        .with_context(|| format!("could not create directory {}", parent.display()))?;
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let tmp_path = parent.join(format!(
        ".{file_name}.raddy-tmp-{}-{seq}",
        std::process::id()
    ));
    if let Err(err) = write_bytes_with_mode(&tmp_path, bytes, mode).await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(err);
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, target).await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(err)
            .with_context(|| format!("could not atomically restore {}", target.display()));
    }
    Ok(())
}

async fn write_managed_file(base_dir: &Path, file: &ManagedFilePayload) -> Result<()> {
    let target = base_dir.join(&file.rel_path);
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mode = if file.is_secret { 0o600 } else { 0o644 };
    write_bytes_with_mode(&target, file.content.as_bytes(), mode).await
}

fn copy_dir_recursive<'a>(
    src: &'a Path,
    dst: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        tokio::fs::create_dir_all(dst).await?;
        let mut entries = tokio::fs::read_dir(src).await?;
        while let Some(entry) = entries.next_entry().await? {
            let ty = entry.file_type().await?;
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&src_path, &dst_path).await?;
            } else if ty.is_file() {
                let bytes = tokio::fs::read(&src_path).await?;
                let mode = file_mode_or_default(&src_path, 0o644).await;
                write_bytes_with_mode(&dst_path, &bytes, mode).await?;
            }
        }
        Ok(())
    })
}

async fn rollback(
    config: &AgentConfig,
    prev_config: Option<ConfigSnapshot>,
    prev_files: Vec<FileSnapshot>,
) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();
    match prev_config {
        Some(snapshot) => {
            if let Err(err) =
                atomic_write_file(&config.config_path, &snapshot.bytes, snapshot.mode).await
            {
                errors.push(format!(
                    "restore config {}: {err:#}",
                    config.config_path.display()
                ));
            }
        }
        None => match tokio::fs::remove_file(&config.config_path).await {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                errors.push(format!(
                    "remove new config {}: {err}",
                    config.config_path.display()
                ));
            }
        },
    }

    for file in prev_files {
        match file.existing {
            Some(bytes) => {
                if let Err(err) = atomic_write_file(&file.path, &bytes, file.mode).await {
                    errors.push(format!("restore file {}: {err:#}", file.path.display()));
                }
            }
            None => match tokio::fs::remove_file(&file.path).await {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    errors.push(format!("remove new file {}: {err}", file.path.display()));
                }
            },
        }
    }

    if !errors.is_empty() {
        bail!("rollback errors: {}", errors.join("; "));
    }
    Ok(())
}

pub(crate) fn parse_safe_pid(raw: &str) -> Result<u32> {
    let pid: u32 = raw
        .trim()
        .parse()
        .with_context(|| format!("invalid PID value {:?}", raw.trim()))?;
    if pid <= 1 || pid == std::process::id() {
        bail!("refusing to signal unsafe PID {pid}");
    }
    Ok(pid)
}

pub(crate) async fn trigger_reload(config: &AgentConfig) -> Result<()> {
    if let Some(cmd) = &config.reload_cmd {
        let status = tokio::time::timeout(
            RELOAD_CMD_TIMEOUT,
            isolated_command("sh").arg("-c").arg(cmd).status(),
        )
        .await
        .context("custom reload command timed out")?
        .context("failed to execute custom reload command")?;
        if !status.success() {
            bail!("custom reload command exited with {status}");
        }
        return Ok(());
    }

    if let Some(pid_file) = &config.raddy_pid_file {
        let raw = tokio::fs::read_to_string(pid_file)
            .await
            .with_context(|| format!("could not read PID file {}", pid_file.display()))?;
        let pid = parse_safe_pid(&raw)
            .with_context(|| format!("unsafe or invalid PID in {}", pid_file.display()))?;
        let status = tokio::time::timeout(
            RELOAD_CMD_TIMEOUT,
            isolated_command("kill")
                .arg("-USR1")
                .arg(pid.to_string())
                .status(),
        )
        .await
        .context("kill -USR1 timed out")?
        .context("failed to execute kill -USR1")?;
        if !status.success() {
            bail!("kill -USR1 {pid} failed with {status}");
        }
        return Ok(());
    }

    // Default bare-metal Linux path: try `systemctl reload raddy`, fall back to `pkill -USR1 -x raddy`.
    if let Ok(Ok(status)) = tokio::time::timeout(
        RELOAD_CMD_TIMEOUT,
        isolated_command("systemctl")
            .args(["reload", "raddy"])
            .status(),
    )
    .await
        && status.success()
    {
        return Ok(());
    }
    let status = tokio::time::timeout(
        RELOAD_CMD_TIMEOUT,
        isolated_command("pkill")
            .args(["-USR1", "-x", "raddy"])
            .status(),
    )
    .await
    .context("pkill -USR1 timed out")?
    .context("failed to signal raddy process via pkill -USR1")?;
    if !status.success() {
        bail!("could not reload raddy via systemctl or pkill -USR1 (exit {status})");
    }
    Ok(())
}

fn extract_reload_counts(metrics: Option<&serde_json::Value>) -> Option<(u64, u64)> {
    let reloads = metrics?.get("reloads")?;
    let ok = reloads.get("ok")?.as_u64()?;
    let err = reloads.get("error")?.as_u64()?;
    Some((ok, err))
}

async fn verify_reload(
    config: &AgentConfig,
    telemetry: &TelemetryCollector,
    before: Option<(u64, u64)>,
) -> Result<()> {
    // If local metrics endpoint was reachable before reload, confirm `reloads.ok` incremented
    // (and fail immediately if `reloads.error` incremented) using progressive backoff polling.
    if let Some((ok_before, err_before)) = before {
        let deadline = tokio::time::Instant::now() + RELOAD_VERIFY_TIMEOUT;
        let mut step = 0usize;
        loop {
            let now = tokio::time::Instant::now();
            if now >= deadline {
                break;
            }
            let delay_ms = RELOAD_POLL_DELAYS_MS.get(step).copied().unwrap_or(100);
            step = step.saturating_add(1);
            let remaining = deadline.saturating_duration_since(now);
            tokio::time::sleep(Duration::from_millis(delay_ms).min(remaining)).await;

            if let Some(metrics) = telemetry.fetch_raddy_metrics(config).await
                && let Some((ok_now, err_now)) = extract_reload_counts(Some(&metrics))
            {
                if err_now > err_before {
                    if let Some(detail) = recent_raddy_reload_error().await {
                        bail!("raddy rejected reload: {detail}");
                    }
                    bail!("raddy rejected the reloaded configuration (reloads.error incremented)");
                }
                if ok_now > ok_before {
                    return Ok(());
                }
            }
        }
        if !telemetry.check_raddy_healthz(config).await {
            bail!("raddy /healthz became unhealthy after SIGUSR1 reload");
        }
        bail!("timed out waiting for raddy reloads.ok metric to increment");
    }

    // No metrics endpoint configured/reachable before reload — give Raddy a brief moment and check healthz.
    tokio::time::sleep(Duration::from_millis(25)).await;
    if !telemetry.check_raddy_healthz(config).await {
        warn!(
            metrics_url = %config.metrics_url,
            "local raddy /healthz unreachable after reload (metrics endpoint was also unavailable before reload)"
        );
    }
    Ok(())
}

/// Best-effort extraction of the most recent reload rejection error from systemd's journal
/// so the control panel shows the exact reason (e.g. port bind permission denied, missing cert).
async fn recent_raddy_reload_error() -> Option<String> {
    let output = tokio::time::timeout(
        JOURNALCTL_TIMEOUT,
        isolated_command("journalctl")
            .args([
                "-u",
                "raddy.service",
                "--since",
                "15 seconds ago",
                "-n",
                "16",
                "--no-pager",
                "-o",
                "cat",
            ])
            .output(),
    )
    .await
    .ok()?
    .ok()?;

    if !output.status.success() {
        return None;
    }

    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines().rev() {
        let trimmed = line.trim();
        if trimmed.contains("reload rejected") || trimmed.contains("error=") {
            if let Some((_, after)) = trimmed.split_once("error=") {
                let clean = after.trim();
                if !clean.is_empty() {
                    return Some(clean.to_owned());
                }
            }
            return Some(trimmed.to_owned());
        }
    }
    None
}
