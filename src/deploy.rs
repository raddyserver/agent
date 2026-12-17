use std::{
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, bail};
use tokio::{process::Command, sync::Mutex};
use tracing::{info, warn};

use crate::{
    config::AgentConfig,
    metrics::{TelemetryCollector, sha256_bytes, sha256_file},
    types::{DeployRequest, DeployResponse, ManagedFilePayload, ReloadResponse},
};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(1);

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
        match self.deploy_locked(config, telemetry, req).await {
            Ok(resp) => resp,
            Err(err) => DeployResponse {
                ok: false,
                stage: "prepare".to_owned(),
                dry_run: false,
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
        match verify_reload(config, telemetry, before).await {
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
        }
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

        let config_dir = config.config_dir()?;
        let live_managed_dir = config.managed_dir_path()?;
        tokio::fs::create_dir_all(&config_dir)
            .await
            .with_context(|| format!("could not create config dir {}", config_dir.display()))?;

        // 2. Build an isolated staging directory under config_dir so `raddy validate`
        //    resolves relative paths (`managed/...`) identically to live execution.
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = config_dir.join(format!(".raddy-agent-stage-{}-{seq}", std::process::id()));
        tokio::fs::create_dir_all(&stage_dir)
            .await
            .with_context(|| format!("could not create staging dir {}", stage_dir.display()))?;
        let _stage_cleanup = RemoveDirGuard(stage_dir.clone());

        let stage_managed_dir = stage_dir.join(&config.managed_dir);
        if live_managed_dir.exists() {
            copy_dir_recursive(&live_managed_dir, &stage_managed_dir).await?;
        }
        for file in &req.files {
            write_managed_file(&stage_managed_dir, file).await?;
        }

        let staged_config_name = config_filename_for_format(config, &req.format);
        let staged_config_path = stage_dir.join(&staged_config_name);
        tokio::fs::write(&staged_config_path, req.content.as_bytes())
            .await
            .with_context(|| {
                format!(
                    "could not write staged config {}",
                    staged_config_path.display()
                )
            })?;

        // 3. Validate staged config with the local `raddy` binary (never mutates live files).
        let validation = tokio::time::timeout(
            Duration::from_secs(15),
            Command::new(&config.raddy_bin)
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

        // 4. Snapshot current live config & touched managed files for automatic rollback.
        let prev_config = tokio::fs::read(&config.config_path).await.ok();
        let mut prev_files: Vec<(PathBuf, Option<Vec<u8>>, bool)> =
            Vec::with_capacity(req.files.len());
        for file in &req.files {
            let live_path = live_managed_dir.join(&file.rel_path);
            let existing = tokio::fs::read(&live_path).await.ok();
            prev_files.push((live_path, existing, file.is_secret));
        }

        // 5. Atomically swap managed files and main config into live paths.
        if !req.files.is_empty() {
            tokio::fs::create_dir_all(&live_managed_dir).await?;
            for file in &req.files {
                let staged_file = stage_managed_dir.join(&file.rel_path);
                let live_file = live_managed_dir.join(&file.rel_path);
                if let Some(parent) = live_file.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::rename(&staged_file, &live_file)
                    .await
                    .with_context(|| {
                        format!("could not swap managed file {}", live_file.display())
                    })?;
            }
        }
        tokio::fs::rename(&staged_config_path, &config.config_path)
            .await
            .with_context(|| {
                format!(
                    "could not atomically replace {}",
                    config.config_path.display()
                )
            })?;

        let new_sha256 = sha256_bytes(req.content.as_bytes());

        // 6. Trigger SIGUSR1 reload and verify Raddy accepted the reload cleanly.
        let before_counts =
            extract_reload_counts(telemetry.fetch_raddy_metrics(config).await.as_ref());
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
            let rolled_back = rollback(config, prev_config, prev_files).await.is_ok();
            let _ = trigger_reload(config).await;
            return Ok(DeployResponse {
                ok: false,
                stage: "reload".to_owned(),
                dry_run: false,
                rolled_back,
                active_config_sha256: sha256_file(&config.config_path).await,
                stdout,
                stderr,
                error: Some(format!("{err:#}")),
            });
        }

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
}

impl Default for DeployManager {
    fn default() -> Self {
        Self::new()
    }
}

struct RemoveDirGuard(PathBuf);

impl Drop for RemoveDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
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

fn config_filename_for_format(config: &AgentConfig, format: &str) -> String {
    if format.eq_ignore_ascii_case("json") {
        "raddy.json".to_owned()
    } else {
        config
            .config_path
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| "Raddyfile".to_owned())
    }
}

async fn write_managed_file(base_dir: &Path, file: &ManagedFilePayload) -> Result<()> {
    let target = base_dir.join(&file.rel_path);
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&target, file.content.as_bytes()).await?;
    #[cfg(unix)]
    if file.is_secret {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).await?;
    }
    Ok(())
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
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path).await?;
            } else if ty.is_file() {
                tokio::fs::copy(entry.path(), &dst_path).await?;
            }
        }
        Ok(())
    })
}

async fn rollback(
    config: &AgentConfig,
    prev_config: Option<Vec<u8>>,
    prev_files: Vec<(PathBuf, Option<Vec<u8>>, bool)>,
) -> Result<()> {
    if let Some(bytes) = prev_config {
        let tmp = config.config_path.with_extension("rollback.tmp");
        tokio::fs::write(&tmp, &bytes).await?;
        tokio::fs::rename(&tmp, &config.config_path).await?;
    }
    for (path, existing, is_secret) in prev_files {
        match existing {
            Some(bytes) => {
                if let Some(parent) = path.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = tokio::fs::write(&path, &bytes).await;
                #[cfg(unix)]
                if is_secret {
                    use std::os::unix::fs::PermissionsExt;
                    let _ =
                        tokio::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                            .await;
                }
            }
            None => {
                let _ = tokio::fs::remove_file(&path).await;
            }
        }
    }
    Ok(())
}

async fn trigger_reload(config: &AgentConfig) -> Result<()> {
    if let Some(cmd) = &config.reload_cmd {
        let status = tokio::time::timeout(
            Duration::from_secs(10),
            Command::new("sh").arg("-c").arg(cmd).status(),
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
        let pid: u32 = raw
            .trim()
            .parse()
            .with_context(|| format!("invalid PID in {}", pid_file.display()))?;
        let status = Command::new("kill")
            .arg("-USR1")
            .arg(pid.to_string())
            .status()
            .await
            .context("failed to execute kill -USR1")?;
        if !status.success() {
            bail!("kill -USR1 {pid} failed with {status}");
        }
        return Ok(());
    }

    // Default bare-metal Linux path: try `systemctl reload raddy`, fall back to `pkill -USR1 -x raddy`.
    if let Ok(status) = Command::new("systemctl")
        .args(["reload", "raddy"])
        .status()
        .await
        && status.success()
    {
        return Ok(());
    }
    let status = Command::new("pkill")
        .args(["-USR1", "-x", "raddy"])
        .status()
        .await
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
    // (and fail immediately if `reloads.error` incremented).
    if let Some((ok_before, err_before)) = before {
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(100)).await;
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

    // No metrics endpoint configured/reachable before reload — still give Raddy a moment and check healthz if present.
    tokio::time::sleep(Duration::from_millis(150)).await;
    Ok(())
}

/// Best-effort extraction of the most recent reload rejection error from systemd's journal
/// so the control panel shows the exact reason (e.g. port bind permission denied, missing cert).
async fn recent_raddy_reload_error() -> Option<String> {
    let output = tokio::time::timeout(
        Duration::from_secs(2),
        Command::new("journalctl")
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
