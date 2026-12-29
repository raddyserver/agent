use std::{
    collections::HashSet,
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
pub const MAX_MANAGED_FILES: usize = 1024;
pub const MIN_FREE_DISK_HEADROOM_BYTES: u64 = 4 * 1024 * 1024;

const VALIDATE_TIMEOUT: Duration = Duration::from_secs(15);
const RELOAD_CMD_TIMEOUT: Duration = Duration::from_secs(15);
const JOURNALCTL_TIMEOUT: Duration = Duration::from_secs(2);
const RELOAD_VERIFY_TIMEOUT: Duration = Duration::from_secs(3);
const RELOAD_IN_PROGRESS_MAX_TIMEOUT: Duration = Duration::from_secs(90);
const RELOAD_POLL_DELAYS_MS: &[u64] = &[5, 10, 15, 25, 50, 100];
const MAX_SCRUB_FILE_BYTES: u64 = 16 * 1024 * 1024;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TargetOwner {
    pub uid: u32,
    pub gid: u32,
}

impl TargetOwner {
    fn secret_file_mode(self) -> u32 {
        if self.uid == 0 && self.gid != 0 {
            0o640
        } else {
            0o600
        }
    }
}

struct ConfigSnapshot {
    bytes: Vec<u8>,
    mode: u32,
    owner: Option<TargetOwner>,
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
        let Ok(_guard) = self.lock.try_lock() else {
            return DeployResponse {
                ok: false,
                stage: "busy".to_owned(),
                dry_run: req.dry_run,
                rolled_back: false,
                active_config_sha256: sha256_file(&config.config_path).await,
                stdout: String::new(),
                stderr: String::new(),
                error: Some("another deploy or reload operation is already in progress".to_owned()),
            };
        };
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
        let Ok(_guard) = self.lock.try_lock() else {
            return ReloadResponse {
                ok: false,
                raddy_healthy: telemetry.check_raddy_healthz(config).await,
                error: Some("another deploy or reload operation is already in progress".to_owned()),
                busy: true,
            };
        };
        let before = extract_reload_counts(telemetry.fetch_raddy_metrics(config).await.as_ref());
        if let Err(err) = trigger_reload(config).await {
            return ReloadResponse {
                ok: false,
                raddy_healthy: telemetry.check_raddy_healthz(config).await,
                error: Some(format!("{err:#}")),
                busy: false,
            };
        }
        let outcome = match verify_reload(config, telemetry, before).await {
            Ok(()) => ReloadResponse {
                ok: true,
                raddy_healthy: true,
                error: None,
                busy: false,
            },
            Err(err) => ReloadResponse {
                ok: false,
                raddy_healthy: telemetry.check_raddy_healthz(config).await,
                error: Some(format!("{err:#}")),
                busy: false,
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
        // 1. Validate file count and every relative file path strictly before touching disk.
        validate_managed_file_set(&req.files)?;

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
        let config_dir_existed = tokio::fs::symlink_metadata(&config_dir).await.is_ok();
        tokio::fs::create_dir_all(&config_dir)
            .await
            .with_context(|| format!("could not create config dir {}", config_dir.display()))?;

        // Detect service ownership when running as root so staged files/dirs never break User=raddy.
        let target_owner = detect_target_owner(&config_dir, &config.config_path).await;
        ensure_config_dir_accessible(&config_dir, config_dir_existed, target_owner).await?;

        // 3. Pre-flight statvfs free disk space check on config_dir before staging files.
        ensure_sufficient_disk_space(&config_dir, &req).await?;

        // 4. Build an isolated 0o700 staging directory under config_dir with a compact prefix
        //    (`.ras-<pid>-<seq>`) so `raddy validate` resolves relative paths (`managed/...`,
        //    `unix/...`) identically to live execution without inflating `sun_path` budgets.
        let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
        let stage_dir = config_dir.join(format!(".ras-{:x}-{seq:x}", std::process::id()));
        create_dir_private(&stage_dir).await?;
        let stage_cleanup = RemoveDirGuard::new(stage_dir.clone());

        let result = deploy_in_stage(
            config,
            telemetry,
            req,
            &config_dir,
            &live_managed_dir,
            &stage_dir,
            target_owner,
        )
        .await;
        stage_cleanup.cleanup().await;
        let _ = fsync_dir(&config_dir).await;
        result
    }
}

async fn deploy_in_stage(
    config: &AgentConfig,
    telemetry: &TelemetryCollector,
    req: DeployRequest,
    config_dir: &Path,
    live_managed_dir: &Path,
    stage_dir: &Path,
    target_owner: Option<TargetOwner>,
) -> Result<DeployResponse> {
    // Build a clean-slate `managed/` directory strictly from `req.files`:
    // detached, renamed, or deleted files and revoked TLS private keys are never carried forward.
    let stage_managed_dir = stage_dir.join(&config.managed_dir);
    create_dir_with_mode_and_owner(&stage_managed_dir, 0o750, target_owner).await?;
    for file in &req.files {
        write_managed_file(&stage_managed_dir, file, target_owner).await?;
    }
    sync_dir_tree(&stage_managed_dir).await?;

    let staged_filename = staged_config_filename(config);
    let staged_config_path = stage_dir.join(&staged_filename);
    write_bytes_with_mode(
        &staged_config_path,
        req.content.as_bytes(),
        0o644,
        target_owner,
    )
    .await
    .with_context(|| {
        format!(
            "could not write staged config {}",
            staged_config_path.display()
        )
    })?;
    fsync_dir(stage_dir).await?;

    // Snapshot current live config before running `raddy validate` so rollback always knows the
    // exact pre-deploy bytes/mode/owner even if an external process mutates `config_path` mid-flight.
    let prev_config = if req.dry_run {
        None
    } else {
        match tokio::fs::read(&config.config_path).await {
            Ok(bytes) => {
                let mode = file_mode_or_default(&config.config_path, 0o644).await;
                let owner = path_owner(&config.config_path).await.or(target_owner);
                let backup_cfg = stage_dir.join(".prev-config-backup");
                write_bytes_with_mode(&backup_cfg, &bytes, 0o600, None).await?;
                Some(ConfigSnapshot { bytes, mode, owner })
            }
            Err(_) => None,
        }
    };

    // Validate staged config with the local `raddy` binary (scrubbed env, never mutates live files).
    // Pass the relative filename inside `current_dir(stage_dir)` so relative `unix/...` socket
    // listener paths are not prefixed with `stage_dir` during `sun_path` length validation.
    let validation = tokio::time::timeout(
        VALIDATE_TIMEOUT,
        isolated_command(&config.raddy_bin)
            .current_dir(stage_dir)
            .arg("validate")
            .arg("--config")
            .arg(staged_filename)
            .output(),
    )
    .await
    .context("raddy validate timed out")?
    .with_context(|| format!("could not execute {}", config.raddy_bin.display()))?;

    let mut stdout = String::from_utf8_lossy(&validation.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&validation.stderr).into_owned();
    if !validation.status.success() {
        // Detect version skew between live `raddy` daemon and `RADDY_BIN` validator only on failure
        // (zero extra subprocesses on healthy polls or successful deploys).
        if let Some(bin_ver) = TelemetryCollector::detect_raddy_binary_version(config).await {
            let norm_bin =
                crate::metrics::normalize_raddy_version(&bin_ver).unwrap_or(bin_ver.clone());
            telemetry
                .cache_validator_version(Some(norm_bin.clone()))
                .await;
            if let Some(live_metrics) = telemetry.fetch_raddy_metrics(config).await
                && let Some(live_ver) =
                    crate::metrics::extract_raddy_version_from_metrics(&live_metrics)
                && live_ver != norm_bin
            {
                let skew_note = format!(
                    "\n[version skew: agent validator RADDY_BIN is {norm_bin}, while live daemon is {live_ver}]"
                );
                stderr.push_str(&skew_note);
                let _ = &mut stdout;
            }
        }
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

    let had_live_managed = tokio::fs::symlink_metadata(live_managed_dir).await.is_ok();
    let should_swap_managed = had_live_managed || !req.files.is_empty();
    let fallback_prev_managed = stage_dir.join(".prev-managed");
    let discarded_new_managed = stage_dir.join(".discarded-managed");
    let mut prev_managed_tree: Option<PathBuf> = None;
    let mut managed_swapped = false;

    // Atomically swap clean-slate managed directory and main config into live paths.
    let swap_result: Result<()> = async {
        if should_swap_managed {
            prev_managed_tree =
                swap_managed_dirs(&stage_managed_dir, live_managed_dir, &fallback_prev_managed)
                    .await?;
            managed_swapped = true;
        }
        tokio::fs::rename(&staged_config_path, &config.config_path)
            .await
            .with_context(|| {
                format!(
                    "could not atomically replace {}",
                    config.config_path.display()
                )
            })?;
        fsync_dir(config_dir).await?;
        Ok(())
    }
    .await;

    if let Err(err) = swap_result {
        warn!(
            revision = ?req.revision_id,
            error = %format!("{err:#}"),
            "live swap failed; rolling back partially applied files"
        );
        let (rolled_back, error_msg) = match rollback(
            config,
            config_dir,
            live_managed_dir,
            prev_config,
            prev_managed_tree.as_deref(),
            managed_swapped,
            &discarded_new_managed,
        )
        .await
        {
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
        let (rolled_back, error_msg) = match rollback(
            config,
            config_dir,
            live_managed_dir,
            prev_config,
            prev_managed_tree.as_deref(),
            managed_swapped,
            &discarded_new_managed,
        )
        .await
        {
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

    // Reload verified: securely scrub & unlink old snapshot files (including detached secrets)
    // before returning success.
    if let Some(prev_tree) = prev_managed_tree.as_deref() {
        let _ = secure_scrub_and_remove_tree(prev_tree).await;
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
            let _ = secure_scrub_and_remove_tree(&path).await;
        }
    }
}

impl Drop for RemoveDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn_blocking(move || {
                    scrub_and_remove_tree_sync(&path);
                });
            } else {
                scrub_and_remove_tree_sync(&path);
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

pub(crate) fn validate_managed_file_set(files: &[ManagedFilePayload]) -> Result<()> {
    if files.len() > MAX_MANAGED_FILES {
        bail!(
            "too many managed files in deploy payload ({}, max {})",
            files.len(),
            MAX_MANAGED_FILES
        );
    }
    let mut seen_files: HashSet<PathBuf> = HashSet::with_capacity(files.len());
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    for file in files {
        validate_rel_path(&file.rel_path)?;
        let normalized: PathBuf = Path::new(&file.rel_path).components().collect();
        if !seen_files.insert(normalized.clone()) {
            bail!(
                "duplicate managed file path in payload: {:?}",
                file.rel_path
            );
        }
        if seen_dirs.contains(&normalized) {
            bail!(
                "managed file path {:?} conflicts with a managed directory path",
                file.rel_path
            );
        }
        let mut cursor = normalized.as_path();
        while let Some(parent) = cursor.parent() {
            if parent.as_os_str().is_empty() {
                break;
            }
            if seen_files.contains(parent) {
                bail!(
                    "managed directory {:?} conflicts with managed file path",
                    parent
                );
            }
            seen_dirs.insert(parent.to_path_buf());
            cursor = parent;
        }
    }
    Ok(())
}

pub(crate) fn check_disk_space_budget(
    avail_bytes: u64,
    payload_bytes: u64,
    file_count: usize,
) -> Result<()> {
    if file_count > MAX_MANAGED_FILES {
        bail!("too many managed files in deploy payload ({file_count}, max {MAX_MANAGED_FILES})");
    }
    let required_bytes = payload_bytes
        .saturating_mul(2)
        .saturating_add(MIN_FREE_DISK_HEADROOM_BYTES);
    if avail_bytes < required_bytes {
        bail!(
            "insufficient free disk space: {avail_bytes} bytes available, at least {required_bytes} bytes required"
        );
    }
    Ok(())
}

fn estimate_payload_disk_bytes(req: &DeployRequest) -> u64 {
    let round_4k = |n: usize| -> u64 {
        let b = (n as u64).max(4096);
        b.div_ceil(4096).saturating_mul(4096)
    };
    let mut total = round_4k(req.content.len());
    for file in &req.files {
        total = total.saturating_add(round_4k(file.content.len()));
    }
    total
}

async fn ensure_sufficient_disk_space(config_dir: &Path, req: &DeployRequest) -> Result<()> {
    let payload_bytes = estimate_payload_disk_bytes(req);
    #[cfg(unix)]
    {
        let dir = config_dir.to_path_buf();
        let avail_bytes = tokio::task::spawn_blocking(move || query_statvfs_avail_bytes(&dir))
            .await
            .context("statvfs task panicked")?
            .with_context(|| {
                format!(
                    "could not check free disk space on {}",
                    config_dir.display()
                )
            })?;
        check_disk_space_budget(avail_bytes, payload_bytes, req.files.len())
            .with_context(|| format!("disk space check failed for {}", config_dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = config_dir;
        check_disk_space_budget(u64::MAX, payload_bytes, req.files.len())?;
    }
    Ok(())
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn query_statvfs_avail_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let mut stat = unsafe { std::mem::zeroed::<libc::statvfs>() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let block_size = if (stat.f_frsize as u64) > 0 {
        stat.f_frsize as u64
    } else {
        stat.f_bsize as u64
    };
    Ok((stat.f_bavail as u64).saturating_mul(block_size))
}

pub(crate) fn select_target_owner(
    euid: u32,
    config_dir_owner: Option<(u32, u32)>,
    config_file_owner: Option<(u32, u32)>,
    raddy_user: Option<(u32, u32)>,
) -> Option<TargetOwner> {
    if euid != 0 {
        return None;
    }
    if let Some((uid, gid)) = config_dir_owner
        && uid != 0
    {
        return Some(TargetOwner { uid, gid });
    }
    if let Some((uid, gid)) = config_file_owner
        && uid != 0
    {
        return Some(TargetOwner { uid, gid });
    }
    if let Some((r_uid, r_gid)) = raddy_user {
        let gid = config_dir_owner
            .map(|(_, g)| g)
            .filter(|&g| g != 0)
            .unwrap_or(r_gid);
        return Some(TargetOwner { uid: r_uid, gid });
    }
    if let Some((0, gid)) = config_dir_owner
        && gid != 0
    {
        return Some(TargetOwner { uid: 0, gid });
    }
    None
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn detect_target_owner(config_dir: &Path, config_path: &Path) -> Option<TargetOwner> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            return None;
        }
        let dir_owner = tokio::fs::metadata(config_dir)
            .await
            .ok()
            .map(|m| (m.uid(), m.gid()));
        let file_owner = tokio::fs::metadata(config_path)
            .await
            .ok()
            .map(|m| (m.uid(), m.gid()));
        let raddy_user = tokio::task::spawn_blocking(|| lookup_system_user("raddy"))
            .await
            .ok()
            .flatten();
        select_target_owner(euid, dir_owner, file_owner, raddy_user)
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn path_owner(path: &Path) -> Option<TargetOwner> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if unsafe { libc::geteuid() } != 0 {
            return None;
        }
        let meta = tokio::fs::metadata(path).await.ok()?;
        Some(TargetOwner {
            uid: meta.uid(),
            gid: meta.gid(),
        })
    }
    #[cfg(not(unix))]
    {
        None
    }
}

#[cfg(unix)]
fn lookup_system_user(name: &str) -> Option<(u32, u32)> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut pwd = unsafe { std::mem::zeroed::<libc::passwd>() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let mut buf = vec![0 as libc::c_char; 4096];
    loop {
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == 0 {
            if result.is_null() {
                return None;
            }
            return Some((pwd.pw_uid, pwd.pw_gid));
        }
        if rc == libc::ERANGE && buf.len() < 1024 * 1024 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        return None;
    }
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
    create_dir_with_mode_and_owner(path, 0o700, None).await
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn create_dir_with_mode_and_owner(
    path: &Path,
    mode: u32,
    owner: Option<TargetOwner>,
) -> Result<()> {
    let mut builder = tokio::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        builder.mode(mode);
    }
    builder
        .create(path)
        .await
        .with_context(|| format!("could not create directory {}", path.display()))?;
    set_dir_mode_and_owner(path, mode, owner).await
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn ensure_config_dir_accessible(
    config_dir: &Path,
    config_dir_existed: bool,
    target_owner: Option<TargetOwner>,
) -> Result<()> {
    if !config_dir_existed {
        return set_dir_mode_and_owner(config_dir, 0o750, target_owner).await;
    }
    #[cfg(unix)]
    if let Some(target) = target_owner
        && is_non_system_leaf_dir(config_dir)
        && let Ok(meta) = tokio::fs::metadata(config_dir).await
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode() & 0o777;
        let is_raddy_dir = config_dir.file_name() == Some(OsStr::new("raddy"));
        if meta.uid() == 0 && meta.gid() == 0 {
            if is_raddy_dir {
                set_dir_mode_and_owner(config_dir, 0o750, Some(target)).await?;
            } else if (mode & 0o005) != 0o005 {
                set_dir_mode_and_owner(
                    config_dir,
                    mode | 0o050,
                    Some(TargetOwner {
                        uid: 0,
                        gid: target.gid,
                    }),
                )
                .await?;
            }
        } else if meta.uid() == target.uid && (mode & 0o500) != 0o500 {
            tokio::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(mode | 0o750))
                .await
                .with_context(|| format!("could not update mode on {}", config_dir.display()))?;
        } else if meta.gid() == target.gid && (mode & 0o050) != 0o050 {
            tokio::fs::set_permissions(config_dir, std::fs::Permissions::from_mode(mode | 0o050))
                .await
                .with_context(|| format!("could not update mode on {}", config_dir.display()))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_non_system_leaf_dir(path: &Path) -> bool {
    if path.components().count() < 3 {
        return false;
    }
    !matches!(
        path.to_str(),
        Some("/" | "/etc" | "/var" | "/usr" | "/tmp" | "/run" | "/opt" | "/home" | "/root")
    )
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn set_dir_mode_and_owner(path: &Path, mode: u32, owner: Option<TargetOwner>) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Some(target) = owner {
            chown_path(path, target).await?;
        }
        tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .await
            .with_context(|| format!("could not set {:o} mode on {}", mode, path.display()))?;
    }
    Ok(())
}

#[cfg(unix)]
async fn chown_path(path: &Path, owner: TargetOwner) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> std::io::Result<()> {
        let c_path = std::ffi::CString::new(p.as_os_str().as_bytes())
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
        let rc = unsafe { libc::chown(c_path.as_ptr(), owner.uid, owner.gid) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    })
    .await
    .context("chown task panicked")?
    .with_context(|| format!("could not chown {}", path.display()))
}

#[cfg_attr(not(unix), allow(unused_variables))]
async fn fsync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        let file = tokio::fs::File::open(dir)
            .await
            .with_context(|| format!("could not open directory {} for fsync", dir.display()))?;
        file.sync_all()
            .await
            .with_context(|| format!("could not fsync directory {}", dir.display()))?;
    }
    Ok(())
}

fn sync_dir_tree<'a>(
    root: &'a Path,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send + 'a>> {
    Box::pin(async move {
        let mut entries = tokio::fs::read_dir(root)
            .await
            .with_context(|| format!("could not read staged directory {}", root.display()))?;
        while let Some(entry) = entries.next_entry().await? {
            if entry.file_type().await?.is_dir() {
                sync_dir_tree(&entry.path()).await?;
            }
        }
        fsync_dir(root).await
    })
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
async fn write_bytes_with_mode(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    owner: Option<TargetOwner>,
) -> Result<()> {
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
        use std::os::unix::{fs::PermissionsExt, io::AsRawFd};
        if let Some(target) = owner {
            let fd = file.as_raw_fd();
            let rc = unsafe { libc::fchown(fd, target.uid, target.gid) };
            if rc != 0 {
                return Err(std::io::Error::last_os_error())
                    .with_context(|| format!("could not fchown {}", path.display()));
            }
        }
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
    file.sync_all()
        .await
        .with_context(|| format!("could not fsync {}", path.display()))?;
    Ok(())
}

async fn atomic_write_file(
    target: &Path,
    bytes: &[u8],
    mode: u32,
    owner: Option<TargetOwner>,
) -> Result<()> {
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
    if let Err(err) = write_bytes_with_mode(&tmp_path, bytes, mode, owner).await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(err);
    }
    if let Err(err) = tokio::fs::rename(&tmp_path, target).await {
        let _ = tokio::fs::remove_file(tmp_path).await;
        return Err(err)
            .with_context(|| format!("could not atomically restore {}", target.display()));
    }
    fsync_dir(parent).await?;
    Ok(())
}

async fn write_managed_file(
    base_dir: &Path,
    file: &ManagedFilePayload,
    owner: Option<TargetOwner>,
) -> Result<()> {
    let target = base_dir.join(&file.rel_path);
    if let Some(parent) = target.parent()
        && parent != base_dir
    {
        ensure_managed_subdirs(base_dir, parent, owner).await?;
    }
    let mode = if file.is_secret {
        owner.map_or(0o600, TargetOwner::secret_file_mode)
    } else {
        0o644
    };
    write_bytes_with_mode(&target, file.content.as_bytes(), mode, owner).await
}

async fn ensure_managed_subdirs(
    base_dir: &Path,
    leaf_dir: &Path,
    owner: Option<TargetOwner>,
) -> Result<()> {
    let rel = leaf_dir.strip_prefix(base_dir).unwrap_or(leaf_dir);
    let mut current = base_dir.to_path_buf();
    for comp in rel.components() {
        current.push(comp);
        if tokio::fs::symlink_metadata(&current).await.is_err() {
            create_dir_with_mode_and_owner(&current, 0o750, owner).await?;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn try_rename_exchange_sync(a: &Path, b: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let ca = std::ffi::CString::new(a.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let cb = std::ffi::CString::new(b.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let rc = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            ca.as_ptr(),
            libc::AT_FDCWD,
            cb.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

async fn swap_managed_dirs(
    stage_managed_dir: &Path,
    live_managed_dir: &Path,
    fallback_prev_dir: &Path,
) -> Result<Option<PathBuf>> {
    let live_exists = tokio::fs::symlink_metadata(live_managed_dir).await.is_ok();
    if !live_exists {
        tokio::fs::rename(stage_managed_dir, live_managed_dir)
            .await
            .with_context(|| {
                format!(
                    "could not activate staged managed directory {}",
                    live_managed_dir.display()
                )
            })?;
        return Ok(None);
    }

    #[cfg(target_os = "linux")]
    {
        let stage_p = stage_managed_dir.to_path_buf();
        let live_p = live_managed_dir.to_path_buf();
        match tokio::task::spawn_blocking(move || try_rename_exchange_sync(&stage_p, &live_p))
            .await
            .context("renameat2 task panicked")?
        {
            Ok(()) => return Ok(Some(stage_managed_dir.to_path_buf())),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOSYS | libc::EINVAL | libc::EXDEV)
                ) => {}
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "could not atomically exchange managed directory {}",
                        live_managed_dir.display()
                    )
                });
            }
        }
    }

    tokio::fs::rename(live_managed_dir, fallback_prev_dir)
        .await
        .with_context(|| {
            format!(
                "could not move live managed directory {} to rollback snapshot",
                live_managed_dir.display()
            )
        })?;
    if let Err(err) = tokio::fs::rename(stage_managed_dir, live_managed_dir).await {
        let _ = tokio::fs::rename(fallback_prev_dir, live_managed_dir).await;
        return Err(err).with_context(|| {
            format!(
                "could not activate staged managed directory {}",
                live_managed_dir.display()
            )
        });
    }
    Ok(Some(fallback_prev_dir.to_path_buf()))
}

async fn restore_managed_dir(
    live_managed_dir: &Path,
    prev_managed_tree: Option<&Path>,
    managed_swapped: bool,
    discarded_new_dir: &Path,
) -> Result<()> {
    if !managed_swapped {
        return Ok(());
    }
    match prev_managed_tree {
        Some(prev_path) => {
            #[cfg(target_os = "linux")]
            if tokio::fs::symlink_metadata(live_managed_dir).await.is_ok() {
                let prev_p = prev_path.to_path_buf();
                let live_p = live_managed_dir.to_path_buf();
                if let Ok(Ok(())) =
                    tokio::task::spawn_blocking(move || try_rename_exchange_sync(&prev_p, &live_p))
                        .await
                {
                    return Ok(());
                }
            }
            if tokio::fs::symlink_metadata(live_managed_dir).await.is_ok() {
                tokio::fs::rename(live_managed_dir, discarded_new_dir)
                    .await
                    .with_context(|| {
                        format!(
                            "could not move rejected managed directory {}",
                            live_managed_dir.display()
                        )
                    })?;
            }
            tokio::fs::rename(prev_path, live_managed_dir)
                .await
                .with_context(|| {
                    format!(
                        "could not restore previous managed directory {}",
                        live_managed_dir.display()
                    )
                })?;
            Ok(())
        }
        None => {
            if tokio::fs::symlink_metadata(live_managed_dir).await.is_ok() {
                secure_scrub_and_remove_tree(live_managed_dir)
                    .await
                    .with_context(|| {
                        format!(
                            "could not remove newly created managed directory {}",
                            live_managed_dir.display()
                        )
                    })?;
            }
            Ok(())
        }
    }
}

async fn secure_scrub_and_remove_tree(path: &Path) -> Result<()> {
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || scrub_and_remove_tree_sync_res(&target))
        .await
        .context("scrub task panicked")?
}

fn scrub_and_remove_tree_sync(path: &Path) {
    let _ = scrub_and_remove_tree_sync_res(path);
}

fn scrub_and_remove_tree_sync_res(path: &Path) -> Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    if meta.is_dir() {
        scrub_files_in_dir_sync(path);
        std::fs::remove_dir_all(path)
            .with_context(|| format!("could not remove directory {}", path.display()))?;
    } else {
        scrub_single_file_sync(path, &meta);
        std::fs::remove_file(path)
            .with_context(|| format!("could not remove file {}", path.display()))?;
    }
    Ok(())
}

fn scrub_files_in_dir_sync(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() {
            scrub_files_in_dir_sync(&p);
        } else if meta.is_file() {
            scrub_single_file_sync(&p, &meta);
        }
    }
}

fn scrub_single_file_sync(path: &Path, meta: &std::fs::Metadata) {
    use std::io::Write;
    let len = meta.len().min(MAX_SCRUB_FILE_BYTES);
    if len == 0 {
        return;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    if let Ok(mut file) = std::fs::OpenOptions::new().write(true).open(path) {
        let zeros = [0u8; 8192];
        let mut remaining = len as usize;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if file.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
        let _ = file.sync_all();
    }
}

async fn rollback(
    config: &AgentConfig,
    config_dir: &Path,
    live_managed_dir: &Path,
    prev_config: Option<ConfigSnapshot>,
    prev_managed_tree: Option<&Path>,
    managed_swapped: bool,
    discarded_new_dir: &Path,
) -> Result<()> {
    let mut errors: Vec<String> = Vec::new();

    if let Err(err) = restore_managed_dir(
        live_managed_dir,
        prev_managed_tree,
        managed_swapped,
        discarded_new_dir,
    )
    .await
    {
        errors.push(format!(
            "restore managed directory {}: {err:#}",
            live_managed_dir.display()
        ));
    }

    match prev_config {
        Some(snapshot) => {
            if let Err(err) = atomic_write_file(
                &config.config_path,
                &snapshot.bytes,
                snapshot.mode,
                snapshot.owner,
            )
            .await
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

    let _ = fsync_dir(config_dir).await;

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

    // Prefer signaling the exact live PID listening on `metrics.sock` (`SO_PEERCRED` on Linux)
    // so `SIGUSR1` never collides across old draining + new active PIDs during `SIGUSR2` upgrades.
    #[cfg(target_os = "linux")]
    if let Some(peer_pid) = crate::metrics::detect_unix_metrics_peer_pid(config).await {
        let rc = unsafe { libc::kill(peer_pid as libc::pid_t, libc::SIGUSR1) };
        if rc == 0 {
            return Ok(());
        }
    }

    let running_as_root = is_effective_root();
    if running_as_root {
        // Root bare-metal path: prefer `systemctl reload raddy`, fall back to `pkill -USR1 -x raddy`.
        if try_systemctl_reload().await {
            return Ok(());
        }
        if try_pkill_usr1().await? {
            return Ok(());
        }
    } else {
        // Non-root path (Docker `USER 10001` or systemd `User=raddy`): signal same-UID `raddy`
        // directly via `pkill -USR1 -x raddy` without triggering Polkit prompts, falling back
        // to non-interactive `systemctl --no-ask-password reload raddy` only if `pkill` fails.
        if try_pkill_usr1().await? {
            return Ok(());
        }
        if try_systemctl_reload().await {
            return Ok(());
        }
    }
    bail!("could not reload raddy via pkill -USR1 or systemctl")
}

fn is_effective_root() -> bool {
    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

async fn try_systemctl_reload() -> bool {
    matches!(
        tokio::time::timeout(
            RELOAD_CMD_TIMEOUT,
            isolated_command("systemctl")
                .args(["--no-ask-password", "reload", "raddy"])
                .status(),
        )
        .await,
        Ok(Ok(status)) if status.success()
    )
}

async fn try_pkill_usr1() -> Result<bool> {
    let status = tokio::time::timeout(
        RELOAD_CMD_TIMEOUT,
        isolated_command("pkill")
            .args(["-USR1", "-x", "raddy"])
            .status(),
    )
    .await
    .context("pkill -USR1 timed out")?
    .context("failed to signal raddy process via pkill -USR1")?;
    Ok(status.success())
}

#[cfg(unix)]
async fn check_pid_file_alive(config: &AgentConfig) -> Result<()> {
    let Some(pid_file) = &config.raddy_pid_file else {
        return Ok(());
    };
    let raw = tokio::fs::read_to_string(pid_file)
        .await
        .with_context(|| format!("could not read PID file {}", pid_file.display()))?;
    let pid = parse_safe_pid(&raw)?;
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EPERM) {
        return Ok(());
    }
    bail!("raddy process {pid} is no longer running after reload ({err})")
}

#[cfg(not(unix))]
async fn check_pid_file_alive(_config: &AgentConfig) -> Result<()> {
    Ok(())
}

pub(crate) async fn is_raddy_process_alive(config: &AgentConfig) -> bool {
    if config.raddy_pid_file.is_some() {
        return check_pid_file_alive(config).await.is_ok();
    }
    #[cfg(unix)]
    {
        matches!(
            tokio::time::timeout(
                Duration::from_secs(2),
                isolated_command("pgrep").args(["-x", "raddy"]).status(),
            )
            .await,
            Ok(Ok(status)) if status.success()
        )
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Zero-scrubs and removes any stale `.ras-*` / `.raddy-agent-stage-*` directories or
/// `.*.raddy-tmp-*` files left behind in `config_dir` after an abrupt process crash
/// (`SIGKILL` / `panic = "abort"` / power loss).
pub async fn cleanup_stale_staging_artifacts(config: &AgentConfig) {
    let Ok(config_dir) = config.config_dir() else {
        return;
    };
    let Ok(mut entries) = tokio::fs::read_dir(&config_dir).await else {
        return;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let is_stale_stage =
            name_str.starts_with(".ras-") || name_str.starts_with(".raddy-agent-stage-");
        let is_stale_tmp = name_str.starts_with('.') && name_str.contains(".raddy-tmp-");
        if is_stale_stage || is_stale_tmp {
            let path = entry.path();
            if let Err(err) = secure_scrub_and_remove_tree(&path).await {
                warn!(
                    path = %path.display(),
                    error = %format_args!("{err:#}"),
                    "could not clean up stale staging artifact on startup"
                );
            } else {
                info!(path = %path.display(), "scrubbed and removed stale staging artifact on startup");
            }
        }
    }
}

fn extract_reload_counts(metrics: Option<&serde_json::Value>) -> Option<(u64, u64)> {
    let reloads = metrics?.get("reloads")?;
    let ok = reloads.get("ok")?.as_u64()?;
    let err = reloads.get("error")?.as_u64()?;
    Some((ok, err))
}

fn extract_reload_in_progress(metrics: &serde_json::Value) -> bool {
    metrics
        .get("reloads")
        .and_then(|r| r.get("in_progress"))
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}

fn extract_metrics_reload_error(metrics: &serde_json::Value) -> Option<String> {
    metrics
        .get("reloads")
        .and_then(|r| r.get("last_error"))
        .and_then(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

async fn verify_reload(
    config: &AgentConfig,
    telemetry: &TelemetryCollector,
    before: Option<(u64, u64)>,
) -> Result<()> {
    if config.is_metrics_disabled() {
        tokio::time::sleep(Duration::from_millis(25)).await;
        check_pid_file_alive(config).await?;
        return Ok(());
    }

    let allow_journalctl = config.reload_cmd.is_none() && config.raddy_pid_file.is_none();
    let started = tokio::time::Instant::now();
    let mut deadline = started + RELOAD_VERIFY_TIMEOUT;
    let max_deadline = started + RELOAD_IN_PROGRESS_MAX_TIMEOUT;
    let mut step = 0usize;
    let mut saw_metrics = false;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let delay_ms = RELOAD_POLL_DELAYS_MS.get(step).copied().unwrap_or(100);
        step = step.saturating_add(1);
        let remaining = deadline.saturating_duration_since(now);
        tokio::time::sleep(Duration::from_millis(delay_ms).min(remaining)).await;

        check_pid_file_alive(config).await?;

        if let Some(metrics) = telemetry.fetch_raddy_metrics(config).await
            && let Some((ok_now, err_now)) = extract_reload_counts(Some(&metrics))
        {
            saw_metrics = true;
            if extract_reload_in_progress(&metrics) {
                let extended =
                    (tokio::time::Instant::now() + RELOAD_VERIFY_TIMEOUT).min(max_deadline);
                if extended > deadline {
                    deadline = extended;
                }
            }
            match before {
                Some((ok_before, err_before)) => {
                    if err_now > err_before || (ok_now < ok_before && err_now > 0) {
                        if let Some(detail) = extract_metrics_reload_error(&metrics) {
                            bail!("raddy rejected reload: {detail}");
                        }
                        if allow_journalctl && let Some(detail) = recent_raddy_reload_error().await
                        {
                            bail!("raddy rejected reload: {detail}");
                        }
                        bail!(
                            "raddy rejected the reloaded configuration (reloads.error incremented from {err_before} to {err_now})"
                        );
                    }
                    if ok_now > ok_before && telemetry.check_raddy_healthz(config).await {
                        return Ok(());
                    }
                }
                None => {
                    if err_now > 0 {
                        if let Some(detail) = extract_metrics_reload_error(&metrics) {
                            bail!("raddy rejected reload: {detail}");
                        }
                        if allow_journalctl && let Some(detail) = recent_raddy_reload_error().await
                        {
                            bail!("raddy rejected reload: {detail}");
                        }
                        bail!(
                            "raddy reported reload errors after SIGUSR1 (reloads.error = {err_now})"
                        );
                    }
                    if ok_now > 0 && telemetry.check_raddy_healthz(config).await {
                        return Ok(());
                    }
                }
            }
        }
    }

    if allow_journalctl && let Some(detail) = recent_raddy_reload_error().await {
        bail!("raddy rejected reload: {detail}");
    }
    if !saw_metrics {
        bail!(
            "could not verify reload: raddy metrics endpoint ({}) is unreachable",
            config.metrics_url
        );
    }
    if !telemetry.check_raddy_healthz(config).await {
        bail!("raddy /healthz became unhealthy after SIGUSR1 reload");
    }
    bail!("timed out waiting for raddy reloads.ok metric to increment and /healthz to pass")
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
                "-4s",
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
