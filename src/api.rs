use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
};

use crate::{
    config::AgentConfig,
    deploy::DeployManager,
    metrics::{TelemetryCollector, sha256_bytes, sha256_file},
    types::{
        ConfigResponse, DeployRequest, DeployResponse, HealthResponse, MetricsResponse,
        ReloadResponse,
    },
};

pub struct AppState {
    pub config: AgentConfig,
    pub telemetry: TelemetryCollector,
    pub deploy: DeployManager,
}

/// Match raddy-panel's 10 MiB request body limit so multi-file/cert deploys > 2 MiB succeed
/// while oversized payloads are rejected cleanly with 413 Payload Too Large.
pub const MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/v1/health", get(health))
        .route("/v1/status", get(health))
        .route("/v1/metrics", get(metrics))
        .route("/v1/config", get(read_config))
        .route("/v1/validate", post(validate))
        .route("/v1/deploy", post(deploy))
        .route("/v1/reload", post(reload))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn health(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let (raddy_healthy, raddy_version, validator_raddy_version, active_config_sha256) = tokio::join!(
        state.telemetry.check_raddy_healthz(&state.config),
        state.telemetry.raddy_version(&state.config),
        state.telemetry.cached_validator_raddy_version(),
        sha256_file(&state.config.config_path),
    );
    Json(HealthResponse {
        ok: true,
        agent_version: env!("CARGO_PKG_VERSION").to_owned(),
        agent_commit: env!("RADDY_AGENT_GIT_COMMIT").to_owned(),
        raddy_version,
        validator_raddy_version,
        raddy_healthy,
        active_config_sha256,
        uptime_secs: state.telemetry.uptime_secs(),
    })
}

async fn metrics(State(state): State<Arc<AppState>>) -> Json<MetricsResponse> {
    Json(state.telemetry.collect(&state.config).await)
}

async fn read_config(State(state): State<Arc<AppState>>) -> Json<ConfigResponse> {
    let path = state.config.config_path.display().to_string();
    let within_limit = tokio::fs::metadata(&state.config.config_path)
        .await
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_BODY_BYTES as u64);
    if !within_limit {
        return Json(ConfigResponse {
            path,
            exists: false,
            content: String::new(),
            sha256: None,
        });
    }
    match tokio::fs::read_to_string(&state.config.config_path).await {
        Ok(content) => {
            let sha = sha256_bytes(content.as_bytes());
            Json(ConfigResponse {
                path,
                exists: true,
                content,
                sha256: Some(sha),
            })
        }
        Err(_) => Json(ConfigResponse {
            path,
            exists: false,
            content: String::new(),
            sha256: None,
        }),
    }
}

async fn validate(
    State(state): State<Arc<AppState>>,
    Json(mut req): Json<DeployRequest>,
) -> (StatusCode, Json<DeployResponse>) {
    req.dry_run = true;
    deploy_inner(&state, req).await
}

async fn deploy(
    State(state): State<Arc<AppState>>,
    Json(req): Json<DeployRequest>,
) -> (StatusCode, Json<DeployResponse>) {
    deploy_inner(&state, req).await
}

async fn deploy_inner(state: &AppState, req: DeployRequest) -> (StatusCode, Json<DeployResponse>) {
    let resp = state
        .deploy
        .deploy(&state.config, &state.telemetry, req)
        .await;
    let status = if resp.ok {
        StatusCode::OK
    } else if resp.stage == "busy" {
        StatusCode::CONFLICT
    } else {
        StatusCode::UNPROCESSABLE_ENTITY
    };
    (status, Json(resp))
}

async fn reload(State(state): State<Arc<AppState>>) -> (StatusCode, Json<ReloadResponse>) {
    let resp = state
        .deploy
        .reload_only(&state.config, &state.telemetry)
        .await;
    let status = if resp.ok {
        StatusCode::OK
    } else if resp.busy {
        StatusCode::CONFLICT
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, Json(resp))
}
