pub mod api;
pub mod config;
pub mod deploy;
pub mod metrics;
pub mod tls;
pub mod types;

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder as AutoServerBuilder,
    service::TowerToHyperService,
};
use tokio::{net::TcpListener, sync::Semaphore};
use tracing::{debug, info, warn};

use crate::{
    api::AppState, config::AgentConfig, deploy::DeployManager, metrics::TelemetryCollector,
    tls::build_mtls_acceptor,
};

const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const MAX_CONCURRENT_HANDSHAKES: usize = 64;
const MAX_HANDSHAKES_PER_IP: usize = 16;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const HTTP1_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
const HTTP2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);

struct HandshakeIpGuard {
    table: Arc<Mutex<HashMap<IpAddr, usize>>>,
    ip: IpAddr,
}

impl HandshakeIpGuard {
    fn try_acquire(table: &Arc<Mutex<HashMap<IpAddr, usize>>>, raw_ip: IpAddr) -> Option<Self> {
        let ip = raw_ip.to_canonical();
        let mut map = table.lock().unwrap_or_else(|p| p.into_inner());
        let cur = map.get(&ip).copied().unwrap_or(0);
        if cur >= MAX_HANDSHAKES_PER_IP {
            return None;
        }
        map.insert(ip, cur + 1);
        Some(Self {
            table: Arc::clone(table),
            ip,
        })
    }
}

impl Drop for HandshakeIpGuard {
    fn drop(&mut self) {
        let mut map = self.table.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(cur) = map.get_mut(&self.ip) {
            if *cur <= 1 {
                map.remove(&self.ip);
            } else {
                *cur -= 1;
            }
        }
    }
}

pub async fn serve(config: AgentConfig) -> Result<()> {
    let bundle = config.load_cert_bundle()?;
    let acceptor = build_mtls_acceptor(&bundle)?;
    deploy::cleanup_stale_staging_artifacts(&config).await;
    let listen_addr = config.effective_listen();
    let listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("could not bind agent listener on {listen_addr}"))?;
    info!(listen = %listen_addr, config = %config.config_path.display(), "raddy-agent listening (TLS 1.3 mTLS)");

    let state = Arc::new(AppState {
        config,
        telemetry: TelemetryCollector::new(),
        deploy: DeployManager::new(),
    });
    let app = api::router(state);
    let conn_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let handshake_semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES));
    let handshake_per_ip: Arc<Mutex<HashMap<IpAddr, usize>>> = Arc::new(Mutex::new(HashMap::new()));

    loop {
        tokio::select! {
            _ = shutdown_signal() => {
                info!("raddy-agent shutting down");
                break;
            }
            accepted = listener.accept() => {
                let (tcp, peer) = match accepted {
                    Ok(pair) => pair,
                    Err(err) => {
                        warn!(%err, "agent accept error");
                        continue;
                    }
                };
                let Some(ip_hs_guard) = HandshakeIpGuard::try_acquire(&handshake_per_ip, peer.ip()) else {
                    debug!(%peer, limit = MAX_HANDSHAKES_PER_IP, "per-IP mTLS handshake limit reached; dropping connection");
                    drop(tcp);
                    continue;
                };
                let Ok(hs_permit) = Arc::clone(&handshake_semaphore).try_acquire_owned() else {
                    warn!(%peer, limit = MAX_CONCURRENT_HANDSHAKES, "concurrent mTLS handshake limit reached; dropping connection");
                    drop(tcp);
                    continue;
                };
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let app = app.clone();
                let conn_sem = Arc::clone(&conn_semaphore);
                tokio::spawn(async move {
                    let tls = match tokio::time::timeout(
                        TLS_HANDSHAKE_TIMEOUT,
                        acceptor.accept(tcp),
                    ).await {
                        Ok(Ok(stream)) => stream,
                        Ok(Err(err)) => {
                            debug!(%peer, %err, "mTLS handshake rejected");
                            return;
                        }
                        Err(_) => {
                            debug!(%peer, "mTLS handshake timed out");
                            return;
                        }
                    };
                    drop(ip_hs_guard);
                    drop(hs_permit);
                    let Ok(_permit) = conn_sem.try_acquire_owned() else {
                        warn!(%peer, limit = MAX_CONCURRENT_CONNECTIONS, "authenticated connection limit reached; closing connection");
                        return;
                    };
                    let service = TowerToHyperService::new(app);
                    let mut server_builder = AutoServerBuilder::new(TokioExecutor::new());
                    server_builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(HTTP1_HEADER_READ_TIMEOUT);
                    server_builder
                        .http2()
                        .timer(TokioTimer::new())
                        .keep_alive_interval(Some(HTTP2_KEEPALIVE_INTERVAL))
                        .keep_alive_timeout(HTTP2_KEEPALIVE_TIMEOUT);
                    if let Err(err) = server_builder
                        .serve_connection(TokioIo::new(tls), service)
                        .await
                    {
                        debug!(%peer, %err, "mTLS connection closed");
                    }
                });
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigint = signal(SignalKind::interrupt()).expect("SIGINT handler");
        let mut sigterm = signal(SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = sigint.recv() => {},
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        path::{Path, PathBuf},
        sync::Arc,
        time::Duration,
    };

    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use base64::{Engine, engine::general_purpose::STANDARD};
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, IsCa, Issuer, KeyPair};
    use rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsConnector;
    use tower_service::Service;

    use super::*;
    use crate::{
        config::NodeCertBundle,
        deploy::{
            MIN_FREE_DISK_HEADROOM_BYTES, SAFE_SUBPROCESS_PATH, TargetOwner,
            check_disk_space_budget, parse_safe_pid, select_target_owner, trigger_reload,
            validate_managed_file_set, validate_rel_path,
        },
        types::{
            DeployRequest, DeployResponse, HealthResponse, ManagedFilePayload, ReloadResponse,
        },
    };

    fn write_executable_script(path: &Path, body: &str) {
        std::fs::write(path, body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn test_agent_config(
        fake_raddy: PathBuf,
        cfg_path: PathBuf,
        reload_cmd: Option<String>,
    ) -> AgentConfig {
        let (bundle, _, _, _) = generate_test_pki();
        let encoded = STANDARD.encode(serde_json::to_vec(&bundle).unwrap());
        AgentConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            port: crate::config::OptionalPort(None),
            node_cert: Some(encoded),
            ca_cert: None,
            server_cert: None,
            server_key: None,
            raddy_bin: fake_raddy,
            config_path: cfg_path,
            managed_dir: "managed".to_owned(),
            metrics_url: "off".to_owned(),
            runtime_metrics_socket: PathBuf::new(),
            raddy_pid_file: None,
            reload_cmd,
        }
    }

    fn generate_test_pki() -> (NodeCertBundle, String, String, String) {
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let srv_params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let cli_params = CertificateParams::new(vec!["panel.local".to_owned()]).unwrap();
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let bundle = NodeCertBundle {
            ca_cert_pem: ca_cert.pem(),
            server_cert_pem: srv_cert.pem(),
            server_key_pem: srv_key.serialize_pem(),
        };
        (
            bundle,
            ca_cert.pem(),
            cli_cert.pem(),
            cli_key.serialize_pem(),
        )
    }

    #[test]
    fn rejects_unsafe_managed_file_paths() {
        assert!(validate_rel_path("cidrs/mobile.txt").is_ok());
        assert!(validate_rel_path("cert.pem").is_ok());
        for bad in [
            "",
            "/etc/passwd",
            "../escape.txt",
            "a/../b",
            "a\\b",
            "foo\0bar",
        ] {
            assert!(validate_rel_path(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[tokio::test]
    async fn mtls_rejects_unauthenticated_client_and_accepts_panel_client() {
        let _ = crate::tls::ring_provider().install_default();
        let (bundle, ca_pem, cli_cert_pem, cli_key_pem) = generate_test_pki();
        let acceptor = build_mtls_acceptor(&bundle).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(tcp).await;
                });
            }
        });

        let mut roots = RootCertStore::empty();
        let ca_ders: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(ca_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        roots.add_parsable_certificates(ca_ders);
        let provider = Arc::new(crate::tls::ring_provider());

        // 1. Client WITHOUT client cert MUST fail TLS 1.3 handshake!
        let no_auth_cfg = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let tcp1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let conn1 = TlsConnector::from(Arc::new(no_auth_cfg));
        let sni = ServerName::try_from("127.0.0.1").unwrap();
        let mut s1 = conn1.connect(sni.clone(), tcp1).await.unwrap();
        // In TLS 1.3, server's CertificateRequired alert arrives on first read after Finished.
        let mut buf = [0u8; 16];
        let read_res = tokio::io::AsyncReadExt::read(&mut s1, &mut buf).await;
        assert!(
            read_res.is_err() || matches!(read_res, Ok(0)),
            "unauthenticated client must be rejected by mTLS server"
        );

        // 2. Client WITH Panel-CA-signed cert succeeds!
        let cli_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cli_cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let cli_key = PrivateKeyDer::from_pem_slice(cli_key_pem.as_bytes()).unwrap();
        let auth_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_certs, cli_key)
            .unwrap();
        let tcp2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        let conn2 = TlsConnector::from(Arc::new(auth_cfg));
        let tls2 = conn2
            .connect(sni, tcp2)
            .await
            .expect("valid Panel mTLS client must succeed");
        assert_eq!(
            tls2.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        drop(tls2);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn mtls_accepts_address_independent_internal_node_cert() {
        let _ = crate::tls::ring_provider().install_default();
        let mut ca_params = CertificateParams::new(vec![]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.distinguished_name = DistinguishedName::new();
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);

        let srv_params = CertificateParams::new(vec!["raddy-agent.internal".to_owned()]).unwrap();
        let srv_key = KeyPair::generate().unwrap();
        let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

        let cli_params = CertificateParams::new(vec!["raddy-panel.internal".to_owned()]).unwrap();
        let cli_key = KeyPair::generate().unwrap();
        let cli_cert = cli_params.signed_by(&cli_key, &issuer).unwrap();

        let bundle = NodeCertBundle {
            ca_cert_pem: ca_cert.pem(),
            server_cert_pem: srv_cert.pem(),
            server_key_pem: srv_key.serialize_pem(),
        };
        let acceptor = build_mtls_acceptor(&bundle).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            acceptor.accept(tcp).await.unwrap();
        });

        let mut roots = RootCertStore::empty();
        let ca_ders: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(ca_cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        roots.add_parsable_certificates(ca_ders);
        let cli_certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cli_cert.pem().as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let cli_key_der =
            PrivateKeyDer::from_pem_slice(cli_key.serialize_pem().as_bytes()).unwrap();
        let provider = Arc::new(crate::tls::ring_provider());
        let auth_cfg = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_certs, cli_key_der)
            .unwrap();
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let conn = TlsConnector::from(Arc::new(auth_cfg));
        let sni = ServerName::try_from("raddy-agent.internal").unwrap();
        let tls = conn.connect(sni, tcp).await.expect(
            "address-independent raddy-agent.internal NODE_CERT must succeed over IP socket",
        );
        assert_eq!(
            tls.get_ref().1.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        drop(tls);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn staged_deploy_validates_applies_and_rolls_back_on_reload_failure() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        std::fs::write(&cfg_path, "initial-config\n").unwrap();

        // Fake `raddy` script: succeeds if staged config contains "GOOD", fails otherwise.
        let fake_raddy = tmp.path().join("fake-raddy.sh");
        std::fs::write(
            &fake_raddy,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"raddy 0.6.0-rc.8\"; exit 0; fi\nshift; shift\ngrep -q GOOD \"$1\" || { echo \"syntax error at line 1\" >&2; exit 1; }\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&fake_raddy, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let (bundle, _, _, _) = generate_test_pki();
        let encoded = STANDARD.encode(serde_json::to_vec(&bundle).unwrap());

        let config = AgentConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            port: crate::config::OptionalPort(None),
            node_cert: Some(encoded),
            ca_cert: None,
            server_cert: None,
            server_key: None,
            raddy_bin: fake_raddy,
            config_path: cfg_path.clone(),
            managed_dir: "managed".to_owned(),
            metrics_url: "off".to_owned(),
            runtime_metrics_socket: PathBuf::new(),
            raddy_pid_file: None,
            reload_cmd: Some("true".to_owned()),
        };
        let state = Arc::new(AppState {
            config: config.clone(),
            telemetry: TelemetryCollector::new(),
            deploy: DeployManager::new(),
        });
        let mut app = api::router(state.clone());

        // 1. Invalid config fails at validate stage without touching live file
        let bad_req = DeployRequest {
            revision_id: Some("rev-1".to_owned()),
            format: "caddyfile".to_owned(),
            content: "BAD_SYNTAX".to_owned(),
            files: vec![],
            dry_run: false,
        };
        let resp = app
            .call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&bad_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "initial-config\n"
        );

        // 2. Dry-run valid config succeeds without touching live file
        let dry_req = DeployRequest {
            revision_id: Some("rev-2".to_owned()),
            format: "caddyfile".to_owned(),
            content: "GOOD_DRY".to_owned(),
            files: vec![ManagedFilePayload {
                rel_path: "cidrs/mobile.txt".to_owned(),
                content: "198.51.100.0/24\n".to_owned(),
                is_secret: false,
            }],
            dry_run: true,
        };
        let resp = app
            .call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&dry_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "initial-config\n"
        );
        assert!(!tmp.path().join("managed/cidrs/mobile.txt").exists());

        // 3. Real deploy swaps config + managed file atomically
        let good_req = DeployRequest {
            dry_run: false,
            ..dry_req
        };
        let resp = app
            .call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&good_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "GOOD_DRY");
        assert_eq!(
            std::fs::read_to_string(tmp.path().join("managed/cidrs/mobile.txt")).unwrap(),
            "198.51.100.0/24\n"
        );

        // 4. Failing reload triggers automatic rollback to previous live config!
        let fail_state = Arc::new(AppState {
            config: AgentConfig {
                reload_cmd: Some("false".to_owned()),
                ..config
            },
            telemetry: TelemetryCollector::new(),
            deploy: DeployManager::new(),
        });
        let resp = fail_state
            .deploy
            .deploy(
                &fail_state.config,
                &fail_state.telemetry,
                DeployRequest {
                    revision_id: Some("rev-3".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "GOOD_SHOULD_ROLLBACK".to_owned(),
                    files: vec![],
                    dry_run: false,
                },
            )
            .await;
        assert!(!resp.ok);
        assert!(resp.rolled_back);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "GOOD_DRY");
    }

    #[tokio::test]
    async fn subprocess_env_is_cleared_for_validate_and_version() {
        // Cargo always populates CARGO_PKG_NAME in the test process environment.
        assert!(
            std::env::var("CARGO_PKG_NAME").is_ok(),
            "parent test process should have CARGO_PKG_NAME set"
        );

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let fake_raddy = tmp.path().join("fake-raddy-env.sh");
        write_executable_script(
            &fake_raddy,
            &format!(
                "#!/bin/sh\n\
                if [ -n \"$CARGO_PKG_NAME\" ] || [ -n \"$HOME\" ]; then\n\
                    echo \"LEAKED_ENV\" >&2\n\
                    exit 1\n\
                fi\n\
                if [ \"$PATH\" != \"{SAFE_SUBPROCESS_PATH}\" ]; then\n\
                    echo \"BAD_PATH=$PATH\" >&2\n\
                    exit 1\n\
                fi\n\
                if [ \"$1\" = \"--version\" ]; then\n\
                    echo \"raddy 0.6.0-isolated\"\n\
                    exit 0\n\
                fi\n\
                env\n"
            ),
        );

        let cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        let ver = TelemetryCollector::detect_raddy_version(&cfg).await;
        assert_eq!(ver.as_deref(), Some("raddy 0.6.0-isolated"));

        let resp = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-env".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: ":8080 { respond ok }\n".to_owned(),
                    files: vec![],
                    dry_run: true,
                },
            )
            .await;
        assert!(resp.ok, "validate failed: {:?}", resp.error);
        assert!(!resp.stdout.contains("CARGO_PKG_NAME"));
        assert!(!resp.stderr.contains("LEAKED_ENV"));
        assert!(
            resp.stdout
                .lines()
                .any(|line| line == format!("PATH={SAFE_SUBPROCESS_PATH}"))
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn secret_files_and_staging_dir_use_strict_permissions_and_atomic_rollback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        std::fs::write(&cfg_path, "initial\n").unwrap();

        let fake_raddy = tmp.path().join("fake-raddy-perms.sh");
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"raddy 0.6.0\"; exit 0; fi\n\
            stage_dir=$(dirname \"$3\")\n\
            dir_mode=$(ls -ld \"$stage_dir\" | awk '{print $1}')\n\
            case \"$dir_mode\" in drwx------*) ;; *) echo \"bad stage dir mode: $dir_mode\" >&2; exit 1 ;; esac\n\
            key_mode=$(ls -l \"$stage_dir/managed/certs/site.key\" | awk '{print $1}')\n\
            case \"$key_mode\" in -rw-------*) ;; *) echo \"bad key mode: $key_mode\" >&2; exit 1 ;; esac\n",
        );

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("true".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        let resp = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-perms-1".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "v1\n".to_owned(),
                    files: vec![
                        ManagedFilePayload {
                            rel_path: "certs/site.key".to_owned(),
                            content: "PRIVATE-KEY-V1".to_owned(),
                            is_secret: true,
                        },
                        ManagedFilePayload {
                            rel_path: "certs/site.crt".to_owned(),
                            content: "CERT-V1".to_owned(),
                            is_secret: false,
                        },
                    ],
                    dry_run: false,
                },
            )
            .await;
        assert!(resp.ok, "deploy v1 failed: {:?}", resp.error);

        let key_path = tmp.path().join("managed/certs/site.key");
        let crt_path = tmp.path().join("managed/certs/site.crt");
        assert_eq!(
            std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(crt_path).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // Staging dir must be cleaned up synchronously before deploy() returns.
        let leftover_stage = std::fs::read_dir(tmp.path()).unwrap().flatten().any(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            s.starts_with(".ras-") || s.starts_with(".raddy-agent-stage-")
        });
        assert!(!leftover_stage, "staging directory must be cleaned up");

        // Trigger rollback on v2 and verify secret file is restored atomically with 0o600.
        let fail_cfg = AgentConfig {
            reload_cmd: Some("false".to_owned()),
            ..cfg
        };
        let resp2 = deploy
            .deploy(
                &fail_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-perms-2".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "v2\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "certs/site.key".to_owned(),
                        content: "PRIVATE-KEY-V2".to_owned(),
                        is_secret: true,
                    }],
                    dry_run: false,
                },
            )
            .await;
        assert!(!resp2.ok);
        assert!(resp2.rolled_back);
        assert_eq!(
            std::fs::read_to_string(&key_path).unwrap(),
            "PRIVATE-KEY-V1"
        );
        assert_eq!(
            std::fs::metadata(key_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(cfg_path).unwrap(), "v1\n");
    }

    #[tokio::test]
    async fn swap_failure_rolls_back_partial_files_and_reports_errors_honestly() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let managed_dir = tmp.path().join("managed");
        std::fs::create_dir_all(&managed_dir).unwrap();
        std::fs::write(&cfg_path, "OLD_CFG\n").unwrap();
        std::fs::write(managed_dir.join("a.txt"), "OLD_A").unwrap();

        // During `validate`, replace live `cfg_path` with a directory so `managed/` swaps first,
        // then atomically replacing `cfg_path` fails with EISDIR (even as root!).
        let fake_raddy = tmp.path().join("fake-raddy-swap-fail.sh");
        write_executable_script(
            &fake_raddy,
            &format!(
                "#!/bin/sh\n\
                rm -f \"{0}\" && mkdir -p \"{0}\"\n",
                cfg_path.display()
            ),
        );

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("true".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        let resp = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-swap-fail".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "NEW_CFG\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "a.txt".to_owned(),
                        content: "NEW_A".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;

        assert!(!resp.ok);
        assert_eq!(resp.stage, "swap");
        // `managed/a.txt` was swapped to NEW_A and MUST be rolled back atomically to OLD_A!
        assert_eq!(
            std::fs::read_to_string(managed_dir.join("a.txt")).unwrap(),
            "OLD_A"
        );
        assert!(cfg_path.is_dir());
        // Restoring `cfg_path` over directory `cfg_path` fails with EISDIR, so rollback reports honestly.
        assert!(!resp.rolled_back);
        assert!(
            resp.error
                .as_deref()
                .is_some_and(|e| e.contains("rollback failed"))
        );
    }

    #[tokio::test]
    async fn rollback_removes_newly_created_config_when_no_previous_config_existed() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        assert!(!cfg_path.exists());

        let fake_raddy = tmp.path().join("fake-raddy-ok.sh");
        write_executable_script(&fake_raddy, "#!/bin/sh\nexit 0\n");

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("false".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        let resp = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-fresh-fail".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "BRAND_NEW_CFG\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "new.txt".to_owned(),
                        content: "NEW_FILE".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;

        assert!(!resp.ok);
        assert_eq!(resp.stage, "reload");
        assert!(resp.rolled_back);
        assert!(
            !cfg_path.exists(),
            "newly created config_path must be removed on rollback when prev_config is None"
        );
        assert!(
            !tmp.path().join("managed/new.txt").exists(),
            "newly created managed file must be removed on rollback"
        );
        assert!(resp.active_config_sha256.is_none());
    }

    #[tokio::test]
    async fn rejects_format_extension_mismatch_at_validate_and_accepts_matching_json() {
        let tmp = tempfile::tempdir().unwrap();
        let raddyfile_path = tmp.path().join("Raddyfile");
        let json_path = tmp.path().join("raddy.json");
        let fake_raddy = tmp.path().join("fake-raddy-json.sh");
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\n\
            base=$(basename \"$3\")\n\
            if [ \"$base\" != \"raddy.json\" ]; then echo \"unexpected staged name: $base\" >&2; exit 1; fi\n",
        );

        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        // 1. format="json" against Raddyfile must be rejected at validate (both dry-run and live).
        let rf_cfg = test_agent_config(
            fake_raddy.clone(),
            raddyfile_path.clone(),
            Some("true".to_owned()),
        );
        for dry_run in [true, false] {
            let resp = deploy
                .deploy(
                    &rf_cfg,
                    &telemetry,
                    DeployRequest {
                        revision_id: Some("rev-json-mismatch".to_owned()),
                        format: "json".to_owned(),
                        content: "{}".to_owned(),
                        files: vec![],
                        dry_run,
                    },
                )
                .await;
            assert!(!resp.ok);
            assert_eq!(resp.stage, "validate");
            assert_eq!(resp.dry_run, dry_run);
            assert!(
                resp.error.as_deref().is_some_and(|e| e.contains(".json")),
                "expected clear .json diagnostic, got {:?}",
                resp.error
            );
            assert!(!raddyfile_path.exists());
        }

        // 2. format="caddyfile" against raddy.json must be rejected at validate.
        let json_cfg = test_agent_config(fake_raddy, json_path.clone(), Some("true".to_owned()));
        let resp = deploy
            .deploy(
                &json_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-cf-mismatch".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: ":8080 { respond ok }\n".to_owned(),
                    files: vec![],
                    dry_run: true,
                },
            )
            .await;
        assert!(!resp.ok);
        assert_eq!(resp.stage, "validate");
        assert!(
            resp.error
                .as_deref()
                .is_some_and(|e| e.contains("caddyfile"))
        );

        // 3. format="json" against raddy.json stages as raddy.json and succeeds.
        let ok_resp = deploy
            .deploy(
                &json_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-json-ok".to_owned()),
                    format: "json".to_owned(),
                    content: "{\"apps\":{}}".to_owned(),
                    files: vec![],
                    dry_run: false,
                },
            )
            .await;
        assert!(
            ok_resp.ok,
            "matching json deploy failed: {:?}",
            ok_resp.error
        );
        assert_eq!(std::fs::read_to_string(json_path).unwrap(), "{\"apps\":{}}");
    }

    #[tokio::test]
    async fn telemetry_caches_raddy_version_and_refreshes_host_metrics_in_background() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let counter_path = tmp.path().join("version-calls.txt");
        let fake_raddy = tmp.path().join("fake-raddy-counter.sh");
        write_executable_script(
            &fake_raddy,
            &format!(
                "#!/bin/sh\n\
                f=\"{}\"\n\
                if [ -f \"$f\" ]; then n=$(cat \"$f\"); else n=0; fi\n\
                n=$((n + 1))\n\
                printf '%s' \"$n\" > \"$f\"\n\
                echo \"raddy 0.6.0-call-$n\"\n",
                counter_path.display()
            ),
        );

        let cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        let telemetry =
            TelemetryCollector::with_intervals(Duration::from_secs(60), Duration::from_millis(50));

        // Initial startup refresh populates host metrics immediately.
        let initial_host = telemetry.host_metrics().await;
        assert!(initial_host.memory_total_bytes > 0);

        // First call executes `raddy --version`; second call hits cache without spawning.
        assert_eq!(
            telemetry.raddy_version(&cfg).await.as_deref(),
            Some("raddy 0.6.0-call-1")
        );
        assert_eq!(
            telemetry.raddy_version(&cfg).await.as_deref(),
            Some("raddy 0.6.0-call-1")
        );
        assert_eq!(std::fs::read_to_string(&counter_path).unwrap(), "1");

        // Invalidation forces fresh detection on next call.
        telemetry.invalidate_version_cache().await;
        assert_eq!(
            telemetry.raddy_version(&cfg).await.as_deref(),
            Some("raddy 0.6.0-call-2")
        );
        assert_eq!(std::fs::read_to_string(counter_path).unwrap(), "2");

        // Short TTL expires automatically and refreshes.
        let short_ttl = TelemetryCollector::with_intervals(
            Duration::from_millis(25),
            Duration::from_millis(40),
        );
        assert_eq!(
            short_ttl.raddy_version(&cfg).await.as_deref(),
            Some("raddy 0.6.0-call-3")
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            short_ttl.raddy_version(&cfg).await.as_deref(),
            Some("raddy 0.6.0-call-4")
        );

        // Background task keeps serving valid host metrics without blocking.
        let refreshed_host = short_ttl.host_metrics().await;
        assert!(refreshed_host.memory_total_bytes > 0);
    }

    #[tokio::test]
    async fn pid_guard_rejects_unsafe_pids_before_kill() {
        let own_pid = std::process::id();
        for bad in ["", "   ", "-1", "0", "1", "abc"] {
            assert!(parse_safe_pid(bad).is_err(), "must reject {bad:?}");
        }
        assert!(
            parse_safe_pid(&own_pid.to_string()).is_err(),
            "must reject own PID"
        );
        let safe_pid = if own_pid == 42_424 { 42_425 } else { 42_424 };
        assert_eq!(parse_safe_pid(&format!(" {safe_pid}\n")).unwrap(), safe_pid);

        // End-to-end trigger_reload with PID 0 in PID file must fail before invoking kill.
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("raddy.pid");
        std::fs::write(&pid_file, "0\n").unwrap();
        let mut cfg =
            test_agent_config(tmp.path().join("raddy"), tmp.path().join("Raddyfile"), None);
        cfg.raddy_pid_file = Some(pid_file);
        let err = trigger_reload(&cfg).await.unwrap_err();
        assert!(format!("{err:#}").contains("unsafe PID 0"));
    }

    #[tokio::test]
    async fn router_accepts_deploy_payload_over_2_mib() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let fake_raddy = tmp.path().join("fake-raddy-large.sh");
        write_executable_script(&fake_raddy, "#!/bin/sh\nexit 0\n");

        let cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        let state = Arc::new(AppState {
            config: cfg,
            telemetry: TelemetryCollector::new(),
            deploy: DeployManager::new(),
        });
        let mut app = api::router(state);

        let large_req = DeployRequest {
            revision_id: Some("rev-large".to_owned()),
            format: "caddyfile".to_owned(),
            content: ":8080 { respond ok }\n".to_owned(),
            files: vec![ManagedFilePayload {
                rel_path: "lists/large.txt".to_owned(),
                content: "a".repeat(2_500_000),
                is_secret: false,
            }],
            dry_run: true,
        };
        let body = serde_json::to_vec(&large_req).unwrap();
        assert!(body.len() > 2 * 1024 * 1024);

        let resp = app
            .call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_socket_metrics_and_healthz_scraping_works_with_caps() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };

        use crate::metrics::parse_unix_metrics_path;

        for (raw, expected) in [
            ("unix:///etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
            ("unix//etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
            ("unix:/etc/raddy/metrics.sock", "/etc/raddy/metrics.sock"),
            ("unix/metrics.sock", "metrics.sock"),
        ] {
            assert_eq!(parse_unix_metrics_path(raw), Some(Path::new(expected)));
        }
        for bad in [
            "http://127.0.0.1:9100",
            "unix://host/metrics.sock",
            "unix/",
            "unix///",
            "unix:///tmp/",
            "unix//bad\0.sock",
        ] {
            assert_eq!(parse_unix_metrics_path(bad), None, "must reject {bad:?}");
        }

        let tmp = tempfile::tempdir().unwrap();
        let sock_path = tmp.path().join("metrics.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let Ok(n) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, ctype, body): (&str, &str, String) = if first_line
                        .starts_with("GET /metrics?format=json ")
                    {
                        (
                                "200 OK",
                                "application/json",
                                r#"{"uptime_seconds":42,"since_reload_seconds":7,"reloads":{"ok":2,"error":0}}"#.to_owned(),
                            )
                    } else if first_line.starts_with("GET /healthz ") {
                        ("200 OK", "text/plain; charset=utf-8", "ok\n".to_owned())
                    } else {
                        ("404 Not Found", "text/plain", "not found\n".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let cfg_path = tmp.path().join("Raddyfile");
        std::fs::write(&cfg_path, ":80 { respond ok }\n").unwrap();
        let fake_raddy = tmp.path().join("fake-raddy-unix.sh");
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"raddy 0.6.0-rc.12\"; exit 0; fi\nexit 0\n",
        );

        let mut cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        cfg.metrics_url = format!("unix://{}", sock_path.display());
        let telemetry = TelemetryCollector::new();

        assert!(telemetry.check_raddy_healthz(&cfg).await);
        let metrics = telemetry.fetch_raddy_metrics(&cfg).await.unwrap();
        assert_eq!(metrics["uptime_seconds"], 42);
        assert_eq!(metrics["since_reload_seconds"], 7);

        let collected = telemetry.collect(&cfg).await;
        assert!(collected.raddy_healthy);
        assert_eq!(
            collected.raddy_version.as_deref(),
            Some("raddy 0.6.0-rc.12")
        );
        assert_eq!(collected.raddy.as_ref().unwrap()["since_reload_seconds"], 7);

        // Also test oversized Content-Length rejection on Unix socket.
        let big_sock = tmp.path().join("big.sock");
        let big_listener = UnixListener::bind(&big_sock).unwrap();
        let big_server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = big_listener.accept().await {
                let mut req_buf = [0u8; 512];
                let _ = stream.read(&mut req_buf).await;
                let resp =
                    "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n{}";
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let mut big_cfg = cfg.clone();
        big_cfg.metrics_url = format!("unix://{}", big_sock.display());
        assert!(telemetry.fetch_raddy_metrics(&big_cfg).await.is_none());

        // F-07: Relative unix/ path resolves against config_path's parent directory.
        let mut rel_cfg = cfg.clone();
        rel_cfg.metrics_url = "unix/metrics.sock".to_owned();
        assert!(telemetry.check_raddy_healthz(&rel_cfg).await);
        assert_eq!(
            telemetry.fetch_raddy_metrics(&rel_cfg).await.unwrap()["uptime_seconds"],
            42
        );

        // F-09: Malformed unix:// URL fails cleanly without falling back to HTTP.
        let mut bad_unix_cfg = cfg.clone();
        bad_unix_cfg.metrics_url = "unix://host/metrics.sock".to_owned();
        assert!(!telemetry.check_raddy_healthz(&bad_unix_cfg).await);
        assert!(telemetry.fetch_raddy_metrics(&bad_unix_cfg).await.is_none());

        // F-09: Verify OptionalPort handles empty string, rejects 0, and overrides AGENT_LISTEN port.
        use crate::config::OptionalPort;
        assert_eq!("".parse::<OptionalPort>().unwrap(), OptionalPort(None));
        assert_eq!("   ".parse::<OptionalPort>().unwrap(), OptionalPort(None));
        assert!("0".parse::<OptionalPort>().is_err());
        assert_eq!(
            "9481".parse::<OptionalPort>().unwrap(),
            OptionalPort(Some(9481))
        );
        let mut port_cfg = cfg;
        port_cfg.listen = "0.0.0.0:8481".parse().unwrap();
        port_cfg.port = OptionalPort(Some(9481));
        assert_eq!(port_cfg.effective_listen(), "0.0.0.0:9481".parse().unwrap());

        server.abort();
        let _ = big_server.await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn detached_and_renamed_managed_files_and_secrets_are_purged_and_restored_on_rollback() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let fake_raddy = tmp.path().join("fake-raddy-clean-slate.sh");
        // Also verify `raddy validate` runs against clean-slate staging (old detached files are absent).
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\n\
            stage_dir=$(dirname \"$3\")\n\
            if grep -q 'REQUIRE_NO_OLD_KEY' \"$3\" && [ -e \"$stage_dir/managed/certs/old.key\" ]; then\n\
                echo 'stale old.key leaked into clean-slate stage_dir!' >&2\n\
                exit 1\n\
            fi\n\
            exit 0\n",
        );

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("true".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        // Revision 1: deploy secret `certs/old.key`, cert `certs/old.crt`, and `lists/cidrs.txt`.
        let rev1 = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-1".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: ":8443 { respond v1 }\n".to_owned(),
                    files: vec![
                        ManagedFilePayload {
                            rel_path: "certs/old.key".to_owned(),
                            content: "REVOKED-SECRET-KEY-MATERIAL".to_owned(),
                            is_secret: true,
                        },
                        ManagedFilePayload {
                            rel_path: "certs/old.crt".to_owned(),
                            content: "OLD-CERT".to_owned(),
                            is_secret: false,
                        },
                        ManagedFilePayload {
                            rel_path: "lists/cidrs.txt".to_owned(),
                            content: "10.0.0.0/8\n".to_owned(),
                            is_secret: false,
                        },
                    ],
                    dry_run: false,
                },
            )
            .await;
        assert!(rev1.ok, "rev1 failed: {:?}", rev1.error);
        let old_key = tmp.path().join("managed/certs/old.key");
        let old_crt = tmp.path().join("managed/certs/old.crt");
        let old_list = tmp.path().join("managed/lists/cidrs.txt");
        let new_crt = tmp.path().join("managed/certs/new.crt");
        assert!(old_key.exists());
        assert!(old_crt.exists());
        assert!(old_list.exists());

        // Revision 2a (reload fails): detaches old.key & cidrs.txt, renames old.crt -> new.crt.
        // Because reload fails, rollback MUST restore all detached files (including 0600 old.key)
        // and remove new.crt!
        let fail_cfg = AgentConfig {
            reload_cmd: Some("false".to_owned()),
            ..cfg.clone()
        };
        let rev2_fail = deploy
            .deploy(
                &fail_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-2-fail".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "# REQUIRE_NO_OLD_KEY\n:8443 { respond v2 }\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "certs/new.crt".to_owned(),
                        content: "NEW-CERT".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;
        assert!(!rev2_fail.ok);
        assert!(rev2_fail.rolled_back);
        assert_eq!(
            std::fs::read_to_string(&old_key).unwrap(),
            "REVOKED-SECRET-KEY-MATERIAL"
        );
        assert_eq!(
            std::fs::metadata(&old_key).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read_to_string(&old_crt).unwrap(), "OLD-CERT");
        assert_eq!(std::fs::read_to_string(&old_list).unwrap(), "10.0.0.0/8\n");
        assert!(
            !new_crt.exists(),
            "rejected new.crt must not remain after rollback"
        );

        // Revision 2b (reload succeeds): detached old.key, old.crt, and cidrs.txt MUST be purged!
        let rev2_ok = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-2-ok".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "# REQUIRE_NO_OLD_KEY\n:8443 { respond v2 }\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "certs/new.crt".to_owned(),
                        content: "NEW-CERT".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;
        assert!(rev2_ok.ok, "rev2_ok failed: {:?}", rev2_ok.error);
        assert!(
            !old_key.exists(),
            "detached TLS private key must be unlinked"
        );
        assert!(!old_crt.exists(), "renamed old cert must be unlinked");
        assert!(!old_list.exists(), "detached list file must be unlinked");
        assert_eq!(std::fs::read_to_string(&new_crt).unwrap(), "NEW-CERT");

        // Revision 3: empty `files: []` purges remaining managed files cleanly too.
        let rev3_empty = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-3-empty".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: ":8080 { respond plain }\n".to_owned(),
                    files: vec![],
                    dry_run: false,
                },
            )
            .await;
        assert!(rev3_empty.ok, "rev3_empty failed: {:?}", rev3_empty.error);
        assert!(
            !new_crt.exists(),
            "detaching all files must purge managed dir"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn enabled_unreachable_or_erroring_metrics_fail_verify_reload_and_auto_rollback() {
        use std::sync::atomic::{AtomicU64, Ordering};
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };

        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let managed_dir = tmp.path().join("managed");
        std::fs::create_dir_all(&managed_dir).unwrap();
        std::fs::write(&cfg_path, "INITIAL_LIVE_CFG\n").unwrap();
        std::fs::write(managed_dir.join("keep.txt"), "INITIAL_FILE").unwrap();

        let fake_raddy = tmp.path().join("fake-raddy-verify.sh");
        write_executable_script(&fake_raddy, "#!/bin/sh\nexit 0\n");

        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        // 1. Metrics enabled (`unix/metrics.sock`), but neither primary nor fallback socket exists:
        //    `verify_reload` MUST return Err and trigger automatic rollback!
        let mut unreachable_cfg = test_agent_config(
            fake_raddy.clone(),
            cfg_path.clone(),
            Some("true".to_owned()),
        );
        unreachable_cfg.metrics_url = "unix/metrics.sock".to_owned();
        unreachable_cfg.runtime_metrics_socket = tmp.path().join("nonexistent-run.sock");

        let resp_unreach = deploy
            .deploy(
                &unreachable_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-unreach".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "UNVERIFIED_CFG\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "new.txt".to_owned(),
                        content: "SHOULD_ROLLBACK".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;
        assert!(!resp_unreach.ok);
        assert_eq!(resp_unreach.stage, "reload");
        assert!(resp_unreach.rolled_back);
        assert!(
            resp_unreach
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unreachable")),
            "expected unreachable metrics diagnostic, got {:?}",
            resp_unreach.error
        );
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "INITIAL_LIVE_CFG\n"
        );
        assert_eq!(
            std::fs::read_to_string(managed_dir.join("keep.txt")).unwrap(),
            "INITIAL_FILE"
        );
        assert!(!managed_dir.join("new.txt").exists());

        // 2. Live Unix metrics socket where reload increments `reloads.error` -> fails & rolls back!
        let sock_path = tmp.path().join("metrics.sock");
        let reloads_ok = Arc::new(AtomicU64::new(3));
        let reloads_err = Arc::new(AtomicU64::new(0));
        let ok_srv = Arc::clone(&reloads_ok);
        let err_srv = Arc::clone(&reloads_err);
        let listener = UnixListener::bind(&sock_path).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let ok_c = Arc::clone(&ok_srv);
                let err_c = Arc::clone(&err_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let line = req.lines().next().unwrap_or("");
                    let (status, ctype, body) = if line.starts_with("GET /metrics?format=json ") {
                        (
                            "200 OK",
                            "application/json",
                            format!(
                                "{{\"version\":\"0.6.0-rc.13\",\"reloads\":{{\"ok\":{},\"error\":{}}}}}",
                                ok_c.load(Ordering::SeqCst),
                                err_c.load(Ordering::SeqCst)
                            ),
                        )
                    } else {
                        ("200 OK", "text/plain", "ok\n".to_owned())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Use a reload script that signals a watcher task to increment reloads.error or reloads.ok.
        let reload_marker = tmp.path().join("reload-signal.txt");
        let reload_script = tmp.path().join("do-reload.sh");
        write_executable_script(
            &reload_script,
            &format!("#!/bin/sh\nprintf '1' >> \"{}\"\n", reload_marker.display()),
        );

        let err_for_hook = Arc::clone(&reloads_err);
        let marker_for_err = reload_marker.clone();
        let watcher_err = tokio::spawn(async move {
            loop {
                if marker_for_err.exists() {
                    err_for_hook.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let mut live_cfg = test_agent_config(
            fake_raddy,
            cfg_path.clone(),
            Some(reload_script.display().to_string()),
        );
        live_cfg.metrics_url = "unix/metrics.sock".to_owned();

        let resp_err_metric = deploy
            .deploy(
                &live_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-reload-err".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "REJECTED_AT_RELOAD\n".to_owned(),
                    files: vec![],
                    dry_run: false,
                },
            )
            .await;
        watcher_err.await.unwrap();
        assert!(!resp_err_metric.ok);
        assert_eq!(resp_err_metric.stage, "reload");
        assert!(resp_err_metric.rolled_back);
        assert!(
            resp_err_metric
                .error
                .as_deref()
                .is_some_and(|e| e.contains("reloads.error")),
            "expected reloads.error diagnostic, got {:?}",
            resp_err_metric.error
        );
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "INITIAL_LIVE_CFG\n"
        );
        assert_eq!(
            std::fs::read_to_string(managed_dir.join("keep.txt")).unwrap(),
            "INITIAL_FILE"
        );

        // 3. Now simulate a clean reload (`reloads.ok` increments, `/healthz` 200 OK) -> succeeds!
        let _ = std::fs::remove_file(&reload_marker);
        let ok_for_hook = Arc::clone(&reloads_ok);
        let marker_for_ok = reload_marker.clone();
        let watcher_ok = tokio::spawn(async move {
            loop {
                if marker_for_ok.exists() {
                    ok_for_hook.fetch_add(1, Ordering::SeqCst);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });

        let resp_good = deploy
            .deploy(
                &live_cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-reload-ok".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "VERIFIED_NEW_CFG\n".to_owned(),
                    files: vec![ManagedFilePayload {
                        rel_path: "fresh.txt".to_owned(),
                        content: "FRESH".to_owned(),
                        is_secret: false,
                    }],
                    dry_run: false,
                },
            )
            .await;
        watcher_ok.await.unwrap();
        assert!(
            resp_good.ok,
            "expected clean reload, got {:?}",
            resp_good.error
        );
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "VERIFIED_NEW_CFG\n"
        );
        assert_eq!(
            std::fs::read_to_string(managed_dir.join("fresh.txt")).unwrap(),
            "FRESH"
        );
        assert!(!managed_dir.join("keep.txt").exists());

        server.abort();
    }

    #[tokio::test]
    async fn concurrent_deploy_and_reload_return_409_conflict_without_racing() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        std::fs::write(&cfg_path, "BASE_CFG\n").unwrap();

        let entered = tmp.path().join("entered");
        let gate = tmp.path().join("hold-gate");
        std::fs::write(&gate, "hold").unwrap();

        let fake_raddy = tmp.path().join("fake-raddy-slow.sh");
        write_executable_script(
            &fake_raddy,
            &format!(
                "#!/bin/sh\n\
                touch \"{}\"\n\
                while [ -f \"{}\" ]; do sleep 0.02; done\n\
                exit 0\n",
                entered.display(),
                gate.display()
            ),
        );

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("true".to_owned()));
        let state = Arc::new(AppState {
            config: cfg,
            telemetry: TelemetryCollector::new(),
            deploy: DeployManager::new(),
        });

        let mut app1 = api::router(Arc::clone(&state));
        let first_req = DeployRequest {
            revision_id: Some("rev-in-flight".to_owned()),
            format: "caddyfile".to_owned(),
            content: "WINNER_CFG\n".to_owned(),
            files: vec![],
            dry_run: false,
        };
        let in_flight = tokio::spawn(async move {
            app1.call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&first_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap()
        });

        // Wait deterministically for deploy #1 to hold the deploy mutex inside `validate`.
        while !entered.exists() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        let mut app2 = api::router(Arc::clone(&state));
        let competing_req = DeployRequest {
            revision_id: Some("rev-competing".to_owned()),
            format: "caddyfile".to_owned(),
            content: "RACING_CFG\n".to_owned(),
            files: vec![],
            dry_run: false,
        };

        // Concurrent `/v1/deploy` -> 409 Conflict JSON
        let deploy_409 = app2
            .call(
                Request::post("/v1/deploy")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&competing_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(deploy_409.status(), StatusCode::CONFLICT);
        let body_bytes = axum::body::to_bytes(deploy_409.into_body(), 64 * 1024)
            .await
            .unwrap();
        let deploy_body: DeployResponse = serde_json::from_slice(&body_bytes).unwrap();
        assert!(!deploy_body.ok);
        assert_eq!(deploy_body.stage, "busy");

        // Concurrent `/v1/validate` -> 409 Conflict JSON
        let validate_409 = app2
            .call(
                Request::post("/v1/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&competing_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(validate_409.status(), StatusCode::CONFLICT);

        // Concurrent `/v1/reload` -> 409 Conflict JSON
        let reload_409 = app2
            .call(Request::post("/v1/reload").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(reload_409.status(), StatusCode::CONFLICT);
        let reload_bytes = axum::body::to_bytes(reload_409.into_body(), 64 * 1024)
            .await
            .unwrap();
        let reload_body: ReloadResponse = serde_json::from_slice(&reload_bytes).unwrap();
        assert!(!reload_body.ok);
        assert!(
            reload_body
                .error
                .as_deref()
                .is_some_and(|e| e.contains("in progress"))
        );

        // Release deploy #1 and confirm it completes cleanly.
        std::fs::remove_file(&gate).unwrap();
        let winner_resp = in_flight.await.unwrap();
        assert_eq!(winner_resp.status(), StatusCode::OK);
        assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), "WINNER_CFG\n");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_metrics_socket_auto_discovers_runtime_fallback_and_prefers_live_raddy_version() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::UnixListener,
        };

        let tmp = tempfile::tempdir().unwrap();
        let etc_dir = tmp.path().join("etc-raddy");
        let run_dir = tmp.path().join("run-raddy");
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::create_dir_all(&run_dir).unwrap();

        let cfg_path = etc_dir.join("Raddyfile");
        std::fs::write(&cfg_path, ":80 { respond ok }\n").unwrap();

        // Bind live metrics listener ONLY at `run_dir/metrics.sock` (systemd RuntimeDirectory=raddy).
        let run_sock = run_dir.join("metrics.sock");
        let listener = UnixListener::bind(&run_sock).unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 1024];
                    let Ok(n) = stream.read(&mut req_buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let (status, ctype, body) = if first_line
                        .starts_with("GET /metrics?format=json ")
                    {
                        (
                            "200 OK",
                            "application/json",
                            r#"{"version":"0.6.0-rc.13","commit":"deadbeef1234","uptime_seconds":120,"reloads":{"ok":1,"error":0}}"#,
                        )
                    } else if first_line.starts_with("GET /healthz ") {
                        ("200 OK", "text/plain", "ok\n")
                    } else {
                        ("404 Not Found", "text/plain", "not found\n")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        // Fake `RADDY_BIN` reports older `0.6.0-rc.12` and records if `--version` was executed.
        let bin_called = tmp.path().join("bin-version-called");
        let fake_raddy = tmp.path().join("fake-raddy-skewed.sh");
        write_executable_script(
            &fake_raddy,
            &format!(
                "#!/bin/sh\n\
                if [ \"$1\" = \"--version\" ]; then\n\
                    touch \"{}\"\n\
                    echo \"raddy 0.6.0-rc.12\"\n\
                    exit 0\n\
                fi\n\
                exit 0\n",
                bin_called.display()
            ),
        );

        let mut cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        cfg.metrics_url = "unix/metrics.sock".to_owned();
        cfg.runtime_metrics_socket = run_sock.clone();

        let telemetry = TelemetryCollector::new();

        // 1. Auto-discovers `run_dir/metrics.sock` when `etc_dir/metrics.sock` does not exist!
        assert!(telemetry.check_raddy_healthz(&cfg).await);
        let collected = telemetry.collect(&cfg).await;
        assert!(collected.raddy_healthy);
        assert_eq!(
            collected.raddy_version.as_deref(),
            Some("raddy 0.6.0-rc.13"),
            "must prefer live /metrics JSON version over RADDY_BIN --version"
        );
        assert!(
            !bin_called.exists(),
            "RADDY_BIN --version must not be spawned when live /metrics provides version"
        );

        // 2. Even if a stale (ECONNREFUSED) `etc_dir/metrics.sock` leftover file exists on disk,
        //    auto-discovery falls back to `run_dir/metrics.sock`!
        let stale_sock = etc_dir.join("metrics.sock");
        {
            let stale_listener = UnixListener::bind(&stale_sock).unwrap();
            drop(stale_listener);
        }
        assert!(stale_sock.exists());
        assert!(telemetry.check_raddy_healthz(&cfg).await);
        assert_eq!(
            TelemetryCollector::detect_raddy_version(&cfg)
                .await
                .as_deref(),
            Some("raddy 0.6.0-rc.13")
        );

        server.abort();
    }

    #[tokio::test]
    async fn status_validate_body_limit_owner_selection_and_disk_budget_guards() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let fake_raddy = tmp.path().join("fake-raddy-guards.sh");
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"raddy 0.6.0-rc.13\"; exit 0; fi\nexit 0\n",
        );

        let cfg = test_agent_config(fake_raddy, cfg_path.clone(), Some("true".to_owned()));
        let state = Arc::new(AppState {
            config: cfg,
            telemetry: TelemetryCollector::new(),
            deploy: DeployManager::new(),
        });
        let mut app = api::router(state);

        // 1. GET /v1/status returns Cargo package version and embedded agent_commit.
        let status_resp = app
            .call(Request::get("/v1/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(status_resp.status(), StatusCode::OK);
        let status_bytes = axum::body::to_bytes(status_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let status_json: HealthResponse = serde_json::from_slice(&status_bytes).unwrap();
        assert!(status_json.ok);
        assert_eq!(status_json.agent_version, env!("CARGO_PKG_VERSION"));
        assert!(!status_json.agent_commit.is_empty());

        // 2. POST /v1/validate forces `dry_run: true` even when request sends `dry_run: false`.
        let val_req = DeployRequest {
            revision_id: Some("rev-val".to_owned()),
            format: "caddyfile".to_owned(),
            content: ":8080 { respond ok }\n".to_owned(),
            files: vec![ManagedFilePayload {
                rel_path: "test.txt".to_owned(),
                content: "hello".to_owned(),
                is_secret: false,
            }],
            dry_run: false,
        };
        let val_resp = app
            .call(
                Request::post("/v1/validate")
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&val_req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(val_resp.status(), StatusCode::OK);
        let val_bytes = axum::body::to_bytes(val_resp.into_body(), 64 * 1024)
            .await
            .unwrap();
        let val_json: DeployResponse = serde_json::from_slice(&val_bytes).unwrap();
        assert!(val_json.ok);
        assert!(val_json.dry_run);
        assert!(
            !cfg_path.exists(),
            "/v1/validate must never write live config"
        );

        // 3. Oversized (> 10 MiB) body on `/v1/deploy` and `/v1/validate` returns 413 Payload Too Large.
        let oversized = vec![b'x'; api::MAX_BODY_BYTES + 1024];
        for endpoint in ["/v1/deploy", "/v1/validate"] {
            let too_big = app
                .call(
                    Request::post(endpoint)
                        .header("content-type", "application/json")
                        .body(Body::from(oversized.clone()))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(too_big.status(), StatusCode::PAYLOAD_TOO_LARGE);
        }

        // 4. Duplicate and file/directory-conflicting managed file paths are rejected.
        assert!(
            validate_managed_file_set(&[
                ManagedFilePayload {
                    rel_path: "a.txt".to_owned(),
                    content: "1".to_owned(),
                    is_secret: false,
                },
                ManagedFilePayload {
                    rel_path: "a.txt".to_owned(),
                    content: "2".to_owned(),
                    is_secret: false,
                },
            ])
            .is_err()
        );
        assert!(
            validate_managed_file_set(&[
                ManagedFilePayload {
                    rel_path: "certs".to_owned(),
                    content: "file".to_owned(),
                    is_secret: false,
                },
                ManagedFilePayload {
                    rel_path: "certs/site.crt".to_owned(),
                    content: "nested".to_owned(),
                    is_secret: false,
                },
            ])
            .is_err()
        );

        // 5. Free disk space budget check rejects insufficient free disk and accepts sufficient disk.
        assert!(check_disk_space_budget(1024 * 1024, 64 * 1024, 2).is_err());
        assert!(
            check_disk_space_budget(MIN_FREE_DISK_HEADROOM_BYTES + 512 * 1024, 64 * 1024, 2)
                .is_ok()
        );

        // 6. Root target-owner detection logic (root-run ownership safety).
        assert_eq!(
            select_target_owner(10001, Some((0, 0)), None, Some((999, 999))),
            None,
            "non-root agent keeps its own UID/GID"
        );
        assert_eq!(
            select_target_owner(0, Some((10001, 10001)), None, Some((999, 999))),
            Some(TargetOwner {
                uid: 10001,
                gid: 10001
            }),
            "root agent adopts non-root /etc/raddy directory owner"
        );
        assert_eq!(
            select_target_owner(0, Some((0, 0)), None, Some((998, 997))),
            Some(TargetOwner { uid: 998, gid: 997 }),
            "root agent on root:root /etc/raddy adopts raddy system user UID/GID"
        );
        assert_eq!(
            select_target_owner(0, Some((0, 997)), None, None),
            Some(TargetOwner { uid: 0, gid: 997 }),
            "root agent on root:raddy /etc/raddy without raddy user adopts group GID"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn short_staging_dir_relative_validate_arg_and_legacy_cleanup() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("Raddyfile");
        let fake_raddy = tmp.path().join("fake-raddy-rc11.sh");
        write_executable_script(
            &fake_raddy,
            "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo \"raddy 0.6.1\"; exit 0; fi\n\
            if [ \"$1\" != \"validate\" ] || [ \"$2\" != \"--config\" ] || [ \"$3\" != \"Raddyfile\" ]; then\n\
                echo \"expected relative Raddyfile arg, got: $*\" >&2\n\
                exit 1\n\
            fi\n\
            cwd_base=$(basename \"$PWD\")\n\
            case \"$cwd_base\" in .ras-*) ;; *) echo \"expected .ras-* stage dir, got: $cwd_base\" >&2; exit 1 ;; esac\n\
            exit 0\n",
        );

        let cfg = test_agent_config(fake_raddy, cfg_path, Some("true".to_owned()));
        let telemetry = TelemetryCollector::new();
        let deploy = DeployManager::new();

        let resp = deploy
            .deploy(
                &cfg,
                &telemetry,
                DeployRequest {
                    revision_id: Some("rev-rc11".to_owned()),
                    format: "caddyfile".to_owned(),
                    content: "unix/rel/site.sock|0666 {\n    respond \"ok\" 200\n}\n".to_owned(),
                    files: Vec::new(),
                    dry_run: true,
                },
            )
            .await;
        assert!(resp.ok, "dry-run validation failed: {:?}", resp.error);

        // Both compact `.ras-*` and legacy `.raddy-agent-stage-*` stale dirs are scrubbed on startup.
        let stale_new = tmp.path().join(".ras-dead-1");
        let stale_old = tmp.path().join(".raddy-agent-stage-12345-1");
        std::fs::create_dir_all(&stale_new).unwrap();
        std::fs::create_dir_all(&stale_old).unwrap();
        std::fs::write(stale_new.join("secret.key"), "SECRET").unwrap();
        std::fs::write(stale_old.join("secret.key"), "SECRET").unwrap();

        deploy::cleanup_stale_staging_artifacts(&cfg).await;
        assert!(
            !stale_new.exists(),
            ".ras-* stale stage dir must be removed"
        );
        assert!(
            !stale_old.exists(),
            "legacy .raddy-agent-stage-* stale dir must be removed"
        );
    }
}
