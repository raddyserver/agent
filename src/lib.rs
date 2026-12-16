pub mod api;
pub mod config;
pub mod deploy;
pub mod metrics;
pub mod tls;
pub mod types;

use std::sync::Arc;

use anyhow::{Context, Result};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder as AutoServerBuilder,
    service::TowerToHyperService,
};
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use crate::{
    api::AppState, config::AgentConfig, deploy::DeployManager, metrics::TelemetryCollector,
    tls::build_mtls_acceptor,
};

pub async fn serve(config: AgentConfig) -> Result<()> {
    let bundle = config.load_cert_bundle()?;
    let acceptor = build_mtls_acceptor(&bundle)?;
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("could not bind agent listener on {}", config.listen))?;
    info!(listen = %config.listen, config = %config.config_path.display(), "raddy-agent listening (TLS 1.3 mTLS)");

    let state = Arc::new(AppState {
        config,
        telemetry: TelemetryCollector::new(),
        deploy: DeployManager::new(),
    });
    let app = api::router(state);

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
                let _ = tcp.set_nodelay(true);
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let tls = match tokio::time::timeout(
                        std::time::Duration::from_secs(10),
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
                    let service = TowerToHyperService::new(app);
                    if let Err(err) = AutoServerBuilder::new(TokioExecutor::new())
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
    use std::sync::Arc;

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
        deploy::validate_rel_path,
        types::{DeployRequest, ManagedFilePayload},
    };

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
            node_cert: Some(encoded),
            ca_cert: None,
            server_cert: None,
            server_key: None,
            raddy_bin: fake_raddy,
            config_path: cfg_path.clone(),
            managed_dir: "managed".to_owned(),
            metrics_url: "http://127.0.0.1:1".to_owned(),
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
}
