use std::sync::Arc;

use anyhow::{Context, Result, bail};
use rustls::{
    RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::WebPkiClientVerifier,
};
use tokio_rustls::TlsAcceptor;

use crate::config::NodeCertBundle;

#[allow(deprecated)]
pub fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

/// Builds a strict TLS 1.3 mTLS acceptor that requires every incoming client
/// to present a valid certificate signed by the Panel Root CA.
pub fn build_mtls_acceptor(bundle: &NodeCertBundle) -> Result<TlsAcceptor> {
    let provider = Arc::new(ring_provider());

    let ca_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(bundle.ca_cert_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("could not parse CA certificate PEM")?;
    if ca_certs.is_empty() {
        bail!("ca_cert_pem contains no certificates");
    }
    let mut roots = RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(ca_certs);
    if added == 0 {
        bail!("ca_cert_pem contains no valid X.509 certificates");
    }

    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(bundle.server_cert_pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("could not parse server certificate PEM")?;
    if server_certs.is_empty() {
        bail!("server_cert_pem contains no certificates");
    }

    let server_key = PrivateKeyDer::from_pem_slice(bundle.server_key_pem.as_bytes())
        .context("could not parse server private key PEM")?;

    let client_verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .context("could not build mTLS client certificate verifier")?;

    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("could not configure TLS 1.3")?
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(server_certs, server_key)
        .context("invalid server certificate/key pair")?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    cfg.send_tls13_tickets = 0;

    Ok(TlsAcceptor::from(Arc::new(cfg)))
}
