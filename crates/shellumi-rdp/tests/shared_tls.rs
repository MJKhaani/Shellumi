//! Offline synthetic certificates for RDP's actual TLS upgrade. Neither
//! certificate/key is used by the app outside these tests.
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

const ROOT: &[u8] = include_bytes!("fixtures/shared_tls/root.pem");
const LEAF: &[u8] = include_bytes!("fixtures/shared_tls/server.pem");
const KEY: &[u8] = include_bytes!("fixtures/shared_tls/server-key.pem");

fn roots() -> rustls::RootCertStore {
    let mut store = rustls::RootCertStore::empty();
    store
        .add(CertificateDer::from_pem_slice(ROOT).unwrap())
        .unwrap();
    store
}

fn peer() -> TlsAcceptor {
    shellumi_rdp::security::ensure_crypto_provider_installed();
    TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(LEAF).unwrap()],
                PrivateKeyDer::from_pem_slice(KEY).unwrap(),
            )
            .unwrap(),
    ))
}

#[tokio::test]
async fn shared_rdp_tls_validates_real_certificate_and_rejects_reuse() {
    let server = peer();
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let work = ironrdp_tls::with_verified_peer_once("desktop.test".into(), roots(), async {
        assert!(ironrdp_tls::upgrade(client_io, "desktop.test")
            .await
            .is_ok());
        let (second, _unused) = tokio::io::duplex(128);
        let second = ironrdp_tls::upgrade(second, "desktop.test").await;
        assert!(second
            .err()
            .unwrap()
            .to_string()
            .contains("second connection"));
    });
    let (_, accept) = tokio::join!(work, server.accept(server_io));
    assert!(accept.is_ok());
}

#[tokio::test]
async fn shared_rdp_tls_rejects_wrong_hostname_and_untrusted_certificate() {
    let server = peer();
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let wrong_name =
        ironrdp_tls::with_verified_peer_once("different.test".into(), roots(), async {
            ironrdp_tls::upgrade(client_io, "different.test").await
        });
    let (result, _) = tokio::join!(wrong_name, server.accept(server_io));
    assert!(result.is_err());
    let (client_io, server_io) = tokio::io::duplex(65_536);
    let untrusted = ironrdp_tls::with_verified_peer_once(
        "desktop.test".into(),
        rustls::RootCertStore::empty(),
        async { ironrdp_tls::upgrade(client_io, "desktop.test").await },
    );
    let (result, _) = tokio::join!(untrusted, server.accept(server_io));
    assert!(result.is_err());
}
