//! Offline synthetic certificates for RDP's actual TLS upgrade. Neither
//! certificate/key is used by the app outside these tests.
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{sync::Arc, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
        let (mut verified, _) = ironrdp_tls::upgrade(client_io, "desktop.test")
            .await
            .expect("Client must verify the certificate for the selected hostname");
        // Keep the socket open until the server has consumed the client's
        // Finished and can deliver application data over the verified tunnel.
        let mut message = [0u8];
        verified.read_exact(&mut message).await.unwrap();
        assert_eq!(message, [b'R']);
        let (second, _unused) = tokio::io::duplex(128);
        let second = ironrdp_tls::upgrade(second, "desktop.test").await;
        assert!(second
            .err()
            .unwrap()
            .to_string()
            .contains("second connection"));
    });
    let send = async {
        let mut accepted = server
            .accept(server_io)
            .await
            .expect("Server must finish the TLS handshake");
        accepted.write_all(b"R").await.unwrap();
        accepted.flush().await.unwrap();
    };
    tokio::time::timeout(Duration::from_secs(10), async { tokio::join!(work, send) })
        .await
        .expect("Loopback TLS exchange did not finish");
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
