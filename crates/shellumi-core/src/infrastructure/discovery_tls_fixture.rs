//! An untrusted loopback peer. Only the middle attempt may send HTTP.
use std::io::BufReader;
use std::time::{Duration, Instant};
type Peer = rustls::StreamOwned<rustls::ServerConnection, std::net::TcpStream>;

pub(super) fn serve(
    respond: impl FnOnce(String, BufReader<&mut Peer>) + Send + 'static,
) -> (String, std::thread::JoinHandle<()>) {
    use rustls::pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer};
    use std::io::{BufRead, ErrorKind};
    let certificate = CertificateDer::from_pem_slice(include_bytes!(
        "../../../shellumi-rdp/tests/fixtures/shared_tls/server.pem"
    ))
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!(
        "../../../shellumi-rdp/tests/fixtures/shared_tls/server-key.pem"
    ))
    .unwrap();
    let config = std::sync::Arc::new(
        rustls::ServerConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap(),
    );
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let endpoint = format!("https://{}", listener.local_addr().unwrap());
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let mut respond = Some(respond);
        let deadline = Instant::now() + Duration::from_secs(12);
        for expects_http in [false, true, false] {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("TLS fixture accept: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let session = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(session, stream);
            let mut reader = BufReader::new(&mut tls);
            let mut first = String::new();
            let result = reader.read_line(&mut first);
            if !expects_http {
                match result {
                    Ok(0) => (),
                    Err(error) => assert!(!matches!(
                        error.kind(),
                        ErrorKind::TimedOut | ErrorKind::WouldBlock
                    )),
                    Ok(_) => panic!("unverified peer received HTTP bytes"),
                }
                continue;
            }
            assert!(result.unwrap() > 0);
            respond.take().unwrap()(first, reader);
        }
    });
    (endpoint, server)
}
