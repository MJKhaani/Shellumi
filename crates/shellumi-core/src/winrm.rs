//! Explicit, credential-free WinRM HTTPS endpoint identification (WS-Management).
//! The authenticated desktop transport is deliberately separate from this anonymous probe.

pub mod session;

use std::{fmt, time::Duration};
use url::Url;

const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
const IDENTITY: &str = "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd";
const IDENTIFY: &str = concat!(
    r#"<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope">"#,
    r#"<s:Header/><s:Body><i:Identify xmlns:i="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd"/></s:Body></s:Envelope>"#,
);

/// Authenticated desktop transport. HTTPS is the default; HTTP is an explicit
/// choice and uses Negotiate with WS-Management message encryption.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WinRmTransport {
    #[default]
    Https,
    Http,
}

impl WinRmTransport {
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Https => 5986,
            Self::Http => 5985,
        }
    }

    const fn scheme(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    const fn scheme_prefix(self) -> &'static str {
        match self {
            Self::Https => "https://",
            Self::Http => "http://",
        }
    }
}

/// A validated WinRM endpoint. The public URL parser remains HTTPS-only for
/// the anonymous probe; desktop hosts must choose HTTP explicitly.
#[derive(Clone, PartialEq, Eq)]
pub struct WinRmEndpoint(Url);

impl WinRmEndpoint {
    pub fn from_saved_host(host: &str, port: u16) -> Result<Self, WinRmProbeError> {
        Self::from_saved_host_with_transport(host, port, WinRmTransport::Https)
    }

    pub fn from_saved_host_with_transport(
        host: &str,
        port: u16,
        transport: WinRmTransport,
    ) -> Result<Self, WinRmProbeError> {
        if host.is_empty()
            || host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "/\\@?#%".contains(c))
        {
            return Err(WinRmProbeError::InvalidEndpoint);
        }
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let host = if bare.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{bare}]")
        } else if bare.contains([':', '[', ']']) || bare != host {
            return Err(WinRmProbeError::InvalidEndpoint);
        } else {
            host.to_owned()
        };
        Self::parse_for_transport(
            &format!("{}{host}:{port}/wsman", transport.scheme_prefix()),
            transport,
        )
    }

    pub fn parse(value: &str) -> Result<Self, WinRmProbeError> {
        Self::parse_for_transport(value, WinRmTransport::Https)
    }

    pub fn transport(&self) -> WinRmTransport {
        if self.0.scheme() == "http" {
            WinRmTransport::Http
        } else {
            WinRmTransport::Https
        }
    }

    fn parse_for_transport(
        value: &str,
        transport: WinRmTransport,
    ) -> Result<Self, WinRmProbeError> {
        let rest = value
            .strip_prefix(transport.scheme_prefix())
            .ok_or(WinRmProbeError::InvalidEndpoint)?;
        let authority = rest.split('/').next().unwrap_or_default();
        if authority.is_empty()
            || authority.contains('@')
            || value
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
        {
            return Err(WinRmProbeError::InvalidEndpoint);
        }
        let mut url = Url::parse(value).map_err(|_| WinRmProbeError::InvalidEndpoint)?;
        if url.scheme() != transport.scheme()
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.port() == Some(0)
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(WinRmProbeError::InvalidEndpoint);
        }
        // URL removes explicit scheme-default ports (443/80). Preserve those
        // values instead of replacing them with WinRM's 5986/5985.
        let explicit_port = authority
            .rsplit_once(':')
            .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
        if !explicit_port {
            if authority.ends_with(':') {
                return Err(WinRmProbeError::InvalidEndpoint);
            }
            url.set_port(Some(transport.default_port()))
                .map_err(|_| WinRmProbeError::InvalidEndpoint)?;
        }
        if url.path() == "/" {
            url.set_path("/wsman");
        }
        Ok(Self(url))
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum WinRmProbeError {
    InvalidEndpoint,
    ClientSetup,
    Transport,
    Timeout,
    AuthenticationRequired,
    Redirect,
    HttpStatus(u16),
    OversizeResponse,
    InvalidResponse,
}

impl fmt::Display for WinRmProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::InvalidEndpoint => {
                "Enter a WinRM HTTPS URL without credentials, a query, or a fragment."
            }
            Self::ClientSetup => {
                "Could not initialize the WinRM HTTPS client with system trust roots."
            }
            Self::Transport => "WinRM HTTPS connection or certificate verification failed.",
            Self::Timeout => "The WinRM HTTPS probe timed out.",
            Self::AuthenticationRequired => {
                "The endpoint rejected anonymous identification. No credentials were sent."
            }
            Self::Redirect => {
                "The WinRM endpoint redirected the request. Redirects are not followed."
            }
            Self::HttpStatus(code) => return write!(f, "The WinRM endpoint returned HTTP {code}."),
            Self::OversizeResponse => "The WS-Management response exceeded the probe limit.",
            Self::InvalidResponse => {
                "The endpoint did not return a valid WS-Management Identify response."
            }
        };
        f.write_str(message)
    }
}

impl std::error::Error for WinRmProbeError {}

fn transport_error(error: reqwest::Error) -> WinRmProbeError {
    if error.is_timeout() {
        WinRmProbeError::Timeout
    } else {
        WinRmProbeError::Transport
    }
}

fn response_status(status: reqwest::StatusCode) -> Result<(), WinRmProbeError> {
    match status.as_u16() {
        200 => Ok(()),
        401 | 403 => Err(WinRmProbeError::AuthenticationRequired),
        300..=399 => Err(WinRmProbeError::Redirect),
        code => Err(WinRmProbeError::HttpStatus(code)),
    }
}

/// Identify one endpoint using an anonymous SOAP request and native trust roots.
/// Success identifies an endpoint, not a logged-in user or a PowerShell session.
pub async fn identify_winrm(endpoint: &WinRmEndpoint) -> Result<(), WinRmProbeError> {
    tracing::debug!("Starting explicit anonymous WinRM HTTPS identification");
    let result = identify_inner(endpoint).await;
    match result {
        Ok(()) => tracing::debug!("Validated WS-Management identification response"),
        Err(reason) => tracing::debug!(?reason, "WinRM HTTPS identification failed"),
    }
    result
}

async fn identify_inner(endpoint: &WinRmEndpoint) -> Result<(), WinRmProbeError> {
    if endpoint.transport() != WinRmTransport::Https {
        return Err(WinRmProbeError::InvalidEndpoint);
    }
    let client = reqwest::Client::builder()
        .use_rustls_tls()
        .https_only(true)
        .min_tls_version(reqwest::tls::Version::TLS_1_2)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(4))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|_| WinRmProbeError::ClientSetup)?;
    let mut response = client
        .post(endpoint.0.clone())
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/soap+xml;charset=UTF-8",
        )
        .header("wsmanidentify", "unauthenticated")
        .body(IDENTIFY)
        .send()
        .await
        .map_err(transport_error)?;
    response_status(response.status())?;
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(WinRmProbeError::OversizeResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(transport_error)? {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(WinRmProbeError::OversizeResponse);
        }
        body.extend_from_slice(&chunk);
    }
    parse_identify_response(&body)
}

fn parse_identify_response(body: &[u8]) -> Result<(), WinRmProbeError> {
    let bad = WinRmProbeError::InvalidResponse;
    let xml = std::str::from_utf8(body).map_err(|_| bad)?;
    let doc = roxmltree::Document::parse(xml).map_err(|_| bad)?;
    let root = doc.root_element();
    if !root.has_tag_name((SOAP, "Envelope")) {
        return Err(bad);
    }
    fn only_child<'a, 'input>(
        parent: roxmltree::Node<'a, 'input>,
        namespace: &str,
        name: &str,
    ) -> Option<roxmltree::Node<'a, 'input>> {
        let mut elements = parent.children().filter(roxmltree::Node::is_element);
        let first = elements.next()?;
        (first.has_tag_name((namespace, name)) && elements.next().is_none()).then_some(first)
    }
    let mut bodies = root.children().filter(|n| n.has_tag_name((SOAP, "Body")));
    let body = bodies.next().ok_or(bad)?;
    if bodies.next().is_some() {
        return Err(bad);
    }
    let identity = only_child(body, IDENTITY, "IdentifyResponse").ok_or(bad)?;
    // DSP0226 allows one or more protocol versions; unauthenticated replies
    // need not provide vendor/version information. Do not expose remote text.
    let mut versions = identity
        .children()
        .filter(|n| n.has_tag_name((IDENTITY, "ProtocolVersion")))
        .peekable();
    if versions.peek().is_none()
        || versions.any(|n| {
            n.children().any(|child| child.is_element())
                || !n.text().is_some_and(|value| !value.trim().is_empty())
        })
    {
        return Err(bad);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn winrm_desktop_http_is_explicit_and_keeps_the_wsman_authority() {
        assert_eq!(WinRmTransport::default(), WinRmTransport::Https);
        assert_eq!(WinRmTransport::Https.default_port(), 5986);
        assert_eq!(WinRmTransport::Http.default_port(), 5985);
        let endpoint =
            WinRmEndpoint::from_saved_host_with_transport("::1", 5985, WinRmTransport::Http)
                .unwrap();
        assert_eq!(endpoint.transport(), WinRmTransport::Http);
        assert_eq!(endpoint.0.as_str(), "http://[::1]:5985/wsman");
        let standard = WinRmEndpoint::from_saved_host_with_transport(
            "winrm.example",
            80,
            WinRmTransport::Http,
        )
        .unwrap();
        assert_eq!(standard.0.port_or_known_default(), Some(80));
        for host in [
            "http://example",
            "foo/path",
            "user@host",
            "host:5985",
            "bad%00host",
            " host",
        ] {
            assert!(WinRmEndpoint::from_saved_host_with_transport(
                host,
                5985,
                WinRmTransport::Http
            )
            .is_err());
        }
        assert!(
            WinRmEndpoint::from_saved_host_with_transport("host", 0, WinRmTransport::Http).is_err()
        );
    }

    #[tokio::test]
    async fn desktop_http_endpoint_cannot_be_used_for_the_anonymous_probe() {
        let endpoint = WinRmEndpoint::from_saved_host_with_transport(
            "example.invalid",
            5985,
            WinRmTransport::Http,
        )
        .unwrap();
        assert_eq!(
            identify_winrm(&endpoint).await,
            Err(WinRmProbeError::InvalidEndpoint)
        );
        assert!(WinRmEndpoint::parse("http://example.invalid:5985/wsman").is_err());
    }

    #[test]
    fn winrm_saved_host_cannot_override_scheme_path_or_authority() {
        for host in [
            "",
            "winrm.example/path",
            "user@winrm.example",
            "winrm.example:80",
            "winrm.example\\query",
            "winrm.example#other",
            "winrm.example?other",
            "winrm%2eexample",
            "winrm.example ",
            "[winrm.example]",
        ] {
            assert!(
                WinRmEndpoint::from_saved_host(host, 5986).is_err(),
                "{host}"
            );
        }
        let ipv6 = WinRmEndpoint::from_saved_host("::1", 5986).unwrap();
        assert_eq!(ipv6.0.as_str(), "https://[::1]:5986/wsman");
        let host = WinRmEndpoint::from_saved_host("winrm.example", 443).unwrap();
        assert_eq!(host.0.as_str(), "https://winrm.example/wsman");
        assert!(WinRmEndpoint::from_saved_host("winrm.example", 0).is_err());
    }

    #[test]
    fn winrm_endpoint_enforces_https_only_and_supports_custom_port_and_ipv6() {
        for (input, expected) in [
            (
                "https://server.example",
                "https://server.example:5986/wsman",
            ),
            ("https://[2001:db8::1]", "https://[2001:db8::1]:5986/wsman"),
            (
                "https://server.example:0443/",
                "https://server.example/wsman",
            ),
            (
                "https://server.example:8443/manage",
                "https://server.example:8443/manage",
            ),
        ] {
            assert_eq!(WinRmEndpoint::parse(input).unwrap().0.as_str(), expected);
        }
        for input in [
            "http://host",
            "https:///host",
            "https://@host",
            "https://u:p@host",
            "https://host?password=foo",
            "https://host/#foo",
            "https://host:0",
            "https://host:65536",
            "https://host:",
            "https://host\\evil",
            "https://host\n",
        ] {
            assert_eq!(
                WinRmEndpoint::parse(input).err(),
                Some(WinRmProbeError::InvalidEndpoint)
            );
        }
    }

    #[test]
    fn winrm_identify_parser_checks_soap_and_identity_namespaces_without_a_version_field() {
        let response = format!(
            r#"<s:Envelope xmlns:s="{SOAP}"><s:Body><i:IdentifyResponse xmlns:i="{IDENTITY}"><i:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</i:ProtocolVersion><i:ProductVendor>Microsoft Corporation</i:ProductVendor></i:IdentifyResponse></s:Body></s:Envelope>"#,
        );
        assert!(parse_identify_response(response.as_bytes()).is_ok());
        for invalid in [
            response.replace(IDENTITY, "urn:not-wsman"),
            response.replace(SOAP, "urn:not-soap"),
            response.replace("ProtocolVersion", "Version"),
            response.replace("http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd", ""),
            response.replace("</s:Body>", "<s:Fault/></s:Body>"),
            format!(r#"<!DOCTYPE x [<!ENTITY ext SYSTEM "file:///secret">]>{response}"#),
            "<html>Not WinRM</html>".to_owned(),
        ] {
            assert_eq!(
                parse_identify_response(invalid.as_bytes()),
                Err(WinRmProbeError::InvalidResponse)
            );
        }
    }

    #[tokio::test]
    async fn winrm_https_probe_rejects_untrusted_peer_before_sending_soap() {
        use rustls::pki_types::{pem::PemObject as _, CertificateDer, PrivateKeyDer};
        use std::{
            io::{ErrorKind, Read as _},
            net::TcpListener,
            time::Instant,
        };

        // The fixed repo fixture uses a test-only CA, never installed into the
        // client's system trust roots. An explicit provider keeps the fixture
        // independent of other crates' choice of process-wide provider.
        let certificate = CertificateDer::from_pem_slice(include_bytes!(
            "../../shellumi-rdp/tests/fixtures/shared_tls/server.pem"
        ))
        .unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!(
            "../../shellumi-rdp/tests/fixtures/shared_tls/server-key.pem"
        ))
        .unwrap();
        let config = rustls::ServerConfig::builder_with_provider(
            rustls::crypto::ring::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            let (stream, _) = loop {
                match listener.accept() {
                    Ok(peer) => break peer,
                    Err(error)
                        if error.kind() == ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(error) => panic!("test endpoint did not see a connection: {error}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let peer = rustls::ServerConnection::new(config.into()).unwrap();
            let mut tls = rustls::StreamOwned::new(peer, stream);
            let error = tls
                .read(&mut [0_u8; 1])
                .expect_err("must not receive any HTTP or SOAP bytes");
            assert_ne!(error.kind(), ErrorKind::TimedOut);
            assert_ne!(error.kind(), ErrorKind::WouldBlock);
        });

        let endpoint = WinRmEndpoint::parse(&format!("https://127.0.0.1:{port}")).unwrap();
        assert_eq!(
            identify_winrm(&endpoint).await,
            Err(WinRmProbeError::Transport)
        );
        server.join().unwrap();
    }

    #[test]
    fn winrm_identify_http_rejects_redirects_and_classifies_access_rejections() {
        for (status, expected) in [
            (302, WinRmProbeError::Redirect),
            (401, WinRmProbeError::AuthenticationRequired),
            (403, WinRmProbeError::AuthenticationRequired),
            (500, WinRmProbeError::HttpStatus(500)),
        ] {
            assert_eq!(
                response_status(reqwest::StatusCode::from_u16(status).unwrap()),
                Err(expected)
            );
        }
    }
}
