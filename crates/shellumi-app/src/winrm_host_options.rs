//! Saved WinRM transport and endpoint-bound permission for an explicit TLS exception.
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use shellumi_core::winrm::{WinRmEndpoint, WinRmTransport};

const TRANSPORT_KEY: &str = "winrm_transport";
const TLS_EXCEPTION_KEY: &str = "winrm_tls_exception";

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WinRmTlsException {
    hostname: String,
    port: u16,
}

impl WinRmTlsException {
    pub(crate) fn new(hostname: &str, port: u16) -> Option<Self> {
        let hostname = hostname.trim();
        WinRmEndpoint::from_saved_host(hostname, port).ok()?;
        Some(Self {
            hostname: hostname.to_owned(),
            port,
        })
    }

    fn matches(&self, hostname: &str, port: u16) -> bool {
        self.port == port && self.hostname == hostname.trim()
    }
}

#[derive(Default)]
pub(crate) struct WinRmHostOptions {
    pub(crate) transport: WinRmTransport,
    pub(crate) tls_exception: Option<WinRmTlsException>,
}

impl WinRmHostOptions {
    pub(crate) fn from_config(raw: Option<&str>) -> Self {
        let Some(mut config) =
            raw.and_then(|raw| serde_json::from_str::<Map<String, Value>>(raw).ok())
        else {
            return Self::default();
        };
        let transport = match config.get(TRANSPORT_KEY) {
            None => WinRmTransport::Https,
            Some(value) if value.as_str() == Some("https") => WinRmTransport::Https,
            Some(value) if value.as_str() == Some("http") => WinRmTransport::Http,
            Some(_) => return Self::default(),
        };
        let tls_exception = (transport == WinRmTransport::Https)
            .then(|| config.remove(TLS_EXCEPTION_KEY))
            .flatten()
            .and_then(|value| serde_json::from_value::<WinRmTlsException>(value).ok())
            .and_then(|value| WinRmTlsException::new(&value.hostname, value.port));
        Self {
            transport,
            tls_exception,
        }
    }

    pub(crate) fn allows_tls_exception(&self, hostname: &str, port: u16) -> bool {
        self.transport == WinRmTransport::Https
            && self
                .tls_exception
                .as_ref()
                .is_some_and(|exception| exception.matches(hostname, port))
    }

    pub(crate) fn write(
        raw: Option<&str>,
        transport: WinRmTransport,
        exception: Option<&WinRmTlsException>,
        hostname: &str,
        port: u16,
    ) -> Option<String> {
        let mut config = raw
            .and_then(|raw| serde_json::from_str::<Map<String, Value>>(raw).ok())
            .unwrap_or_default();
        Self::strip(&mut config);
        config.insert(
            TRANSPORT_KEY.into(),
            Value::String(
                match transport {
                    WinRmTransport::Https => "https",
                    WinRmTransport::Http => "http",
                }
                .into(),
            ),
        );
        if let Some(exception) = exception.filter(|exception| {
            transport == WinRmTransport::Https && exception.matches(hostname, port)
        }) {
            config.insert(
                TLS_EXCEPTION_KEY.into(),
                serde_json::json!({"hostname": exception.hostname, "port": exception.port}),
            );
        }
        serde_json::to_string(&config).ok()
    }

    pub(crate) fn strip(config: &mut Map<String, Value>) {
        config.remove(TRANSPORT_KEY);
        config.remove(TLS_EXCEPTION_KEY);
    }
}

impl crate::HostForm {
    pub(crate) fn winrm_tls_exception_enabled(&self, app: &gpui::App) -> bool {
        self.protocol == shellumi_core::ConnectionProtocol::WinRm
            && self.winrm_transport == WinRmTransport::Https
            && self.winrm_tls_exception.as_ref().is_some_and(|exception| {
                self.port
                    .read(app)
                    .value()
                    .trim()
                    .parse()
                    .is_ok_and(|port| exception.matches(self.hostname.read(app).value(), port))
            })
    }

    pub(crate) fn winrm_tls_exception_clear_if_stale(&mut self, app: &gpui::App) {
        if self.winrm_tls_exception.is_some() && !self.winrm_tls_exception_enabled(app) {
            self.winrm_tls_exception = None;
        }
    }
}

/// Treat the old default as automatic unless explicitly marked custom;
/// if a text observer has yet to run, a non-default value is still custom.
pub(crate) fn winrm_port_is_custom(value: &str, transport: WinRmTransport, manual: bool) -> bool {
    let value = value.trim();
    !value.is_empty() && (manual || value.parse::<u16>() != Ok(transport.default_port()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_or_http_options_never_allow_a_tls_exception() {
        let no_exception = [
            None,
            Some("{}"),
            Some(
                r#"{"winrm_transport":"unrecognized","winrm_tls_exception":{"hostname":"host","port":5986}}"#,
            ),
            Some(
                r#"{"winrm_transport":"http","winrm_tls_exception":{"hostname":"host","port":5986}}"#,
            ),
            Some(r#"{"winrm_transport":"https","winrm_tls_exception":true}"#),
        ];
        for raw in no_exception {
            assert!(!WinRmHostOptions::from_config(raw).allows_tls_exception("host", 5986));
        }
    }

    #[test]
    fn tls_exception_is_bound_to_https_host_and_port() {
        let exception = WinRmTlsException::new("fixture.invalid", 5986).unwrap();
        for (transport, host, port, expected) in [
            (WinRmTransport::Https, "fixture.invalid", 5986, true),
            (WinRmTransport::Https, "different.invalid", 5986, false),
            (WinRmTransport::Https, "fixture.invalid", 1234, false),
            (WinRmTransport::Http, "fixture.invalid", 5986, false),
        ] {
            let output = WinRmHostOptions::write(
                Some(r#"{"auth_mode":"ask"}"#),
                transport,
                Some(&exception),
                host,
                port,
            )
            .unwrap();
            let options = WinRmHostOptions::from_config(Some(&output));
            assert_eq!(options.transport, transport);
            assert_eq!(
                options.allows_tls_exception("fixture.invalid", 5986),
                expected
            );
            assert!(output.contains(r#""auth_mode":"ask""#));
        }
        assert!(WinRmTlsException::new("https://fixture.invalid", 5986).is_none());
    }

    #[test]
    fn transport_switch_preserves_custom_ports_even_before_observer_updates() {
        assert!(!winrm_port_is_custom("5986", WinRmTransport::Https, false));
        assert!(!winrm_port_is_custom("5985", WinRmTransport::Http, false));
        assert!(!winrm_port_is_custom("", WinRmTransport::Http, true));
        assert!(winrm_port_is_custom("4000", WinRmTransport::Https, false));
        assert!(winrm_port_is_custom("5985", WinRmTransport::Http, true));
    }
}
