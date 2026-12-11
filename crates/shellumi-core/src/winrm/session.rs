//! Windows-only, credential-scoped PowerShell remoting worker.
use super::{WinRmEndpoint, WinRmTransport};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use std::{
    io::{BufRead, BufReader, Read, Write},
    path::PathBuf,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

const BRIDGE: &str = include_str!("bridge.ps1");
const MAX_FRAME: u64 = 65_536;
const MAX_INPUT: usize = 8_192;

#[derive(Clone, Default)]
pub struct WinRmCancellation(Arc<Mutex<(bool, Option<Child>)>>);

impl WinRmCancellation {
    pub fn cancel(&self) {
        self.finish(false);
    }

    fn finish(&self, graceful: bool) {
        if let Ok(mut state) = self.0.lock() {
            state.0 = true;
            if let Some(mut child) = state.1.take() {
                std::thread::spawn(move || {
                    if graceful {
                        let deadline =
                            std::time::Instant::now() + std::time::Duration::from_secs(2);
                        while std::time::Instant::now() < deadline {
                            match child.try_wait() {
                                Ok(Some(_)) => return,
                                Ok(None) => {
                                    std::thread::sleep(std::time::Duration::from_millis(25))
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    if child.kill().is_err() {
                        tracing::debug!(
                            "WinRM helper was already stopped or could not be signaled"
                        );
                    }
                    if child.wait().is_err() {
                        tracing::warn!("Could not reap WinRM helper");
                    }
                });
            }
        }
    }
}

pub struct WinRmSession {
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    cancellation: WinRmCancellation,
    directory: Option<String>,
}

#[derive(Deserialize)]
struct Packet {
    kind: String,
    value: String,
    #[serde(default)]
    directory: String,
}

pub struct WinRmCommandOutput {
    pub text: String,
    pub failed: bool,
}

fn safe_remote_directory(directory: &str) -> Option<String> {
    (!directory.is_empty() && directory.len() <= 4096 && !directory.chars().any(char::is_control))
        .then(|| directory.to_owned())
}

/// Bounded, read-only host-wide counters returned by the WinRM worker.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WinRmMetrics {
    pub cpu_percent: f64,
    pub total_memory_bytes: u64,
    pub available_memory_bytes: u64,
    pub received_bytes: Option<u64>,
    pub sent_bytes: Option<u64>,
}

impl WinRmMetrics {
    fn parse(payload: &str) -> Result<Self, &'static str> {
        if payload.len() > 1024 {
            return Err("Windows returned oversized resource metrics.");
        }
        let metrics: Self = serde_json::from_str(payload)
            .map_err(|_| "Windows returned invalid resource metrics.")?;
        if !metrics.cpu_percent.is_finite()
            || !(0.0..=100.0).contains(&metrics.cpu_percent)
            || metrics.total_memory_bytes == 0
            || metrics.available_memory_bytes > metrics.total_memory_bytes
            || metrics.received_bytes.is_some() != metrics.sent_bytes.is_some()
        {
            return Err("Windows returned invalid resource metrics.");
        }
        Ok(metrics)
    }

    pub fn memory_percent(self) -> f64 {
        100.0 * (self.total_memory_bytes - self.available_memory_bytes) as f64
            / self.total_memory_bytes as f64
    }

    pub fn network_rates(self, previous: Self, elapsed: std::time::Duration) -> Option<(f64, f64)> {
        let seconds = elapsed.as_secs_f64();
        if seconds < 0.1 || seconds > 900.0 {
            return None;
        }
        Some((
            self.received_bytes?.checked_sub(previous.received_bytes?)? as f64 / seconds,
            self.sent_bytes?.checked_sub(previous.sent_bytes?)? as f64 / seconds,
        ))
    }
}

#[cfg(target_os = "windows")]
fn trusted_powershell() -> Result<PathBuf, &'static str> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0_u16; 32_768];
    // SAFETY: the UTF-16 output buffer is writable for exactly the requested capacity.
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err("Could not locate the trusted Windows PowerShell executable.");
    }
    let system = PathBuf::from(std::ffi::OsString::from_wide(&buffer[..length]));
    if !system.is_absolute() {
        return Err("Could not locate the trusted Windows PowerShell executable.");
    }
    Ok(system
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe"))
}

#[cfg(not(target_os = "windows"))]
fn trusted_powershell() -> Result<PathBuf, &'static str> {
    Err("WinRM PowerShell sessions are available from the Windows desktop app only.")
}

fn start_worker() -> Result<Child, &'static str> {
    launch_worker(BRIDGE)
}

fn launch_worker(fixed_script: &str) -> Result<Child, &'static str> {
    let bytes: Vec<u8> = fixed_script
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let executable = trusted_powershell()?;
    let mut worker = Command::new(executable);
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        worker.creation_flags(0x0800_0000);
    }
    worker
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-EncodedCommand",
        ])
        .arg(STANDARD.encode(bytes))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not start Windows PowerShell.")
}

/// Trust mode chosen explicitly for one desktop connection. Never persisted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WinRmCertificateVerification {
    #[default]
    Verify,
    SkipOnce,
}

/// Translate the private helper’s fixed categories without passing through data
/// from its response, even if it returns an unexpected value.
fn connect_failure(packet: &Packet, transport: WinRmTransport) -> &'static str {
    let reason = if packet.kind == "connect_error" {
        match packet.value.as_str() {
            "input" => "input",
            "credential_setup" => "credential_setup",
            "options" => "options",
            "tls" => "tls",
            "access" => "access",
            "server_trust" => "server_trust",
            "kerberos_target" => "kerberos_target",
            "domain_unavailable" => "domain_unavailable",
            "auth_policy" => "auth_policy",
            "powershell_endpoint" => "powershell_endpoint",
            "listener" => "listener",
            "connect" => "connect",
            _ => "unexpected_response",
        }
    } else {
        "unexpected_response"
    };
    tracing::warn!(reason, "WinRM connection could not be opened");
    match reason {
        "input" => "The Windows WinRM helper rejected the endpoint or account input.",
        "credential_setup" => "Windows PowerShell could not prepare the account for WinRM.",
        "options" => "Windows PowerShell could not configure WinRM. Check the local Windows PowerShell 5.1 installation.",
        "tls" => "WinRM could not establish TLS. Check the HTTPS listener and its certificate.",
        "access" => "WinRM sign-in was denied. Check DOMAIN\\user or COMPUTER\\user and PowerShell remoting permissions. RDP access alone does not grant WinRM access.",
        "server_trust" if transport == WinRmTransport::Http => "Windows could not verify the server for WinRM over HTTP. For a trusted domain, use the server’s verified DNS name and a domain account for Kerberos. For workgroup or IP-only access, use WinRM HTTPS with a trusted certificate.",
        "server_trust" => "Windows could not verify the server for WinRM. Use its verified DNS name and a certificate trusted by this Windows client.",
        "kerberos_target" => "Windows could not verify the WinRM Kerberos service identity. Use the server’s verified DNS name and ask the administrator to check its service principal name (SPN).",
        "domain_unavailable" => "Windows could not contact an authentication authority for WinRM. Check connectivity to the account’s domain, then retry using the server’s verified DNS name.",
        "auth_policy" => "Windows rejected WinRM Negotiate authentication under the current policy. Ask the administrator to check whether WinRM and Kerberos are allowed. Shellumi did not change Windows trust settings.",
        "powershell_endpoint" => "The listener did not offer the requested PowerShell session. Ask the administrator to check the Microsoft.PowerShell remoting endpoint and your account’s access.",
        "listener" if transport == WinRmTransport::Http => "Could not reach the WinRM HTTP listener. Check the host, listener port (usually 5985), WinRM service, and Windows firewall.",
        "listener" => "Could not reach the WinRM HTTPS listener. Check the host, listener port (usually 5986), WinRM service, and Windows firewall.",
        "connect" if transport == WinRmTransport::Http => "Windows PowerShell could not open a WinRM session over HTTP. Check the HTTP listener and remoting permissions. For domain access, use the server’s verified DNS name. For workgroup or IP-only access, prefer WinRM HTTPS with a trusted certificate.",
        "connect" => "Windows PowerShell could not open a WinRM session. Check the HTTPS listener and the account’s PowerShell remoting permissions.",
        _ => "The Windows WinRM helper returned an unexpected connection response.",
    }
}

impl WinRmSession {
    pub fn connect(
        endpoint: WinRmEndpoint,
        username: String,
        password: Zeroizing<String>,
        certificate_verification: WinRmCertificateVerification,
        cancellation: WinRmCancellation,
    ) -> Result<Self, &'static str> {
        if endpoint.0.path() != "/wsman" {
            return Err("The WinRM desktop endpoint must use /wsman.");
        }
        let endpoint_transport = endpoint.transport();
        if endpoint_transport == WinRmTransport::Http
            && certificate_verification == WinRmCertificateVerification::SkipOnce
        {
            return Err("The WinRM TLS certificate exception is only available for HTTPS.");
        }
        if username.is_empty()
            || username.len() > 256
            || username.chars().any(char::is_control)
            || password.is_empty()
            || password.len() > 4096
        {
            return Err("Enter a valid WinRM account and password.");
        }
        let mut state = cancellation.0.lock().map_err(|_| "WinRM startup failed.")?;
        if state.0 || state.1.is_some() {
            return Err("WinRM connection was canceled.");
        }
        let mut child = start_worker()?;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        state.1 = Some(child);
        drop(state);
        let (Some(stdin), Some(stdout)) = (stdin, stdout) else {
            cancellation.cancel();
            return Err("Could not open private WinRM transport pipes.");
        };
        let mut transport = Self {
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            cancellation,
            directory: None,
        };
        #[derive(serde::Serialize)]
        struct Request<'a> {
            uri: &'a str,
            user: &'a str,
            password: &'a str,
            skip_certificate_verification: bool,
            http_message_encryption: bool,
        }
        let mut request = Zeroizing::new(Vec::new());
        serde_json::to_writer(
            &mut *request,
            &Request {
                uri: endpoint.0.as_str(),
                user: &username,
                password: &password,
                skip_certificate_verification: certificate_verification
                    == WinRmCertificateVerification::SkipOnce,
                http_message_encryption: endpoint_transport == WinRmTransport::Http,
            },
        )
        .map_err(|_| "Could not format the WinRM connection request.")?;
        transport.write_line(&request)?;
        drop(request);
        drop(password);
        let packet = transport.read_response()?;
        if packet.kind != "ready" {
            return Err(connect_failure(&packet, endpoint_transport));
        }
        transport.directory = safe_remote_directory(&packet.directory);
        tracing::debug!("Windows PowerShell established a WinRM session");
        Ok(transport)
    }

    pub fn directory(&self) -> Option<&str> {
        self.directory.as_deref()
    }

    pub fn invoke(&mut self, command: &str) -> Result<WinRmCommandOutput, &'static str> {
        if command.trim().is_empty()
            || command.len() > MAX_INPUT
            || command.chars().any(|c| c == '\r' || c == '\n' || c == '\0')
        {
            return Err("Enter one nonempty PowerShell command (up to 8 KiB).");
        }
        let request =
            serde_json::to_vec(&serde_json::json!({ "kind": "invoke", "command": command }))
                .map_err(|_| "Could not format the WinRM command.")?;
        self.write_line(&request)?;
        let packet = self.read_response()?;
        match packet.kind.as_str() {
            "output" => {
                self.directory = safe_remote_directory(&packet.directory);
                Ok(WinRmCommandOutput {
                    text: packet.value,
                    failed: false,
                })
            }
            "command_error" => Ok(WinRmCommandOutput {
                text: "PowerShell could not run that command.".into(),
                failed: true,
            }),
            _ => Err("The remote PowerShell session closed."),
        }
    }

    pub fn sample_resources(&mut self) -> Result<Option<WinRmMetrics>, &'static str> {
        // This frame selects an internal, fixed collector. User text is never
        // evaluated as part of the collection operation.
        self.write_line(br#"{"kind":"metrics"}"#)?;
        let packet = self.read_response()?;
        match packet.kind.as_str() {
            "metrics" => WinRmMetrics::parse(&packet.value).map(Some),
            "metrics_unavailable" => Ok(None),
            _ => Err("The remote PowerShell session closed."),
        }
    }

    fn write_line(&mut self, line: &[u8]) -> Result<(), &'static str> {
        let stdin = self
            .stdin
            .as_mut()
            .ok_or("The WinRM worker closed its input.")?;
        stdin
            .write_all(line)
            .and_then(|()| stdin.write_all(b"\n"))
            .and_then(|()| stdin.flush())
            .map_err(|_| "The WinRM worker closed its input.")
    }

    fn read_response(&mut self) -> Result<Packet, &'static str> {
        let mut frame = Vec::new();
        (&mut self.stdout)
            .take(MAX_FRAME)
            .read_until(b'\n', &mut frame)
            .map_err(|_| "The WinRM worker closed its output.")?;
        if frame.last() != Some(&b'\n') {
            return Err("The WinRM worker closed or returned an oversized response.");
        }
        serde_json::from_slice(&frame).map_err(|_| "The WinRM worker returned an invalid response.")
    }
}

impl Drop for WinRmSession {
    fn drop(&mut self) {
        drop(self.stdin.take());
        self.cancellation.finish(true);
    }
}

#[cfg(all(test, target_os = "windows"))]
mod tests {
    use super::*;

    fn bridge_response(mut child: Child, request: &[u8]) -> Packet {
        let cancel = WinRmCancellation::default();
        let stdin = child.stdin.take().expect("private worker input");
        let stdout = child.stdout.take().expect("private worker output");
        cancel.0.lock().unwrap().1 = Some(child);
        let mut transport = WinRmSession {
            stdin: Some(stdin),
            stdout: BufReader::new(stdout),
            cancellation: cancel,
            directory: None,
        };
        transport.write_line(request).expect("write fixture");
        transport.read_response().expect("read bridge response")
    }

    #[test]
    fn winrm_bridge_rejects_http_without_explicit_opt_in_or_with_tls_skip() {
        for options in [
            serde_json::json!({}),
            serde_json::json!({"http_message_encryption":"true"}),
            serde_json::json!({"http_message_encryption":true,"skip_certificate_verification":true}),
        ] {
            let mut request = serde_json::json!({
                "uri":"http://127.0.0.1:1/wsman",
                "user":"synthetic",
                "password":"never-echo-credential"
            });
            request
                .as_object_mut()
                .unwrap()
                .extend(options.as_object().unwrap().clone());
            let reply = bridge_response(
                start_worker().expect("launch trusted Windows PowerShell"),
                request.to_string().as_bytes(),
            );
            assert_eq!(reply.kind, "connect_error");
            assert_eq!(reply.value, "input");
        }
    }

    #[test]
    fn winrm_bridge_classifies_synthetic_failures_without_leaking_messages() {
        let remote_call = "$session = New-PSSession -ConnectionUri $uri -Authentication Negotiate -Credential $credential -SessionOption $configuration";
        assert!(BRIDGE.contains(remote_call));
        let request = br#"{"uri":"https://winrm.example.invalid:5986/wsman","user":"synthetic","password":"never-echo-credential"}"#;
        for (test_id, expected) in [
            ("-2144108526", "listener"),
            ("-2147024891", "access"),
            ("12029", "listener"),
            ("2147954438", "tls"),
            ("ServerNotTrusted", "server_trust"),
            ("CannotUseIPAddress", "server_trust"),
            ("-2144108316", "server_trust"),
            ("-2146893022", "kerberos_target"),
            ("ClientKerberosDisabled", "auth_policy"),
            ("InvalidResourceUri", "powershell_endpoint"),
            ("CannotConnect", "listener"),
            ("never-echo-error", "connect"),
        ] {
            let fake_error =
                format!(r#"Write-Error -Message 'never-echo-message' -ErrorId '{test_id}'"#);
            let script = BRIDGE.replacen(remote_call, &fake_error, 1);
            let reply = bridge_response(
                launch_worker(&script).expect("launch trusted Windows PowerShell"),
                request,
            );
            assert_eq!(reply.kind, "connect_error");
            assert_eq!(reply.value, expected, "PowerShell fixture for {test_id}");
        }
    }

    #[test]
    fn winrm_bridge_keeps_message_encryption_and_checks_certificate_options() {
        // Use real Windows PowerShell to build the production options; intercept only
        // the network call so CI can inspect the options without credentials or a listener.
        let remote_call = "$session = New-PSSession -ConnectionUri $uri -Authentication Negotiate -Credential $credential -SessionOption $configuration";
        assert!(BRIDGE.contains(remote_call));
        // The options fixture exits before opening a session. Omit the unused
        // command loop so the added assertions fit in Windows' command line,
        // including when Git checks out the script with CRLF line endings.
        let (setup, _) = BRIDGE
            .split_once("    function Get-RemoteDirectory(")
            .expect("bridge prompt setup");
        let (_, cleanup) = BRIDGE.rsplit_once("\n} finally {").expect("bridge cleanup");
        let script = format!("{setup}}} finally {{{cleanup}")
            .replacen(
                remote_call,
                r#"$observed = @{
            scheme = $uri.Scheme
            message_encryption = (!$configuration.NoEncryption)
            path = $uri.AbsolutePath
            ca = $configuration.SkipCACheck
            hostname = $configuration.SkipCNCheck
            revocation = $configuration.SkipRevocationCheck
            no_redirection = ($configuration.MaximumConnectionRedirectionCount -eq 0)
            no_proxy = ("$($configuration.ProxyAccessType)" -ceq 'NoProxyServer')
            system_modules_only = ($env:PSModulePath -ceq [IO.Path]::Combine($PSHOME, 'Modules'))
        }
        Send-Response 'tested' ($observed | ConvertTo-Json -Compress)
        exit 0"#,
                1,
            )
            .replacen(
                "Send-Response 'connect_error' (Get-ConnectFailure $stage $_)",
                // Synthetic input and no network call: expose error classification,
                // not the pre-auth text the app intentionally suppresses.
                r#"Send-Response 'fixture_error' ("{0} ({1}) at line {2}" -f $_.Exception.GetType().Name, $_.FullyQualifiedErrorId, $_.InvocationInfo.ScriptLineNumber)"#,
                1,
            );
        for (scheme, port, option, expected_skip) in [
            ("https", 5986, serde_json::Value::Null, false),
            ("https", 5986, serde_json::Value::Bool(false), false),
            ("https", 5986, serde_json::json!("true"), false),
            ("https", 5986, serde_json::Value::Bool(true), true),
            ("http", 5985, serde_json::Value::Bool(false), false),
        ] {
            let request = serde_json::json!({
                "uri": format!("{scheme}://winrm.example.invalid:{port}/wsman"),
                "user": "synthetic",
                "password": "never-echo-credential",
                "skip_certificate_verification": option,
                "http_message_encryption": scheme == "http",
            });
            let reply = bridge_response(
                launch_worker(&script).expect("launch trusted Windows PowerShell"),
                request.to_string().as_bytes(),
            );
            assert_eq!(
                reply.kind, "tested",
                "PowerShell fixture failed for {scheme} and TLS input {option}: {}",
                reply.value
            );
            let observed: serde_json::Value =
                serde_json::from_str(&reply.value).expect("typed bridge options");
            assert_eq!(
                observed,
                serde_json::json!({
                    "scheme": scheme,
                    "message_encryption": true,
                    "path": "/wsman",
                    "ca": expected_skip,
                    "hostname": expected_skip,
                    "revocation": expected_skip,
                    "no_redirection": true,
                    "no_proxy": true,
                    "system_modules_only": true,
                })
            );
        }
    }
}

#[cfg(test)]
mod metrics_tests {
    use super::*;
    #[test]
    fn winrm_worker_fits_windows_command_line_with_crlf() {
        // CreateProcessW allows 32,767 UTF-16 units including the NUL. Leave
        // room for the executable path and switches in addition to the payload.
        let crlf = BRIDGE.replace("\r\n", "\n").replace('\n', "\r\n");
        let payload_bytes = crlf.encode_utf16().count() * 2;
        let encoded_units = 4 * payload_bytes.div_ceil(3);
        assert!(encoded_units + 1024 < 32_767);
    }

    #[test]
    fn winrm_prompt_location_must_be_bounded_and_single_line() {
        assert_eq!(
            safe_remote_directory("C:\\Temp").as_deref(),
            Some("C:\\Temp")
        );
        assert_eq!(safe_remote_directory(""), None);
        assert_eq!(safe_remote_directory("C:\\Temp\nfake prompt"), None);
        assert_eq!(safe_remote_directory("C:\\Temp\u{001b}"), None);
        assert_eq!(safe_remote_directory(&"x".repeat(4097)), None);
    }

    #[test]
    fn winrm_connection_diagnostics_are_fixed_and_actionable() {
        for (category, hint) in [
            ("input", "endpoint or account"),
            ("credential_setup", "prepare"),
            ("options", "PowerShell 5.1"),
            ("tls", "TLS"),
            ("access", "PowerShell remoting permissions"),
            ("kerberos_target", "service principal name"),
            ("domain_unavailable", "authentication authority"),
            ("auth_policy", "current policy"),
            ("powershell_endpoint", "Microsoft.PowerShell"),
            ("listener", "listener port"),
            ("connect", "could not open"),
            ("never-echo-this-payload", "unexpected"),
        ] {
            let error = connect_failure(
                &Packet {
                    kind: "connect_error".into(),
                    value: category.into(),
                    directory: String::new(),
                },
                WinRmTransport::Https,
            );
            assert!(error.contains(hint), "{error}");
            assert!(!error.contains("never-echo-this-payload"), "{error}");
        }
    }

    #[test]
    fn generic_http_failure_does_not_imply_an_encryption_failure() {
        let message = connect_failure(
            &Packet {
                kind: "connect_error".into(),
                value: "connect".into(),
                directory: String::new(),
            },
            WinRmTransport::Http,
        );
        assert!(message.contains("WinRM session over HTTP"));
        assert!(!message.contains("encrypted"));
    }

    #[test]
    fn winrm_http_trust_failure_recommends_verified_dns_without_policy_changes() {
        let message = connect_failure(
            &Packet {
                kind: "connect_error".into(),
                value: "server_trust".into(),
                directory: String::new(),
            },
            WinRmTransport::Http,
        );
        assert!(message.contains("verified DNS name"));
        assert!(message.contains("Kerberos"));
        assert!(message.contains("trusted certificate"));
        assert!(!message.contains("TrustedHosts"));
    }

    #[test]
    fn winrm_refuses_a_certificate_exception_over_http_before_startup() {
        let endpoint = WinRmEndpoint::from_saved_host_with_transport(
            "example.invalid",
            5985,
            WinRmTransport::Http,
        )
        .unwrap();
        let error = WinRmSession::connect(
            endpoint,
            "synthetic".into(),
            Zeroizing::new("fixture-only".into()),
            WinRmCertificateVerification::SkipOnce,
            WinRmCancellation::default(),
        )
        .err();
        assert_eq!(
            error,
            Some("The WinRM TLS certificate exception is only available for HTTPS.")
        );
    }

    #[test]
    fn winrm_metrics_validate_bounds_and_network_counter_resets() {
        let initial = WinRmMetrics::parse(r#"{"cpu_percent":23.5,"total_memory_bytes":200,"available_memory_bytes":50,"received_bytes":10,"sent_bytes":20}"#).unwrap();
        assert_eq!(initial.memory_percent(), 75.0);
        let later = WinRmMetrics {
            received_bytes: Some(50),
            sent_bytes: Some(60),
            ..initial
        };
        assert_eq!(
            later.network_rates(initial, std::time::Duration::from_secs(2)),
            Some((20.0, 20.0))
        );
        assert_eq!(
            initial.network_rates(later, std::time::Duration::from_secs(2)),
            None
        );
        assert!(WinRmMetrics::parse(r#"{"cpu_percent":101,"total_memory_bytes":2,"available_memory_bytes":0,"received_bytes":null,"sent_bytes":null}"#).is_err());
    }
}
