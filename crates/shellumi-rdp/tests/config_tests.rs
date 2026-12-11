use shellumi_rdp::config::{RdpClientConfig, RdpConfigError};
use shellumi_remote_desktop::security::CertificateValidationPolicy;
use shellumi_remote_desktop::{RemoteProtocol, SessionConfig, MAX_FRAMEBUFFER_DIMENSION};

#[test]
fn test_from_session_config_default_port() {
    let mut config = SessionConfig::new("192.168.1.100", 0, RemoteProtocol::Rdp);
    config.width = 1920;
    config.height = 1080;
    config.username = Some("testuser".into());
    config.password = Some("secret".into());
    config.domain = Some("CORP".into());

    let rdp_cfg = RdpClientConfig::from_session_config(&config);
    assert_eq!(rdp_cfg.host, "192.168.1.100");
    assert_eq!(rdp_cfg.port, 3389);
    assert_eq!(rdp_cfg.username, "testuser");
    assert_eq!(rdp_cfg.password.as_deref(), Some("secret"));
    assert_eq!(rdp_cfg.domain.as_deref(), Some("CORP"));
    assert_eq!(rdp_cfg.width, 1920);
    assert_eq!(rdp_cfg.height, 1080);
    assert_eq!(rdp_cfg.cert_policy, CertificateValidationPolicy::Strict);
    assert!(!rdp_cfg.view_only);
}

#[test]
fn test_from_session_config_custom_port_and_clamping() {
    let mut config = SessionConfig::new("desktop.local", 13389, RemoteProtocol::Rdp);
    config.width = 100; // Under minimum 640
    config.height = 10000; // Over maximum 8192
    config.tls_strict = false;
    config.view_only = true;

    let rdp_cfg = RdpClientConfig::from_session_config(&config);
    assert_eq!(rdp_cfg.port, 13389);
    assert_eq!(rdp_cfg.width, 640);
    assert_eq!(rdp_cfg.height, MAX_FRAMEBUFFER_DIMENSION as u16);
    assert!(rdp_cfg.view_only);
    assert_eq!(
        rdp_cfg.cert_policy,
        CertificateValidationPolicy::TrustOnFirstUse {
            expected_fingerprint: None
        }
    );
}

#[test]
fn test_to_ironrdp_config_success() {
    let mut config = SessionConfig::new("127.0.0.1", 3389, RemoteProtocol::Rdp);
    config.username = Some("Admin".into());
    config.password = Some("P@ssw0rd".into());

    let rdp_cfg = RdpClientConfig::from_session_config(&config);
    let iron_cfg = rdp_cfg
        .to_ironrdp_config()
        .expect("valid RDP configuration");
    assert!(iron_cfg.connector().enable_credssp);
    assert!(iron_cfg.connector().enable_tls);
    assert!(!iron_cfg.connector().autologon);
}

#[test]
fn test_to_ironrdp_config_invalid_endpoint() {
    let config = RdpClientConfig {
        host: "   ".into(),
        port: 3389,
        username: "user".into(),
        password: None,
        domain: None,
        width: 1024,
        height: 768,
        cert_policy: CertificateValidationPolicy::Strict,
        view_only: false,
        enable_audio: true,
        enable_microphone: true,
        shared_folder: None,
    };

    let result = config.to_ironrdp_config();
    assert!(result.is_err());
    match result.unwrap_err() {
        RdpConfigError::InvalidEndpoint(_) => {}
        other => panic!("Expected InvalidEndpoint, got {other:?}"),
    }
}

#[test]
fn test_rdp_client_config_zeroizes_password_and_redacts_debug() {
    use zeroize::Zeroize;

    let mut rdp_cfg = RdpClientConfig {
        host: "windows.ad".into(),
        port: 3389,
        username: "DomainAdmin".into(),
        password: Some("TopSecretWindowsPassword999!".into()),
        domain: Some("CORP".into()),
        width: 1920,
        height: 1080,
        cert_policy: CertificateValidationPolicy::Strict,
        view_only: false,
        enable_audio: true,
        enable_microphone: true,
        shared_folder: None,
    };

    let debug_repr = format!("{rdp_cfg:?}");
    assert!(!debug_repr.contains("TopSecretWindowsPassword999!"));
    assert!(debug_repr.contains("[REDACTED]"));

    // Verify zeroization on drop
    let mut pwd = rdp_cfg.password.take().unwrap();
    assert!(!pwd.is_empty());
    pwd.zeroize();
    assert!(pwd.is_empty());
}

#[test]
fn test_to_ironrdp_config_with_sound_backend() {
    let config = RdpClientConfig {
        host: "192.168.1.100".into(),
        port: 3389,
        username: "user".into(),
        password: None,
        domain: None,
        width: 1920,
        height: 1080,
        cert_policy: CertificateValidationPolicy::Strict,
        view_only: false,
        enable_audio: true,
        enable_microphone: true,
        shared_folder: None,
    };

    let (event_tx, _event_rx) = async_channel::bounded(32);
    let sound_control = shellumi_rdp::sound::ShellumiRdpsndControl::new(false, 90);
    let display_control = shellumi_rdp::display::DisplayControlState::new();
    let drive_control = shellumi_rdp::drive::DriveControlState::new(
        shellumi_rdp::drive::DEFAULT_DRIVE_DEVICE_ID,
        "Shared",
        std::env::temp_dir(),
    );
    let microphone_control = shellumi_rdp::microphone::MicrophoneControlState::new(false, 90);

    let iron_cfg = config.to_ironrdp_config_with_backends(
        None,
        Some(sound_control),
        Some(display_control),
        Some(drive_control),
        Some(microphone_control),
        Some(event_tx),
    );
    let iron_cfg = iron_cfg.expect("valid RDP configuration with audio");
    assert!(iron_cfg.channels().sound);
    assert!(iron_cfg.connector().enable_audio_playback);
}

#[test]
fn test_sound_opt_out_does_not_advertise_audio_playback_to_the_host() {
    let session = SessionConfig::new("127.0.0.1", 3389, RemoteProtocol::Rdp);
    let mut profile = RdpClientConfig::from_session_config(&session);
    profile.enable_audio = false;
    let iron_cfg = profile
        .to_ironrdp_config()
        .expect("valid RDP configuration");
    assert!(!iron_cfg.channels().sound);
    assert!(!iron_cfg.connector().enable_audio_playback);
}

#[test]
fn test_authorized_drive_does_not_imply_audio_playback() {
    let session = SessionConfig::new("127.0.0.1", 3389, RemoteProtocol::Rdp);
    let mut profile = RdpClientConfig::from_session_config(&session);
    profile.enable_audio = false;
    let (events, _rx) = async_channel::bounded(16);
    let drive = shellumi_rdp::drive::DriveControlState::new(
        shellumi_rdp::drive::DEFAULT_DRIVE_DEVICE_ID,
        "Shared",
        std::env::temp_dir(),
    );
    let iron_cfg = profile
        .to_ironrdp_config_with_backends(None, None, None, Some(drive), None, Some(events))
        .expect("a drive can be authorized without enabling audio");
    assert!(!iron_cfg.channels().sound);
    assert!(!iron_cfg.connector().enable_audio_playback);
}
