//! Configuration mapping from Shellumi session configuration to IronRDP configuration.

use std::path::PathBuf;

use ironrdp_cfg::{AudioMode, PropertySetExt};
use ironrdp_client::config::{Config, ConfigBuilder, Destination};
use shellumi_remote_desktop::security::CertificateValidationPolicy;
use shellumi_remote_desktop::{SessionConfig, MAX_FRAMEBUFFER_DIMENSION};
use thiserror::Error;
use zeroize::Zeroize;

/// RDP configuration building error.
#[derive(Debug, Error)]
pub enum RdpConfigError {
    #[error("Failed to build IronRDP configuration: {0}")]
    BuildFailed(String),

    #[error("Invalid target endpoint: {0}")]
    InvalidEndpoint(String),
}

/// Strongly typed client configuration wrapper for Shellumi RDP sessions.
#[derive(Clone)]
pub struct RdpClientConfig {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    pub cert_policy: CertificateValidationPolicy,
    pub view_only: bool,
    pub enable_audio: bool,
    pub enable_microphone: bool,
    pub shared_folder: Option<PathBuf>,
}

impl std::fmt::Debug for RdpClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RdpClientConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("domain", &self.domain)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("cert_policy", &self.cert_policy)
            .field("view_only", &self.view_only)
            .field("enable_audio", &self.enable_audio)
            .field("enable_microphone", &self.enable_microphone)
            .field("shared_folder", &self.shared_folder)
            .finish()
    }
}

impl Drop for RdpClientConfig {
    fn drop(&mut self) {
        if let Some(pwd) = &mut self.password {
            pwd.zeroize();
        }
    }
}

impl RdpClientConfig {
    /// Create a new `RdpClientConfig` from a `SessionConfig`.
    pub fn from_session_config(config: &SessionConfig) -> Self {
        let width = config.width.clamp(640, MAX_FRAMEBUFFER_DIMENSION) as u16;
        let height = config.height.clamp(480, MAX_FRAMEBUFFER_DIMENSION) as u16;

        Self {
            host: config.host.clone(),
            port: if config.port == 0 { 3389 } else { config.port },
            username: config
                .username
                .clone()
                .unwrap_or_else(|| "Administrator".into()),
            password: config.password.clone(),
            domain: config.domain.clone(),
            width,
            height,
            cert_policy: if config.tls_strict {
                CertificateValidationPolicy::Strict
            } else {
                CertificateValidationPolicy::TrustOnFirstUse {
                    expected_fingerprint: None,
                }
            },
            view_only: config.view_only,
            enable_audio: config.enable_audio,
            enable_microphone: config.enable_microphone,
            shared_folder: config.shared_folder.clone(),
        }
    }

    /// Build an underlying `ironrdp_client::config::Config` from this configuration.
    pub fn to_ironrdp_config(&self) -> Result<Config, RdpConfigError> {
        self.to_ironrdp_config_with_backend(None)
    }

    /// Build an underlying `ironrdp_client::config::Config` with an optional CLIPRDR clipboard backend.
    pub fn to_ironrdp_config_with_backend(
        &self,
        backend: Option<crate::clipboard::ShellumiCliprdrBackend>,
    ) -> Result<Config, RdpConfigError> {
        self.to_ironrdp_config_with_backends(backend, None, None, None, None, None)
    }

    /// Build an underlying `ironrdp_client::config::Config` with optional clipboard, sound, display control, drive redirection, and microphone backends.
    pub fn to_ironrdp_config_with_backends(
        &self,
        backend: Option<crate::clipboard::ShellumiCliprdrBackend>,
        sound_control: Option<crate::sound::ShellumiRdpsndControl>,
        display_control: Option<crate::display::DisplayControlState>,
        drive_control: Option<crate::drive::DriveControlState>,
        microphone_control: Option<crate::microphone::MicrophoneControlState>,
        worker_tx: Option<async_channel::Sender<shellumi_remote_desktop::SessionEvent>>,
    ) -> Result<Config, RdpConfigError> {
        self.to_ironrdp_config_with_security(
            backend,
            sound_control,
            display_control,
            drive_control,
            microphone_control,
            worker_tx,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn to_ironrdp_config_with_security(
        &self,
        backend: Option<crate::clipboard::ShellumiCliprdrBackend>,
        sound_control: Option<crate::sound::ShellumiRdpsndControl>,
        display_control: Option<crate::display::DisplayControlState>,
        drive_control: Option<crate::drive::DriveControlState>,
        microphone_control: Option<crate::microphone::MicrophoneControlState>,
        worker_tx: Option<async_channel::Sender<shellumi_remote_desktop::SessionEvent>>,
        require_nla: bool,
    ) -> Result<Config, RdpConfigError> {
        if self.host.trim().is_empty() {
            return Err(RdpConfigError::InvalidEndpoint(
                "Host address cannot be empty".into(),
            ));
        }

        let dest = Destination::new(format!("{}:{}", self.host, self.port))
            .map_err(|e| RdpConfigError::InvalidEndpoint(e.to_string()))?;

        let mut password = self.password.clone().unwrap_or_default();

        // with_sound controls the channel; from_property_set also applies the
        // connector's wire-level INFO_NOAUDIOPLAYBACK preference.
        let mut properties = ironrdp_propertyset::PropertySet::default();
        properties.set_audio_mode(if self.enable_audio {
            AudioMode::RedirectToClient
        } else {
            AudioMode::Disabled
        });
        let mut builder = ConfigBuilder::from_property_set(&properties)
            .map_err(|error| RdpConfigError::BuildFailed(error.to_string()))?
            .with_destination(dest)
            .with_username(self.username.clone())
            .with_password(password.clone())
            .with_client_build(2600)
            .with_client_name("Shellumi")
            .with_client_dir("C:\\Program Files\\Shellumi")
            .with_platform(ironrdp_pdu::rdp::capability_sets::MajorPlatformType::UNSPECIFIED)
            .with_desktop_width(self.width)
            .with_desktop_height(self.height)
            .with_color_depth(32)
            // IronRDP #1193: reactivation can lose the FastPath bulk decompressor.
            // Keep TLS/NLA and display control; disable bulk compression until the
            // compatible upstream fix is integrated and tested.
            .with_compression(false)
            .with_tls(!require_nla)
            .with_credssp(true)
            // CredSSP already authenticates the user. The extra Client Info
            // auto-logon flag can leave Windows reconnects stuck at "Please wait".
            // TLS-only servers may instead present their interactive login screen.
            .with_autologon(false)
            .with_sound(self.enable_audio);

        password.zeroize();

        if let Some(dom) = &self.domain {
            builder = builder.with_domain(dom.clone());
        }

        if let Some(be) = backend {
            builder = builder.with_clipboard(ironrdp_client::config::ClipboardType::Disable);
            builder = builder.with_static_channel(move |_ps| {
                Some(ironrdp_cliprdr::CliprdrClient::new(Box::new(be.clone())))
            });
        }

        tracing::trace!(
            audio_requested = self.enable_audio,
            playback_control_present = sound_control.is_some(),
            event_sink_present = worker_tx.is_some(),
            "RDP audio evaluating playback channel configuration"
        );
        if self.enable_audio {
            if let (Some(ctrl), Some(tx)) = (sound_control, worker_tx.as_ref()) {
                tracing::trace!(
                    "RDP audio registering static RDPSND and reliable dynamic playback"
                );
                let owner = crate::sound::PlaybackOwner::default();
                let static_owner = owner.clone();
                let ctrl_clone = ctrl.clone();
                let tx_clone = tx.clone();
                let dvc_ctrl = ctrl.clone();
                let dvc_tx = tx.clone();
                builder = builder.with_static_channel(move |_ps| {
                    Some(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(
                        crate::sound::ShellumiRdpsndHandler::for_transport(
                            ctrl_clone.clone(),
                            tx_clone.clone(),
                            static_owner.clone(),
                            crate::sound::PlaybackTransport::Static,
                        ),
                    )))
                });
                builder = builder.with_dvc(move |_ps| {
                    Some(crate::sound::DynamicPlayback::new(
                        dvc_ctrl.clone(),
                        dvc_tx.clone(),
                        owner.clone(),
                    ))
                });
            }
        }

        if !self.enable_audio && drive_control.is_some() {
            // [MS-RDPEFS] Appendix A <1>: Windows will not start RDPDR unless
            // RDPSND is also advertised. Register only the protocol stub: keep
            // INFO_NOAUDIOPLAYBACK, advertise no formats and never open a sink.
            tracing::debug!(
                "Registering the silent RDPSND companion channel for an authorized drive"
            );
            builder = builder.with_static_channel(|_ps| {
                Some(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(
                    ironrdp_rdpsnd::client::NoopRdpsndBackend,
                )))
            });
        }

        if let (Some(dc_state), Some(tx)) = (display_control, worker_tx.as_ref()) {
            let dc_state_clone = dc_state.clone();
            let tx_clone = tx.clone();
            builder = builder.with_dvc(move |_ps| {
                Some(crate::display::create_display_control_client(
                    dc_state_clone.clone(),
                    tx_clone.clone(),
                ))
            });
        }

        if self.enable_audio && drive_control.is_none() {
            // The audio compatibility handshake is not permission to redirect devices.
            tracing::debug!("RDP audio registering a device companion with no shared devices");
            builder = builder
                .with_static_channel(|_ps| Some(crate::audio_devices::AudioDeviceCompanion::new()));
        }

        if let Some(drive_state) = drive_control {
            let drive_state_clone = drive_state.clone();
            let tx_clone = worker_tx.clone();
            builder = builder.with_static_channel(move |_ps| {
                Some(crate::drive::create_rdpdr_channel(
                    drive_state_clone.clone(),
                    tx_clone.clone(),
                ))
            });
        }

        if self.enable_microphone {
            if let (Some(mic_ctrl), Some(tx)) = (microphone_control, worker_tx.as_ref()) {
                let mic_ctrl_clone = mic_ctrl.clone();
                let tx_clone = tx.clone();
                builder = builder.with_dvc(move |_ps| {
                    Some(crate::microphone::ShellumiRdpeaiClient::new(
                        mic_ctrl_clone.clone(),
                        tx_clone.clone(),
                    ))
                });
            }
        }

        builder
            .build()
            .map_err(|e| RdpConfigError::BuildFailed(e.to_string()))
    }
}
