//! Cross-platform structured logging infrastructure for Shellumi.
//!
//! Provides unified logging using `tracing`, `tracing-subscriber`, and `tracing-os-layer`,
//! integrating with native OS logging facilities:
//! - macOS: Apple Unified Logging (`os_log`) and Activity Tracing (`os_activity`)
//! - Linux: systemd journal (`tracing-journald`)
//! - Windows: Windows Event Log (`Application` log)
//! - Other/Stubs: Graceful fallback to standard error
//!
//! # Default Log Level
//! By default, logging operates at `ERROR` level across all builds to ensure zero overhead
//! and minimal noise unless explicitly overridden via:
//! 1. `SHELLUMI_LOG` environment variable (e.g., `SHELLUMI_LOG=info`, `SHELLUMI_LOG=shellumi_rdp=debug,error`)
//! 2. `RUST_LOG` environment variable (fallback if `SHELLUMI_LOG` is unset)
//! 3. A saved desktop log level, supplied as the desktop fallback.
//!
//! Internal callers may separately set an explicit filter via [`LoggingConfig`].

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Once;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;
use tracing_subscriber::{fmt as sub_fmt, EnvFilter};

/// Standard redaction placeholder used across all log outputs.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

static LOGGING_INITIALIZED: AtomicBool = 恒_false();
static INIT_ONCE: Once = Once::new();

const fn 恒_false() -> AtomicBool {
    AtomicBool::new(false)
}

/// Redacts sensitive values, always returning `"[REDACTED]"`.
#[inline]
pub fn redact_sensitive(_val: impl AsRef<str>) -> &'static str {
    REDACTED_PLACEHOLDER
}

/// A wrapper for sensitive values that masks its contents in both `Debug` and `Display`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Redacted<T>(pub T);

impl<T> Redacted<T> {
    /// Wrap a sensitive value.
    pub fn new(val: T) -> Self {
        Self(val)
    }

    /// Access the underlying sensitive value explicitly.
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Consume the wrapper and return the inner sensitive value.
    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T> fmt::Debug for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", REDACTED_PLACEHOLDER)
    }
}

impl<T> fmt::Display for Redacted<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", REDACTED_PLACEHOLDER)
    }
}

/// Configuration options for initializing Shellumi logging.
#[derive(Debug, Clone)]
pub struct LoggingConfig {
    /// Default log level when neither `SHELLUMI_LOG` nor `RUST_LOG` is specified.
    /// Use `LevelFilter::ERROR` except when deliberately configuring a fallback,
    /// such as the desktop user preference.
    pub default_level: LevelFilter,
    /// Optional programmatic override filter directive (e.g., `"info"`, `"shellumi_vnc=debug"`).
    pub env_filter: Option<String>,
    /// Whether to log formatted records to standard error (stderr).
    pub enable_stderr: bool,
    /// Whether to attach the native OS logging layer (`os_log` / `journald` / Windows Event Log).
    pub enable_os_log: bool,
    /// Subsystem identifier (e.g., `"dev.shellumi.app"` or `"dev.shellumi.cli"`).
    pub subsystem: String,
    /// Category identifier within the subsystem (e.g., `"desktop"`, `"cli"`, `"core"`).
    pub category: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            default_level: LevelFilter::ERROR,
            env_filter: None,
            enable_stderr: true,
            enable_os_log: true,
            subsystem: "dev.shellumi.app".to_string(),
            category: "general".to_string(),
        }
    }
}

impl LoggingConfig {
    /// Create a new configuration for the desktop application.
    pub fn for_app() -> Self {
        Self {
            subsystem: "dev.shellumi.app".to_string(),
            category: "desktop".to_string(),
            ..Default::default()
        }
    }

    /// Create a new configuration for the command-line interface.
    pub fn for_cli() -> Self {
        Self {
            subsystem: "dev.shellumi.cli".to_string(),
            category: "cli".to_string(),
            ..Default::default()
        }
    }

    /// Resolve the effective `EnvFilter` based on explicit config, environment variables,
    /// and the fallback default level (`ERROR`).
    pub fn resolve_env_filter(&self) -> EnvFilter {
        let shellumi_log = std::env::var("SHELLUMI_LOG").ok();
        let rust_log = std::env::var("RUST_LOG").ok();
        self.resolve_filter(shellumi_log.as_deref(), rust_log.as_deref())
    }

    fn resolve_filter(&self, shellumi_log: Option<&str>, rust_log: Option<&str>) -> EnvFilter {
        // 1. Explicit programmatic filter
        if let Some(ref custom) = self.env_filter {
            if let Ok(filter) = EnvFilter::try_new(custom) {
                return filter;
            }
        }

        if let Some((_, filter)) = environment_filter(shellumi_log, rust_log) {
            return filter;
        }

        // Fallback default level with quiet Turso page/WAL/SQL diagnostics
        // when default_level is more verbose than WARN (explicit SHELLUMI_LOG or RUST_LOG overrides).
        let mut filter = EnvFilter::default().add_directive(self.default_level.into());
        if self.default_level > tracing::Level::WARN {
            for target in ["turso=warn", "turso_core=warn", "limbo_core=warn"] {
                if let Ok(directive) = target.parse() {
                    filter = filter.add_directive(directive);
                }
            }
        }
        filter
    }
}

fn environment_filter(
    shellumi_log: Option<&str>,
    rust_log: Option<&str>,
) -> Option<(&'static str, EnvFilter)> {
    [("SHELLUMI_LOG", shellumi_log), ("RUST_LOG", rust_log)]
        .into_iter()
        .find_map(|(name, value)| {
            let value = value?.trim();
            if value.is_empty() {
                return None;
            }
            EnvFilter::try_new(value).ok().map(|filter| (name, filter))
        })
}

/// Name of the valid environment directive that overrides desktop preferences,
/// without exposing the directive's contents in the UI or logs.
pub fn environment_override_name() -> Option<&'static str> {
    let shellumi_log = std::env::var("SHELLUMI_LOG").ok();
    let rust_log = std::env::var("RUST_LOG").ok();
    environment_filter(shellumi_log.as_deref(), rust_log.as_deref()).map(|(name, _)| name)
}

/// Error type returned during logging initialization failure.
#[derive(Debug)]
pub enum LoggingInitError {
    /// A global tracing subscriber was already registered.
    AlreadyInitialized,
    /// Underlying subscriber initialization error.
    SubscriberError(String),
}

impl fmt::Display for LoggingInitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AlreadyInitialized => write!(f, "Logging subscriber is already initialized"),
            Self::SubscriberError(e) => write!(f, "Failed to initialize logging subscriber: {e}"),
        }
    }
}

impl std::error::Error for LoggingInitError {}

/// Only application-owned tracing targets are permitted in user diagnostics.
/// Never allow protocol, crypto, database or HTTP dependencies to dump payloads,
/// even when RUST_LOG or SHELLUMI_LOG explicitly requests trace logging.
fn safe_dependency_log(metadata: &tracing::Metadata<'_>) -> bool {
    let target = metadata.target();
    let crate_name = target.split("::").next().unwrap_or_default();
    if crate_name != "shellumi" && !crate_name.starts_with("shellumi_") {
        return false;
    }
    // Also reject structured secret fields in our own events.
    !metadata.fields().iter().any(|field| {
        matches!(
            field.name(),
            "password"
                | "passphrase"
                | "private_key"
                | "access_token"
                | "refresh_token"
                | "client_secret"
                | "authorization"
                | "credentials"
                | "secret"
                | "vault_key"
                | "session_key"
                | "api_key"
        )
    })
}

/// A handle to the desktop process's fallback log filter. Environment and
/// programmatic overrides never expose a reload handle.
pub struct DesktopLogFilter {
    handle: tracing_subscriber::reload::Handle<EnvFilter, tracing_subscriber::Registry>,
    config: LoggingConfig,
}

impl DesktopLogFilter {
    /// Apply a new fallback level without replacing any logging sink or safety filter.
    pub fn set_level(&self, level: LevelFilter) -> Result<(), LoggingInitError> {
        let mut config = self.config.clone();
        config.default_level = level;
        self.handle
            .reload(config.resolve_filter(None, None))
            .map_err(|error| LoggingInitError::SubscriberError(error.to_string()))
    }
}

/// Initializes global logging with a fixed filter for CLI, worker and helper processes.
/// Subsequent calls leave the installed subscriber unchanged.
pub fn init_logging(config: &LoggingConfig) -> Result<(), LoggingInitError> {
    install_logging(config, false).map(|_| ())
}

/// Initializes logging for the interactive desktop, returning a reload handle
/// only when its saved fallback preference controls the filter.
pub fn init_desktop_logging(
    config: &LoggingConfig,
) -> Result<Option<DesktopLogFilter>, LoggingInitError> {
    install_logging(config, true)
}

fn install_logging(
    config: &LoggingConfig,
    desktop: bool,
) -> Result<Option<DesktopLogFilter>, LoggingInitError> {
    if LOGGING_INITIALIZED.load(Ordering::Acquire) {
        return if desktop {
            Err(LoggingInitError::AlreadyInitialized)
        } else {
            Ok(None)
        };
    }

    let mut result = if desktop {
        Err(LoggingInitError::AlreadyInitialized)
    } else {
        Ok(None)
    };

    INIT_ONCE.call_once(|| {
        let shellumi_log = std::env::var("SHELLUMI_LOG").ok();
        let rust_log = std::env::var("RUST_LOG").ok();
        let filter = config.resolve_filter(shellumi_log.as_deref(), rust_log.as_deref());
        let reload_allowed = desktop
            && config
                .env_filter
                .as_deref()
                .is_none_or(|value| EnvFilter::try_new(value).is_err())
            && environment_filter(shellumi_log.as_deref(), rust_log.as_deref()).is_none();
        let (filter, live_filter): (
            Box<dyn Layer<tracing_subscriber::Registry> + Send + Sync>,
            _,
        ) = if reload_allowed {
            let (layer, handle) = tracing_subscriber::reload::Layer::new(filter);
            (
                Box::new(layer),
                Some(DesktopLogFilter {
                    handle,
                    config: config.clone(),
                }),
            )
        } else {
            (Box::new(filter), None)
        };

        // 1. Native OS Layer (Apple Unified Logging / journald / Windows Event Log)
        // Handled gracefully: returns None if the backend is unavailable.
        let os_layer = if config.enable_os_log {
            tracing_os_layer::OsLogLayer::try_new(&config.subsystem, &config.category).map(
                |layer| {
                    layer.with_filter(tracing_subscriber::filter::filter_fn(safe_dependency_log))
                },
            )
        } else {
            None
        };

        // 2. Standard error formatting layer
        let stderr_layer = if config.enable_stderr {
            Some(
                sub_fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_target(true)
                    .with_thread_ids(false)
                    .with_file(false)
                    .with_line_number(false)
                    .with_filter(tracing_subscriber::filter::filter_fn(safe_dependency_log)),
            )
        } else {
            None
        };

        // Assemble the subscriber registry
        let subscriber = tracing_subscriber::registry()
            .with(filter)
            .with(os_layer)
            .with(stderr_layer);

        if let Err(e) = subscriber.try_init() {
            result = Err(LoggingInitError::SubscriberError(e.to_string()));
        } else {
            LOGGING_INITIALIZED.store(true, Ordering::Release);
            result = Ok(live_filter);
        }
    });

    result
}

/// Initializes default application logging (`dev.shellumi.app`, `desktop` category).
pub fn init_app_logging() -> Result<(), LoggingInitError> {
    init_logging(&LoggingConfig::for_app())
}

/// Initializes default CLI logging (`dev.shellumi.cli`, `cli` category).
pub fn init_cli_logging() -> Result<(), LoggingInitError> {
    init_logging(&LoggingConfig::for_cli())
}

/// Returns true if the logging subsystem has been initialized.
pub fn is_logging_initialized() -> bool {
    LOGGING_INITIALIZED.load(Ordering::Acquire)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_dependency_targets_are_excluded_even_at_debug() {
        use std::sync::{Arc, Mutex};

        struct Probe(Arc<Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Probe {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push(event.metadata().target().into());
            }
        }
        let targets = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry()
            .with(EnvFilter::new("trace,sspi=trace,ironrdp_connector=trace"))
            .with(
                Probe(targets.clone())
                    .with_filter(tracing_subscriber::filter::filter_fn(safe_dependency_log)),
            );
        tracing::subscriber::with_default(subscriber, || {
            tracing::debug!(target: "sspi::credssp::ts_request", "synthetic credential");
            tracing::debug!(target: "ironrdp_connector::credssp", "synthetic protocol");
            tracing::debug!(target: "ironrdp_async::framed", "synthetic packet");
            tracing::debug!(target: "russh", "synthetic SSH credential");
            tracing::debug!(target: "russh_sftp", "synthetic SFTP payload");
            tracing::debug!(target: "vnc", "synthetic VNC credential");
            tracing::debug!(target: "turso_core", "synthetic SQL payload");
            tracing::debug!(target: "reqwest", "synthetic OAuth token");
            tracing::error!(target: "sspi", "synthetic secret at error level");
            tracing::debug!(target: "shellumi_app", password = "synthetic", "unsafe field");
            tracing::debug!(target: "shellumi_rdp", "safe status");
        });
        assert_eq!(*targets.lock().unwrap(), vec!["shellumi_rdp".to_owned()]);
    }

    #[test]
    fn desktop_log_level_reloads_existing_callsites_without_weakening_redaction() {
        use std::sync::{Arc, Mutex};
        struct Probe(Arc<Mutex<Vec<&'static str>>>);
        impl<S: tracing::Subscriber> Layer<S> for Probe {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                self.0.lock().unwrap().push(event.metadata().target());
            }
        }
        let config = LoggingConfig::for_app();
        let (filter, handle) =
            tracing_subscriber::reload::Layer::new(config.resolve_filter(None, None));
        let running = DesktopLogFilter { handle, config };
        let observed = Arc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(filter).with(
            Probe(observed.clone())
                .with_filter(tracing_subscriber::filter::filter_fn(safe_dependency_log)),
        );
        let emit = || {
            tracing::debug!(target: "shellumi_app::live_filter_debug", "safe debug");
            tracing::trace!(target: "shellumi_app::live_filter_trace", "safe trace");
            tracing::error!(target: "sspi", "synthetic dependency secret");
            tracing::error!(target: "shellumi_app", password = "synthetic", "unsafe field");
        };
        tracing::subscriber::with_default(subscriber, || {
            emit();
            running.set_level(LevelFilter::DEBUG).unwrap();
            emit();
            running.set_level(LevelFilter::TRACE).unwrap();
            emit();
            running.set_level(LevelFilter::ERROR).unwrap();
            emit();
        });
        assert_eq!(
            *observed.lock().unwrap(),
            vec![
                "shellumi_app::live_filter_debug",
                "shellumi_app::live_filter_debug",
                "shellumi_app::live_filter_trace",
            ]
        );
    }

    #[test]
    fn test_default_log_level_is_error() {
        let config = LoggingConfig::default();
        assert_eq!(config.default_level, LevelFilter::ERROR);

        // Without env vars, the filter string must resolve to error
        let filter = config.resolve_filter(None, None);
        let filter_str = filter.to_string();
        assert_eq!(filter_str, "error");
    }

    #[test]
    fn test_environment_filter_precedence_without_mutating_process_environment() {
        let config = LoggingConfig::default();
        assert_eq!(
            config
                .resolve_filter(Some("debug"), Some("trace"))
                .to_string(),
            "debug"
        );
        assert_eq!(
            config.resolve_filter(Some("  "), Some("warn")).to_string(),
            "warn"
        );
        assert_eq!(
            config.resolve_filter(None, Some("info")).to_string(),
            "info"
        );
        let custom = LoggingConfig {
            env_filter: Some("error".into()),
            ..config
        };
        assert_eq!(
            custom
                .resolve_filter(Some("debug"), Some("trace"))
                .to_string(),
            "error"
        );
    }

    #[test]
    fn diagnostics_override_name_follows_the_effective_filter() {
        assert_eq!(
            environment_filter(Some("shellumi_app=debug"), Some("trace"))
                .map(|(source, filter)| (source, filter.to_string())),
            Some(("SHELLUMI_LOG", "shellumi_app=debug".into())),
        );
        assert_eq!(
            environment_filter(Some("[invalid"), Some("warn"))
                .map(|(source, filter)| (source, filter.to_string())),
            Some(("RUST_LOG", "warn".into())),
        );
        assert!(environment_filter(Some(" "), None).is_none());
    }

    #[test]
    fn test_app_and_cli_subsystems() {
        let app_cfg = LoggingConfig::for_app();
        assert_eq!(app_cfg.subsystem, "dev.shellumi.app");
        assert_eq!(app_cfg.category, "desktop");

        let cli_cfg = LoggingConfig::for_cli();
        assert_eq!(cli_cfg.subsystem, "dev.shellumi.cli");
        assert_eq!(cli_cfg.category, "cli");
    }

    #[test]
    fn test_redaction_helpers() {
        let secret = "super_secret_ssh_key_passphrase";
        assert_eq!(redact_sensitive(secret), "[REDACTED]");

        let wrapped = Redacted::new("my-api-token-12345");
        assert_eq!(format!("{wrapped}"), "[REDACTED]");
        assert_eq!(format!("{wrapped:?}"), "[REDACTED]");
        assert_eq!(wrapped.expose(), &"my-api-token-12345");
        assert_eq!(wrapped.into_inner(), "my-api-token-12345");
    }

    #[test]
    fn test_custom_env_filter_override() {
        let config = LoggingConfig {
            env_filter: Some("shellumi_rdp=debug,warn".to_string()),
            ..Default::default()
        };
        let filter = config.resolve_env_filter();
        assert_eq!(filter.to_string(), "shellumi_rdp=debug,warn");
    }

    #[test]
    fn test_idempotent_init() {
        let config = LoggingConfig {
            enable_stderr: false,
            enable_os_log: false,
            ..Default::default()
        };
        // Calling init multiple times must succeed without error
        let _ = init_logging(&config);
        let second = init_logging(&config);
        assert!(second.is_ok());
    }

    #[test]
    fn test_os_layer_try_new_does_not_crash() {
        // On macOS, try_new returns Some. On Linux/Windows/others, it returns Some or None.
        // It must never panic or crash.
        let layer = tracing_os_layer::OsLogLayer::try_new("dev.shellumi.test", "unit-tests");
        #[cfg(target_vendor = "apple")]
        assert!(layer.is_some());
        #[cfg(not(target_vendor = "apple"))]
        let _ = layer;
    }

    #[test]
    fn test_redacted_struct_invariants() {
        let secret_str = "private_key_pem_bytes".to_string();
        let redacted = Redacted::new(secret_str.clone());
        assert_eq!(format!("{redacted}"), REDACTED_PLACEHOLDER);
        assert_eq!(format!("{redacted:?}"), REDACTED_PLACEHOLDER);
        assert_eq!(redacted.expose(), &secret_str);
        let cloned = redacted.clone();
        assert_eq!(redacted, cloned);
        assert_eq!(cloned.into_inner(), secret_str);
    }

    #[test]
    fn test_logging_init_error_display() {
        let err1 = LoggingInitError::AlreadyInitialized;
        assert_eq!(
            format!("{err1}"),
            "Logging subscriber is already initialized"
        );
        let err2 = LoggingInitError::SubscriberError("failed to set global default".into());
        assert_eq!(
            format!("{err2}"),
            "Failed to initialize logging subscriber: failed to set global default"
        );
    }

    #[test]
    fn test_logging_state_query() {
        let _ = init_app_logging();
        assert!(is_logging_initialized());
    }
}
