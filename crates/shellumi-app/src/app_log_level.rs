//! Device-local desktop logging preference, independent of encrypted vaults.
use gpui::{BorrowAppContext, Context, Global};
use shellumi_core::logging::LoggingConfig;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use tracing::level_filters::LevelFilter;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum LogLevel {
    #[default]
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub(crate) const ALL: [Self; 5] = [
        Self::Error,
        Self::Warn,
        Self::Info,
        Self::Debug,
        Self::Trace,
    ];

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Error => "Error",
            Self::Warn => "Warn",
            Self::Info => "Info",
            Self::Debug => "Debug",
            Self::Trace => "Trace",
        }
    }

    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }

    fn filter(self) -> LevelFilter {
        match self {
            Self::Error => LevelFilter::ERROR,
            Self::Warn => LevelFilter::WARN,
            Self::Info => LevelFilter::INFO,
            Self::Debug => LevelFilter::DEBUG,
            Self::Trace => LevelFilter::TRACE,
        }
    }
}

fn read_level(path: &Path) -> io::Result<LogLevel> {
    if !std::fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Not a regular setting file",
        ));
    }
    let mut value = String::new();
    std::fs::File::open(path)?
        .take(17)
        .read_to_string(&mut value)?;
    if value.len() <= 16 {
        if let Some(level) = LogLevel::ALL
            .into_iter()
            .find(|level| level.id() == value.trim())
        {
            return Ok(level);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "Unknown saved log level",
    ))
}

fn save_level(path: &Path, level: LogLevel) -> Result<(), String> {
    crate::data_path::prepare_parent(path)?;
    crate::data_path::write_durable_file(path, level.id())
}

#[derive(Default)]
pub(crate) struct AppLogLevel {
    path: Option<PathBuf>,
    startup: LogLevel,
    pub(crate) saved: LogLevel,
    pub(crate) override_name: Option<&'static str>,
    pub(crate) saving: bool,
    pub(crate) save_failed: bool,
    load_failed: bool,
}

impl Global for AppLogLevel {}

impl AppLogLevel {
    pub(crate) fn load() -> Self {
        let path = crate::data_path::default_data_dir()
            .ok()
            .map(|dir| dir.join("desktop-log-level"));
        let (startup, load_failed) = match path.as_deref().map(read_level) {
            Some(Ok(level)) => (level, false),
            Some(Err(error)) if error.kind() == io::ErrorKind::NotFound => (LogLevel::Error, false),
            _ => (LogLevel::Error, true),
        };
        Self {
            path,
            startup,
            saved: startup,
            override_name: shellumi_core::logging::environment_override_name(),
            load_failed,
            ..Self::default()
        }
    }

    pub(crate) fn configure(&self, config: &mut LoggingConfig) {
        config.default_level = self.startup.filter();
    }

    pub(crate) fn log_startup_warning(&self) {
        if self.load_failed {
            tracing::error!("Could not read the desktop log-level setting; using Error unless overridden by the environment");
        }
    }

    pub(crate) fn status(&self) -> String {
        if let Some(source) = self.override_name {
            format!("{source} overrides the saved level. Unset it and restart to use this setting.")
        } else if self.saved != self.startup {
            format!(
                "Running at {}. Restart to apply {}.",
                self.startup.label(),
                self.saved.label()
            )
        } else {
            format!(
                "Running at {}. Changes take effect after restart.",
                self.startup.label()
            )
        }
    }

    pub(crate) fn can_save(&self) -> bool {
        self.path.is_some() && !self.saving
    }

    pub(crate) fn change(level: LogLevel, cx: &mut Context<crate::Shellumi>) {
        let Some(settings) = cx.try_global::<Self>() else {
            return;
        };
        if !settings.can_save() || (settings.saved == level && !settings.load_failed) {
            return;
        }
        let Some(path) = settings.path.clone() else {
            return;
        };
        cx.update_global::<Self, _>(|settings, _| {
            settings.saving = true;
            settings.save_failed = false;
        });
        cx.refresh_windows();
        let task = cx
            .background_executor()
            .spawn(async move { save_level(&path, level) });
        cx.spawn(async move |_, cx| {
            let result = task.await;
            let _ = cx.update(|cx| {
                cx.update_global::<Self, _>(|settings, _| {
                    settings.saving = false;
                    match result {
                        Ok(()) => {
                            settings.saved = level;
                            settings.load_failed = false;
                            tracing::info!(
                                level = level.id(),
                                "Saved desktop log level for next launch"
                            );
                        }
                        Err(error) => {
                            settings.save_failed = true;
                            tracing::error!(%error, "Could not save desktop log level");
                        }
                    }
                });
                cx.refresh_windows();
            });
        })
        .detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_log_level_persists_and_configures_next_startup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop-log-level");
        assert_eq!(AppLogLevel::default().saved, LogLevel::Error);
        for level in LogLevel::ALL {
            save_level(&path, level).unwrap();
            let startup = read_level(&path).unwrap();
            assert_eq!(startup, level);
            let settings = AppLogLevel {
                startup,
                saved: startup,
                ..AppLogLevel::default()
            };
            let mut config = LoggingConfig::for_app();
            settings.configure(&mut config);
            assert_eq!(config.default_level, level.filter());
        }
        assert!(!dir.path().join("vaults").exists());
    }

    #[test]
    fn custom_log_directives_are_rejected_in_the_gui_preference() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("desktop-log-level");
        for invalid in ["", "sspi=trace", "trace                "] {
            std::fs::write(&path, invalid).unwrap();
            assert_eq!(
                read_level(&path).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn gui_log_level_reports_restart_and_environment_precedence() {
        let mut settings = AppLogLevel {
            saved: LogLevel::Debug,
            ..AppLogLevel::default()
        };
        assert_eq!(
            settings.status(),
            "Running at Error. Restart to apply Debug."
        );
        settings.override_name = Some("SHELLUMI_LOG");
        let text = settings.status();
        assert!(text.contains("SHELLUMI_LOG overrides the saved level"));
    }
}
