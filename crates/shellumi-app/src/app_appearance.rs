//! Device-local application color scheme. No vault data or secrets are stored here.
use super::*;
use shellumi_ui::theme::AppScheme;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static SAVING: AtomicBool = AtomicBool::new(false);

fn path(database: &str) -> PathBuf {
    Path::new(database).with_extension("appearance")
}

pub(crate) fn load(database: Option<&str>) {
    let Some(database) = database else {
        return;
    };
    match std::fs::read_to_string(path(database)) {
        Ok(value) => {
            if let Some(scheme) = AppScheme::from_id(value.trim()) {
                scheme.set();
            } else {
                tracing::warn!("Invalid saved app color scheme; using Graphite Dark");
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => tracing::warn!(%error, "Could not load app color scheme"),
    }
}

fn save(target: &Path, scheme: AppScheme) -> Result<(), String> {
    let parent = target
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
    temporary
        .write_all(scheme.id().as_bytes())
        .map_err(|error| error.to_string())?;
    temporary
        .as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temporary
        .persist(target)
        .map_err(|error| error.to_string())?;
    Ok(())
}

impl Shellumi {
    pub(crate) fn set_app_scheme(&mut self, scheme: AppScheme, cx: &mut Context<Self>) {
        self.desktop.settings_scheme_menu = false;
        let Some(database) = self.database.as_deref() else {
            self.desktop.message = Some("Device settings storage is unavailable.".into());
            cx.notify();
            return;
        };
        if SAVING.swap(true, Ordering::AcqRel) {
            self.desktop.message = Some("Another appearance change is being saved.".into());
            cx.notify();
            return;
        }
        let target = path(database);
        let task = cx
            .background_executor()
            .spawn(async move { save(&target, scheme) });
        cx.spawn(async move |app, cx| {
            let result = task.await;
            SAVING.store(false, Ordering::Release);
            if result.is_ok() {
                scheme.set();
            }
            let _ = app.update(cx, |app, cx| {
                app.desktop.message = Some(match result {
                    Ok(()) => {
                        tracing::info!(scheme = scheme.id(), "Saved device color scheme");
                        cx.refresh_windows();
                        "Application color scheme saved.".into()
                    }
                    Err(error) => {
                        tracing::warn!(%error, "Could not save app color scheme");
                        "Could not save the application color scheme.".into()
                    }
                });
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_scheme_round_trips_and_replaces_previous_value() {
        let dir = tempfile::tempdir().expect("temp directory");
        let target = dir.path().join("appearance");
        for scheme in AppScheme::ALL {
            save(&target, scheme).expect("save scheme");
            let raw = std::fs::read_to_string(&target).expect("read scheme");
            assert_eq!(AppScheme::from_id(&raw), Some(scheme));
        }
        assert_eq!(AppScheme::from_id("invalid"), None);
    }
}
