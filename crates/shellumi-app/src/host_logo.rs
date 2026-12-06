//! Shared logo resolution for saved hosts, without guessing from their names.
use crate::{SavedHost, Shellumi};

pub(crate) fn manual_logo(protocol_config: Option<&str>) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_str(protocol_config?).ok()?;
    shellumi_core::host_logo::icon_name(value.get("host_logo")?.as_str()?)
}

impl Shellumi {
    pub(crate) fn saved_host_logo(&self, host: &SavedHost) -> Option<&'static str> {
        manual_logo(host.protocol_config.as_deref()).or_else(|| {
            if self.host_logo_detection_enabled() {
                self.detected_host_logo(host)
                    .and_then(shellumi_core::host_logo::icon_name)
            } else {
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loads_manual_logo_without_treating_foreign_values_as_asset_paths() {
        assert_eq!(
            manual_logo(Some(
                r#"{"host_logo":"os_windows_server","auth_mode":"ask"}"#
            )),
            Some("os_windows_server")
        );
        assert_eq!(manual_logo(Some(r#"{"host_logo":"../../icon"}"#)), None);
        assert_eq!(manual_logo(Some(r#"{"host_logo":5}"#)), None);
        assert_eq!(manual_logo(None), None);
    }
}
