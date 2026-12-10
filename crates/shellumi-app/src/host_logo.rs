//! Shared logo resolution for saved hosts, without guessing from their names.
use crate::{SavedHost, Shellumi};

pub(crate) fn manual_logo(protocol_config: Option<&str>) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_str(protocol_config?).ok()?;
    shellumi_core::host_logo::icon_name(value.get("host_logo")?.as_str()?)
}

pub(crate) fn discovered_logo(protocol_config: Option<&str>) -> Option<&'static str> {
    let value: serde_json::Value = serde_json::from_str(protocol_config?).ok()?;
    shellumi_core::host_logo::icon_name(
        value
            .get(shellumi_core::host_logo::DISCOVERED_HOST_LOGO_KEY)?
            .as_str()?,
    )
}

fn choose_host_logo(
    config: Option<&str>,
    auto_enabled: bool,
    detected: impl FnOnce() -> Option<&'static str>,
) -> Option<&'static str> {
    manual_logo(config)
        .or_else(|| {
            auto_enabled
                .then(detected)
                .flatten()
                .and_then(shellumi_core::host_logo::icon_name)
        })
        .or_else(|| discovered_logo(config))
}

impl Shellumi {
    pub(crate) fn saved_host_logo(&self, host: &SavedHost) -> Option<&'static str> {
        choose_host_logo(
            host.protocol_config.as_deref(),
            self.host_logo_detection_enabled(),
            || self.detected_host_logo(host),
        )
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
    #[test]
    fn bundled_discovery_logo_is_advisory_and_only_uses_allowlisted_art() {
        let discovered = Some(r#"{"discovered_host_logo":"os_cisco_nxos"}"#);
        let manual = Some(r#"{"discovered_host_logo":"os_cisco_nxos","host_logo":"os_freebsd"}"#);
        assert_eq!(
            choose_host_logo(discovered, false, || panic!("probe is off")),
            Some("os_cisco_nxos")
        );
        assert_eq!(
            choose_host_logo(discovered, true, || Some("os_ubuntu")),
            Some("os_ubuntu")
        );
        assert_eq!(
            choose_host_logo(manual, true, || panic!("manual must win")),
            Some("os_freebsd")
        );
        assert_eq!(
            discovered_logo(Some(r#"{"discovered_host_logo":"../unsafe"}"#)),
            None
        );
    }

    #[test]
    fn a_manual_logo_always_wins_and_opt_out_never_reads_auto_detection() {
        let manual = Some(r#"{"host_logo":"os_windows"}"#);
        for enabled in [false, true] {
            assert_eq!(
                choose_host_logo(manual, enabled, || panic!("manual overrides detection")),
                Some("os_windows")
            );
        }
        assert_eq!(
            choose_host_logo(None, false, || panic!("detection is off")),
            None
        );
        assert_eq!(
            choose_host_logo(None, true, || Some("os_ubuntu")),
            Some("os_ubuntu")
        );
        assert_eq!(choose_host_logo(None, true, || Some("/etc/icon")), None);
    }
}
