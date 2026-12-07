//! Offline release notes and a device-local startup version receipt.
use semver::Version;
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::Mutex;

pub(crate) const VERSION: &str = env!("CARGO_PKG_VERSION");
pub(crate) const CHANGELOG: &str = include_str!("../../../CHANGELOG.md");
const RECEIPT: &str = "last-opened-release";
static RECEIPT_WRITE: Mutex<()> = Mutex::new(());

/// Records the highest version that successfully opened storage. Seed a new
/// installation without prompting; a pre-existing, untracked installation
/// can see the notes once when upgrading from a version without a receipt.
pub(crate) fn record_startup(database: &str, existing: bool) -> Result<bool, String> {
    let root = crate::data_path::resolve_root_dir(Path::new(database));
    record_version(&root, VERSION, existing)
}

fn record_version(root: &Path, current: &str, existing: bool) -> Result<bool, String> {
    let _guard = RECEIPT_WRITE
        .lock()
        .map_err(|_| "Could not lock release receipt.".to_owned())?;
    let version = Version::parse(current).map_err(|e| e.to_string())?;
    let receipt = root.join(RECEIPT);
    let show = match std::fs::File::open(&receipt) {
        Ok(file) => {
            let mut stored = String::new();
            file.take(257)
                .read_to_string(&mut stored)
                .map_err(|e| e.to_string())?;
            if stored.len() > 256 {
                return Err("Release receipt exceeds its size limit.".to_owned());
            }
            let previous = Version::parse(stored.trim()).map_err(|e| e.to_string())?;
            if version.cmp_precedence(&previous).is_le() {
                return Ok(false);
            }
            existing
        }
        Err(error) if error.kind() == ErrorKind::NotFound => existing,
        Err(error) => return Err(error.to_string()),
    };
    crate::app_appearance::save_bytes(&receipt, current.as_bytes())?;
    Ok(show)
}

/// Read an exact version section when one is bundled. Development builds
/// may not have a versioned section yet; the UI labels the fallback honestly.
pub(crate) fn section<'a>(changelog: &'a str, version: &str) -> (bool, Vec<&'a str>) {
    fn is_version(title: &str, version: &str) -> bool {
        title.split_whitespace().next().is_some_and(|p| {
            let token = p.trim_matches(['[', ']']);
            token.strip_prefix('v').unwrap_or(token) == version
        })
    }

    fn collect(text: &str, matches: impl Fn(&str) -> bool) -> Vec<&str> {
        text.lines()
            .skip_while(|line| !line.strip_prefix("## ").is_some_and(&matches))
            .skip(1)
            .take_while(|line| !line.starts_with("## "))
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect()
    }
    let exact = collect(changelog, |title| is_version(title, version));
    if exact.is_empty() {
        (
            false,
            collect(changelog, |title| title.starts_with("Unreleased")),
        )
    } else {
        (true, exact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_receipt_seeds_clean_install_and_prompts_once_per_upgrade() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        assert!(!record_version(dir, "1.0.0-alpha", false).unwrap());
        assert!(!record_version(dir, "1.0.0-alpha", true).unwrap());
        assert!(record_version(dir, "1.0.0", true).unwrap());
        assert!(!record_version(dir, "1.0.0+rebuilt", true).unwrap());
        assert!(!record_version(dir, "0.9.0", true).unwrap());
        assert!(!record_version(dir, "1.0.0", true).unwrap());
        assert!(record_version(dir, "1.1.0", true).unwrap());
        assert!(!record_version(dir, "1.2.0", false).unwrap());
        assert!(!record_version(dir, "1.2.0", true).unwrap());
    }

    #[test]
    fn preexisting_untracked_install_gets_one_view_and_invalid_state_is_preserved() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        assert!(record_version(dir, "1.0.0", true).unwrap());
        assert!(!record_version(dir, "1.0.0", true).unwrap());
        let receipt = dir.join(RECEIPT);
        std::fs::write(&receipt, b"not a version").unwrap();
        assert!(record_version(dir, "1.1.0", true).is_err());
        assert_eq!(std::fs::read(&receipt).unwrap(), b"not a version");
    }

    #[test]
    fn bundled_notes_select_exact_version_and_keep_unreleased_separate() {
        let document = "## Unreleased — next-release\n\n- Upcoming\n## [v1.0.0] - Today\n### Fixed\n- Current\n## 0.9.0\n- Older\n";
        assert_eq!(
            section(document, "1.0.0"),
            (true, vec!["### Fixed", "- Current"])
        );
        assert_eq!(section(document, "1.0.1"), (false, vec!["- Upcoming"]));
    }
}
