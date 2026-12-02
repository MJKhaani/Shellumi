//! Explicit release discovery and update authenticity primitives.
//! Discovery never runs an installer or modifies an executable.

use crate::{HttpRequest, HttpTransport};
use semver::Version;
use serde::{Deserialize, Serialize};

const RELEASE_API: &str = "https://api.github.com/repos/MJKhaani/Shellumi/releases?per_page=100";
const RELEASE_BASE: &str = "https://github.com/MJKhaani/Shellumi/releases";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpdateChannel {
    Stable,
    Preview,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: Version,
    pub release_url: String,
    pub package_url: String,
    pub package_name: String,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

fn version(tag: &str) -> Option<Version> {
    Version::parse(tag.strip_prefix('v').unwrap_or(tag)).ok()
}

/// Choose the normal distribution package, not an arbitrary executable.
pub fn package_name(version: &Version, os: &str, arch: &str) -> Option<String> {
    match (os, arch) {
        ("windows", "x86_64") => Some(format!("shellumi-{version}-windows-x86_64.zip")),
        ("linux", "x86_64") => Some(format!("shellumi_{version}_amd64.deb")),
        ("macos", "aarch64") => Some(format!("Shellumi-{version}-macos-arm64.dmg")),
        ("macos", "x86_64") => Some(format!("Shellumi-{version}-macos-x86_64.dmg")),
        _ => None,
    }
}

/// Parse GitHub's release list (including prereleases); reject non-official
/// package URLs, drafts, incompatible packages and non-increasing versions.
pub fn select_update(
    json: &[u8],
    current: &Version,
    channel: UpdateChannel,
    os: &str,
    arch: &str,
) -> Result<Option<AvailableUpdate>, String> {
    let releases: Vec<Release> =
        serde_json::from_slice(json).map_err(|_| "Invalid release response.".to_string())?;
    Ok(releases
        .into_iter()
        .filter_map(|release| {
            let candidate = version(&release.tag_name)?;
            if release.draft
                || (channel == UpdateChannel::Stable
                    && (release.prerelease || !candidate.pre.is_empty()))
                || candidate.cmp_precedence(current).is_le()
                || release.tag_name != format!("v{candidate}")
            {
                return None;
            }
            let name = package_name(&candidate, os, arch)?;
            let package_url = format!("{RELEASE_BASE}/download/{}/{name}", release.tag_name);
            if !release
                .assets
                .iter()
                .any(|asset| asset.name == name && asset.browser_download_url == package_url)
            {
                return None;
            }
            Some(AvailableUpdate {
                version: candidate,
                release_url: format!("{RELEASE_BASE}/tag/{}", release.tag_name),
                package_url,
                package_name: name,
            })
        })
        .max_by(|a, b| a.version.cmp_precedence(&b.version)))
}

pub fn check_current_release(
    transport: &dyn HttpTransport,
    current: &str,
) -> Result<Option<AvailableUpdate>, String> {
    let current = Version::parse(current).map_err(|_| "Invalid installed version.".to_string())?;
    let channel = if current.pre.is_empty() {
        UpdateChannel::Stable
    } else {
        UpdateChannel::Preview
    };
    check_for_update(transport, &current, channel)
}

pub fn check_for_update(
    transport: &dyn HttpTransport,
    current: &Version,
    channel: UpdateChannel,
) -> Result<Option<AvailableUpdate>, String> {
    tracing::info!("Checking official Shellumi releases");
    let response = transport
        .send(
            HttpRequest::get(RELEASE_API)
                .with_header("Accept", "application/vnd.github+json")
                .with_header("User-Agent", "Shellumi"),
        )
        .map_err(|_| "Could not contact the release service.".to_string())?;
    if response.status_code != 200 || response.body.len() > 8 * 1024 * 1024 {
        tracing::warn!(status = response.status_code, "Release discovery failed");
        return Err("Release service returned an unsuccessful response.".into());
    }
    select_update(
        &response.body,
        current,
        channel,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
}

/// Signed per-package metadata. A trusted key must be pinned in an official
/// build; fetching a public key alongside an update is not authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPackage {
    pub version: String,
    pub package_name: String,
    pub size: u64,
    pub sha256: String,
}

/// Authenticate the exact manifest bytes before trusting their contents.
/// Verify package bytes before staging or launching anything.
pub fn verify_package(
    public_key: &[u8; 32],
    manifest: &[u8],
    signature: &[u8],
    update: &AvailableUpdate,
    package: &[u8],
) -> Result<(), String> {
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(manifest, signature)
        .map_err(|_| "Update manifest signature verification failed.".to_string())?;
    let metadata: SignedPackage =
        serde_json::from_slice(manifest).map_err(|_| "Invalid signed manifest.".to_string())?;
    if metadata.version != update.version.to_string()
        || metadata.package_name != update.package_name
        || metadata.size != package.len() as u64
        || metadata.sha256 != hex::encode(ring::digest::digest(&ring::digest::SHA256, package))
    {
        return Err("Update package does not match the signed manifest.".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    fn release(tag: &str, prerelease: bool, draft: bool) -> serde_json::Value {
        let name = format!("shellumi-{}-windows-x86_64.zip", &tag[1..]);
        serde_json::json!({
            "tag_name": tag, "prerelease": prerelease, "draft": draft,
            "assets": [{
                "name": name,
                "browser_download_url": format!("{RELEASE_BASE}/download/{tag}/{name}")
            }]
        })
    }

    #[test]
    fn selects_semantic_versions_and_respects_channel() {
        let json = serde_json::to_vec(&vec![
            release("v0.0.10-alpha", true, false),
            release("v0.0.9", false, false),
            release("v9.0.0", false, true),
            release("v0.0.2", false, false),
        ])
        .unwrap();
        let current = Version::parse("0.0.2-alpha").unwrap();
        for (channel, expected) in [
            (UpdateChannel::Preview, "0.0.10-alpha"),
            (UpdateChannel::Stable, "0.0.9"),
        ] {
            let update = select_update(&json, &current, channel, "windows", "x86_64")
                .unwrap()
                .unwrap();
            assert_eq!(update.version.to_string(), expected);
        }
        assert!(select_update(
            &json,
            &Version::parse("10.0.0").unwrap(),
            UpdateChannel::Preview,
            "windows",
            "x86_64",
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn package_names_match_release_packaging() {
        let v = Version::parse("0.0.2-alpha").unwrap();
        for (os, arch, expected) in [
            ("macos", "aarch64", "Shellumi-0.0.2-alpha-macos-arm64.dmg"),
            ("macos", "x86_64", "Shellumi-0.0.2-alpha-macos-x86_64.dmg"),
            ("linux", "x86_64", "shellumi_0.0.2-alpha_amd64.deb"),
            (
                "windows",
                "x86_64",
                "shellumi-0.0.2-alpha-windows-x86_64.zip",
            ),
        ] {
            assert_eq!(package_name(&v, os, arch).as_deref(), Some(expected));
        }
        assert!(package_name(&v, "windows", "aarch64").is_none());
    }

    #[test]
    fn rejects_unofficial_asset_urls() {
        let mut item = release("v1.0.0", false, false);
        item["assets"][0]["browser_download_url"] = serde_json::json!("https://example.org/a.zip");
        let json = serde_json::to_vec(&vec![item]).unwrap();
        assert!(select_update(
            &json,
            &Version::parse("0.0.2-alpha").unwrap(),
            UpdateChannel::Preview,
            "windows",
            "x86_64",
        )
        .unwrap()
        .is_none());
    }

    #[test]
    fn verifies_signature_and_package_and_rejects_tampering() {
        let random = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&random).unwrap();
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let json = serde_json::to_vec(&vec![release("v1.0.0", false, false)]).unwrap();
        let update = select_update(
            &json,
            &Version::parse("0.0.2-alpha").unwrap(),
            UpdateChannel::Preview,
            "windows",
            "x86_64",
        )
        .unwrap()
        .unwrap();
        let package = b"example package";
        let manifest = serde_json::to_vec(&SignedPackage {
            version: update.version.to_string(),
            package_name: update.package_name.clone(),
            size: package.len() as u64,
            sha256: hex::encode(ring::digest::digest(&ring::digest::SHA256, package)),
        })
        .unwrap();
        let signature = key.sign(&manifest);
        assert!(verify_package(&public, &manifest, signature.as_ref(), &update, package).is_ok());
        assert!(
            verify_package(&public, &manifest, signature.as_ref(), &update, b"tampered").is_err()
        );
        assert!(verify_package(&[0; 32], &manifest, signature.as_ref(), &update, package).is_err());
    }
}
