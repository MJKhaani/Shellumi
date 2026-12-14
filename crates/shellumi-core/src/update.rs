//! Explicit release discovery and update authenticity primitives.
//! Discovery never runs an installer or modifies an executable.

use crate::{HttpRequest, HttpTransport};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

const RELEASE_API: &str = "https://api.github.com/repos/MJKhaani/Shellumi/releases?per_page=100";
const RELEASE_BASE: &str = "https://github.com/MJKhaani/Shellumi/releases";
const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    Stable,
    Preview,
}

impl Default for UpdateChannel {
    fn default() -> Self {
        if env!("CARGO_PKG_VERSION").contains('-') {
            Self::Preview
        } else {
            Self::Stable
        }
    }
}

impl UpdateChannel {
    pub fn label(self) -> &'static str {
        match self {
            Self::Stable => "Stable",
            Self::Preview => "Preview",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AvailableUpdate {
    pub version: Version,
    pub release_url: String,
    pub package_url: String,
    pub package_name: String,
    pub release_notes: Vec<String>,
    pub advertised_size: Option<u64>,
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
    body: Option<String>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
    size: Option<u64>,
}

fn version(tag: &str) -> Option<Version> {
    Version::parse(tag.strip_prefix('v').unwrap_or(tag)).ok()
}

fn release_note_lines(body: &str) -> Vec<String> {
    body.lines()
        .take(40)
        .filter_map(|line| {
            let safe: String = line
                .trim()
                .trim_start_matches(['#', '-', '*', ' '])
                .chars()
                .filter(|ch| !ch.is_control() && !matches!(*ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
                .take(200)
                .collect();
            (!safe.trim().is_empty()).then_some(safe)
        })
        .take(8)
        .collect()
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
            let asset = release
                .assets
                .iter()
                .find(|asset| asset.name == name && asset.browser_download_url == package_url)?;
            Some(AvailableUpdate {
                version: candidate,
                release_url: format!("{RELEASE_BASE}/tag/{}", release.tag_name),
                package_url,
                package_name: name,
                release_notes: release_note_lines(release.body.as_deref().unwrap_or_default()),
                advertised_size: asset
                    .size
                    .filter(|size| (1..=MAX_PACKAGE_BYTES).contains(size)),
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

pub fn check_release_on_channel(
    transport: &dyn HttpTransport,
    current: &str,
    channel: UpdateChannel,
) -> Result<Option<AvailableUpdate>, String> {
    let current = Version::parse(current).map_err(|_| "Invalid installed version.".to_string())?;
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

/// Return the key embedded in this executable at compile time. No runtime
/// environment variable or downloaded key can override the trust anchor.
pub fn pinned_update_key() -> Option<[u8; 32]> {
    let encoded = option_env!("SHELLUMI_UPDATE_PUBLIC_KEY_HEX")?;
    let key: [u8; 32] = hex::decode(encoded).ok()?.try_into().ok()?;
    (key != [0; 32]).then_some(key)
}

fn verify_manifest(
    public_key: &[u8; 32],
    manifest: &[u8],
    signature: &[u8],
    update: &AvailableUpdate,
) -> Result<SignedPackage, String> {
    if manifest.len() as u64 > MAX_MANIFEST_BYTES || signature.len() != 64 {
        return Err("Invalid update metadata size.".into());
    }
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(manifest, signature)
        .map_err(|_| "Update manifest signature verification failed.".to_string())?;
    let metadata: SignedPackage =
        serde_json::from_slice(manifest).map_err(|_| "Invalid signed manifest.".to_string())?;
    if metadata.version != update.version.to_string()
        || metadata.package_name != update.package_name
        || metadata.size == 0
        || metadata.size > MAX_PACKAGE_BYTES
        || metadata.sha256.len() != 64
        || !metadata
            .sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("Signed metadata does not match the selected update.".into());
    }
    Ok(metadata)
}

fn verify_contents(metadata: &SignedPackage, mut input: impl Read) -> Result<(), String> {
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut total = 0u64;
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = input.read(&mut buffer).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > metadata.size {
            return Err("Update package exceeds its signed size.".into());
        }
        digest.update(&buffer[..n]);
    }
    if total != metadata.size || metadata.sha256 != hex::encode(digest.finish()) {
        return Err("Update package does not match the signed manifest.".into());
    }
    Ok(())
}

/// Authenticate the exact manifest bytes, then verify the package.
pub fn verify_package(
    public_key: &[u8; 32],
    manifest: &[u8],
    signature: &[u8],
    update: &AvailableUpdate,
    package: &[u8],
) -> Result<(), String> {
    let metadata = verify_manifest(public_key, manifest, signature, update)?;
    verify_contents(&metadata, package)
}

/// Shared, non-blocking progress and cancellation for one verified transfer.
/// The total is set only after authenticating the signed manifest.
#[derive(Default)]
pub struct UpdateTransfer {
    cancelled: AtomicBool,
    received: AtomicU64,
    total: AtomicU64,
}

impl UpdateTransfer {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub fn progress(&self) -> Option<(u64, u64)> {
        let total = self.total.load(Ordering::Acquire);
        (total > 0).then(|| (self.received.load(Ordering::Acquire).min(total), total))
    }

    fn ensure_active(&self) -> Result<(), String> {
        if self.is_cancelled() {
            return Err("Update download canceled.".into());
        }
        Ok(())
    }
}

struct ProgressWriter<'a> {
    output: &'a mut dyn Write,
    transfer: &'a UpdateTransfer,
}

impl Write for ProgressWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.transfer.is_cancelled() {
            return Err(std::io::Error::other("Update download canceled."));
        }
        let written = self.output.write(bytes)?;
        self.transfer
            .received
            .fetch_add(written as u64, Ordering::Release);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.output.flush()
    }
}

/// A bounded streaming HTTPS transfer. No shell is invoked; curl redirects
/// cannot change protocol. Never put an unverified asset on an executable path.
fn download_bounded(
    url: &str,
    limit: u64,
    output: &mut dyn Write,
    transfer: &UpdateTransfer,
) -> Result<(), String> {
    use std::process::Stdio;

    transfer.ensure_active()?;
    let mut child = crate::process::background_command("curl")
        .args([
            "-q",
            "--fail",
            "--silent",
            "--location",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "15",
            "--max-time",
            "300",
            "--max-filesize",
            &limit.to_string(),
            "--",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Could not start HTTPS download.".to_string())?;
    let stdout = child.stdout.take();
    let abort = AtomicBool::new(false);
    // The worker owns the process while the copy drains stdout. Cancellation
    // kills curl even when no bytes are arriving, then the worker reaps it.
    let (copied, status) = std::thread::scope(|scope| {
        let waiter = scope.spawn(|| loop {
            if transfer.is_cancelled() || abort.load(Ordering::Acquire) {
                let _ = child.kill();
                break child.wait();
            }
            match child.try_wait() {
                Ok(Some(status)) => break Ok(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(error) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(error);
                }
            }
        });
        let copied = stdout
            .ok_or_else(|| "Update download has no output stream.".to_owned())
            .and_then(|stdout| {
                std::io::copy(&mut stdout.take(limit + 1), output)
                    .map_err(|_| "Could not write staged update.".to_owned())
            })
            .and_then(|bytes| {
                if bytes > limit {
                    Err("Update download exceeded its size limit.".into())
                } else {
                    Ok(())
                }
            });
        if copied.is_err() {
            abort.store(true, Ordering::Release);
        }
        (copied, waiter.join())
    });
    transfer.ensure_active()?;
    copied?;
    let status = status
        .map_err(|_| "Update download worker stopped.".to_owned())?
        .map_err(|_| "Could not wait for update download.".to_owned())?;
    if !status.success() {
        return Err("Update download failed.".into());
    }
    Ok(())
}

fn stage_with(
    update: &AvailableUpdate,
    key: &[u8; 32],
    root: &Path,
    transfer: &UpdateTransfer,
    mut download: impl FnMut(&str, u64, &mut dyn Write) -> Result<(), String>,
) -> Result<PathBuf, String> {
    // All destinations are constructed from the already selected official
    // release version, with an exact platform package name.
    let name = package_name(
        &update.version,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .ok_or("Unsupported update platform.")?;
    let canonical = format!("{RELEASE_BASE}/download/v{}/{name}", update.version);
    if update.package_name != name || update.package_url != canonical {
        return Err("Untrusted update package destination.".into());
    }
    transfer.ensure_active()?;
    let mut manifest = Vec::new();
    let mut signature = Vec::new();
    download(
        &format!("{canonical}.manifest.json"),
        MAX_MANIFEST_BYTES,
        &mut manifest,
    )?;
    download(&format!("{canonical}.manifest.sig"), 64, &mut signature)?;
    let metadata = verify_manifest(key, &manifest, &signature, update)?;
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let staging = tempfile::Builder::new()
        .prefix("shellumi-update-")
        .tempdir_in(root)
        .map_err(|e| e.to_string())?;
    let path = staging.path().join(&name);
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .map_err(|e| e.to_string())?;
    transfer.ensure_active()?;
    transfer.total.store(metadata.size, Ordering::Release);
    download(
        &canonical,
        metadata.size,
        &mut ProgressWriter {
            output: &mut file,
            transfer,
        },
    )?;
    transfer.ensure_active()?;
    file.sync_all().map_err(|e| e.to_string())?;
    drop(file);
    verify_contents(
        &metadata,
        std::fs::File::open(&path).map_err(|e| e.to_string())?,
    )?;
    // Retain the signed bytes for fresh verification at installation time.
    for (suffix, bytes) in [(".manifest.json", &manifest), (".manifest.sig", &signature)] {
        let path = staging.path().join(format!("{name}{suffix}"));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        file.write_all(bytes).map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
    }
    transfer.ensure_active()?;
    let directory = staging.keep();
    tracing::info!(version = %update.version, "Verified update package staged");
    Ok(directory.join(name))
}

/// Download only when the executable has an embedded trusted signing key.
/// The staged package is not executed; installation is a separate operation.
pub fn stage_verified_update(update: &AvailableUpdate, root: &Path) -> Result<PathBuf, String> {
    stage_verified_update_with_progress(update, root, &UpdateTransfer::default())
}

pub fn stage_verified_update_with_progress(
    update: &AvailableUpdate,
    root: &Path,
    transfer: &UpdateTransfer,
) -> Result<PathBuf, String> {
    let key = pinned_update_key().ok_or("This build has no trusted update signing key.")?;
    stage_with(update, &key, root, transfer, |url, limit, output| {
        download_bounded(url, limit, output, transfer)
    })
}

/// Recover a previously downloaded package without requiring Internet access.
/// Only a bounded number of app-owned stage directories and signed, newer
/// packages for the selected channel can be considered.
pub fn recover_staged_update(
    root: &Path,
    channel: UpdateChannel,
) -> Option<(AvailableUpdate, PathBuf)> {
    pinned_update_key()?;
    if !std::fs::symlink_metadata(root).ok()?.is_dir() {
        return None;
    }
    let mut candidates = Vec::new();
    for dir in std::fs::read_dir(root).ok()?.take(128).flatten() {
        if !dir
            .file_name()
            .to_string_lossy()
            .starts_with("shellumi-update-")
            || !dir.file_type().is_ok_and(|kind| kind.is_dir())
        {
            continue;
        }
        let Ok(files) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        for file in files.take(12).flatten() {
            let name = file.file_name();
            if !name.to_string_lossy().ends_with(".manifest.json")
                || !file.file_type().is_ok_and(|kind| kind.is_file())
            {
                continue;
            }
            let Ok(input) = std::fs::File::open(file.path()) else {
                continue;
            };
            let mut raw = Vec::new();
            if input
                .take(MAX_MANIFEST_BYTES + 1)
                .read_to_end(&mut raw)
                .is_err()
                || raw.len() as u64 > MAX_MANIFEST_BYTES
            {
                continue;
            }
            let Ok(metadata) = serde_json::from_slice::<SignedPackage>(&raw) else {
                continue;
            };
            let Ok(update) = update_for_version(&metadata.version) else {
                continue;
            };
            if channel == UpdateChannel::Stable && !update.version.pre.is_empty() {
                continue;
            }
            if name != format!("{}.manifest.json", update.package_name).as_str() {
                continue;
            }
            let path = dir.path().join(&update.package_name);
            candidates.push((update, path));
        }
    }
    candidates.sort_by(|(a, _), (b, _)| b.version.cmp_precedence(&a.version));
    candidates
        .into_iter()
        .take(8)
        .find(|(update, path)| reverify_staged_update(update, path).is_ok())
}

/// Construct an official package selection from a version supplied to the
/// installer helper. The signed manifest and increasing-version check are
/// still mandatory; this function grants no trust to the supplied version.
pub fn update_for_version(version: &str) -> Result<AvailableUpdate, String> {
    let version = Version::parse(version).map_err(|_| "Invalid update version.".to_string())?;
    let package_name = package_name(&version, std::env::consts::OS, std::env::consts::ARCH)
        .ok_or("Unsupported update platform.")?;
    Ok(AvailableUpdate {
        release_url: format!("{RELEASE_BASE}/tag/v{version}"),
        package_url: format!("{RELEASE_BASE}/download/v{version}/{package_name}"),
        package_name,
        version,
        release_notes: Vec::new(),
        advertised_size: None,
    })
}

/// Reauthenticate the staged manifest and package. A previously verified path
/// alone is not evidence that its contents are still authentic.
pub fn reverify_staged_update(update: &AvailableUpdate, package: &Path) -> Result<(), String> {
    let key = pinned_update_key().ok_or("This build has no trusted update signing key.")?;
    let installed = Version::parse(env!("CARGO_PKG_VERSION"))
        .map_err(|_| "Invalid installed version.".to_string())?;
    if update.version.cmp_precedence(&installed).is_le() {
        return Err("Update would not increase the installed version.".into());
    }
    let expected = package_name(
        &update.version,
        std::env::consts::OS,
        std::env::consts::ARCH,
    )
    .ok_or("Unsupported update platform.")?;
    if update.package_name != expected
        || package.file_name().and_then(|name| name.to_str()) != Some(expected.as_str())
    {
        return Err("Unexpected staged update filename.".into());
    }
    let parent = package.parent().ok_or("Missing update directory.")?;
    let read = |path: &Path, limit: u64| -> Result<Vec<u8>, String> {
        let metadata = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if !metadata.is_file() || metadata.len() > limit {
            return Err("Invalid staged update metadata.".into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .map_err(|e| e.to_string())?
            .take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > limit {
            return Err("Staged update metadata exceeds its size limit.".into());
        }
        Ok(bytes)
    };
    let manifest = read(
        &parent.join(format!("{expected}.manifest.json")),
        MAX_MANIFEST_BYTES,
    )?;
    let signature = read(&parent.join(format!("{expected}.manifest.sig")), 64)?;
    let metadata = verify_manifest(&key, &manifest, &signature, update)?;
    let file_metadata = std::fs::symlink_metadata(package).map_err(|e| e.to_string())?;
    if !file_metadata.is_file() || file_metadata.len() != metadata.size {
        return Err("Invalid staged package file.".into());
    }
    verify_contents(
        &metadata,
        std::fs::File::open(package).map_err(|e| e.to_string())?,
    )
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
    fn staged_download_rejects_tampering_and_cleans_partial_files() {
        let Some(name) = package_name(
            &Version::parse("1.0.0").unwrap(),
            std::env::consts::OS,
            std::env::consts::ARCH,
        ) else {
            return;
        };
        let update = AvailableUpdate {
            version: Version::parse("1.0.0").unwrap(),
            release_url: format!("{RELEASE_BASE}/tag/v1.0.0"),
            package_url: format!("{RELEASE_BASE}/download/v1.0.0/{name}"),
            package_name: name,
            release_notes: Vec::new(),
            advertised_size: None,
        };
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let public: [u8; 32] = key.public_key().as_ref().try_into().unwrap();
        let package = b"verified payload";
        let manifest = serde_json::to_vec(&SignedPackage {
            version: update.version.to_string(),
            package_name: update.package_name.clone(),
            size: package.len() as u64,
            sha256: hex::encode(ring::digest::digest(&ring::digest::SHA256, package)),
        })
        .unwrap();
        let signature = key.sign(&manifest);
        let root = tempfile::tempdir().unwrap();
        let fake = |tampered: bool| {
            let manifest = &manifest;
            let signature = &signature;
            move |url: &str, _: u64, writer: &mut dyn Write| {
                let bytes = if url.ends_with(".manifest.json") {
                    manifest.as_slice()
                } else if url.ends_with(".manifest.sig") {
                    signature.as_ref()
                } else if tampered {
                    b"tampered payload".as_slice()
                } else {
                    package.as_slice()
                };
                writer.write_all(bytes).map_err(|e| e.to_string())
            }
        };
        assert!(stage_with(
            &update,
            &public,
            root.path(),
            &UpdateTransfer::default(),
            fake(true)
        )
        .is_err());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
        let cancelled = UpdateTransfer::default();
        let download = fake(false);
        let result = stage_with(
            &update,
            &public,
            root.path(),
            &cancelled,
            |url, size, output| {
                if url == update.package_url {
                    cancelled.cancel();
                }
                download(url, size, output)
            },
        );
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);

        let transfer = UpdateTransfer::default();
        let staged = stage_with(&update, &public, root.path(), &transfer, fake(false)).unwrap();
        assert_eq!(
            transfer.progress(),
            Some((package.len() as u64, package.len() as u64))
        );
        assert_eq!(std::fs::read(staged).unwrap(), package);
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
