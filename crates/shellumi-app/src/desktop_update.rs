//! Experimental Windows portable update adapter.
//! It never overwrites an existing installation or a vault.

use shellumi_core::update::{reverify_staged_update, update_for_version, AvailableUpdate};
use std::io::{Read, Write};
use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

const HELPER: &str = "--apply-portable-update";
const MAX_ARCHIVE: u64 = 512 * 1024 * 1024;
const MAX_EXPANDED: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;
const REPARSE_POINT: u32 = 0x400;
const SYNCHRONIZE_ACCESS: u32 = 0x0010_0000;

pub(crate) fn enabled() -> bool {
    // Explicit development opt-in until native acceptance is complete.
    std::env::var("SHELLUMI_EXPERIMENTAL_PORTABLE_UPDATE").as_deref() == Ok("1")
        && shellumi_core::update::pinned_update_key().is_some()
}

fn updates_root() -> Result<PathBuf, String> {
    Ok(crate::data_path::default_data_dir()?.join("updates"))
}

fn reject_reparse(path: &Path) -> Result<std::fs::Metadata, String> {
    let metadata = std::fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if metadata.file_attributes() & REPARSE_POINT != 0 {
        return Err("Update path contains a reparse point.".into());
    }
    Ok(metadata)
}

fn validated_stage(package: &Path) -> Result<PathBuf, String> {
    let root = updates_root()?;
    reject_reparse(&root)?;
    let parent = package
        .parent()
        .ok_or("Missing staged package directory.")?;
    reject_reparse(parent)?;
    if !reject_reparse(package)?.is_file() {
        return Err("Invalid staged package file.".into());
    }
    let root = root.canonicalize().map_err(|e| e.to_string())?;
    let parent = parent.canonicalize().map_err(|e| e.to_string())?;
    if parent.parent() != Some(root.as_path())
        || !parent
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("shellumi-update-"))
    {
        return Err("Package is not in the application's staging directory.".into());
    }
    let name = package.file_name().ok_or("Missing package name.")?;
    Ok(parent.join(name))
}

pub(crate) fn eligible_to_restart() -> bool {
    enabled() && std::env::args_os().len() == 1
}

pub(crate) fn prepare_restart(
    update: &AvailableUpdate,
    package: &Path,
) -> Result<std::process::ChildStdin, String> {
    if !enabled() {
        return Err("Experimental portable updates are disabled.".into());
    }
    if std::env::args_os().len() != 1 {
        return Err("Use a normal application launch (without custom vault or setup arguments) for portable updates.".into());
    }
    let package = validated_stage(package)?;
    reverify_staged_update(update, &package)?;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = shellumi_core::process::background_command(exe)
        .arg(HELPER)
        .arg(std::process::id().to_string())
        .arg(update.version.to_string())
        .arg(package)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Could not start the portable updater: {e}"))?;
    let input = child
        .stdin
        .take()
        .ok_or("Missing update authorization channel.")?;
    // Reap the helper in the original process if an update is declined.
    std::thread::spawn(move || {
        if child.wait().is_err() {
            tracing::warn!("Failed to reap the portable update helper");
        }
    });
    Ok(input)
}

pub(crate) fn authorize_restart(mut input: std::process::ChildStdin) -> Result<(), String> {
    input
        .write_all(b"R")
        .map_err(|_| "Could not authorize the update helper.".into())
}

fn wait_for_parent(pid: u32) -> Result<(), String> {
    if pid == 0 || pid == std::process::id() {
        return Err("Invalid update parent process.".into());
    }
    // SAFETY: OpenProcess returns an owned kernel handle or null. It is
    // closed exactly once, including when the bounded wait times out.
    let handle = unsafe { OpenProcess(SYNCHRONIZE_ACCESS, 0, pid) };
    if handle.is_null() {
        return Err("Could not open the original application process.".into());
    }
    let result = unsafe { WaitForSingleObject(handle, 10 * 60 * 1000) };
    unsafe { CloseHandle(handle) };
    if result != WAIT_OBJECT_0 {
        return Err("Application did not exit within ten minutes; update canceled.".into());
    }
    Ok(())
}

fn copy_bounded(from: &Path, to: &Path, limit: u64) -> Result<(), String> {
    let metadata = reject_reparse(from)?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err("Invalid update input file.".into());
    }
    let input = std::fs::File::open(from).map_err(|e| e.to_string())?;
    let mut output = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .map_err(|e| e.to_string())?;
    let bytes =
        std::io::copy(&mut input.take(limit + 1), &mut output).map_err(|e| e.to_string())?;
    if bytes > limit {
        return Err("Update file exceeded the size limit.".into());
    }
    output.flush().map_err(|e| e.to_string())?;
    output.sync_all().map_err(|e| e.to_string())
}

fn archive_tool() -> Result<PathBuf, String> {
    let system = std::env::var_os("SystemRoot").ok_or("Windows system directory unavailable.")?;
    let path = PathBuf::from(system).join("System32").join("tar.exe");
    if !path.is_absolute() || !path.is_file() {
        return Err("Windows archive tool is unavailable; extract the ZIP manually.".into());
    }
    Ok(path)
}

fn validate_archive_entries(tool: &Path, package: &Path) -> Result<(), String> {
    let mut child = shellumi_core::process::background_command(tool)
        .arg("-tf")
        .arg(package)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    let result = (|| -> Result<(), String> {
        let stdout = child.stdout.take().ok_or("Missing archive listing.")?;
        let mut bytes = Vec::new();
        const LIST_LIMIT: u64 = 16 * 1024 * 1024;
        stdout
            .take(LIST_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|e| e.to_string())?;
        if bytes.len() as u64 > LIST_LIMIT {
            return Err("Archive listing is too large.".into());
        }
        let listing = std::str::from_utf8(&bytes).map_err(|_| "Invalid archive entry encoding.")?;
        let mut names = std::collections::BTreeSet::new();
        for entry in listing.lines() {
            if entry.is_empty()
                || entry.contains(['\\', ':'])
                || entry.chars().any(char::is_control)
                || Path::new(entry)
                    .components()
                    .any(|part| !matches!(part, Component::Normal(_)))
                || !names.insert(entry.trim_end_matches('/').to_ascii_lowercase())
                || names.len() > MAX_ENTRIES
            {
                return Err("Unsafe or duplicate archive entry.".into());
            }
        }
        if !names.contains("shellumi-app.exe") || !names.contains("shellumi-cli.exe") {
            return Err("Archive does not contain the official portable bundle.".into());
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    result?;
    if !status.success() {
        return Err("Could not list update archive.".into());
    }
    Ok(())
}

fn verify_extracted_tree(root: &Path) -> Result<(), String> {
    let mut pending = vec![root.to_path_buf()];
    let mut total = 0u64;
    let mut count = 0usize;
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(directory).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let metadata = reject_reparse(&path)?;
            count += 1;
            if metadata.is_dir() {
                pending.push(path);
            } else if metadata.is_file() {
                total = total
                    .checked_add(metadata.len())
                    .ok_or("Archive size overflow.")?;
            } else {
                return Err("Unexpected file type in update archive.".into());
            }
            if total > MAX_EXPANDED || count > MAX_ENTRIES {
                return Err("Extracted update exceeds its allowed size.".into());
            }
        }
    }
    for name in ["shellumi-app.exe", "shellumi-cli.exe"] {
        if !reject_reparse(&root.join(name))?.is_file() {
            return Err("Missing required application executable.".into());
        }
    }
    if !reject_reparse(&root.join("resources"))?.is_dir() {
        return Err("Missing application resources.".into());
    }
    Ok(())
}

fn install_and_launch(pid: u32, version: &str, package: &Path) -> Result<PathBuf, String> {
    if !enabled() {
        return Err("Experimental portable updates are disabled.".into());
    }
    let update = update_for_version(version)?;
    let package = validated_stage(package)?;
    reverify_staged_update(&update, &package)?;
    // The original process remains in control of shutdown. Never terminate it.
    wait_for_parent(pid)?;

    let root = crate::data_path::default_data_dir()?.join("installations");
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    reject_reparse(&root)?;
    let scratch = tempfile::Builder::new()
        .prefix("verify-")
        .tempdir_in(&root)
        .map_err(|e| e.to_string())?;
    let verified = scratch.path().join(&update.package_name);
    copy_bounded(&package, &verified, MAX_ARCHIVE)?;
    for (suffix, limit) in [(".manifest.json", 16 * 1024), (".manifest.sig", 64)] {
        let filename = format!("{}{suffix}", update.package_name);
        let source = package
            .parent()
            .ok_or("Missing update directory.")?
            .join(&filename);
        copy_bounded(&source, &scratch.path().join(filename), limit)?;
    }
    reverify_staged_update(&update, &verified)?;
    let tool = archive_tool()?;
    validate_archive_entries(&tool, &verified)?;
    let installation = tempfile::Builder::new()
        .prefix(&format!("shellumi-{}-", update.version))
        .tempdir_in(&root)
        .map_err(|e| e.to_string())?;
    let status = shellumi_core::process::background_command(tool)
        .arg("-xf")
        .arg(&verified)
        .arg("-C")
        .arg(installation.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("Could not extract the authenticated portable package.".into());
    }
    verify_extracted_tree(installation.path())?;
    let directory = installation.keep();
    // Nothing from the old installation or the data directory is overwritten.
    // The old application is retained for manual rollback.
    std::process::Command::new(directory.join("shellumi-app.exe"))
        .current_dir(&directory)
        .spawn()
        .map_err(|e| format!("New application could not start: {e}"))?;
    Ok(directory)
}

/// Entry point used before GPUI and vault initialization.
pub fn maybe_run_update_helper() -> Option<i32> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(HELPER)) {
        return None;
    }
    let mut permit = [0];
    if std::io::stdin().read_exact(&mut permit).is_err() || permit != *b"R" {
        return Some(1);
    }
    let result = (|| {
        let pid = args
            .next()
            .and_then(|arg| arg.to_str()?.parse::<u32>().ok())
            .ok_or("Invalid parent PID.")?;
        let version = args
            .next()
            .and_then(|arg| arg.into_string().ok())
            .ok_or("Missing update version.")?;
        let package = args
            .next()
            .map(PathBuf::from)
            .ok_or("Missing update package.")?;
        if args.next().is_some() {
            return Err("Unexpected update arguments.".into());
        }
        install_and_launch(pid, &version, &package)
    })();
    let message = match &result {
        Ok(directory) => format!(
            "Launched new portable installation: {}",
            directory.display()
        ),
        Err(error) => format!("Portable update failed: {error}"),
    };
    if let Ok(root) = updates_root() {
        let _ = crate::data_path::write_durable_file(&root.join("last-installation.txt"), &message);
    }
    Some(if result.is_ok() { 0 } else { 1 })
}
