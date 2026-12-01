fn main() {
    generate_terminal_fonts();
    // GPUI builds the initial workspace on the main OS thread. The default Windows
    // PE stack reserve is too small for the observed onboarding-to-workspace transition.
    // Reserve virtual address space; do not increase the initial committed stack.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        match std::env::var("CARGO_CFG_TARGET_ENV").as_deref() {
            Ok("msvc") => println!("cargo:rustc-link-arg-bin=shellumi-app=/STACK:16777216"),
            Ok("gnu") => println!("cargo:rustc-link-arg-bin=shellumi-app=-Wl,--stack,16777216"),
            _ => {}
        }
    }
    println!("cargo:rerun-if-changed=../../resources/shellumi.ico");
    println!("cargo:rerun-if-changed=../../resources/icon_pack/manifest.json");
    println!("cargo:rerun-if-changed=../../.git/HEAD");
    println!("cargo:rerun-if-changed=../../.git/index");
    println!("cargo:rerun-if-env-changed=SHELLUMI_GOOGLE_OAUTH_CLIENT_ID");
    println!("cargo:rerun-if-env-changed=SHELLUMI_GOOGLE_OAUTH_CLIENT_SECRET");
    let is_dirty = std::process::Command::new("git")
        .args(["status", "--porcelain"])
        .output()
        .map(|o| o.status.success() && !o.stdout.is_empty())
        .unwrap_or(false);
    if let Ok(output) = std::process::Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .output()
    {
        if output.status.success() {
            let mut sha = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !sha.is_empty() {
                if is_dirty {
                    sha.push_str("-dirty");
                }
                println!("cargo:rustc-env=SHELLUMI_GIT_SHA={sha}");
            }
        }
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
}

fn embed_windows_icon() {
    use std::path::PathBuf;
    use std::process::Command;

    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=WindowsSdkDir");
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    // Keep an ordinary SDK-compatible absolute path (canonicalize on
    // Windows can return a verbatim \\?\ path).
    let icon = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../resources/shellumi.ico");
    assert!(
        icon.is_file(),
        "Required Windows application icon is missing"
    );
    let rc = out.join("shellumi.rc");
    std::fs::write(
        &rc,
        format!(
            "1 ICON \"{}\"\n",
            icon.to_string_lossy().replace('\\', "\\\\")
        ),
    )
    .expect("Write Windows icon resource script");

    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let resource = if target_env == "msvc" {
        let res = out.join("shellumi.res");
        let mut candidates = Vec::new();
        if let Some(path) = std::env::var_os("RC") {
            candidates.push(PathBuf::from(path));
        }
        candidates.push(PathBuf::from("rc.exe"));
        let mut sdk_roots = Vec::new();
        if let Some(root) = std::env::var_os("WindowsSdkDir") {
            sdk_roots.push(PathBuf::from(root));
        }
        if let Some(root) = std::env::var_os("ProgramFiles(x86)") {
            sdk_roots.push(PathBuf::from(root).join("Windows Kits").join("10"));
        }
        let host = std::env::var("HOST").unwrap_or_default();
        let arch = if host.starts_with("aarch64") {
            "arm64"
        } else if host.starts_with("i686") {
            "x86"
        } else {
            "x64"
        };
        for root in sdk_roots {
            let bin = root.join("bin");
            if let Ok(entries) = std::fs::read_dir(&bin) {
                let mut versions: Vec<_> = entries.flatten().map(|entry| entry.path()).collect();
                versions.sort();
                for version in versions.into_iter().rev() {
                    let compiler = version.join(arch).join("rc.exe");
                    if compiler.is_file() {
                        candidates.push(compiler);
                    }
                }
            }
            candidates.push(bin.join(arch).join("rc.exe"));
        }
        let mut compiled = false;
        for compiler in candidates {
            let _ = std::fs::remove_file(&res);
            match Command::new(&compiler)
                .arg(format!("/fo{}", res.display()))
                .arg(&rc)
                .status()
            {
                Ok(status) if status.success() && res.is_file() => {
                    compiled = true;
                    break;
                }
                Ok(status) => println!(
                    "cargo:warning=Windows resource compiler {} failed: {status}",
                    compiler.display()
                ),
                Err(_) => continue,
            }
        }
        assert!(
            compiled,
            "Could not embed Shellumi's Windows icon. Install the Windows SDK resource compiler (rc.exe), or set RC to its path."
        );
        res
    } else if target_env == "gnu" {
        let object = out.join("shellumi-icon.o");
        let compiler = std::env::var_os("WINDRES").unwrap_or_else(|| "windres".into());
        let status = Command::new(compiler)
            .arg("-i")
            .arg(&rc)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&object)
            .status()
            .expect("Windows GNU builds require windres");
        assert!(
            status.success() && object.is_file(),
            "Could not compile Shellumi's Windows icon with windres"
        );
        object
    } else {
        panic!("Unsupported Windows resource target environment: {target_env}");
    };
    println!(
        "cargo:rustc-link-arg-bin=shellumi-app={}",
        resource.display()
    );
}

fn generate_terminal_fonts() {
    use std::fmt::Write as _;
    use std::path::PathBuf;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../resources/fonts");
    let output = PathBuf::from(std::env::var_os("OUT_DIR").expect("Cargo OUT_DIR"));
    let fonts = [
        "JetBrainsMonoNerdFontMono-Regular.ttf",
        "JetBrainsMonoNerdFontMono-Bold.ttf",
        "FiraCodeNerdFontMono-Regular.ttf",
        "FiraCodeNerdFontMono-Bold.ttf",
        "HackNerdFontMono-Regular.ttf",
        "HackNerdFontMono-Bold.ttf",
    ];
    let notices = [
        "JetBrainsMono-LICENSE.txt",
        "FiraCode-LICENSE.txt",
        "Hack-LICENSE.txt",
        "JetBrainsMono-NOTICES.txt",
        "FiraCode-NOTICES.txt",
        "Hack-NOTICES.txt",
    ];
    let complete = fonts
        .iter()
        .chain(notices.iter())
        .all(|name| root.join(name).is_file());
    for name in fonts.iter().chain(notices.iter()) {
        println!("cargo:rerun-if-changed={}", root.join(name).display());
    }
    let mut source = String::from("pub const FONTS: &[&[u8]] = &[\n");
    if complete {
        for name in fonts {
            writeln!(source, "    include_bytes!({:?}),", root.join(name))
                .expect("write generated source");
        }
    }
    source.push_str("];\npub const NOTICES: &[(&str, &str)] = &[\n");
    if complete {
        for name in notices {
            writeln!(
                source,
                "    ({name:?}, include_str!({:?})),",
                root.join(name)
            )
            .expect("write generated source");
        }
    } else {
        println!("cargo:warning=Optional Nerd Fonts not provisioned; run scripts/provision-terminal-fonts.py");
    }
    source.push_str("];\n");
    std::fs::write(output.join("terminal_fonts.rs"), source).expect("write font registry");
}
