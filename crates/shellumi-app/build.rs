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
    #[cfg(windows)]
    {
        use std::path::Path;
        use std::process::Command;

        let out_dir = match std::env::var("OUT_DIR") {
            Ok(dir) => dir,
            Err(_) => return,
        };
        let ico_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../resources/shellumi.ico");

        if ico_path.exists() {
            let rc_content = format!(
                "1 ICON \"{}\"\n",
                ico_path.to_string_lossy().replace('\\', "\\\\")
            );
            let rc_file = Path::new(&out_dir).join("shellumi.rc");
            let res_file = Path::new(&out_dir).join("shellumi.res");
            if std::fs::write(&rc_file, rc_content).is_ok() {
                let status = Command::new("rc.exe")
                    .arg("/fo")
                    .arg(&res_file)
                    .arg(&rc_file)
                    .status()
                    .or_else(|_| {
                        Command::new("windres")
                            .arg("-i")
                            .arg(&rc_file)
                            .arg("-o")
                            .arg(&res_file)
                            .status()
                    });

                if let Ok(s) = status {
                    if s.success() {
                        println!("cargo:rustc-link-arg={}", res_file.display());
                    }
                }
            }
        }
    }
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
