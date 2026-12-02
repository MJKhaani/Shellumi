#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "windows")]
    if let Some(code) = shellumi_app::maybe_run_update_helper() {
        std::process::exit(code);
    }
    if std::env::args().nth(1).as_deref() == Some("--verify-packaged-google-oauth") {
        std::process::exit(if shellumi_core::sync::has_packaged_google_oauth_config() {
            0
        } else {
            1
        });
    }
    shellumi_app::run_app();
}
