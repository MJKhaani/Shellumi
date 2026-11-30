//! Graphical VNC acceptance through a loopback RFB fixture and the production workspace.

use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

fn serve_frame(mut stream: TcpStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(20)))?;
    stream.set_write_timeout(Some(Duration::from_secs(20)))?;
    stream.write_all(b"RFB 003.008\n")?;
    let mut version = [0; 12];
    stream.read_exact(&mut version)?;
    assert_eq!(version, *b"RFB 003.008\n");

    stream.write_all(&[1, 1])?;
    let mut selection = [0];
    stream.read_exact(&mut selection)?;
    assert_eq!(selection, [1]);
    stream.write_all(&[0; 4])?;
    stream.read_exact(&mut selection)?;

    let mut init = vec![0, 2, 0, 2];
    init.extend_from_slice(&shellumi_vnc::wire::PixelFormat::rgba_32().to_bytes());
    init.extend_from_slice(&0u32.to_be_bytes());
    stream.write_all(&init)?;

    let mut pixel_format = [0; 20];
    stream.read_exact(&mut pixel_format)?;
    let mut encodings = [0; 4];
    stream.read_exact(&mut encodings)?;
    let count = u16::from_be_bytes([encodings[2], encodings[3]]);
    stream.read_exact(&mut vec![0; usize::from(count) * 4])?;
    let mut request = [0; 10];
    stream.read_exact(&mut request)?;

    let mut update = vec![0, 0, 0, 1];
    update.extend_from_slice(&[0, 0, 0, 0, 0, 2, 0, 2, 0, 0, 0, 0]);
    update.extend_from_slice(&[255, 0, 0, 0, 0, 255, 0, 0, 0, 0, 255, 0, 0, 0, 0, 0]);
    stream.write_all(&update)?;
    stream.read_exact(&mut request)?;

    // Keep the transport alive until the client shuts down.
    stream.read_to_end(&mut Vec::new()).map(|_| ())
}

fn main() {
    let name = "gpui_remote_desktop_harness";
    eprintln!("HARNESS_START name={name} mode=graphical");
    shellumi_core::logging::init_logging(&shellumi_core::logging::LoggingConfig {
        env_filter: Some("shellumi_app=debug,shellumi_vnc=debug".into()),
        enable_os_log: false,
        ..shellumi_core::logging::LoggingConfig::for_app()
    })
    .expect("initialize fixture logging");
    let data = tempfile::tempdir().expect("create isolated harness data directory");
    std::env::set_var("SHELLUMI_DATA_DIR", data.path());
    std::env::set_var("SHELLUMI_CREDENTIAL_STORE", "ephemeral");
    let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind loopback fixture");
    let port = listener.local_addr().expect("read fixture address").port();
    let fixture = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept fixture connection");
        if let Err(error) = serve_frame(stream) {
            eprintln!("HARNESS_FIXTURE_ERROR: {error}");
        }
    });

    shellumi_app::remote_desktop_harness::verify_vnc_scene(port)
        .expect("production VNC worker and GPUI scene");
    drop(fixture);
    eprintln!("HARNESS_PASS name={name}");
}
