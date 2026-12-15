//! Opt-in Unix test: disposable OpenSSH identity, loopback only.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use shellumi_core::tunnel_runtime::WORKER_FLAG;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.0.stdin.take();
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_until(timeout: Duration, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !check() {
        assert!(
            Instant::now() < deadline,
            "Tunnel acceptance deadline elapsed"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
}

#[test]
#[ignore = "requires local sshd and permission to listen on loopback"]
fn background_tunnel_lease_releases_verified_listeners() {
    let directory = tempfile::tempdir().unwrap();
    let dir = directory.path().canonicalize().unwrap();
    let key = dir.join("client");
    let host_key = dir.join("host");
    for path in [&key, &host_key] {
        assert!(Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(path)
            .status()
            .unwrap()
            .success());
    }
    let free_port = || {
        TcpListener::bind(("127.0.0.1", 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    };
    let ssh_port = free_port();
    let known_hosts = dir.join("known_hosts");
    std::fs::write(
        &known_hosts,
        format!(
            "[127.0.0.1]:{ssh_port} {}",
            std::fs::read_to_string(host_key.with_extension("pub")).unwrap()
        ),
    )
    .unwrap();
    let config = dir.join("sshd_config");
    std::fs::write(&config, format!(
        "ListenAddress 127.0.0.1\nPort {ssh_port}\nHostKey {}\nPidFile {}\nAuthorizedKeysFile {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\nAllowTcpForwarding yes\nGatewayPorts no\n",
        host_key.display(), dir.join("sshd.pid").display(), key.with_extension("pub").display(),
    )).unwrap();
    let mut server = ChildGuard(
        Command::new("/usr/sbin/sshd")
            .args(["-D", "-f"])
            .arg(&config)
            .arg("-E")
            .arg(dir.join("sshd.log"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_until(Duration::from_secs(5), || {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "Disposable sshd exited"
        );
        TcpStream::connect(("127.0.0.1", ssh_port)).is_ok()
    });
    let user = std::env::var("USER").unwrap();
    for flag in ["-L", "-R", "-D"] {
        let port = free_port();
        let spec = if flag == "-D" {
            format!("127.0.0.1:{port}")
        } else {
            format!("127.0.0.1:{port}:127.0.0.1:{ssh_port}")
        };
        let mut worker = ChildGuard(
            Command::new(env!("CARGO_BIN_EXE_shellumi-app"))
                .args([WORKER_FLAG, flag, &spec, "-o"])
                .arg(format!("UserKnownHostsFile={}", known_hosts.display()))
                .args(["-o", "IdentitiesOnly=yes", "-i"])
                .arg(&key)
                .args([
                    "-p",
                    &ssh_port.to_string(),
                    "--",
                    &format!("{user}@127.0.0.1"),
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut lease = worker.0.stdin.take().unwrap();
        lease.write_all(b"G").unwrap();
        let mut out = BufReader::new(worker.0.stdout.take().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut line = String::new();
            let _ = out.read_line(&mut line);
            let _ = tx.send(line);
        });
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(45)).unwrap().trim(),
            "listening",
            "Mode {flag}"
        );
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_ok(),
            "Mode {flag}"
        );
        // This is the same EOF the worker sees when its app owner dies.
        drop(lease);
        wait_until(Duration::from_secs(5), || {
            worker
                .0
                .try_wait()
                .unwrap()
                .is_some_and(|exit| exit.success())
        });
        wait_until(Duration::from_secs(5), || {
            TcpListener::bind(("127.0.0.1", port)).is_ok()
        });
        println!("TUNNEL_LISTENER_RELEASED mode={flag}");
    }
}
