//! Hosted acceptance of a restored SSH key against a disposable loopback server.
use shellumi_core::SshDestination;
use std::{
    fs::{self, File},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn generate_key(path: &Path) {
    assert!(Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()
        .unwrap()
        .success());
}

#[test]
#[ignore = "requires Linux OpenSSH and an isolated loopback sshd"]
fn imported_ssh_key_restored_loopback() {
    restored_key_loopback("ed25519", Some("portable synthetic fixture"));
}

#[test]
#[ignore = "requires Linux OpenSSH and an isolated loopback sshd"]
fn imported_ssh_key_restored_loopback_without_source_passphrase() {
    restored_key_loopback("rsa", None);
}

fn restored_key_loopback(algorithm: &str, source_passphrase: Option<&str>) {
    use shellumi_core::{
        vault_ssh_key::{inspect_encrypted_ssh_key, inspect_portable_ssh_key},
        EphemeralCredentialStore, SecretString, VaultKey,
    };
    use shellumi_storage::{
        desktop::{resolve_interactive_saved_ssh, SavedSshLaunch},
        HostStore,
    };
    use shellumi_terminal::{PtySession, TerminalCommand};
    use std::{io::Read, sync::mpsc};

    const SUCCESS: &str = "SHELLUMI_PORTABLE_KEY_OK";
    let root = tempfile::tempdir().unwrap();
    let original = root.path().join("portable_fixture");
    let host_key = root.path().join("host_key");
    let wrong_key = root.path().join("other_host_key");
    for key in [&host_key, &wrong_key] {
        generate_key(key);
    }
    assert!(Command::new("ssh-keygen")
        .args([
            "-q",
            "-t",
            algorithm,
            "-N",
            source_passphrase.unwrap_or(""),
            "-f"
        ])
        .arg(&original)
        .status()
        .unwrap()
        .success());
    let authorized = root.path().join("authorized_keys");
    fs::copy(original.with_extension("pub"), &authorized).unwrap();
    let whoami = Command::new("id").arg("-un").output().unwrap();
    let username = std::str::from_utf8(&whoami.stdout).unwrap().trim();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let config = root.path().join("sshd_config");
    let log = root.path().join("sshd.log");
    fs::write(&config, format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nPidFile \"{}\"\nAuthorizedKeysFile \"{}\"\nAllowUsers {username}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nAuthenticationMethods publickey\nUsePAM no\nStrictModes no\nDisableForwarding yes\nPermitTTY no\nUseDNS no\n",
        host_key.display(), root.path().join("sshd.pid").display(), authorized.display(),
    )).unwrap();
    let mut server = Server(
        Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    loop {
        assert!(
            server.0.try_wait().unwrap().is_none(),
            "test sshd exited: {}",
            fs::read_to_string(&log).unwrap_or_default()
        );
        if TcpStream::connect((Ipv4Addr::LOCALHOST, port)).is_ok() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "sshd did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let destination = SshDestination::new("127.0.0.1", username, port).unwrap();
    let key = VaultKey::generate().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let (mut plan, custody, generated) = runtime.block_on(async {
        let source_path = root.path().join("source.db");
        let target_path = root.path().join("target.db");
        let mut source = HostStore::open_with_key(source_path.to_str().unwrap(), Some(&key))
            .await
            .unwrap();
        let data = zeroize::Zeroizing::new(fs::read(&original).unwrap());
        let info = inspect_portable_ssh_key(&data).unwrap();
        assert_eq!(info.has_passphrase, source_passphrase.is_some());
        let fingerprint = info.fingerprint;
        let identity = source
            .import_encrypted_ssh_identity(&key, "Ssh fixture", username, &fingerprint, &data)
            .await
            .unwrap();
        source
            .add_full(
                "Restored portable test",
                &destination,
                None,
                &[],
                None,
                None,
                "ssh",
                None,
                Some(identity),
            )
            .await
            .unwrap();
        let backup = source
            .export_credential_inventory(&key, &EphemeralCredentialStore::new())
            .await
            .unwrap();
        drop(source);
        drop(data);
        fs::remove_file(&original).unwrap();
        fs::remove_file(original.with_extension("pub")).unwrap();
        let target_path = target_path.to_str().unwrap();
        let mut target = HostStore::open_with_key(target_path, Some(&key))
            .await
            .unwrap();
        target
            .restore_credential_inventory(&key, &EphemeralCredentialStore::new(), &backup)
            .await
            .unwrap();
        let host_id = target.list().await.unwrap()[0].id;
        drop(target);
        let SavedSshLaunch::Imported(imported) = resolve_interactive_saved_ssh(
            target_path,
            host_id,
            shellumi_storage::LEGACY_LOCAL_VAULT_ID,
            Some(&key),
        )
        .await
        .unwrap() else {
            panic!("expected an imported key from the restored vault");
        };
        let mut custody = None;
        let plan = imported
            .prepare(|bytes| {
                let (lease, generated) = crate::imported_ssh_file::ImportedKeyFile::stage(bytes)?;
                assert_eq!(generated.is_none(), source_passphrase.is_some());
                let path = lease.ssh_path()?;
                let staged = fs::read(&path).map_err(|error| error.to_string())?;
                assert_eq!(
                    inspect_encrypted_ssh_key(&staged).unwrap().fingerprint,
                    fingerprint
                );
                custody = Some((lease, generated));
                Ok(path)
            })
            .unwrap();
        let (lease, generated) = custody.unwrap();
        (plan, lease, generated)
    });
    // The harness drives the real OpenSSH prompt using its PTY; the app's
    // one-shot AskPass prompt check is covered separately by a unit test.
    let passphrase = generated
        .as_ref()
        .map(SecretString::expose_secret)
        .or(source_passphrase)
        .unwrap();
    crate::connection::isolate_imported_ssh_identity(&mut plan);
    let known_hosts = root.path().join("known_hosts");
    let delimiter = plan.ssh_arguments.iter().position(|v| v == "--").unwrap();
    plan.ssh_arguments.splice(
        delimiter..delimiter,
        [
            "-o".into(),
            format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o".into(),
            "GlobalKnownHostsFile=none".into(),
            "-o".into(),
            "ConnectTimeout=4".into(),
        ],
    );
    let command = TerminalCommand::new("ssh")
        .args(plan.ssh_arguments)
        .arg(format!("printf %s {SUCCESS}"))
        .env("SSH_ASKPASS_REQUIRE", "never");
    let pinned = |key: &Path| {
        format!(
            "[127.0.0.1]:{port} {}",
            fs::read_to_string(key.with_extension("pub")).unwrap()
        )
    };
    for (trusted, pass, expected) in [
        ("".to_owned(), None, false),
        (pinned(&wrong_key), None, false),
        (pinned(&host_key), Some(""), false),
        (pinned(&host_key), Some(passphrase), true),
    ] {
        fs::write(&known_hosts, &trusted).unwrap();
        let mut pty = PtySession::spawn(&command, 24, 80).unwrap();
        let mut reader = pty.try_clone_reader().unwrap();
        let (tx, rx) = mpsc::channel();
        let read = std::thread::spawn(move || {
            let mut buffer = [0; 1024];
            while let Ok(size @ 1..) = reader.read(&mut buffer) {
                if tx.send(buffer[..size].to_vec()).is_err() {
                    break;
                }
            }
        });
        let until = Instant::now() + Duration::from_secs(8);
        let mut output = String::new();
        let mut prompted = false;
        while let Ok(chunk) = rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
            output.push_str(&String::from_utf8_lossy(&chunk));
            if !prompted && output.contains("Enter passphrase") {
                prompted = true;
                if let Some(pass) = pass {
                    pty.write_all(pass.as_bytes()).unwrap();
                    pty.write_all(b"\n").unwrap();
                } else {
                    break;
                }
            }
            if Instant::now() >= until {
                break;
            }
        }
        drop(pty);
        drop(rx);
        read.join().unwrap();
        assert_eq!(
            prompted,
            pass.is_some(),
            "unverified host must not receive a login attempt"
        );
        assert_eq!(
            output.contains(SUCCESS),
            expected,
            "only correct trust and passphrase should work"
        );
        assert!(
            !output.contains(passphrase),
            "local passphrase must not be echoed"
        );
        assert_eq!(fs::read_to_string(&known_hosts).unwrap(), trusted);
    }
    let staged = custody.ssh_path().unwrap();
    drop(custody);
    assert!(!Path::new(&staged).exists());
    assert!(!original.exists());
}
