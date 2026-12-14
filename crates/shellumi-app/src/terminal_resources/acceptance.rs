//! Explicit real OpenSSH acceptance. Uses only a disposable loopback server.
use super::*;
use shellumi_core::{AuthMethod, Identity};
use std::{
    fs::{self, File},
    net::{Ipv4Addr, TcpListener, TcpStream},
    path::Path,
    process::{Child, Command},
};

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn generate_key(path: &Path) {
    let result = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(path)
        .status()
        .expect("run ssh-keygen");
    assert!(result.success(), "generate a disposable SSH key");
}

fn scoped_fixture_args(plan: &ConnectionPlan, known_hosts: &Path) -> Vec<String> {
    let mut args = probe_arguments(plan).expect("test connection plan should allow a probe");
    add_fixture_trust(&mut args, known_hosts);
    args
}

fn add_fixture_trust(args: &mut Vec<String>, known_hosts: &Path) {
    let delimiter = args.iter().position(|arg| arg == "--").unwrap();
    args.splice(
        delimiter..delimiter,
        [
            "-o".into(),
            format!("UserKnownHostsFile={}", known_hosts.display()),
            "-o".into(),
            "GlobalKnownHostsFile=none".into(),
            "-o".into(),
            "IdentityAgent=none".into(),
        ],
    );
}

#[test]
#[ignore = "requires Linux OpenSSH tools, /run/sshd and permission to bind IPv4 loopback"]
fn monitor_acceptance_loopback() {
    let root = tempfile::tempdir().expect("create private test directory");
    let key = root.path().join("monitor_client");
    let other_key = root.path().join("other_client");
    let cisco_key = root.path().join("cisco_client");
    let host_key = root.path().join("host_key");
    let other_host_key = root.path().join("other_host_key");
    for path in [&key, &other_key, &cisco_key, &host_key, &other_host_key] {
        generate_key(path);
    }
    let authorized = root.path().join("authorized_keys");
    let cisco_fixture = root.path().join("cisco_cli_fixture.sh");
    fs::write(&cisco_fixture, r#"test -t 0 && test -t 1 || exit 3
printf "Cisco fixture banner\nfixture-switch# "
while IFS= read -r line; do
    if [ -f "${0%/*}/drop-cisco" ]; then
        rm -f "${0%/*}/drop-cisco"
        exit 0
    fi
    case "$line" in
        'terminal length 0') :;;
        'show version') printf '%s\n' "Cisco IOS XE Software, Version 16.12";;
        'show processes cpu | include CPU utilization')
            if [ ! -f "${0%/*}/empty-cisco-sample" ]; then
                printf '%s\n' "CPU utilization for five seconds: 15%/2%; one minute: 9%; five minutes: 8%"
            fi;;
        'show platform software status control-processor brief')
            if [ -f "${0%/*}/stall-cisco-memory" ]; then
                stty -icanon -isig -echo
                dd bs=1 count=1 of=/dev/null 2>/dev/null
                stty icanon isig echo
            elif [ ! -f "${0%/*}/empty-cisco-sample" ]; then
                printf '%s\n' "Memory (kB)" "Slot Status Total Used (Pct) Free (Pct)" "1-RP0 Healthy 8192 2048 (25%) 6144 (75%)"
            fi;;
        'show interfaces counters')
            if [ ! -f "${0%/*}/empty-cisco-sample" ]; then
                if [ -f "${0%/*}/verbose-cisco-sample" ]; then
                    awk 'BEGIN { for (i=0; i<12000; i++) printf "%0100d\n", i }'
                fi
                printf '%s\n' "Port InOctets InUcastPkts" "Gi1/0/1 900 12" "Port OutOctets OutUcastPkts" "Gi1/0/1 700 9"
            fi;;
        *) exit 5;;
    esac
    printf "fixture-switch# "
done
"#).unwrap();
    fs::write(
        &authorized,
        format!(
            "{}restrict,pty,command=\"/bin/sh '{}'\" {}",
            fs::read_to_string(key.with_extension("pub")).unwrap(),
            cisco_fixture.display(),
            fs::read_to_string(cisco_key.with_extension("pub")).unwrap(),
        ),
    )
    .unwrap();
    let whoami = Command::new("id").arg("-un").output().expect("run id -un");
    assert!(whoami.status.success());
    let username = std::str::from_utf8(&whoami.stdout).unwrap().trim();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve localhost port");
    let port = listener.local_addr().unwrap().port();
    drop(listener);

    let config = root.path().join("sshd_config");
    let log = root.path().join("sshd.log");
    fs::write(
        &config,
        format!(
            "Port {port}\nListenAddress 127.0.0.1\nHostKey \"{}\"\nPidFile \"{}\"\nAuthorizedKeysFile \"{}\"\nAllowUsers {username}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nAuthenticationMethods publickey\nUsePAM no\nStrictModes no\nDisableForwarding yes\nPermitTTY yes\nUseDNS no\nMaxSessions 1\n",
            host_key.display(),
            root.path().join("sshd.pid").display(),
            authorized.display()
        ),
    )
    .unwrap();
    let sshd = std::env::var_os("SHELLUMI_TEST_SSHD").unwrap_or_else(|| "/usr/sbin/sshd".into());
    let mut server = Server(
        Command::new(sshd)
            .args(["-D", "-e", "-f"])
            .arg(config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .expect("start private loopback sshd"),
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
            started.elapsed() < Duration::from_secs(4),
            "test sshd did not start"
        );
        std::thread::sleep(Duration::from_millis(20));
    }

    let known_hosts = root.path().join("known_hosts");
    let pinned = |key: &Path| {
        let public = fs::read_to_string(key.with_extension("pub")).unwrap();
        format!("[127.0.0.1]:{port} {public}")
    };
    let good_trust = pinned(&host_key);
    fs::write(&known_hosts, &good_trust).unwrap();
    let destination = SshDestination::new("127.0.0.1", username, port).unwrap();
    let plan = |key: &Path| {
        let identity = Identity {
            id: 1,
            name: "monitor fixture".into(),
            username: username.into(),
            auth_method: AuthMethod::PublicKey {
                key_name: "fixture".into(),
            },
            key_path: Some(key.to_str().unwrap().into()),
            password_secret_ref: None,
            passphrase_secret_ref: None,
            certificate_path: None,
            tags: Vec::new(),
            comment: None,
            created_at: None,
            updated_at: None,
        };
        ConnectionPlan::new(destination.clone(), Some(&identity), None).unwrap()
    };
    let args = scoped_fixture_args(&plan(&key), &known_hosts);
    let running = AtomicBool::new(false);

    let first = collect(&args, &running).expect("authenticate with fixture key and collect /proc");
    let (now, second) = collect(&args, &running).expect("collect a second sample");
    let reading = Reading::between(Some(&first), now, &second);
    assert!(reading.memory_total > 0 && reading.memory_used <= reading.memory_total);
    assert!(reading.cores > 0);
    assert!(reading.cpu.is_some_and(|cpu| (0.0..=100.0).contains(&cpu)));
    let data =
        probe_output(&args, OS_PROBE, MAX_LOGO_OUTPUT, &running).expect("run production OS probe");
    assert!(
        parse_host_logo(&data).is_some(),
        "authenticated OS probe should recognize Linux"
    );

    fs::write(&known_hosts, "").unwrap();
    assert!(matches!(
        collect(&args, &running),
        Err(CollectError::Connection)
    ));
    assert!(
        fs::read(&known_hosts).unwrap().is_empty(),
        "do not accept or save an unknown key"
    );
    let wrong_trust = pinned(&other_host_key);
    fs::write(&known_hosts, &wrong_trust).unwrap();
    assert!(matches!(
        collect(&args, &running),
        Err(CollectError::Connection)
    ));
    assert_eq!(
        fs::read_to_string(&known_hosts).unwrap(),
        wrong_trust,
        "do not replace a changed key"
    );
    fs::write(&known_hosts, &good_trust).unwrap();
    let wrong_identity = scoped_fixture_args(&plan(&other_key), &known_hosts);
    assert!(matches!(
        collect(&wrong_identity, &running),
        Err(CollectError::Connection)
    ));

    assert_eq!(
        probe_output(&args, "printf oversize", 2, &running),
        Err(CollectError::InvalidMetrics)
    );
    assert_eq!(
        probe_output_with_deadline(
            &args,
            "sleep 3",
            MAX_LOGO_OUTPUT,
            Duration::from_millis(500),
            &running
        ),
        Err(CollectError::Timeout)
    );
    // Reuse the already authenticated transport without lending the
    // collector either the fixture's private key or a known_hosts override.
    let mut cisco_plan = plan(&cisco_key);
    add_fixture_trust(&mut cisco_plan.ssh_arguments, &known_hosts);
    let cisco_probe = background_probe(&cisco_plan).unwrap();
    let plan = plan(&key);
    let socket = MonitorSocket::prepare(&plan).unwrap();
    let mut foreground = scoped_fixture_args(&plan, &known_hosts);
    socket.foreground_args(&mut foreground);
    let master_log = root.path().join("master.log");
    let mut master = Server(
        Command::new("ssh")
            .arg("-N")
            .args(foreground)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(File::create(&master_log).unwrap())
            .spawn()
            .unwrap(),
    );
    let passenger = socket.probe_args(&plan.destination);
    let started = Instant::now();
    while !multiplex_socket_ready(&passenger) {
        assert!(
            master.0.try_wait().unwrap().is_none(),
            "SSH master exited: {}",
            fs::read_to_string(&master_log).unwrap_or_default()
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "SSH master was not ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let (_, sampled) =
        collect(&passenger, &running).expect("collect through the authenticated master");
    assert!(sampled.total_memory > 0);

    // Occupy the only channel after proving collection works on the
    // authenticated master. A Catalyst behaving like MaxSessions=1 cannot
    // support a second exec channel while the user's terminal is attached.
    let mut occupied = Server(
        Command::new("ssh")
            .args(passenger.iter())
            .arg("printf 'occupied\n'; read fixture")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let stdout = occupied.0.stdout.take().unwrap();
    let (ready, wait) = std::sync::mpsc::channel();
    let reader = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut line = String::new();
        let _ = std::io::BufReader::new(stdout).read_line(&mut line);
        let _ = ready.send(line);
    });
    assert_eq!(
        wait.recv_timeout(Duration::from_secs(5)).unwrap().trim(),
        "occupied"
    );
    reader.join().unwrap();

    let adjunct = AdjunctGate::default();
    assert!(
        matches!(
            adjunct.run(&running, || collect(&passenger, &running)),
            Err(CollectError::AdjunctRefused)
        ),
        "MaxSessions=1 should be classified as an SSH channel refusal, not an unsupported platform"
    );
    assert_eq!(
        adjunct.run(&running, || panic!(
            "logo request must not reach the refused SSH channel"
        )),
        Err::<(), _>(CollectError::AdjunctRefused)
    );
    // A dedicated login gets an independent session limit, but still
    // requires the trusted host key and the saved identity.
    let mut dedicated_plan = plan.clone();
    add_fixture_trust(&mut dedicated_plan.ssh_arguments, &known_hosts);
    let logins = || {
        fs::read_to_string(&log)
            .unwrap()
            .lines()
            .filter(|line| line.contains("Accepted publickey"))
            .count()
    };
    let before = logins();
    // The live-pane action prepares a probe only after consent, and reuses
    // that exact route even when no foreground socket is available.
    let mut separate = SeparateMonitorOptIn::new(&dedicated_plan, true, false, false, 9).unwrap();
    assert!(separate.accept(8).is_none());
    assert_eq!(logins(), before, "no extra login before pane authorization");
    let probe = separate.accept(9).unwrap().unwrap();
    let dedicated_cancel = Arc::new(AtomicBool::new(false));
    let dedicated = BackgroundMonitor::start(probe, false, dedicated_cancel.clone()).unwrap();
    let cisco =
        BackgroundMonitor::start(cisco_probe.clone(), true, dedicated_cancel.clone()).unwrap();
    for _ in 0..2 {
        let (_, sampled) = dedicated
            .sample(&dedicated_cancel)
            .1
            .expect("persistent POSIX SSH while foreground channel is full");
        assert!(sampled.total_memory > 0);
        let (dialect, sample) = cisco.sample(&dedicated_cancel);
        assert_eq!(dialect, Some(CiscoOs::IosXe));
        let (_, cisco_sample) =
            sample.expect("persistent Cisco shell while foreground channel is full");
        assert_eq!(cisco_sample.cpu_percent, Some(15.0));
        assert_eq!(cisco_sample.total_memory, 8192 * 1024);
        assert_eq!(cisco_sample.interfaces["Gi1/0/1"], (900, 700));
    }
    assert_eq!(
        logins() - before,
        2,
        "each monitor must authenticate only once"
    );
    let verbose = root.path().join("verbose-cisco-sample");
    fs::write(&verbose, "").unwrap();
    let (_, sample) = cisco
        .sample(&dedicated_cancel)
        .1
        .expect("ignore more than one MiB of irrelevant CLI output");
    assert_eq!(sample.cpu_percent, Some(15.0));
    assert_eq!(sample.total_memory, 8192 * 1024);
    assert_eq!(sample.interfaces["Gi1/0/1"], (900, 700));
    fs::remove_file(verbose).unwrap();
    assert_eq!(logins() - before, 2);
    println!("CISCO_3850_VERBOSE_REPORT_RECOVERS");
    let empty = root.path().join("empty-cisco-sample");
    fs::write(&empty, "").unwrap();
    assert!(matches!(
        cisco.sample(&dedicated_cancel).1,
        Err(CollectError::InvalidMetrics)
    ));
    fs::remove_file(empty).unwrap();
    assert!(cisco.sample(&dedicated_cancel).1.is_ok());
    assert_eq!(
        logins() - before,
        2,
        "a malformed report must not create another login"
    );
    assert!(
        occupied.0.try_wait().unwrap().is_none(),
        "the foreground channel stays open"
    );
    assert!(
        master.0.try_wait().unwrap().is_none(),
        "the foreground transport stays open"
    );
    let stalled = root.path().join("stall-cisco-memory");
    fs::write(&stalled, "").unwrap();
    for _ in 0..2 {
        let (_, sample) = cisco
            .sample(&dedicated_cancel)
            .1
            .expect("a stalled memory probe must not discard CPU and port data");
        assert_eq!(sample.cpu_percent, Some(15.0));
        assert_eq!(sample.total_memory, 0);
        assert_eq!(sample.interfaces["Gi1/0/1"], (900, 700));
    }
    fs::remove_file(stalled).unwrap();
    assert_eq!(
        logins() - before,
        2,
        "do not relaunch a monitor whose prompt recovered"
    );
    assert!(occupied.0.try_wait().unwrap().is_none());
    println!("CISCO_3850_STALLED_MEMORY_PRESERVES_OTHER_GRAPHS");
    fs::write(root.path().join("drop-cisco"), "").unwrap();
    assert!(matches!(
        cisco.sample(&dedicated_cancel).1,
        Err(CollectError::Connection)
    ));
    assert_eq!(logins() - before, 2, "do not retry within the failed poll");
    assert!(
        cisco.sample(&dedicated_cancel).1.is_ok(),
        "reconnect after a real disconnect"
    );
    assert_eq!(logins() - before, 3);
    dedicated_cancel.store(true, Ordering::Release);
    assert!(matches!(
        dedicated.sample(&dedicated_cancel).1,
        Err(CollectError::Cancelled)
    ));
    drop((dedicated, cisco));

    fs::write(&known_hosts, &wrong_trust).unwrap();
    for (probe, cisco) in [
        (background_probe(&dedicated_plan).unwrap(), false),
        (cisco_probe, true),
    ] {
        let monitor =
            BackgroundMonitor::start(probe, cisco, Arc::new(AtomicBool::new(false))).unwrap();
        assert!(matches!(
            monitor.sample(&running).1,
            Err(CollectError::BackgroundAuthentication)
        ));
    }
    println!("CISCO_METRICS_OVER_ISOLATED_TRUSTED_SSH");
    assert_eq!(fs::read_to_string(&known_hosts).unwrap(), wrong_trust);
    fs::write(&known_hosts, &good_trust).unwrap();
    drop(occupied);
    drop(master);
    // A socket path can survive a disconnect. Verify the passenger does
    // not even open TCP in that case, not just that a second login fails.
    let _ = fs::remove_file(&socket.path);
    drop(std::os::unix::net::UnixListener::bind(&socket.path).unwrap());
    let trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    trap.set_nonblocking(true).unwrap();
    let disconnected =
        SshDestination::new("127.0.0.1", username, trap.local_addr().unwrap().port()).unwrap();
    let disconnected_passenger = socket.probe_args(&disconnected);
    assert!(multiplex_socket_ready(&disconnected_passenger));
    assert_eq!(
        probe_output(
            &disconnected_passenger,
            "printf fallback",
            MAX_LOGO_OUTPUT,
            &running
        ),
        Err(CollectError::Connection)
    );
    assert_eq!(
        trap.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );

    let cancelled = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&cancelled);
    let stop = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        stop.store(true, Ordering::Relaxed);
    });
    let result = probe_output(&args, "sleep 3", MAX_LOGO_OUTPUT, &cancelled);
    stop.join().unwrap();
    assert_eq!(result, Err(CollectError::Cancelled));
}
