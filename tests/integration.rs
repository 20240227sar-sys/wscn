use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::thread;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_wscn")
}

#[test]
fn cli_help_version_and_unknown_subcommand() {
    let ver = Command::new(bin()).arg("--version").output().unwrap();
    assert!(ver.status.success());
    assert_eq!(String::from_utf8_lossy(&ver.stdout).trim(), "wscn 0.6.0");

    let help = Command::new(bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let htxt = String::from_utf8_lossy(&help.stdout);
    assert!(htxt.contains("--show-state"));
    assert!(htxt.contains("--udp"));
    assert!(htxt.contains("--overwrite"));
    assert!(htxt.contains("self-asserted"));

    let sub_help = Command::new(bin())
        .args(["scan", "--help"])
        .output()
        .unwrap();
    assert!(sub_help.status.success());

    let bad = Command::new(bin()).arg("nonexistent").output().unwrap();
    assert!(!bad.status.success());
    assert!(String::from_utf8_lossy(&bad.stderr).contains("unknown subcommand"));
}

#[test]
fn scan_ipv4_loopback_open_banner_tls_and_closed_state() {
    // 1. Mock SSH server on 127.0.0.1
    let ssh_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ssh_port = ssh_l.local_addr().unwrap().port();
    let ssh_h = thread::spawn(move || {
        if let Ok((mut s, _)) = ssh_l.accept() {
            let _ = s.write_all(b"SSH-2.0-WSCNTest\r\n");
        }
    });

    // 2. Mock TLS 1.3 ServerHello responder on 127.0.0.1
    let tls_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let tls_port = tls_l.local_addr().unwrap().port();
    let tls_h = thread::spawn(move || {
        if let Ok((mut s, _)) = tls_l.accept() {
            let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x2f];
            sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x2b, 0x03, 0x03]);
            sh.extend_from_slice(&[0u8; 32]);
            sh.push(0x00);
            sh.extend_from_slice(&[0x13, 0x01, 0x00, 0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
            let _ = s.write_all(&sh);
        }
    });

    // 3. Pick a guaranteed-closed port by binding and immediately dropping
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };

    let ports = format!("{ssh_port},{tls_port},{closed_port}");
    let out = Command::new(bin())
        .args([
            "scan",
            "--cidr",
            "127.0.0.1/32",
            "--ports",
            &ports,
            "--show-state",
            "--timeout-ms",
            "300",
            "--banner-ms",
            "300",
            "--concurrency",
            "4",
            "--json",
        ])
        .output()
        .unwrap();

    let _ = ssh_h.join();
    let _ = tls_h.join();

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(stdout.contains(&format!("\"port\":{ssh_port}")), "stdout: {stdout}");
    assert!(stdout.contains("ssh (SSH-2.0-WSCNTest)"), "stdout: {stdout}");
    assert!(stdout.contains(&format!("\"port\":{tls_port}")), "stdout: {stdout}");
    assert!(stdout.contains("\"service\":\"tls (1.3)\""), "stdout: {stdout}");
    assert!(stdout.contains(&format!("\"port\":{closed_port}")), "stdout: {stdout}");
    assert!(stdout.contains("\"state\":\"closed\""), "stdout: {stdout}");
    assert!(stderr.contains("open=2"), "stderr: {stderr}");
    assert!(stderr.contains("closed=1"), "stderr: {stderr}");
}

#[test]
fn scan_ipv6_loopback_open_and_closed() {
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(l) => l,
        Err(_) => {
            // Skip cleanly if host kernel disables IPv6 loopback
            return;
        }
    };
    let port = listener.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        if let Ok((mut s, _)) = listener.accept() {
            let mut req = [0u8; 64];
            let _ = s.read(&mut req);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        }
    });

    let out = Command::new(bin())
        .args([
            "scan",
            "--cidr",
            "::1/128",
            "--ports",
            &port.to_string(),
            "--timeout-ms",
            "300",
            "--banner-ms",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    let _ = h.join();

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"[::1]:"), "stdout: {stdout}");
    assert!(stdout.contains("\"open\":true"), "stdout: {stdout}");
}

#[test]
fn scan_udp_loopback_detects_responder() {
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = srv.local_addr().unwrap().port();
    srv.set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let h = thread::spawn(move || {
        let mut buf = [0u8; 64];
        if let Ok((_, peer)) = srv.recv_from(&mut buf) {
            let _ = srv.send_to(b"PONG", peer);
        }
    });

    let out = Command::new(bin())
        .args([
            "scan",
            "--cidr",
            "127.0.0.1/32",
            "--ports",
            &port.to_string(),
            "--udp",
            "--timeout-ms",
            "400",
            "--json",
        ])
        .output()
        .unwrap();
    let _ = h.join();

    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"proto\":\"udp\""), "stdout: {stdout}");
    assert!(stdout.contains("\"state\":\"open\""), "stdout: {stdout}");
}

#[test]
fn scan_rejects_invalid_inputs() {
    for bad in [
        &["scan", "--cidr", "999.0.0.1/24"][..],
        &["scan", "--cidr", "127.0.0.1/32", "--concurrency", "0"][..],
        &["scan", "--cidr", "127.0.0.1/32", "--ports", "0"][..],
        &["scan", "--cidr", "127.0.0.1/32", "--timeout-ms", "0"][..],
    ] {
        let out = Command::new(bin()).args(bad).output().unwrap();
        assert!(!out.status.success(), "expected failure for {:?}", bad);
    }
}

#[test]
fn wifi_reports_missing_commands_cleanly_without_root_or_path() {
    let out = Command::new(bin())
        .arg("wifi")
        .env("PATH", "")
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("command not found"), "stderr: {stderr}");
    assert!(stderr.contains("Hint:"), "stderr: {stderr}");
}

#[test]
fn payload_dry_run_clarifies_auth_ref_and_overwrite_mode() {
    let out = Command::new(bin())
        .args([
            "payload",
            "--payload",
            "linux/x64/shell_reverse_tcp",
            "--lhost",
            "127.0.0.1",
            "--lport",
            "4444",
            "--target-cidr",
            "127.0.0.1/32",
            "--auth-ref",
            "LAB-001",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("self-asserted, not externally verified"));
    assert!(stdout.contains("overwrite=false"));
}
