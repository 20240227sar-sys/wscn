use crate::util::esc;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

const MAX_HOSTS: usize = 4096;
const MAX_PROBES: usize = 2_000_000;
const ALL_PORTS_N: usize = 65_535;
const MAX_CONCURRENCY: usize = 512;
const MIN_TIMEOUT_MS: u64 = 1;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MIN_BANNER_MS: u64 = 120;
const MAX_BANNER_MS: u64 = 1_500;

struct OpenRes {
    addr: String,
    ip_key: IpAddr,
    port: u16,
    service: String,
    banner: String,
}

#[derive(Debug)]
struct ScanConfig {
    cidr: String,
    ip: IpAddr,
    prefix: u8,
    ports: Vec<u16>,
    timeout_ms: u64,
    concurrency: usize,
    banner: bool,
    banner_ms: u64,
    json: bool,
    all_ports: bool,
}

fn parse_strict_u64(s: &str, name: &str) -> Result<u64, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad {name} '{s}': must be a non-negative integer"));
    }
    s.parse::<u64>()
        .map_err(|_| format!("bad {name} '{s}': integer overflow"))
}

fn parse_strict_usize(s: &str, name: &str) -> Result<usize, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad {name} '{s}': must be a non-negative integer"));
    }
    s.parse::<usize>()
        .map_err(|_| format!("bad {name} '{s}': integer overflow"))
}

fn parse_scan_args(args: &[String]) -> Result<ScanConfig, String> {
    let mut cidr: Option<String> = None;
    let mut ports_spec = "22,80,443".to_string();
    let mut ports_explicit = false;
    let (mut all_ports, mut timeout_ms, mut concurrency) = (false, 500u64, 128usize);
    let (mut banner, mut banner_ms, mut json) = (true, 450u64, false);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cidr" => {
                i += 1;
                cidr = Some(args.get(i).ok_or("missing --cidr")?.clone());
            }
            "--ports" => {
                i += 1;
                ports_spec = args.get(i).ok_or("missing --ports")?.clone();
                ports_explicit = true;
            }
            "--all-ports" => all_ports = true,
            "--timeout-ms" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --timeout-ms")?;
                timeout_ms = parse_strict_u64(raw, "--timeout-ms")?;
            }
            "--concurrency" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --concurrency")?;
                concurrency = parse_strict_usize(raw, "--concurrency")?;
            }
            "--banner-ms" => {
                i += 1;
                let raw = args.get(i).ok_or("missing --banner-ms")?;
                banner_ms = parse_strict_u64(raw, "--banner-ms")?;
            }
            "--no-banner" => banner = false,
            "--json" => json = true,
            o => return Err(format!("unknown scan arg '{o}'")),
        }
        i += 1;
    }

    if concurrency == 0 || concurrency > MAX_CONCURRENCY {
        return Err(format!(
            "--concurrency {concurrency} out of range (must be 1..={MAX_CONCURRENCY})"
        ));
    }
    if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
        return Err(format!(
            "--timeout-ms {timeout_ms} out of range (must be {MIN_TIMEOUT_MS}..={MAX_TIMEOUT_MS})"
        ));
    }
    if banner && !(MIN_BANNER_MS..=MAX_BANNER_MS).contains(&banner_ms) {
        return Err(format!(
            "--banner-ms {banner_ms} out of range (must be {MIN_BANNER_MS}..={MAX_BANNER_MS})"
        ));
    }
    if all_ports && ports_explicit {
        eprintln!("warning: both --all-ports and --ports specified; using --all-ports");
    }

    let cidr = cidr.ok_or("--cidr is required")?;
    let (ip, prefix) = parse_cidr(&cidr)?;
    let ports = pick_ports(&ports_spec, all_ports)?;

    Ok(ScanConfig {
        cidr,
        ip,
        prefix,
        ports,
        timeout_ms,
        concurrency,
        banner,
        banner_ms,
        json,
        all_ports,
    })
}

pub fn scan(args: &[String]) -> Result<(), String> {
    let cfg = parse_scan_args(args)?;
    let cap = if cfg.all_ports {
        MAX_PROBES / ALL_PORTS_N
    } else {
        MAX_HOSTS
    };
    let (start, host_count) = host_range(cfg.ip, cfg.prefix, cap).map_err(|e| {
        if cfg.all_ports {
            format!(
                "--all-ports on {} would exceed the {MAX_PROBES}-probe budget ({e})",
                cfg.cidr
            )
        } else {
            e
        }
    })?;
    if host_count == 0 {
        return Err("no hosts in range".into());
    }
    let ports = Arc::new(cfg.ports);
    let total = host_count
        .checked_mul(ports.len())
        .ok_or_else(|| format!("scan probe count overflows usize (budget {MAX_PROBES})"))?;
    if total > MAX_PROBES {
        return Err(format!(
            "scan would perform {total} probes > budget {MAX_PROBES}"
        ));
    }
    if total == 0 {
        return Err("no probes".into());
    }
    // Validate last address arithmetic up front so workers cannot overflow.
    let _ = nth_ip(start, host_count - 1)?;

    let workers = cfg.concurrency.min(total);
    let next = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::with_capacity(workers);
    let mut spawn_err: Option<String> = None;

    for w_idx in 0..workers {
        let next = Arc::clone(&next);
        let stop_flag = Arc::clone(&stop);
        let ports = Arc::clone(&ports);
        let tx = tx.clone();
        let timeout_ms = cfg.timeout_ms;
        let banner = cfg.banner;
        let banner_ms = cfg.banner_ms;
        let res = thread::Builder::new()
            .name(format!("wscn-scan-{w_idx}"))
            .spawn(move || -> Result<(), String> {
                loop {
                    if stop_flag.load(Ordering::Relaxed) {
                        break;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    if idx >= total {
                        break;
                    }
                    let h_idx = idx / ports.len();
                    let port = ports[idx % ports.len()];
                    let ip = nth_ip(start, h_idx)?;
                    let addr = SocketAddr::new(ip, port);
                    if let Some(r) = probe(addr, port, banner, banner_ms, timeout_ms) {
                        let _ = tx.send(r);
                    }
                }
                Ok(())
            });
        match res {
            Ok(h) => handles.push(h),
            Err(e) => {
                stop.store(true, Ordering::Relaxed);
                spawn_err = Some(format!("failed to spawn scan worker {w_idx}: {e}"));
                break;
            }
        }
    }
    drop(tx);

    let mut open: Vec<OpenRes> = rx.into_iter().collect();
    let mut worker_err: Option<String> = spawn_err;
    for (w_idx, h) in handles.into_iter().enumerate() {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if worker_err.is_none() {
                    worker_err = Some(format!("scan worker {w_idx} failed: {e}"));
                }
            }
            Err(_) => {
                if worker_err.is_none() {
                    worker_err = Some(format!("scan worker {w_idx} panicked"));
                }
            }
        }
    }
    if let Some(e) = worker_err {
        return Err(e);
    }

    open.sort_by(|a, b| a.ip_key.cmp(&b.ip_key).then(a.port.cmp(&b.port)));
    if cfg.json {
        if open.is_empty() {
            println!("[]");
        } else {
            println!("[");
            for (i, r) in open.iter().enumerate() {
                let c = if i + 1 < open.len() { "," } else { "" };
                println!(
                    "  {{\"addr\":\"{}\",\"port\":{},\"open\":true,\"service\":\"{}\",\"banner\":\"{}\"}}{}",
                    esc(&r.addr),
                    r.port,
                    esc(&r.service),
                    esc(&r.banner),
                    c
                );
            }
            println!("]");
        }
    } else {
        for r in &open {
            if r.banner.is_empty() {
                println!("{:<28} [{}]", r.addr, r.service);
            } else {
                println!("{:<28} [{}] {}", r.addr, r.service, r.banner);
            }
        }
    }
    Ok(())
}

/// Parses CIDR notation (`ip/prefix`).
/// Host bits in non-canonical inputs (e.g. `192.168.1.5/24`) are preserved here
/// and masked to the network address in `host_range` for backward compatibility.
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (a, b) = s.split_once('/').ok_or("CIDR must be ip/prefix")?;
    let ip: IpAddr = a.parse().map_err(|_| format!("bad IP '{a}'"))?;
    if b.is_empty() || !b.bytes().all(|ch| ch.is_ascii_digit()) {
        return Err(format!("bad prefix '{b}': must be ASCII digits"));
    }
    let p: u8 = b.parse().map_err(|_| format!("bad prefix '{b}'"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if p > max {
        return Err(format!("prefix /{p} out of range"));
    }
    Ok((ip, p))
}

fn host_range(ip: IpAddr, prefix: u8, cap: usize) -> Result<(IpAddr, usize), String> {
    match ip {
        IpAddr::V4(v4) => {
            let a = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                !0u32 << (32 - prefix as u32)
            };
            let net = a & mask;
            if prefix >= 31 {
                let c = 1usize << (32 - prefix as u32);
                Ok((IpAddr::V4(Ipv4Addr::from(net)), c))
            } else {
                let c64 = (1u64 << (32 - prefix as u32)) - 2;
                if c64 > cap as u64 {
                    return Err(format!("IPv4 /{prefix} has {c64} hosts > cap {cap}"));
                }
                let start = net
                    .checked_add(1)
                    .ok_or_else(|| "IPv4 network start overflow".to_string())?;
                Ok((IpAddr::V4(Ipv4Addr::from(start)), c64 as usize))
            }
        }
        IpAddr::V6(v6) => {
            let bits = 128u32 - prefix as u32;
            if bits > 12 {
                return Err(format!("IPv6 /{prefix} exceeds cap"));
            }
            let c = 1usize << bits;
            if c > cap {
                return Err(format!("IPv6 /{prefix} count {c} > cap {cap}"));
            }
            let a = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                !0u128 << (128u32 - prefix as u32)
            };
            Ok((IpAddr::V6(Ipv6Addr::from(a & mask)), c))
        }
    }
}

fn nth_ip(start: IpAddr, idx: usize) -> Result<IpAddr, String> {
    match start {
        IpAddr::V4(v4) => {
            let offset =
                u32::try_from(idx).map_err(|_| format!("IPv4 host offset {idx} overflow"))?;
            let addr = u32::from(v4)
                .checked_add(offset)
                .ok_or_else(|| format!("IPv4 address overflow from {v4} + {idx}"))?;
            Ok(IpAddr::V4(Ipv4Addr::from(addr)))
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6)
                .checked_add(idx as u128)
                .ok_or_else(|| format!("IPv6 address overflow from {v6} + {idx}"))?;
            Ok(IpAddr::V6(Ipv6Addr::from(addr)))
        }
    }
}

fn parse_port_num(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("bad port '{s}'"));
    }
    let v: u16 = s.parse().map_err(|_| format!("bad port '{s}'"))?;
    if v == 0 {
        return Err("port 0 is not allowed".into());
    }
    Ok(v)
}

fn pick_ports(spec: &str, all: bool) -> Result<Vec<u16>, String> {
    if all {
        return Ok((1..=65535).collect());
    }
    let s = spec.trim();
    if s.eq_ignore_ascii_case("top") {
        return Ok(vec![
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1433, 1521, 2049,
            3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 11211, 27017,
        ]);
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for raw in s.split(',') {
        let p = raw.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            if b.contains('-') {
                return Err(format!("bad range '{p}'"));
            }
            let st = parse_port_num(a.trim())?;
            let en = parse_port_num(b.trim())?;
            if st > en {
                return Err(format!("bad range {st}-{en}"));
            }
            for port in st..=en {
                if seen.insert(port) {
                    out.push(port);
                }
            }
        } else {
            let v = parse_port_num(p)?;
            if seen.insert(v) {
                out.push(v);
            }
        }
    }
    if out.is_empty() {
        return Err("no ports".into());
    }
    Ok(out)
}

fn port_guess(p: u16) -> &'static str {
    match p {
        21 => "ftp",
        22 => "ssh",
        23 => "telnet",
        25 => "smtp",
        53 => "dns",
        80 | 8000 | 8080 | 8888 => "http",
        110 => "pop3",
        111 => "rpcbind",
        135 => "msrpc",
        139 | 445 => "smb",
        143 => "imap",
        443 | 8443 => "https/tls",
        993 => "imaps",
        995 => "pop3s",
        1433 => "mssql",
        1521 => "oracle",
        2049 => "nfs",
        3306 => "mysql",
        3389 => "rdp",
        5432 => "postgresql",
        5900 => "vnc",
        6379 => "redis",
        9200 => "elasticsearch",
        11211 => "memcached",
        27017 => "mongodb",
        _ => "open",
    }
}

fn strip_ansi_csi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' && it.peek() == Some(&'[') {
            it.next(); // consume '['
            while let Some(seq) = it.next() {
                if ('@'..='~').contains(&seq) {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

fn clean_banner(s: &str) -> String {
    let stripped = strip_ansi_csi(s);
    let f: String = stripped
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    f.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(140)
        .collect()
}

fn is_tls_record(raw: &[u8]) -> bool {
    raw.len() >= 3
        && (raw[0] == 0x15 || raw[0] == 0x16)
        && raw[1] == 0x03
        && (0x00..=0x04).contains(&raw[2])
}

fn identify(port: u16, b: &str, raw: &[u8]) -> String {
    let first = raw.first().copied().unwrap_or(0);
    let bl = b.to_ascii_lowercase();
    if b.starts_with("SSH-") {
        return format!("ssh ({})", b.split_whitespace().next().unwrap_or("SSH"));
    }
    if bl.starts_with("http/1.")
        || bl.starts_with("http/2")
        || bl.starts_with("http/3")
        || bl.contains(" http/1.")
    {
        return format!("http ({})", b.chars().take(60).collect::<String>());
    }
    if is_tls_record(raw) {
        return "tls".into();
    }
    if bl.contains("mysql") || bl.contains("mariadb") || bl.contains("native_password") {
        return "mysql".into();
    }
    if bl.contains("+pong") || bl.contains("-noauth") || bl.contains("redis") {
        return "redis".into();
    }
    if port == 5432
        && (first == b'S' || first == b'N' || bl.contains("fatal") || bl.contains("postgres"))
    {
        return "postgresql".into();
    }
    if b.starts_with("220 ") || b.starts_with("220-") {
        return match port {
            21 => "ftp".into(),
            25 => "smtp".into(),
            110 => "pop3".into(),
            _ => "ftp/smtp".into(),
        };
    }
    if bl.starts_with("* ok") && port == 143 {
        return "imap".into();
    }
    port_guess(port).into()
}

fn probe(addr: SocketAddr, port: u16, do_b: bool, b_ms: u64, t_ms: u64) -> Option<OpenRes> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_millis(t_ms)).ok()?;
    let (mut banner, mut service) = (String::new(), port_guess(port).to_string());
    if do_b {
        let _ = s.set_read_timeout(Some(Duration::from_millis(b_ms)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(300)));
        match port {
            80 | 8000 | 8080 | 8888 => {
                let _ = s.write_all(b"HEAD / HTTP/1.0\r\nHost: wscn\r\n\r\n");
            }
            443 | 8443 => {
                let mut h = vec![0x16, 3, 1, 0, 0x2d, 1, 0, 0, 0x29, 3, 3];
                h.extend_from_slice(&[0u8; 32]);
                h.extend_from_slice(&[0, 0, 2, 0, 0x2f, 1, 0]);
                let _ = s.write_all(&h);
            }
            6379 => {
                let _ = s.write_all(b"PING\r\n");
            }
            5432 => {
                let _ = s.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]);
            }
            _ => {}
        }
        let mut buf = [0u8; 512];
        if let Ok(n) = s.read(&mut buf) {
            if n > 0 {
                let raw = String::from_utf8_lossy(&buf[..n]);
                banner = clean_banner(&raw);
                service = identify(port, &banner, &buf[..n]);
            }
        }
    }
    Some(OpenRes {
        addr: addr.to_string(),
        ip_key: addr.ip(),
        port,
        service,
        banner,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sargs(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn concurrency_and_timeouts_are_strictly_validated() {
        assert!(parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--concurrency", "0"])).is_err());
        assert!(
            parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--concurrency", "513"])).is_err()
        );
        assert!(
            parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--concurrency", "512"])).is_ok()
        );
        assert!(parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--timeout-ms", "0"])).is_err());
        assert!(
            parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--timeout-ms", "60001"])).is_err()
        );
        assert!(parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--banner-ms", "100"])).is_err());
        assert!(
            parse_scan_args(&sargs(&["--cidr", "127.0.0.1/32", "--banner-ms", "2000"])).is_err()
        );
        // With --no-banner, default banner_ms works and explicit out-of-range is ignored.
        assert!(parse_scan_args(&sargs(&[
            "--cidr",
            "127.0.0.1/32",
            "--no-banner",
            "--banner-ms",
            "100"
        ]))
        .is_ok());
    }

    #[test]
    fn all_ports_with_ports_uses_all_ports() {
        let cfg = parse_scan_args(&sargs(&[
            "--cidr",
            "127.0.0.1/32",
            "--ports",
            "22,80",
            "--all-ports",
        ]))
        .unwrap();
        assert!(cfg.all_ports);
        assert_eq!(cfg.ports.len(), 65_535);
    }

    #[test]
    fn parse_cidr_rejects_plus_prefix_and_masks_host_bits() {
        assert!(parse_cidr("192.168.1.0/+24").is_err());
        assert!(parse_cidr("192.168.1.0/").is_err());
        assert!(parse_cidr("192.168.1.0/33").is_err());
        let (ip, p) = parse_cidr("192.168.1.5/24").unwrap();
        let (start, count) = host_range(ip, p, MAX_HOSTS).unwrap();
        assert_eq!(start, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(count, 254);

        let (v6, p6) = parse_cidr("fd00::5/126").unwrap();
        let (s6, c6) = host_range(v6, p6, MAX_HOSTS).unwrap();
        assert_eq!(s6, IpAddr::V6("fd00::4".parse().unwrap()));
        assert_eq!(c6, 4);
    }

    #[test]
    fn nth_ip_detects_overflow() {
        assert!(nth_ip(IpAddr::V4(Ipv4Addr::from(u32::MAX)), 1).is_err());
        assert!(nth_ip(IpAddr::V6(Ipv6Addr::from(u128::MAX)), 1).is_err());
        assert_eq!(
            nth_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 2).unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3))
        );
    }

    #[test]
    fn pick_ports_dedups_and_rejects_bad_inputs() {
        assert_eq!(pick_ports("80, 443, 80, 79-81", false).unwrap(), vec![80, 443, 79, 81]);
        assert!(pick_ports("+80", false).is_err());
        assert!(pick_ports("0", false).is_err());
        assert!(pick_ports("100-50", false).is_err());
        assert!(pick_ports("1-2-3", false).is_err());
        assert!(pick_ports(" , , ", false).is_err());
    }

    #[test]
    fn clean_banner_strips_ansi_csi_sequences() {
        let raw = "\x1b[2J\x1b[31mHello\x1b[0m\r\n  World";
        assert_eq!(clean_banner(raw), "Hello World");
    }

    #[test]
    fn identify_handles_multiline_220_and_tight_tls_and_http() {
        assert_eq!(identify(25, "220-mail.example ESMTP", b"220-mail"), "smtp");
        assert_eq!(identify(21, "220-Welcome", b"220-"), "ftp");
        assert_eq!(identify(443, "", &[0x16, 0x03, 0x03, 0x00, 0x05]), "tls");
        assert_eq!(identify(8080, "", &[0x16, 0x01, 0x02]), "http");
        assert!(identify(80, "HTTP/1.1 200 OK", b"HTTP/1.1").starts_with("http ("));
        // Benign banner mentioning "http/" mid-sentence should not be misclassified as HTTP
        assert_eq!(
            identify(9999, "info see http/docs for help", b"info"),
            "open"
        );
    }
}
