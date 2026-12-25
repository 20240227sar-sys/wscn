use crate::util::esc;
use std::collections::HashSet;
use std::io::{Error, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

const MAX_HOSTS: usize = 4096;
const MAX_PROBES: usize = 2_000_000;
const ALL_PORTS_N: usize = 65_535;
const MAX_CONCURRENCY: usize = 512;
const MIN_TIMEOUT_MS: u64 = 1;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MIN_BANNER_MS: u64 = 120;
const MAX_BANNER_MS: u64 = 1_500;
const MAX_SHOW_STATE_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PortState {
    Open,
    Closed,
    Filtered,
    OpenFiltered,
    Unreachable,
    Unknown,
}

impl PortState {
    fn as_str(self) -> &'static str {
        match self {
            PortState::Open => "open",
            PortState::Closed => "closed",
            PortState::Filtered => "filtered",
            PortState::OpenFiltered => "open|filtered",
            PortState::Unreachable => "unreachable",
            PortState::Unknown => "unknown",
        }
    }

    fn is_open(self) -> bool {
        matches!(self, PortState::Open)
    }
}

struct ScanStats {
    open: AtomicUsize,
    closed: AtomicUsize,
    filtered: AtomicUsize,
    open_filtered: AtomicUsize,
    unreachable: AtomicUsize,
    unknown: AtomicUsize,
    fd_errors: AtomicUsize,
}

impl ScanStats {
    fn new() -> Self {
        Self {
            open: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            filtered: AtomicUsize::new(0),
            open_filtered: AtomicUsize::new(0),
            unreachable: AtomicUsize::new(0),
            unknown: AtomicUsize::new(0),
            fd_errors: AtomicUsize::new(0),
        }
    }

    fn record(&self, state: PortState, is_fd_err: bool) {
        match state {
            PortState::Open => self.open.fetch_add(1, Ordering::Relaxed),
            PortState::Closed => self.closed.fetch_add(1, Ordering::Relaxed),
            PortState::Filtered => self.filtered.fetch_add(1, Ordering::Relaxed),
            PortState::OpenFiltered => self.open_filtered.fetch_add(1, Ordering::Relaxed),
            PortState::Unreachable => self.unreachable.fetch_add(1, Ordering::Relaxed),
            PortState::Unknown => self.unknown.fetch_add(1, Ordering::Relaxed),
        };
        if is_fd_err {
            self.fd_errors.fetch_add(1, Ordering::Relaxed);
        }
    }
}

struct ProbeRes {
    addr: String,
    ip_key: IpAddr,
    port: u16,
    proto: &'static str,
    state: PortState,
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
    show_state: bool,
    udp: bool,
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
    let (mut show_state, mut udp) = (false, false);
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
            "--show-state" => show_state = true,
            "--udp" => udp = true,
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
        show_state,
        udp,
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
    let stats = Arc::new(ScanStats::new());
    let stored = Arc::new(AtomicUsize::new(0));
    let truncated = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let started = Instant::now();
    let mut handles = Vec::with_capacity(workers);
    let mut spawn_err: Option<String> = None;

    for w_idx in 0..workers {
        let next = Arc::clone(&next);
        let stop_flag = Arc::clone(&stop);
        let stats = Arc::clone(&stats);
        let stored = Arc::clone(&stored);
        let truncated = Arc::clone(&truncated);
        let ports = Arc::clone(&ports);
        let tx = tx.clone();
        let timeout_ms = cfg.timeout_ms;
        let banner = cfg.banner;
        let banner_ms = cfg.banner_ms;
        let show_state = cfg.show_state;
        let udp = cfg.udp;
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
                    let (r, is_fd_err) = if udp {
                        probe_udp(addr, port, timeout_ms)
                    } else {
                        probe_tcp(addr, port, banner, banner_ms, timeout_ms)
                    };
                    stats.record(r.state, is_fd_err);
                    if r.state.is_open() {
                        let _ = tx.send(r);
                    } else if show_state {
                        if stored.fetch_add(1, Ordering::Relaxed) < MAX_SHOW_STATE_ENTRIES {
                            let _ = tx.send(r);
                        } else {
                            truncated.store(true, Ordering::Relaxed);
                        }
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

    let mut results: Vec<ProbeRes> = rx.into_iter().collect();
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

    let elapsed_ms = started.elapsed().as_millis();
    let open_n = stats.open.load(Ordering::Relaxed);
    let closed_n = stats.closed.load(Ordering::Relaxed);
    let filtered_n = stats.filtered.load(Ordering::Relaxed);
    let open_filt_n = stats.open_filtered.load(Ordering::Relaxed);
    let unreach_n = stats.unreachable.load(Ordering::Relaxed);
    let unknown_n = stats.unknown.load(Ordering::Relaxed);
    let fd_err_n = stats.fd_errors.load(Ordering::Relaxed);
    let proto_lbl = if cfg.udp { "udp" } else { "tcp" };

    results.sort_by(|a, b| a.ip_key.cmp(&b.ip_key).then(a.port.cmp(&b.port)));
    if cfg.json {
        if results.is_empty() {
            println!("[]");
        } else {
            println!("[");
            for (i, r) in results.iter().enumerate() {
                let c = if i + 1 < results.len() { "," } else { "" };
                println!(
                    "  {{\"addr\":\"{}\",\"port\":{},\"proto\":\"{}\",\"open\":{},\"state\":\"{}\",\"service\":\"{}\",\"banner\":\"{}\"}}{}",
                    esc(&r.addr),
                    r.port,
                    r.proto,
                    r.state.is_open(),
                    r.state.as_str(),
                    esc(&r.service),
                    esc(&r.banner),
                    c
                );
            }
            println!("]");
        }
        eprintln!(
            "summary ({proto_lbl}): {total} probes in {elapsed_ms}ms | open={open_n} closed={closed_n} filtered={filtered_n} open|filtered={open_filt_n} unreachable={unreach_n} unknown={unknown_n}"
        );
    } else {
        for r in &results {
            let state_tag = if cfg.show_state {
                format!("{:<13} ", r.state.as_str())
            } else {
                String::new()
            };
            if r.banner.is_empty() {
                println!("{:<28} {}[{}]", r.addr, state_tag, r.service);
            } else {
                println!("{:<28} {}[{}] {}", r.addr, state_tag, r.service, r.banner);
            }
        }
        println!(
            "Summary ({proto_lbl}): {total} probes in {elapsed_ms}ms | open={open_n} closed={closed_n} filtered={filtered_n} open|filtered={open_filt_n} unreachable={unreach_n} unknown={unknown_n}"
        );
    }
    if truncated.load(Ordering::Relaxed) {
        eprintln!(
            "warning: --show-state output truncated at {MAX_SHOW_STATE_ENTRIES} non-open entries"
        );
    }
    if fd_err_n > 0 {
        eprintln!(
            "warning: {fd_err_n} probe(s) hit file descriptor limits (EMFILE/ENFILE); try lowering --concurrency"
        );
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
        80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000 => "http",
        110 => "pop3",
        111 => "rpcbind",
        123 => "ntp",
        135 => "msrpc",
        139 | 445 => "smb",
        143 => "imap",
        443 | 8443 | 9443 => "https/tls",
        465 => "smtps",
        636 => "ldaps",
        853 => "dot/tls",
        989 | 990 => "ftps",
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
        _ => "unknown",
    }
}

fn is_http_port(p: u16) -> bool {
    matches!(
        p,
        80 | 3000 | 5000 | 8000 | 8008 | 8080 | 8081 | 8888 | 9000
    )
}

fn is_tls_port(p: u16) -> bool {
    matches!(
        p,
        443 | 465 | 636 | 853 | 989 | 990 | 993 | 995 | 8443 | 9443
    )
}

fn strip_ansi_sequences(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\x1b' {
            match it.peek().copied() {
                Some('[') => {
                    it.next(); // CSI: ESC [ ... final byte 0x40..=0x7E
                    while let Some(seq) = it.next() {
                        if ('@'..='~').contains(&seq) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    it.next(); // OSC: ESC ] ... BEL or ESC \
                    while let Some(seq) = it.next() {
                        if seq == '\x07' {
                            break;
                        }
                        if seq == '\x1b' && it.peek() == Some(&'\\') {
                            it.next();
                            break;
                        }
                    }
                    continue;
                }
                Some(next) if ('@'..='_').contains(&next) => {
                    it.next(); // 2-byte Fe escape sequence
                    continue;
                }
                _ => continue,
            }
        }
        out.push(c);
    }
    out
}

fn clean_banner(s: &str) -> String {
    let stripped = strip_ansi_sequences(s);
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

/// Builds a standards-compatible TLS 1.2/1.3 ClientHello (no SNI).
/// Includes modern ECDHE/AEAD cipher suites, supported_groups, signature_algorithms,
/// ec_point_formats, and supported_versions so modern TLS 1.3/1.2 servers respond.
fn build_tls_client_hello() -> Vec<u8> {
    let mut body = Vec::with_capacity(128);
    // Legacy client version: TLS 1.2 (0x03, 0x03)
    body.extend_from_slice(&[0x03, 0x03]);
    // 32-byte random (non-zero deterministic probe nonce; not used for session security)
    body.extend_from_slice(&[
        0x57, 0x53, 0x43, 0x4e, 0x00, 0x06, 0x00, 0x00, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
        0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x11,
    ]);
    // Legacy session ID length = 0
    body.push(0x00);

    // Cipher suites (TLS 1.3 + modern TLS 1.2 ECDHE/AEAD + legacy RSA fallback)
    let suites: &[u8] = &[
        0x13, 0x01, // TLS_AES_128_GCM_SHA256
        0x13, 0x02, // TLS_AES_256_GCM_SHA384
        0x13, 0x03, // TLS_CHACHA20_POLY1305_SHA256
        0xc0, 0x2b, // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2f, // TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0xc0, 0x2c, // TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        0xc0, 0x30, // TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        0xcc, 0xa9, // TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        0xcc, 0xa8, // TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        0x00, 0x2f, // TLS_RSA_WITH_AES_128_CBC_SHA
    ];
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(suites);

    // Compression methods: null only
    body.extend_from_slice(&[0x01, 0x00]);

    // Extensions
    let mut exts = Vec::with_capacity(48);
    // ec_point_formats (0x000b): uncompressed (0)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // supported_groups (0x000a): x25519, secp256r1, secp384r1
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18]);
    // signature_algorithms (0x000d)
    let sigalgs: &[u8] = &[
        0x04, 0x03, // ecdsa_secp256r1_sha256
        0x08, 0x04, // rsa_pss_rsae_sha256
        0x04, 0x01, // rsa_pkcs1_sha256
        0x05, 0x03, // ecdsa_secp384r1_sha384
        0x05, 0x01, // rsa_pkcs1_sha384
        0x06, 0x01, // rsa_pkcs1_sha512
    ];
    exts.extend_from_slice(&[0x00, 0x0d]);
    exts.extend_from_slice(&((sigalgs.len() + 2) as u16).to_be_bytes());
    exts.extend_from_slice(&(sigalgs.len() as u16).to_be_bytes());
    exts.extend_from_slice(sigalgs);
    // supported_versions (0x002b): TLS 1.3 (0x0304), TLS 1.2 (0x0303)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header: ClientHello (0x01) + 24-bit length
    let hs_len = body.len();
    let mut record = Vec::with_capacity(5 + 4 + hs_len);
    record.push(0x16); // ContentType: Handshake
    record.extend_from_slice(&[0x03, 0x01]); // Legacy record version: TLS 1.0
    record.extend_from_slice(&((4 + hs_len) as u16).to_be_bytes());
    record.push(0x01); // HandshakeType: ClientHello
    record.push(((hs_len >> 16) & 0xff) as u8);
    record.push(((hs_len >> 8) & 0xff) as u8);
    record.push((hs_len & 0xff) as u8);
    record.extend_from_slice(&body);
    record
}

/// Inspects a TLS record header/ServerHello and returns a descriptive TLS label.
fn parse_tls_response(raw: &[u8]) -> Option<String> {
    if !is_tls_record(raw) {
        return None;
    }
    if raw[0] == 0x15 {
        return Some("tls (alert)".into());
    }
    // Handshake ServerHello: record header (5) + type (1=0x02) + len (3) + version (2)
    if raw.len() >= 11 && raw[0] == 0x16 && raw[5] == 0x02 {
        let legacy_ver = (raw[9], raw[10]);
        // Try parsing supported_versions extension (0x002b) if full ServerHello is present
        let mut selected_ver = legacy_ver;
        if raw.len() >= 44 {
            let sid_len = raw[43] as usize;
            let after_sid = 44 + sid_len;
            // cipher (2) + compression (1) + ext_len (2)
            if raw.len() >= after_sid + 5 {
                let ext_len = u16::from_be_bytes([raw[after_sid + 3], raw[after_sid + 4]]) as usize;
                let mut pos = after_sid + 5;
                let end = (pos + ext_len).min(raw.len());
                while pos + 4 <= end {
                    let etype = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
                    let elen = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]) as usize;
                    pos += 4;
                    if etype == 0x002b && elen == 2 && pos + 2 <= end {
                        selected_ver = (raw[pos], raw[pos + 1]);
                        break;
                    }
                    pos += elen;
                }
            }
        }
        let ver_str = match selected_ver {
            (0x03, 0x04) => "1.3",
            (0x03, 0x03) => "1.2",
            (0x03, 0x02) => "1.1",
            (0x03, 0x01) => "1.0",
            (0x03, 0x00) => "ssl3",
            _ => "tls",
        };
        return Some(format!("tls ({ver_str})"));
    }
    Some("tls".into())
}

fn identify(port: u16, b: &str, raw: &[u8]) -> String {
    let first = raw.first().copied().unwrap_or(0);
    let bl = b.to_ascii_lowercase();
    if b.starts_with("SSH-") {
        return format!("ssh ({})", b.split_whitespace().next().unwrap_or("SSH"));
    }
    if bl.starts_with("http/1.0 ")
        || bl.starts_with("http/1.1 ")
        || bl.starts_with("http/2")
        || bl.starts_with("http/3")
    {
        return format!("http ({})", b.chars().take(60).collect::<String>());
    }
    if let Some(tls_label) = parse_tls_response(raw) {
        return tls_label;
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
    if bl.starts_with("+ok") {
        return "pop3".into();
    }
    if bl.starts_with("* ok") || bl.starts_with("* preauth") {
        return "imap".into();
    }
    if b.starts_with("220 ") || b.starts_with("220-") {
        return match port {
            21 => "ftp".into(),
            25 | 465 | 587 => "smtp".into(),
            _ => "ftp/smtp".into(),
        };
    }
    port_guess(port).into()
}

fn classify_io_err(e: &Error) -> (PortState, bool) {
    let mut is_fd_err = false;
    let state = match e.raw_os_error() {
        Some(111) => PortState::Closed,       // ECONNREFUSED
        Some(110) => PortState::Filtered,     // ETIMEDOUT
        Some(100 | 101 | 112 | 113) => PortState::Unreachable, // ENETDOWN/ENETUNREACH/EHOSTDOWN/EHOSTUNREACH
        Some(23 | 24) => {
            // ENFILE / EMFILE
            is_fd_err = true;
            PortState::Unknown
        }
        Some(1 | 13) => PortState::Unknown,   // EPERM / EACCES
        _ => match e.kind() {
            ErrorKind::ConnectionRefused => PortState::Closed,
            ErrorKind::TimedOut | ErrorKind::WouldBlock => PortState::Filtered,
            _ => PortState::Unknown,
        },
    };
    (state, is_fd_err)
}

fn read_banner(stream: &mut TcpStream, b_ms: u64) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_millis(b_ms);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    while buf.len() < 1024 {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline.saturating_duration_since(now);
        let _ = stream.set_read_timeout(Some(rem.min(Duration::from_millis(b_ms))));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(1024 - buf.len());
                buf.extend_from_slice(&chunk[..take]);
                // Stop early once we have a complete TLS ServerHello or short read
                if n < chunk.len() && (is_tls_record(&buf) || buf.contains(&b'\n')) {
                    break;
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                break;
            }
            Err(_) => break,
        }
    }
    buf
}

fn probe_tcp(
    addr: SocketAddr,
    port: u16,
    do_b: bool,
    b_ms: u64,
    t_ms: u64,
) -> (ProbeRes, bool) {
    let mut s = match TcpStream::connect_timeout(&addr, Duration::from_millis(t_ms)) {
        Ok(s) => s,
        Err(e) => {
            let (state, is_fd_err) = classify_io_err(&e);
            return (
                ProbeRes {
                    addr: addr.to_string(),
                    ip_key: addr.ip(),
                    port,
                    proto: "tcp",
                    state,
                    service: port_guess(port).to_string(),
                    banner: String::new(),
                },
                is_fd_err,
            );
        }
    };
    let (mut banner, mut service) = (String::new(), port_guess(port).to_string());
    if do_b {
        let w_ms = t_ms.clamp(100, 1000);
        let _ = s.set_write_timeout(Some(Duration::from_millis(w_ms)));
        if is_http_port(port) {
            let req = format!("HEAD / HTTP/1.0\r\nHost: {}\r\n\r\n", addr.ip());
            let _ = s.write_all(req.as_bytes());
        } else if is_tls_port(port) {
            let ch = build_tls_client_hello();
            let _ = s.write_all(&ch);
        } else if port == 6379 {
            let _ = s.write_all(b"PING\r\n");
        } else if port == 5432 {
            let _ = s.write_all(&[0, 0, 0, 8, 4, 210, 22, 47]);
        }
        let raw_bytes = read_banner(&mut s, b_ms);
        if !raw_bytes.is_empty() {
            let raw = String::from_utf8_lossy(&raw_bytes);
            banner = clean_banner(&raw);
            service = identify(port, &banner, &raw_bytes);
        }
    }
    (
        ProbeRes {
            addr: addr.to_string(),
            ip_key: addr.ip(),
            port,
            proto: "tcp",
            state: PortState::Open,
            service,
            banner,
        },
        false,
    )
}

fn udp_probe_payload(port: u16) -> &'static [u8] {
    match port {
        // Standard DNS IN A "." root query
        53 => &[
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query, recursion desired
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // QDCOUNT=1
            0x00, // Root label
            0x00, 0x01, // QTYPE=A
            0x00, 0x01, // QCLASS=IN
        ],
        // Minimal NTPv3 client mode request (48 bytes)
        123 => &[
            0x1b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        _ => b"",
    }
}

fn probe_udp(addr: SocketAddr, port: u16, t_ms: u64) -> (ProbeRes, bool) {
    let bind_addr = if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = match UdpSocket::bind(bind_addr) {
        Ok(s) => s,
        Err(e) => {
            let (state, is_fd_err) = classify_io_err(&e);
            return (
                ProbeRes {
                    addr: addr.to_string(),
                    ip_key: addr.ip(),
                    port,
                    proto: "udp",
                    state,
                    service: port_guess(port).to_string(),
                    banner: String::new(),
                },
                is_fd_err,
            );
        }
    };
    let timeout = Duration::from_millis(t_ms);
    let _ = sock.set_read_timeout(Some(timeout));
    let _ = sock.set_write_timeout(Some(timeout));
    if let Err(e) = sock.connect(addr) {
        let (state, is_fd_err) = classify_io_err(&e);
        return (
            ProbeRes {
                addr: addr.to_string(),
                ip_key: addr.ip(),
                port,
                proto: "udp",
                state,
                service: port_guess(port).to_string(),
                banner: String::new(),
            },
            is_fd_err,
        );
    }
    let payload = udp_probe_payload(port);
    if let Err(e) = sock.send(payload) {
        let (state, is_fd_err) = classify_io_err(&e);
        return (
            ProbeRes {
                addr: addr.to_string(),
                ip_key: addr.ip(),
                port,
                proto: "udp",
                state,
                service: port_guess(port).to_string(),
                banner: String::new(),
            },
            is_fd_err,
        );
    }
    let mut buf = [0u8; 512];
    match sock.recv(&mut buf) {
        Ok(n) if n > 0 => (
            ProbeRes {
                addr: addr.to_string(),
                ip_key: addr.ip(),
                port,
                proto: "udp",
                state: PortState::Open,
                service: port_guess(port).to_string(),
                banner: format!("udp response ({n} bytes)"),
            },
            false,
        ),
        Ok(_) => (
            ProbeRes {
                addr: addr.to_string(),
                ip_key: addr.ip(),
                port,
                proto: "udp",
                state: PortState::Open,
                service: port_guess(port).to_string(),
                banner: String::new(),
            },
            false,
        ),
        Err(e) => {
            let (raw_state, is_fd_err) = classify_io_err(&e);
            // For UDP, timeout means no reply (could be open or filtered).
            let state = if matches!(raw_state, PortState::Filtered) {
                PortState::OpenFiltered
            } else {
                raw_state
            };
            (
                ProbeRes {
                    addr: addr.to_string(),
                    ip_key: addr.ip(),
                    port,
                    proto: "udp",
                    state,
                    service: port_guess(port).to_string(),
                    banner: String::new(),
                },
                is_fd_err,
            )
        }
    }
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
    fn clean_banner_strips_ansi_csi_and_osc_sequences() {
        let raw = "\x1b[2J\x1b[31mHello\x1b[0m\x1b]0;EvilTitle\x07\r\n  World\x1b]8;;https://x\x1b\\!";
        assert_eq!(clean_banner(raw), "Hello World!");
    }

    #[test]
    fn identify_handles_multiline_220_pop3_imap_tls_and_http() {
        assert_eq!(identify(25, "220-mail.example ESMTP", b"220-mail"), "smtp");
        assert_eq!(identify(21, "220-Welcome", b"220-"), "ftp");
        assert_eq!(identify(110, "+OK Dovecot ready.", b"+OK "), "pop3");
        assert_eq!(identify(110, "220 something", b"220 "), "ftp/smtp");
        assert_eq!(identify(1143, "* OK IMAP4rev1 ready", b"* OK "), "imap");
        assert_eq!(identify(443, "", &[0x16, 0x03, 0x03, 0x00, 0x05]), "tls");
        assert_eq!(
            identify(443, "", &[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]),
            "tls (alert)"
        );
        assert_eq!(identify(8080, "", &[0x16, 0x01, 0x02]), "http");
        assert!(identify(80, "HTTP/1.1 200 OK", b"HTTP/1.1").starts_with("http ("));
        // Benign banner mentioning "http/" mid-sentence should not be misclassified as HTTP
        assert_eq!(
            identify(9999, "info see http/1.1 docs for help", b"info"),
            "unknown"
        );
    }

    #[test]
    fn tls_client_hello_has_consistent_lengths_and_extensions() {
        let ch = build_tls_client_hello();
        assert_eq!(ch[0], 0x16);
        assert_eq!((ch[1], ch[2]), (0x03, 0x01));
        let rec_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
        assert_eq!(rec_len + 5, ch.len());
        assert_eq!(ch[5], 0x01); // ClientHello
        let hs_len = ((ch[6] as usize) << 16) | ((ch[7] as usize) << 8) | (ch[8] as usize);
        assert_eq!(hs_len + 4, rec_len);
        // Contains supported_versions extension tag (0x002b) for TLS 1.3
        assert!(ch.windows(4).any(|w| w == [0x00, 0x2b, 0x00, 0x05]));
    }

    #[test]
    fn tls_server_hello_version_parsing_works() {
        // Minimal ServerHello with TLS 1.2 legacy version and supported_versions=TLS 1.3
        let mut sh = vec![0x16, 0x03, 0x03, 0x00, 0x2f];
        sh.extend_from_slice(&[0x02, 0x00, 0x00, 0x2b]); // ServerHello, len 43
        sh.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
        sh.extend_from_slice(&[0u8; 32]); // random
        sh.push(0x00); // session_id_len = 0
        sh.extend_from_slice(&[0x13, 0x01, 0x00]); // cipher + comp
        sh.extend_from_slice(&[0x00, 0x06]); // extensions len = 6
        sh.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions = 1.3
        assert_eq!(parse_tls_response(&sh), Some("tls (1.3)".into()));

        // TLS 1.2 without supported_versions extension
        let mut sh12 = vec![0x16, 0x03, 0x03, 0x00, 0x0c, 0x02, 0x00, 0x00, 0x08, 0x03, 0x03];
        sh12.extend_from_slice(&[0u8; 6]);
        assert_eq!(parse_tls_response(&sh12), Some("tls (1.2)".into()));
    }

    #[test]
    fn classify_io_err_distinguishes_states() {
        assert_eq!(
            classify_io_err(&Error::from(ErrorKind::ConnectionRefused)),
            (PortState::Closed, false)
        );
        assert_eq!(
            classify_io_err(&Error::from(ErrorKind::TimedOut)),
            (PortState::Filtered, false)
        );
        assert_eq!(
            classify_io_err(&Error::from_raw_os_error(113)),
            (PortState::Unreachable, false)
        );
        assert_eq!(
            classify_io_err(&Error::from_raw_os_error(101)),
            (PortState::Unreachable, false)
        );
        assert_eq!(
            classify_io_err(&Error::from_raw_os_error(24)),
            (PortState::Unknown, true)
        );
    }
}
