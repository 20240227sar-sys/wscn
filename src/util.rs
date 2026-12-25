use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdStatus {
    Ok,
    NotFound,
    PermissionDenied,
    Failed(Option<i32>),
}

pub fn run_cmd(cmd: &str, args: &[&str]) -> (CmdStatus, String, String) {
    match Command::new(cmd).args(args).output() {
        Ok(o) => {
            let status = if o.status.success() {
                CmdStatus::Ok
            } else {
                CmdStatus::Failed(o.status.code())
            };
            (
                status,
                String::from_utf8_lossy(&o.stdout).into_owned(),
                String::from_utf8_lossy(&o.stderr).into_owned(),
            )
        }
        Err(e) => {
            let status = match e.kind() {
                ErrorKind::NotFound => CmdStatus::NotFound,
                ErrorKind::PermissionDenied => CmdStatus::PermissionDenied,
                _ => CmdStatus::Failed(None),
            };
            (status, String::new(), format!("{cmd}: {e}"))
        }
    }
}

pub fn run(cmd: &str, args: &[&str]) -> (bool, String, String) {
    let (status, out, err) = run_cmd(cmd, args);
    (status == CmdStatus::Ok, out, err)
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\u{08}' => o.push_str("\\b"),
            '\u{0c}' => o.push_str("\\f"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            _ => o.push(c),
        }
    }
    o
}

/// Convert Unix epoch seconds to RFC 3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ).
/// Uses Howard Hinnant's civil_from_days algorithm.
pub fn format_utc_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub fn now_utc() -> Result<String, String> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("system clock before unix epoch: {e}"))?;
    Ok(format_utc_secs(dur.as_secs()))
}

// Pure Rust FIPS 180-4 SHA-256 streaming implementation.
const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().take(16).enumerate() {
            let j = i * 4;
            *word = u32::from_be_bytes([block[j], block[j + 1], block[j + 2], block[j + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_len = self.total_len.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                Self::compress(&mut self.state, &self.buf);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let block: &[u8; 64] = data[..64].try_into().expect("slice length is 64");
            Self::compress(&mut self.state, block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_len.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            Self::compress(&mut self.state, &self.buf);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        Self::compress(&mut self.state, &self.buf);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    to_hex(&h.finalize())
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub fn sha256_of(path: &str) -> Result<String, String> {
    let file = File::open(path).map_err(|e| format!("open for sha256 '{path}': {e}"))?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("read for sha256 '{path}': {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(to_hex(&hasher.finalize()))
}

pub fn expand_home_checked(log_path: &str) -> Result<String, String> {
    if log_path == "~" {
        let home = env::var("HOME")
            .map_err(|_| "HOME is not set; pass an explicit path".to_string())?;
        if home.trim().is_empty() {
            return Err("HOME is empty; pass an explicit path".into());
        }
        Ok(home)
    } else if let Some(rest) = log_path.strip_prefix("~/") {
        let home = env::var("HOME")
            .map_err(|_| "HOME is not set; pass an explicit path".to_string())?;
        if home.trim().is_empty() {
            return Err("HOME is empty; pass an explicit path".into());
        }
        Ok(format!("{}/{rest}", home.trim_end_matches('/')))
    } else {
        Ok(log_path.to_string())
    }
}

pub fn resolve_audit_path(log_path: &str) -> Result<PathBuf, String> {
    let trimmed = log_path.trim();
    if trimmed.is_empty() {
        return Err("audit log path must not be empty".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("audit log path must not contain control characters".into());
    }
    Ok(PathBuf::from(expand_home_checked(trimmed)?))
}

fn reject_symlink(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "audit log '{}' is a symlink (refusing to write)",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "audit log '{}' is not a regular file",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("stat audit '{}': {e}", path.display())),
    }
}

/// Validates that the audit log target is not a symlink and its parent dir can be created.
/// Does not create an empty audit file before confirmation.
pub fn check_audit_writable(log_path: &str) -> Result<PathBuf, String> {
    let path = resolve_audit_path(log_path)?;
    reject_symlink(&path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if parent.exists() && !parent.is_dir() {
                return Err(format!(
                    "audit dir '{}' is not a directory",
                    parent.display()
                ));
            }
            fs::create_dir_all(parent)
                .map_err(|e| format!("create audit dir '{}': {e}", parent.display()))?;
        }
    }
    Ok(path)
}

fn open_audit_file(path: &Path) -> Result<File, String> {
    reject_symlink(path)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("create audit dir '{}': {e}", parent.display()))?;
        }
    }
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open audit '{}': {e}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = file.metadata() {
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                let mut perms = meta.permissions();
                perms.set_mode(0o600);
                let _ = file.set_permissions(perms);
            }
        }
    }
    Ok(file)
}

#[cfg(test)]
pub fn append_audit(log_path: &str, line: &str) -> Result<(), String> {
    let path = resolve_audit_path(log_path)?;
    let mut file = open_audit_file(&path)?;
    writeln!(file, "{line}").map_err(|e| format!("write audit '{}': {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("flush audit '{}': {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync audit '{}': {e}", path.display()))
}

fn extract_json_str_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":\"");
    let start = line.find(&pat)? + pat.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn last_audit_hash(path: &Path) -> Result<String, String> {
    match File::open(path) {
        Ok(f) => {
            let reader = BufReader::new(f);
            let mut last = None;
            for line in reader.lines() {
                let l = line.map_err(|e| format!("read audit '{}': {e}", path.display()))?;
                if !l.trim().is_empty() {
                    last = Some(l);
                }
            }
            if let Some(l) = last {
                Ok(extract_json_str_field(&l, "entry_sha256")
                    .map(|s| s.to_string())
                    .unwrap_or_else(|| "legacy".to_string()))
            } else {
                Ok("genesis".to_string())
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => Ok("genesis".to_string()),
        Err(e) => Err(format!("open audit '{}': {e}", path.display())),
    }
}

/// Appends a tamper-evident hash-chained JSONL audit entry.
pub fn append_audit_chained(log_path: &str, event_json: &str) -> Result<(), String> {
    let path = resolve_audit_path(log_path)?;
    reject_symlink(&path)?;
    let prev = last_audit_hash(&path)?;
    let material = format!("{prev}\n{event_json}");
    let entry_hash = sha256_hex(material.as_bytes());
    let wrapped = format!(
        "{{\"prev_sha256\":\"{prev}\",\"entry_sha256\":\"{entry_hash}\",\"event\":{event_json}}}"
    );
    let mut file = open_audit_file(&path)?;
    writeln!(file, "{wrapped}").map_err(|e| format!("write audit '{}': {e}", path.display()))?;
    file.flush()
        .map_err(|e| format!("flush audit '{}': {e}", path.display()))?;
    file.sync_all()
        .map_err(|e| format!("sync audit '{}': {e}", path.display()))
}

/// Verifies every hash-chained entry in an audit log file.
/// Returns the number of verified entries on success.
#[allow(dead_code)]
pub fn verify_audit_chain(log_path: &str) -> Result<usize, String> {
    let path = resolve_audit_path(log_path)?;
    let file = File::open(&path).map_err(|e| format!("open audit '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut expected_prev = "genesis".to_string();
    let mut count = 0usize;
    for (idx, line) in reader.lines().enumerate() {
        let l = line.map_err(|e| format!("read audit '{}': {e}", path.display()))?;
        if l.trim().is_empty() {
            continue;
        }
        let prev = extract_json_str_field(&l, "prev_sha256")
            .ok_or_else(|| format!("line {}: missing prev_sha256", idx + 1))?;
        let recorded_hash = extract_json_str_field(&l, "entry_sha256")
            .ok_or_else(|| format!("line {}: missing entry_sha256", idx + 1))?;
        if prev != expected_prev {
            return Err(format!(
                "line {}: chain broken (expected prev '{expected_prev}', got '{prev}')",
                idx + 1
            ));
        }
        let ev_marker = ",\"event\":";
        let ev_pos = l
            .find(ev_marker)
            .ok_or_else(|| format!("line {}: missing event payload", idx + 1))?;
        let ev_end = l
            .rfind('}')
            .ok_or_else(|| format!("line {}: malformed JSONL line", idx + 1))?;
        let event_json = &l[ev_pos + ev_marker.len()..ev_end];
        let computed = sha256_hex(format!("{prev}\n{event_json}").as_bytes());
        if computed != recorded_hash {
            return Err(format!(
                "line {}: entry hash mismatch (expected '{recorded_hash}', got '{computed}')",
                idx + 1
            ));
        }
        expected_prev = recorded_hash.to_string();
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn tmp_dir(label: &str) -> PathBuf {
        static CTR: AtomicUsize = AtomicUsize::new(0);
        let n = CTR.fetch_add(1, Ordering::Relaxed);
        let d = env::temp_dir().join(format!("wscn_util_test_{}_{}_{}", std::process::id(), label, n));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn esc_handles_control_and_special_chars() {
        assert_eq!(esc("a\"b\\c"), "a\\\"b\\\\c");
        assert_eq!(esc("\n\r\t\u{08}\u{0c}"), "\\n\\r\\t\\b\\f");
        assert_eq!(esc("\u{00}\u{1f}"), "\\u0000\\u001f");
        assert_eq!(esc("中文OK"), "中文OK");
    }

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        // 1,000,000 'a' bytes (exercises streaming across multiple blocks)
        let mut h = Sha256::new();
        let block = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&block);
        }
        assert_eq!(
            to_hex(&h.finalize()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn sha256_of_handles_dash_filename_and_missing_file() {
        let dir = tmp_dir("sha");
        let dash = dir.join("-payload.bin");
        fs::write(&dash, b"abc").unwrap();
        assert_eq!(
            sha256_of(dash.to_str().unwrap()).unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(sha256_of(dir.join("missing.bin").to_str().unwrap()).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn format_utc_secs_covers_epoch_and_leap_years() {
        assert_eq!(format_utc_secs(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc_secs(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc_secs(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_utc_secs(4_107_542_400), "2100-03-01T00:00:00Z");
        let now = now_utc().unwrap();
        assert_eq!(now.len(), 20);
        assert!(now.ends_with('Z'));
        assert_eq!(&now[10..11], "T");
    }

    #[test]
    fn append_audit_creates_nested_dir_and_reports_errors() {
        let dir = tmp_dir("audit");
        let nested = dir.join("sub").join("deep").join("audit.log");
        check_audit_writable(nested.to_str().unwrap()).unwrap();
        append_audit(nested.to_str().unwrap(), "{\"ok\":true}").unwrap();
        let body = fs::read_to_string(&nested).unwrap();
        assert_eq!(body, "{\"ok\":true}\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nested).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // Parent path is a regular file -> must error instead of silently ignoring
        let blocker = dir.join("not_a_dir");
        fs::write(&blocker, b"x").unwrap();
        let bad_log = blocker.join("audit.log");
        assert!(append_audit(bad_log.to_str().unwrap(), "line").is_err());
        assert!(append_audit("   ", "line").is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_audit_path_allows_bare_relative_name() {
        let p = resolve_audit_path("audit.log").unwrap();
        assert_eq!(p, PathBuf::from("audit.log"));
        assert!(p.parent().unwrap().as_os_str().is_empty());
    }

    #[test]
    fn audit_hash_chain_verifies_and_detects_tampering() {
        let dir = tmp_dir("chain");
        let log = dir.join("audit.log");
        let lp = log.to_str().unwrap();
        append_audit_chained(lp, "{\"action\":\"a\",\"success\":true}").unwrap();
        append_audit_chained(lp, "{\"action\":\"b\",\"success\":false}").unwrap();
        assert_eq!(verify_audit_chain(lp).unwrap(), 2);

        // Tamper with the first entry
        let orig = fs::read_to_string(&log).unwrap();
        let tampered = orig.replace("\"success\":true", "\"success\":false");
        fs::write(&log, tampered).unwrap();
        assert!(verify_audit_chain(lp).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn audit_rejects_symlink_target() {
        let dir = tmp_dir("symlink");
        let real = dir.join("real.log");
        let link = dir.join("link.log");
        fs::write(&real, b"").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(check_audit_writable(link.to_str().unwrap()).is_err());
        assert!(append_audit_chained(link.to_str().unwrap(), "{\"x\":1}").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
