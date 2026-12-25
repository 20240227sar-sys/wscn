use crate::util::{esc, run};
use std::process::Command;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignalUnit {
    Percent,
    Dbm,
}

impl SignalUnit {
    fn as_str(self) -> &'static str {
        match self {
            SignalUnit::Percent => "percent",
            SignalUnit::Dbm => "dbm",
        }
    }

    fn display_suffix(self) -> &'static str {
        match self {
            SignalUnit::Percent => "%",
            SignalUnit::Dbm => "dBm",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Ap {
    bssid: String,
    ssid: String,
    hidden: bool,
    sig: Option<i32>,
    sig_unit: SignalUnit,
    ch: Option<i32>,
    freq: Option<i64>,
}

fn opt<T: std::fmt::Display>(v: &Option<T>) -> String {
    v.as_ref()
        .map(|x| x.to_string())
        .unwrap_or_else(|| "null".into())
}

pub fn wifi(args: &[String]) -> Result<(), String> {
    let mut json = false;
    for a in args {
        match a.as_str() {
            "--json" => json = true,
            o => return Err(format!("unknown wifi arg '{o}'")),
        }
    }
    let nm_err = match Command::new("nmcli")
        .args([
            "-t",
            "-f",
            "BSSID,SSID,SIGNAL,CHAN,FREQ",
            "device",
            "wifi",
            "list",
            "--rescan",
            "yes",
        ])
        .output()
    {
        Ok(o) if o.status.success() => {
            let text = String::from_utf8_lossy(&o.stdout);
            let aps: Vec<Ap> = text.lines().filter_map(parse_nm).collect();
            return print_aps(&aps, json);
        }
        Ok(o) => format!("nmcli: {}", String::from_utf8_lossy(&o.stderr).trim()),
        Err(e) => format!("nmcli: {e}"),
    };
    try_iw(&nm_err, json)
}

fn resolve_iw_outcome(
    nm_err: &str,
    any_ok: bool,
    aps: Vec<Ap>,
    errs: &[String],
) -> Result<Vec<Ap>, String> {
    if !aps.is_empty() || any_ok {
        Ok(aps)
    } else {
        Err(format!("no WiFi results. {nm_err}; iw: {}", errs.join("; ")))
    }
}

fn try_iw(nm_err: &str, json: bool) -> Result<(), String> {
    let (ok_dev, dev, derr) = run("iw", &["dev"]);
    let mut ifaces: Vec<String> = dev
        .lines()
        .filter_map(|l| l.trim().strip_prefix("Interface "))
        .map(|s| s.trim().into())
        .collect();
    ifaces.sort_by_key(|n| !n.starts_with("wl"));
    if !ok_dev || ifaces.is_empty() {
        let detail = if derr.trim().is_empty() {
            "no wireless interface visible"
        } else {
            derr.trim()
        };
        return Err(format!("no WiFi data. {nm_err}; iw: {detail}"));
    }
    let mut errs = Vec::new();
    let mut any_ok = false;
    for iface in &ifaces {
        let (ok, out, err) = run("iw", &["dev", iface, "scan"]);
        if ok {
            any_ok = true;
            let aps = parse_iw(&out);
            if !aps.is_empty() {
                return print_aps(&aps, json);
            }
        } else {
            errs.push(format!("{iface}: {}", err.trim()));
        }
    }
    let aps = resolve_iw_outcome(nm_err, any_ok, Vec::new(), &errs)?;
    print_aps(&aps, json)
}

fn format_aps_json(aps: &[Ap]) -> String {
    if aps.is_empty() {
        return "[]".into();
    }
    let mut out = String::from("[\n");
    for (i, a) in aps.iter().enumerate() {
        let c = if i + 1 < aps.len() { "," } else { "" };
        out.push_str(&format!(
            "  {{\"bssid\":\"{}\",\"ssid\":\"{}\",\"hidden_ssid\":{},\"signal\":{},\"signal_unit\":\"{}\",\"channel\":{},\"freq_mhz\":{}}}{}\n",
            esc(&a.bssid),
            esc(&a.ssid),
            a.hidden,
            opt(&a.sig),
            a.sig_unit.as_str(),
            opt(&a.ch),
            opt(&a.freq),
            c
        ));
    }
    out.push(']');
    out
}

fn format_aps_text(aps: &[Ap]) -> String {
    let mut out = String::new();
    for a in aps {
        let sig_s = match a.sig {
            Some(v) => format!("{v:>4} {:<3}", a.sig_unit.display_suffix()),
            None => format!("{:>4} {:<3}", "-", a.sig_unit.display_suffix()),
        };
        out.push_str(&format!(
            "{:<17} {} ch {:>3} {:>5} MHz {}\n",
            a.bssid,
            sig_s,
            a.ch.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            a.freq.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            a.ssid
        ));
    }
    out
}

fn print_aps(aps: &[Ap], json: bool) -> Result<(), String> {
    if json {
        println!("{}", format_aps_json(aps));
    } else {
        print!("{}", format_aps_text(aps));
    }
    Ok(())
}

fn parse_freq_mhz(raw: &str) -> Option<i64> {
    let tok = raw.split_whitespace().next()?;
    let val: f64 = tok.parse().ok()?;
    if val.is_finite() && val > 0.0 {
        Some(val.round() as i64)
    } else {
        None
    }
}

fn is_nm_hidden_ssid(raw: &str) -> bool {
    let t = raw.trim();
    t.is_empty() || t == "--" || t.chars().all(|c| c == '\0')
}

fn is_iw_hidden_ssid(raw: &str) -> bool {
    let stripped = raw.replace("\\x00", "");
    let t = stripped.trim_matches('\0').trim();
    t.is_empty()
}

fn parse_nm(line: &str) -> Option<Ap> {
    let f = split_terse(line);
    if f.len() < 5 {
        return None;
    }
    let raw = f[1].clone();
    let h = is_nm_hidden_ssid(&raw);
    let freq = parse_freq_mhz(&f[4]);
    let ch = f[3].trim().parse().ok().or_else(|| freq.and_then(freq_ch));
    Some(Ap {
        bssid: f[0].trim().into(),
        ssid: if h { "<hidden>".into() } else { raw },
        hidden: h,
        sig: f[2].trim().parse().ok(),
        sig_unit: SignalUnit::Percent,
        ch,
        freq,
    })
}

fn split_terse(line: &str) -> Vec<String> {
    let (mut v, mut c) = (Vec::new(), String::new());
    let mut it = line.chars();
    while let Some(x) = it.next() {
        match x {
            '\\' => {
                if let Some(n) = it.next() {
                    c.push(n);
                } else {
                    c.push(x);
                }
            }
            ':' => v.push(std::mem::take(&mut c)),
            _ => c.push(x),
        }
    }
    v.push(c);
    v
}

fn freq_ch(f: i64) -> Option<i32> {
    if f == 2484 {
        Some(14)
    } else if (2412..=2472).contains(&f) && (f - 2407) % 5 == 0 {
        Some(((f - 2407) / 5) as i32)
    } else if (5000..=5900).contains(&f) && (f - 5000) % 5 == 0 {
        Some(((f - 5000) / 5) as i32)
    } else if f == 5935 {
        Some(2)
    } else if (5955..=7115).contains(&f) && (f - 5955) % 5 == 0 {
        Some(((f - 5950) / 5) as i32)
    } else {
        None
    }
}

fn parse_iw(text: &str) -> Vec<Ap> {
    let mut out = Vec::new();
    let (mut bssid, mut ssid, mut sig, mut freq) = (String::new(), None, None, None);
    for rl in text.lines() {
        let l = rl.trim();
        if let Some(r) = l.strip_prefix("BSS ") {
            push(&mut out, &bssid, ssid.take(), sig.take(), freq.take());
            bssid = r.split('(').next().unwrap_or(r).trim().into();
        } else if let Some(r) = l.strip_prefix("SSID:") {
            if ssid.is_none() {
                ssid = Some(r.strip_prefix(' ').unwrap_or(r).into());
            }
        } else if let Some(r) = l.strip_prefix("signal:") {
            if let Some(t) = r.split_whitespace().next() {
                if let Ok(v) = t.parse::<f64>() {
                    sig = Some(v.round() as i32);
                }
            }
        } else if let Some(r) = l.strip_prefix("freq:") {
            freq = parse_freq_mhz(r);
        }
    }
    push(&mut out, &bssid, ssid, sig, freq);
    out
}

fn push(
    out: &mut Vec<Ap>,
    bssid: &str,
    ssid: Option<String>,
    sig: Option<i32>,
    freq: Option<i64>,
) {
    if bssid.is_empty() {
        return;
    }
    let raw = ssid.unwrap_or_default();
    let h = is_iw_hidden_ssid(&raw);
    let cleaned = raw.replace("\\x00", "").trim_matches('\0').to_string();
    out.push(Ap {
        bssid: bssid.trim().into(),
        ssid: if h { "<hidden>".into() } else { cleaned },
        hidden: h,
        sig,
        sig_unit: SignalUnit::Dbm,
        ch: freq.and_then(freq_ch),
        freq,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nmcli_uses_percent_unit_and_parses_mhz_freq() {
        let ap = parse_nm(r"AA\:BB\:CC\:DD\:EE\:FF:Lab\:WiFi:72:6:2437 MHz").unwrap();
        assert_eq!(ap.bssid, "AA:BB:CC:DD:EE:FF");
        assert_eq!(ap.ssid, "Lab:WiFi");
        assert!(!ap.hidden);
        assert_eq!(ap.sig, Some(72));
        assert_eq!(ap.sig_unit, SignalUnit::Percent);
        assert_eq!(ap.ch, Some(6));
        assert_eq!(ap.freq, Some(2437));

        let text = format_aps_text(&[ap]);
        assert!(text.contains("72 %"));
        assert!(!text.contains("dBm"));
    }

    #[test]
    fn json_includes_signal_unit() {
        let nm = parse_nm(r"AA\:BB\:CC\:DD\:EE\:FF:--:50:1:2412 MHz").unwrap();
        assert!(nm.hidden);
        assert_eq!(nm.ssid, "<hidden>");
        let js = format_aps_json(&[nm]);
        assert!(js.contains("\"signal\":50"));
        assert!(js.contains("\"signal_unit\":\"percent\""));
    }

    #[test]
    fn freq_ch_covers_2g_5g_and_6g_boundaries() {
        assert_eq!(freq_ch(2412), Some(1));
        assert_eq!(freq_ch(2472), Some(13));
        assert_eq!(freq_ch(2484), Some(14));
        assert_eq!(freq_ch(5180), Some(36));
        assert_eq!(freq_ch(5935), Some(2));
        assert_eq!(freq_ch(5955), Some(1));
        assert_eq!(freq_ch(7115), Some(233));
        assert_eq!(freq_ch(7120), None);
        assert_eq!(freq_ch(2413), None);
    }

    #[test]
    fn iw_handles_dbm_escaped_null_ssid_and_literal_double_dash() {
        let sample = "\
BSS 11:22:33:44:55:66(on wlp2s0)
\tfreq: 5935
\tsignal: -61.60 dBm
\tSSID: \\x00\\x00\\x00\\x00
BSS aa:bb:cc:dd:ee:ff(on wlp2s0)
\tfreq: 2437.0
\tsignal: -42.00 dBm
\tSSID: --
";
        let aps = parse_iw(sample);
        assert_eq!(aps.len(), 2);

        assert!(aps[0].hidden);
        assert_eq!(aps[0].ssid, "<hidden>");
        assert_eq!(aps[0].sig, Some(-62));
        assert_eq!(aps[0].sig_unit, SignalUnit::Dbm);
        assert_eq!(aps[0].ch, Some(2));

        assert!(!aps[1].hidden);
        assert_eq!(aps[1].ssid, "--");
        assert_eq!(aps[1].sig, Some(-42));
        assert_eq!(aps[1].ch, Some(6));

        let js = format_aps_json(&aps);
        assert!(js.contains("\"signal_unit\":\"dbm\""));
        let txt = format_aps_text(&aps);
        assert!(txt.contains("-62 dBm"));
    }

    #[test]
    fn iw_distinguishes_zero_aps_from_all_failed() {
        let ok_empty = resolve_iw_outcome("nmcli: missing", true, Vec::new(), &[]);
        assert!(ok_empty.unwrap().is_empty());

        let all_fail =
            resolve_iw_outcome("nmcli: missing", false, Vec::new(), &["wlp2s0: EPERM".into()]);
        assert!(all_fail.unwrap_err().contains("wlp2s0: EPERM"));
    }
}
