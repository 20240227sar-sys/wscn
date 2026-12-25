use crate::util::{run, run_cmd, CmdStatus};

fn normalize_iface(raw: &str) -> &str {
    let t = raw.trim();
    t.split('@').next().unwrap_or(t)
}

fn is_wifi_iface(raw: &str) -> bool {
    let n = normalize_iface(raw);
    n.starts_with("wlan")
        || n.starts_with("wlp")
        || n.starts_with("wlx")
        || n.starts_with("wlo")
        || n.starts_with("wls")
}

fn kind(raw: &str) -> &'static str {
    let n = normalize_iface(raw);
    if n == "lo" {
        "loopback"
    } else if n.starts_with("rmnet") || n.starts_with("ccmni") {
        "cellular CGNAT (/29 etc; do not blind-scan)"
    } else if n.starts_with("tun")
        || n.starts_with("wg")
        || n.starts_with("ppp")
        || n.starts_with("tailscale")
    {
        "VPN tunnel (use explicit lab CIDR)"
    } else if is_wifi_iface(n) {
        "WiFi LAN (scan authorized CIDR)"
    } else if n.starts_with("eth")
        || n.starts_with("enp")
        || n.starts_with("eno")
        || n.starts_with("ens")
        || n.starts_with("enx")
    {
        "Ethernet LAN (scan authorized CIDR)"
    } else if n.starts_with("docker")
        || n.starts_with("br-")
        || n.starts_with("veth")
        || n.starts_with("virbr")
    {
        "virtual/bridge interface (verify lab scope)"
    } else if n.starts_with("usb") || n.starts_with("rndis") {
        "USB network interface"
    } else {
        "other"
    }
}

fn parse_ip_addr(out: &str, family_kw: &str) -> Vec<(String, String)> {
    let needle = format!("{family_kw} ");
    let mut iface = String::new();
    let mut res = Vec::new();
    for line in out.lines() {
        if line
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            if let Some((_, r)) = line.split_once(':') {
                if let Some((n, _)) = r.split_once(':') {
                    iface = normalize_iface(n).into();
                }
            }
        } else if let Some(i) = line.find(&needle) {
            let rest = &line[i + needle.len()..];
            if let Some(c) = rest.split_whitespace().next() {
                if c.contains('/') && !iface.is_empty() {
                    res.push((iface.clone(), c.to_string()));
                }
            }
        }
    }
    res
}

fn parse_link_ifaces(out: &str) -> Vec<String> {
    let mut ifaces = Vec::new();
    for line in out.lines() {
        if !line
            .chars()
            .next()
            .map(|c| c.is_ascii_digit())
            .unwrap_or(false)
        {
            continue;
        }
        if let Some((_, r)) = line.split_once(':') {
            if let Some((n, _)) = r.split_once(':') {
                let name = normalize_iface(n);
                if !name.is_empty() {
                    ifaces.push(name.to_string());
                }
            }
        }
    }
    ifaces
}

pub fn net_info() -> Result<(), String> {
    let (status4, out, err) = run_cmd("ip", &["-4", "addr"]);
    match status4 {
        CmdStatus::Ok => {}
        CmdStatus::NotFound => {
            return Err("ip command not found (install iproute2; restricted Android/PRoot environments may block netlink)".into());
        }
        CmdStatus::PermissionDenied => {
            return Err("ip -4 addr: permission denied (restricted environment or SELinux)".into());
        }
        CmdStatus::Failed(_) => {
            return Err(format!("ip -4 addr: {}", err.trim()));
        }
    }
    println!("=== IPv4 interfaces ===");
    for (iface, cidr) in parse_ip_addr(&out, "inet") {
        println!("- {:<12} {:<18} -> {}", iface, cidr, kind(&iface));
    }

    let (ok6, out6, err6) = run("ip", &["-6", "addr"]);
    if ok6 {
        let v6 = parse_ip_addr(&out6, "inet6");
        if !v6.is_empty() {
            println!("\n=== IPv6 interfaces ===");
            for (iface, cidr) in v6 {
                println!("- {:<12} {:<43} -> {}", iface, cidr, kind(&iface));
            }
        }
    } else if !err6.trim().is_empty() {
        eprintln!("warning: ip -6 addr failed: {}", err6.trim());
    }

    let (okr4, r4, err_r4) = run("ip", &["-4", "route"]);
    println!("\n=== IPv4 routes ===");
    if okr4 {
        println!("{}", r4.trim());
    } else {
        eprintln!("warning: ip -4 route failed: {}", err_r4.trim());
    }

    let (okr6, r6, err_r6) = run("ip", &["-6", "route", "show", "table", "all"]);
    if okr6 {
        let v: Vec<&str> = r6.lines().take(8).collect();
        if !v.is_empty() {
            println!("\n=== IPv6 routes (first 8) ===");
            for l in v {
                println!("{l}");
            }
        }
    } else if !err_r6.trim().is_empty() {
        eprintln!("warning: ip -6 route failed: {}", err_r6.trim());
    }

    let (okl, link, err_l) = run("ip", &["-o", "link"]);
    if okl {
        let ifaces = parse_link_ifaces(&link);
        if !ifaces.iter().any(|n| is_wifi_iface(n)) {
            println!("\nNote: no wireless interface (wlan*/wlp*/wlx*/wlo*/wls*) visible; wifi may fail.");
        }
    } else if !err_l.trim().is_empty() {
        eprintln!("warning: ip -o link failed: {}", err_l.trim());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_strips_if_suffix() {
        assert_eq!(normalize_iface(" veth1234@if5 "), "veth1234");
        assert_eq!(normalize_iface("wlan0"), "wlan0");
    }

    #[test]
    fn classifies_modern_linux_interfaces() {
        assert_eq!(kind("lo"), "loopback");
        assert!(kind("wlp3s0").starts_with("WiFi"));
        assert!(kind("wlx001122334455").starts_with("WiFi"));
        assert!(kind("wlo1").starts_with("WiFi"));
        assert!(kind("wls1").starts_with("WiFi"));
        assert!(kind("wlan0").starts_with("WiFi"));
        assert!(kind("enp0s31f6").starts_with("Ethernet"));
        assert!(kind("eno1").starts_with("Ethernet"));
        assert!(kind("ens33").starts_with("Ethernet"));
        assert!(kind("enx001122").starts_with("Ethernet"));
        assert!(kind("eth0").starts_with("Ethernet"));
        assert!(kind("docker0").starts_with("virtual/bridge"));
        assert!(kind("br-abc123").starts_with("virtual/bridge"));
        assert!(kind("veth1234@if2").starts_with("virtual/bridge"));
        assert!(kind("virbr0").starts_with("virtual/bridge"));
        assert!(kind("tailscale0").starts_with("VPN tunnel"));
        assert!(kind("wg0").starts_with("VPN tunnel"));
        assert!(kind("usb0").starts_with("USB network"));
        assert!(kind("rndis0").starts_with("USB network"));
        assert!(kind("rmnet_data0").starts_with("cellular"));
        assert_eq!(kind("foo0"), "other");
    }

    #[test]
    fn parses_ipv4_and_ipv6_addresses() {
        let sample4 = "\
1: lo: <LOOPBACK,UP> mtu 65536
    inet 127.0.0.1/8 scope host lo
2: vethabcd@if9: <BROADCAST,UP> mtu 1500
    inet 172.18.0.2/16 brd 172.18.255.255 scope global vethabcd
";
        assert_eq!(
            parse_ip_addr(sample4, "inet"),
            vec![
                ("lo".into(), "127.0.0.1/8".into()),
                ("vethabcd".into(), "172.18.0.2/16".into()),
            ]
        );

        let sample6 = "\
3: wlp2s0: <BROADCAST,UP> mtu 1500
    inet6 fe80::1234/64 scope link
";
        assert_eq!(
            parse_ip_addr(sample6, "inet6"),
            vec![("wlp2s0".into(), "fe80::1234/64".into())]
        );
    }

    #[test]
    fn link_parser_avoids_wlan_substring_false_positive() {
        let link = "\
1: lo: <LOOPBACK> link/loopback alias mywlanbridge
2: eth0: <BROADCAST> link/ether aa:bb:cc:dd:ee:ff
";
        let ifaces = parse_link_ifaces(link);
        assert_eq!(ifaces, vec!["lo", "eth0"]);
        assert!(!ifaces.iter().any(|n| is_wifi_iface(n)));

        let link_wifi = "3: wlp4s0@if1: <BROADCAST> link/ether aa:bb:cc:dd:ee:ff\n";
        let wifi_ifaces = parse_link_ifaces(link_wifi);
        assert!(wifi_ifaces.iter().any(|n| is_wifi_iface(n)));
    }
}
