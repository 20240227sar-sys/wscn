mod net;
mod payload;
mod scan;
mod util;
mod wifi;
use std::env;
const VERSION: &str = env!("CARGO_PKG_VERSION");

fn print_help() {
    println!("wscn {VERSION} lab scanner");
    println!("Usage:");
    println!("  wscn net | iface | info");
    println!("  wscn wifi [--json]");
    println!("  wscn scan --cidr <C> [--ports top|list] [--all-ports] [--udp] [--timeout-ms <ms>] [--concurrency <n>] [--banner-ms <ms>] [--no-banner] [--show-state] [--json]");
    println!("  wscn payload [--config <file> | --payload <p> --lhost <h> --lport <port> [--format <f>] [--arch <a>] [--platform <plat>] [--encoder <e>] [--iterations <n>]] --target-cidr <C> [--auth-ref <ref>] [--operator <op>] [--out <path>] [--overwrite] [--log <path>] [--dry-run] [--yes]");
    println!("  wscn -V | --version");
    println!("  wscn -h | --help");
    println!("Notes:");
    println!("  --auth-ref is a self-asserted reference label recorded in audit logs, not external verification.");
    println!("  wifi requires nmcli or iw with wireless hardware access (may be unavailable on non-root/PRoot/Termux).");
}

fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    if a.is_empty() || a[0] == "-h" || a[0] == "--help" {
        print_help();
        return;
    }
    if a[0] == "-V" || a[0] == "--version" {
        println!("wscn {VERSION}");
        return;
    }
    if a.len() >= 2 && (a[1] == "-h" || a[1] == "--help") {
        print_help();
        return;
    }
    let r = match a[0].as_str() {
        "net" | "iface" | "info" => net::net_info(),
        "wifi" => wifi::wifi(&a[1..]),
        "scan" => scan::scan(&a[1..]),
        "payload" => payload::payload(&a[1..]),
        o => Err(format!("unknown subcommand '{o}'")),
    };
    if let Err(e) = r {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
