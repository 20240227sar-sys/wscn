#!/usr/bin/env bash
set -euo pipefail
cd /root/wscn
cargo build --release
install -m 0755 target/release/wscn /usr/local/bin/wscn
echo "updated -> $(/usr/local/bin/wscn --version)"
