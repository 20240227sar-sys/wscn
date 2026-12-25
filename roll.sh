#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFIX="${PREFIX:-/usr/local}"
BIN_DIR="${PREFIX}/bin"
cd "$SCRIPT_DIR"
cargo test --offline
cargo build --release --offline
mkdir -p "$BIN_DIR"
if [ -f "${BIN_DIR}/wscn" ]; then
  cp -a "${BIN_DIR}/wscn" "${BIN_DIR}/wscn.bak"
fi
install -m 0755 target/release/wscn "${BIN_DIR}/wscn"
echo "updated -> $(${BIN_DIR}/wscn --version)"
