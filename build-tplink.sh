#!/bin/sh
# Build ZXProxy for TP-LINK routers (aarch64-musl, /Plugin/zxproxy, br-lan).
# Run on Ubuntu/Debian x86_64 with:
#   rustup target add aarch64-unknown-linux-musl
#   apt install gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu
set -e
cd "$(dirname "$0")"

export PATH="/root/.cargo/bin:$PATH"
export CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc
export AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar
export RELEASE_VERSION="tplink"

echo "== cargo test =="
cargo test --locked

echo "== cargo build (aarch64-musl) =="
cargo build --release --locked --target aarch64-unknown-linux-musl

BIN="target/aarch64-unknown-linux-musl/release/zxproxy"
if [ ! -x "$BIN" ]; then
    echo "build artifact not found: $BIN" >&2
    exit 1
fi

echo "== package =="
rm -rf dist
mkdir -p dist
cp "$BIN" dist/zxproxy
cp scripts/zxproxy-tplink.sh dist/zxproxy.sh
cp scripts/sing-box-config.example.json dist/sing-box-config.json
chmod +x dist/zxproxy dist/zxproxy.sh
(
    cd dist
    sha256sum zxproxy zxproxy.sh sing-box-config.json > SHA256SUMS
    tar -czf zxproxy-tplink-aarch64.tar.gz zxproxy zxproxy.sh sing-box-config.json SHA256SUMS
)
ls -lh dist
sha256sum dist/zxproxy-tplink-aarch64.tar.gz
