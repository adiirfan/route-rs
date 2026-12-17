#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${OPENWRT_SDK_DIR:-/tmp/openwrt-sdk-mt7621}"

SDK_PRIMARY_URL="https://downloads.openwrt.org/releases/24.10.0/targets/ramips/mt7621/openwrt-sdk-24.10.0-ramips-mt7621_gcc-13.3.0_musl.Linux-x86_64.tar.zst"
SDK_FALLBACK_URL="https://mirrors.tuna.tsinghua.edu.cn/openwrt/releases/24.10.0/targets/ramips/mt7621/openwrt-sdk-24.10.0-ramips-mt7621_gcc-13.3.0_musl.Linux-x86_64.tar.zst"

if ! compgen -G "$SDK/staging_dir/toolchain-mipsel_24kc_gcc-*_musl" >/dev/null; then
    echo "==> Downloading OpenWrt 24.10.0 ramips/mt7621 SDK..."
    rm -rf "$SDK"
    mkdir -p "$SDK"
    SDK_TAR="/tmp/openwrt-sdk-mt7621.tar.zst"
    if ! curl -4 -fL --connect-timeout 15 --retry 2 -o "$SDK_TAR" "$SDK_PRIMARY_URL"; then
        echo "==> Primary download failed, trying TUNA mirror..."
        curl -4 -fL --connect-timeout 15 --retry 2 -o "$SDK_TAR" "$SDK_FALLBACK_URL"
    fi
    tar --zstd -xf "$SDK_TAR" --strip-components=1 -C "$SDK"
    rm -f "$SDK_TAR"
fi

TC="$(echo "$SDK"/staging_dir/toolchain-mipsel_24kc_gcc-*_musl)"
if [ ! -x "$TC/bin/mipsel-openwrt-linux-musl-gcc" ]; then
    echo "ERROR: OpenWrt mipsel toolchain not found under $SDK" >&2
    exit 1
fi

export STAGING_DIR="$SDK/staging_dir"
export PATH="$TC/bin:$HOME/.cargo/bin:$PATH"
export CC_mipsel_unknown_linux_musl="$TC/bin/mipsel-openwrt-linux-musl-gcc"
export AR_mipsel_unknown_linux_musl="$TC/bin/mipsel-openwrt-linux-musl-gcc-ar"
export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$TC/bin/mipsel-openwrt-linux-musl-gcc"
export CFLAGS_mipsel_unknown_linux_musl="-Os -mips32r2 -mtune=24kc -msoft-float -fno-unwind-tables -fno-asynchronous-unwind-tables -ffunction-sections -fdata-sections"
export RUSTFLAGS="-C target-feature=-crt-static -Z unstable-options -C panic=immediate-abort -C force-unwind-tables=no -C link-arg=-Wl,--gc-sections ${EXTRA_RUSTFLAGS:-}"

cd "$REPO_ROOT"
mkdir -p "$REPO_ROOT/dist"

build_variant() {
    local name="$1"
    local features="$2"
    echo "==> Building route-rs-openwrt-mipsel_24kc-$name ($features)..."
    cargo +nightly build --profile lean --no-default-features --features "$features" \
        -Z build-std=core,alloc,std,panic_abort \
        -Z build-std-features=optimize_for_size \
        --target mipsel-unknown-linux-musl
    local out="$REPO_ROOT/dist/route-rs-openwrt-mipsel_24kc-$name"
    cp "$REPO_ROOT/target/mipsel-unknown-linux-musl/lean/route-rs" "$out"
    chmod +x "$out"
}

rm -f "$REPO_ROOT/dist/route-rs-openwrt-mipsel_24kc" \
      "$REPO_ROOT/dist/route-rs-openwrt-mipsel_24kc-cloudflare" \
      "$REPO_ROOT/dist/route-rs-openwrt-mipsel_24kc-tailscale"
build_variant "lan" "tls-rustls,multi-thread"
build_variant "full" "tls-rustls,multi-thread,full"

(
    cd "$REPO_ROOT/dist"
    sha256sum route-rs-* > SHA256SUMS
    ls -lh route-rs-openwrt-mipsel_24kc-* SHA256SUMS
)
