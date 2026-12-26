#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/out"
API_LEVEL="${API_LEVEL:-31}"
FOD_DELAY_US="${FOD_DELAY_US:-30000}"

find_ndk() {
    for d in "${ANDROID_NDK_HOME:-}" "$HOME/android-ndk-termux" "$HOME/android-ndk"*; do
        [ -n "$d" ] && [ -d "$d" ] && echo "$d" && return 0
    done
    return 1
}

NDK="$(find_ndk)" || { echo "Android NDK not found"; exit 1; }
NDK_BIN="$(echo "$NDK"/toolchains/llvm/prebuilt/*/bin | awk '{print $1}')"
CLANG="$NDK_BIN/aarch64-linux-android${API_LEVEL}-clang"
[ -x "$CLANG" ] || CLANG="$(find "$NDK_BIN" -name 'aarch64-linux-android*-clang' -executable | head -n1)"

export CC_aarch64_linux_android="$CLANG"
export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CLANG"
export RUSTFLAGS="-C link-arg=-llog"

cd "$SCRIPT_DIR"
cargo build --target aarch64-linux-android --release --offline

BIN="target/aarch64-linux-android/release/android-hardware-biometrics-fingerprint-service"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/vendor/bin/hw" "$OUT_DIR/odm/etc/init" "$OUT_DIR/odm/etc/vintf/manifest" "$OUT_DIR/odm/lib64/hw"

cp -f "$BIN" "$OUT_DIR/vendor/bin/hw/android.hardware.biometrics.fingerprint-service"
chmod 0755 "$OUT_DIR/vendor/bin/hw/android.hardware.biometrics.fingerprint-service"
cp -f config/fingerprint-default.rc "$OUT_DIR/odm/etc/init/fingerprint-default.rc"
cp -f config/manifest_fingerprint_transsion.xml "$OUT_DIR/odm/etc/vintf/manifest/manifest_fingerprint_transsion.xml"

python3 -I scripts/patch_libgf_hal.py prebuilt/lib64/libgf_hal.so \
    -o "$OUT_DIR/odm/lib64/libgf_hal.so" --delay-us "$FOD_DELAY_US"
cp -f prebuilt/lib64/hw/gf_fingerprint.default.so "$OUT_DIR/odm/lib64/hw/"

ls -lh "$OUT_DIR/vendor/bin/hw/android.hardware.biometrics.fingerprint-service" "$OUT_DIR/odm/lib64/libgf_hal.so"
