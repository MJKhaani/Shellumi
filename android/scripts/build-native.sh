#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v cargo-ndk >/dev/null || { echo "Install cargo-ndk first" >&2; exit 1; }
# NDK r28+ defaults to 16 KiB compatible ELF alignment.
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to an installed NDK r28 or newer}"
rustup target add aarch64-linux-android x86_64-linux-android
if [[ ! -f native/Cargo.lock ]]; then
    cp ../.mobile-core/Cargo.lock native/Cargo.lock
    cargo metadata --manifest-path native/Cargo.toml --format-version 1 >/dev/null
fi
export ANDROID_NDK_ROOT="$ANDROID_NDK_HOME"
export CARGO_NDK_PLATFORM=26
cargo ndk -t arm64-v8a -t x86_64 -o "$PWD/app/src/main/jniLibs" \
    build --locked --manifest-path native/Cargo.toml --release
for abi in arm64-v8a x86_64; do
    test -s "app/src/main/jniLibs/$abi/libshellumi_android.so"
done
