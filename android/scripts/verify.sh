#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
cargo fmt --manifest-path native/Cargo.toml -- --check
cargo clippy --manifest-path native/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path native/Cargo.toml
bash scripts/build-native.sh
gradle --no-daemon :app:testDebugUnitTest :app:lintDebug :app:assembleDebug
echo "APK: app/build/outputs/apk/debug/app-debug.apk"
