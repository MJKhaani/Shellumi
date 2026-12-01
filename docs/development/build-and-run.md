# Build and Run

[Docs Home](../README.md) / [Development](README.md) / Build and Run

---

## Build Workspace

```sh
cargo build --locked --workspace
```

## Run Desktop Application

```sh
cargo run --locked -p shellumi-app
```

With verbose diagnostics logging (use only while troubleshooting; review output before sharing):

**macOS / Linux (sh, Bash, Zsh)**

```sh
SHELLUMI_LOG=info,shellumi_storage=debug cargo run --locked -p shellumi-app
```

**Windows (PowerShell)**

```powershell
$env:SHELLUMI_LOG = 'info,shellumi_storage=debug'
cargo run --locked -p shellumi-app
Remove-Item Env:SHELLUMI_LOG
```

For interactive remote-desktop performance testing, use `cargo run --locked --release -p shellumi-app` on all three platforms. Debug-build throughput is not a release-performance measurement.

## Run CLI

```sh
cargo run --locked -p shellumi-cli -- doctor --markdown
```

## Build Release Binaries

```sh
cargo build --locked --release -p shellumi-app
cargo build --locked --release -p shellumi-cli
```
