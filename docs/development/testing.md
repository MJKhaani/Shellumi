# Testing Guide

[Docs Home](../README.md) / [Development](README.md) / Testing

---

## Standard Workspace Suite

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## Focused Crate Tests

```sh
cargo test --locked --offline -p shellumi-storage
cargo test --locked --offline -p shellumi-app connection::tests
cargo test --locked --offline -p shellumi-app actions::remote_desktop::tests
cargo test --locked --offline -p shellumi-app ui::inspector::
```

## Opt-In OpenSSH / SFTP Acceptance Tests

Isolated loopback `sshd` tests are marked `#[ignore]` in the default suite. See [SSH Integration Tests](ssh-integration.md) for setup and execution commands.

## Documentation Verification

Run the local documentation regression tests and full validator before committing doc changes:

```sh
./scripts/test-verify-docs.sh
./scripts/verify-docs.sh
```

## GPUI Integration Test Harnesses & Supervisor

Shellumi's GPUI test harnesses run under a shared lifecycle runner (`crates/shellumi-app/tests/common/harness_runner.rs`) and external supervisor (`scripts/gpui-supervisor.py`):

```sh
# Run headless mode under external supervisor (default 60s deadline after compilation)
python3 scripts/gpui-supervisor.py --test gpui_onboarding_harness --mode headless
python3 scripts/gpui-supervisor.py --test gpui_sftp_harness --mode headless
python3 scripts/gpui-supervisor.py --test gpui_terminal_harness --mode headless
python3 scripts/gpui-supervisor.py --test gpui_lifecycle_repro

# Run graphical mode (requires display, Xvfb on Linux, or native window server)
python3 scripts/gpui-supervisor.py --test gpui_onboarding_harness --mode graphical
python3 scripts/gpui-supervisor.py --test gpui_sftp_harness --mode graphical
python3 scripts/gpui-supervisor.py --test gpui_terminal_harness --mode graphical
```

### Lifecycle & Event Loop Contract

- **Root Cause & Ordering (GPUI 0.2.2 / Calloop 0.13.0):** In GPUI 0.2.2 on Linux, `Application::run` invokes the application launch callback *before* entering `EventLoop::run()`. In Calloop 0.13.0, entering `EventLoop::run()` unconditionally clears the stop signal (`stop.store(false)`). Any synchronous `cx.quit()` called during the launch callback loses the stop signal, causing Calloop to block indefinitely in `epoll_wait`. The corrected lifecycle schedules execution and shutdown via a spawned foreground task (`cx.spawn(...) -> async_cx.update(...)`), ensuring the event loop has already dispatched before quit is requested.
- **Natural Termination:** All in-process 30-second watchdog threads (`std::process::exit(0)`) have been eliminated. Tests terminate naturally with exit status 0 and log `HARNESS_PASS`.
- **External Safeguards:** The supervisor (`scripts/gpui-supervisor.py`) enforces strict wall-clock execution deadlines strictly after compilation, manages process groups to prevent orphan processes, and verifies diagnostic markers (`HARNESS_START`, `APP_INITIALIZED`, `FOREGROUND_TASK_STARTED`, `CASE_STARTED`, `CASE_PASSED`, `ASSERTIONS_COMPLETED`, `CLEANUP_COMPLETED`, `QUIT_REQUESTED`, `EVENT_LOOP_RETURNED`, `HARNESS_PASS`).


- **Local Offline Engine:** Uses `python3` with `markdown-it-py==3.0.0`, `html.parser`, exact-case/symlink checks, table/heading linting, Mermaid grammar checks, and `SHELLUMI_*` env-var drift detection.
- **Full CI Engine (`.github/workflows/docs.yml`):** Additionally installs pinned Node packages in `scripts/docs-tools/` (`markdownlint@0.38.0` + `mermaid@11.6.0` with `jsdom`) and runs `scripts/docs-tools/lint-and-mermaid.mjs`.
- **Scoped Exceptions:** Narrowly scoped HTML allowances live in `scripts/docs-tools/.markdownlint.json`; archive replacement links are validated in the `Historical Archive Record` header block.
