# AGENTS.md — Development Guidelines for AI Agents and Contributors

This document defines non-negotiable engineering principles, development workflows, and standards for AI agents and human contributors working on Shellumi.

---

## 1. Project Mission and Architecture Overview

Shellumi is a free, open-source (MIT), local-first desktop SSH client and remote infrastructure manager built in Rust with GPUI. Its primary mission is to offer a comprehensive alternative to proprietary clients (such as Termius) without forced cloud accounts or paid paywalls.

### Workspace Structure

```text
crates/shellumi-core/            UI-independent domain models, crypto, sync, and destination validation
crates/shellumi-terminal/        VT/ANSI terminal emulator engine & cross-platform PTY manager
crates/shellumi-storage/         Local async encrypted Turso database operations and migrations
crates/shellumi-cli/             CLI host management, diagnostics, and connection dispatching
crates/shellumi-app/             GPUI 0.2.2 desktop user interface
crates/shellumi-ui/              Shared GPUI components, theme tokens and geometry
crates/shellumi-remote-desktop/  Shared remote desktop session abstractions, framebuffer & events
crates/shellumi-vnc/             Native RFB transport & VNC client decoders
crates/shellumi-rdp/             Embedded IronRDP client integration
docs/                            Structured documentation (user guide, architecture, security, QA, roadmap)
```

---

## 2. Non-Negotiable Rules for Agents

1. **Rust & GPUI Only:** All core business logic and user interface code must be written in Rust. The desktop UI uses GPUI exclusively; do not introduce webviews, Electron, Tauri, or React wrappers.
2. **Strict Component Decoupling:**
   - GUI code in `shellumi-app` must not contain SSH protocol implementations or database logic.
   - Core domain models and protocols must never depend on GPUI or UI crates.
   - Database operations must run on background tasks (`cx.background_executor()`) and never block the main UI thread.
3. **No Mock Implementations:** Never disguise a mock or stub as a finished implementation. If a capability is not yet implemented, document it clearly and leave the blocker visible. Never mark a simulated, mocked, or placeholder feature as complete.
4. **Security by Default:**
   - Never disable or bypass SSH host-key verification.
   - Never store passwords, private keys, or tokens in plaintext files, logs, or unencrypted storage.
   - Never pass arbitrary unvalidated strings to a shell.
5. **No Telemetry or Mandatory Accounts:** The application must remain fully functional offline and locally without an account.
6. **Verify Before Reporting:** Never claim a test passed or a feature works without verifying compilation/linting and observing the GitHub Actions CI run (or local tests when explicitly requested by the user).
7. **Authentic Remote Desktop & Protocol State:** Remote Desktop (RDP and VNC) must use native Rust protocol engines with real network I/O, authentication, and live framebuffer rendering. Never fabricate metrics (e.g. hardcoded 60 FPS or 14 ms latency), fake `Connected` states, simulated desktop canvases, or synthetic input/clipboard events. All UI telemetry must derive from live, measured protocol events.
8. **Mandatory Logging Compliance ([`docs/development/logging.md`](docs/development/logging.md)):** All newly written or modified code must strictly follow [`docs/development/logging.md`](docs/development/logging.md). Structured logging via `tracing` (`error!`, `warn!`, `info!`, `debug!`, `trace!`) must be integrated across all operations and error paths, including initialization, UI, networking, authentication, synchronization, database operations, background tasks, and error handling. Never silently swallow errors. Never log passwords, tokens, private keys, passphrase credentials, or decryption keys in plaintext; sanitize and redact sensitive fields using `shellumi_core::logging::redact_sensitive` or `Redacted<T>`.

---

## 3. Coding and Formatting Standards

- **Rust Edition:** Rust 2021 edition.
- **Code Formatting:** Strictly adhere to `cargo fmt --all`.
- **Linting:** Must pass `cargo clippy --locked --workspace --all-targets -- -D warnings` with zero warnings.
- **Imports:** Keep imports clean and organized; avoid wildcard re-exports unless standard for GPUI traits (`gpui::prelude::*`).
- **Dependencies:**
  - Before adding dependencies, verify their maintenance status, license compatibility (MIT/Apache-2.0 preferred), security history, and whether they compile offline.
  - Avoid unnecessary heavy dependencies when std or existing crates suffice.

---

## 4. Testing Requirements

Every increment must have automated test coverage:
1. **Core Domain:** Input validation, edge cases (IPv6, whitespace, invalid ports, injection attempts).
2. **Storage:** Migration transactions, database reopen persistence, future schema version rejection, CRUD correctness.
3. **CLI:** Process execution, argument parsing, error reporting.
4. **UI Components:** Data conversions and unit-testable helpers.

**Do not run tests locally unless the user explicitly instructs you to do so.** If testing or test-suite verification is needed, commit and push your changes and watch the GitHub Actions CI result (`gh run watch` / `gh run list`). GitHub Actions runs the full workspace suite.

---

## 5. Mandatory Documentation Maintenance Requirements

For every implementation change, contributors and agents must:

1. Identify all affected authoritative documents under [`docs/`](docs/README.md).
2. Update documentation in the same change set as the implementation.
3. Preserve all original product requirements under [`docs/project/product-requirements.md`](docs/project/product-requirements.md) and [`docs/project/requirements/`](docs/project/requirements/README.md) using stable `REQ-*` identifiers and traceability to implementation evidence and acceptance criteria; never remove requirements without a documented supersession record.
4. Accurately distinguish **Implemented**, **Partial**, **Experimental**, and **Planned** functionality, and strictly separate CI/packaging checks from native interactive and live-protocol acceptance (`NOT TESTED`).
5. Update user instructions in [`docs/user-guide/`](docs/user-guide/README.md) when workflows change.
6. Update architecture documentation in [`docs/architecture/`](docs/architecture/README.md) when technical behavior changes.
7. Update security documentation in [`docs/security/`](docs/security/README.md) when trust boundaries, cryptography, or credential handling change.
8. Update reference documentation in [`docs/reference/`](docs/reference/README.md) whenever CLI commands (`crates/shellumi-cli/src/main.rs`), environment variables, configuration, shortcuts, or schemas change.
9. Update the canonical [`docs/reference/feature-matrix.md`](docs/reference/feature-matrix.md) and [`docs/project/known-issues.md`](docs/project/known-issues.md) when limitations or defects are discovered or resolved.
10. Maintain valid relative links, case-exact icon paths, and compatibility relocation notices for any relocated authoritative documents.
11. Run `./scripts/verify-docs.sh` and confirm all documentation checks pass before reporting completion.
12. Update [`CHANGELOG.md`](CHANGELOG.md) where appropriate and avoid creating redundant progress-report documents; track routine progress through Git history, [`CHANGELOG.md`](CHANGELOG.md), [`docs/project/roadmap.md`](docs/project/roadmap.md), and existing authoritative documentation.

Historical implementation reports belong in [`docs/archive/`](docs/archive/README.md) only when they provide significant engineering value.

---

## 6. Reporting Task Completion

When finishing any task or increment, always report:
1. **What was implemented:** Detailed summary of new capabilities or fixes.
2. **Files changed:** List of modified, created, or deleted files.
3. **Tests executed:** Commands run and test pass/fail results.
4. **Remaining limitations:** Transparent disclosure of what is still pending.
5. **Next concrete engineering step:** The next logical increment from [`docs/project/roadmap.md`](docs/project/roadmap.md).

## 7. UI architecture enforcement (incremental migration)

- Before adding or changing interface motion, read the [GPUI animation guide](docs/development/gpui-animation.md). Reuse `shellumi_ui::motion` and respect the Interface animations preference.
- Keep the shared presentation layer in `shellumi-ui`; it may depend on GPUI, never the application, storage, vaults or protocol crates. Domain crates must not depend on GPUI or the UI crate.
- Reuse shared controls for ordinary actions, form fields, status indicators, popovers, alerts and inspectors. Do not add alternate implementations in app compatibility modules. Use raw GPUI layout elements only for composition or justified specialized rendering.
- Semantic theme tokens and shared geometry are authoritative. New literal feature styling and direct native platform checks in ordinary views require a documented exception; migrate legacy occurrences when touching those features.
- Use the shared toolbar control for remote desktop toolbar actions. Preserve independent remote desktop tabs; only terminal sessions may be split. A terminal split must request a host before spawning a process.
- Keep application actions and security decisions in app controllers, not the shared UI crate. Do not weaken credential, vault, migration or navigation safeguards during UI refactoring.
- Run `python3 scripts/verify-ui-architecture.py` locally and in CI. This initial gate enforces the crate dependency boundary, compatibility facades, and migrated toolbar call sites; it is not proof of complete migration. Expand it as additional controls migrate.
- Native visual acceptance must cover minimum window sizes, resizing, maximize/restore, DPI, focus, keyboard navigation, long labels, packaged icons and platform window controls. Mark unexecuted checks NOT TESTED.

- GPUI executable harnesses must remain opt-in (`test = false` in their Cargo targets) and run through the bounded supervisor in CI; never execute them implicitly in the ordinary workspace test step. Preserve explicit headless/graphical coverage and run `python3 scripts/test-gpui-supervisor.py` for supervisor changes.

- Use `shellumi_ui::components::notice::notice_card` (or its existing form helpers) for semantic error, warning, information and success presentations. Copy only explicitly supplied secret-safe diagnostics; never add raw credential or protocol payload copying. Prefer one essential-fields form with generation-scoped disclosure controls over duplicated tabbed editor forms. Preserve validation and unsaved-change guards.
