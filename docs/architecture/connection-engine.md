# Connection Engine & Authorization

[Docs Home](../README.md) / [Architecture](README.md) / Connection Engine

---

## Async Connection Authorization (`ConnectionOpRegistry`)

All asynchronous connection launches (SSH, SFTP, Mosh, Tunnels, RDP, VNC) are gated by `ConnectionOpRegistry` (`crates/shellumi-app/src/connection.rs`) to prevent stale async completions from mutating or connecting after context changes:

```mermaid
stateDiagram-v2
    [*] --> Pending: register_connection_op()
    Pending --> Consumed: authorize_and_consume_connection_op() [context matches]
    Pending --> Canceled: Vault switch / Lock / Host delete / Tab close / Window close
    Pending --> Superseded: Newer launch for same tab/target
```

Every operation captures `vault_id`, `vault_load_generation`, `host_id`, `host_revision`, `tab_id`, and `connection_generation`. Before launching a PTY or protocol worker, `authorize_and_consume_connection_op()` atomically validates all fields and transitions `Pending` → `Consumed` once.

---

## Shared Auth Resolution & Askpass (`resolve_protocol_auth`)

1. `shellumi_storage::desktop::resolve_protocol_auth` resolves credentials in priority order:
   - Fail closed if `host.auth_dependency_unresolved` is `true`.
   - Saved `host.identity_id` (validated against `ProtocolCapabilities::is_auth_method_compatible`).
   - Host-specific credentials (`host_secret_ref`, `host_key_path`, `host_passphrase_ref`), or fail closed if `local_credentials_required == true` with no local secret.
   - Explicit `auth_mode` (`ask` or `no_auth` where `caps.allows_no_auth`).
   - Group inheritance selects the nearest protocol-specific slot: Linux/SSH for SSH and Mosh, Windows/RDP for RDP. An unresolved group identity dependency fails closed. VNC does not consume either group slot.
   - Hosts saved without a username use the existing inherited-username marker rather than copying the identity’s username. An explicit RDP host username overrides the inherited one.
2. For SSH, SFTP, Tunnels, and Mosh, secrets are never passed on command lines. Instead, `crates/shellumi-app/src/askpass.rs` configures `SSH_ASKPASS` pointing to the `shellumi-app` executable with `SHELLUMI_ASKPASS_MODE=1` and a scoped secret reference. Mosh (`build_mosh_terminal_command`) propagates askpass setup errors explicitly and aborts launch on failure.

## Saved SSH host-key verification

Direct saved SSH terminal connections run a bounded authentication-free OpenSSH preflight before handing off secrets. An in-window GPUI safety prompt is scoped to the endpoint and public fingerprint, with connection-operation state rechecked before approval and launch. The second probe matches the exact endpoint and fingerprint before replying. Modern OpenSSH receives the fingerprint, and an older OpenSSH that uses the exact first-contact yes/no format receives its expected affirmative response only after the same pin check. OpenSSH persists the key. A mismatch offers replacement only for a single literal record in the ordinary user known-host file. After explicit approval, the controller preserves unrelated bytes, verifies the same fingerprint in an isolated file using OpenSSH, and atomically installs that file only if the original remains unchanged. The distinct credential subprocess keeps strict known-host verification.


The helper classifies supported prompt layouts and reports only structured public fingerprints or an unsupported-prompt marker, never the full prompt. The controller checks that the reported fingerprint also matches OpenSSH’s handshake output. If verification or negotiation fails before login, a shared in-window alert does not depend on Windows TaskDialog availability. A diagnosed legacy-only transport offer can request one retry with locally supported compatibility options; approval does not persist the preference and does not bypass host-key checks. Configured jump/proxy routes are not replaced with direct probes.
