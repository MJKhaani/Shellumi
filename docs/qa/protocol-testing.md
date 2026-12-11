[Documentation Home](../README.md) > [QA](README.md) > **Protocol Testing**

# Protocol & Sync Testing

This document describes how Shellumi verifies each remote protocol and synchronization backend, separating deterministic test doubles from live server verification.

## SSH & SFTP

- **Saved SSH host trust:** Unit cases cover parsing a first-contact SHA-256 challenge, rejecting a different existing key type, recognizing Windows-style CRLF/flattened input and the older yes/no format, and removing credential options while preserving legacy algorithms. Packaged helper fixtures exercise exact approval and refusal without broadcasting credential prompts. Rotation tests check exact entry and port scope and require unrelated bytes to be preserved. Native acceptance must check **Save key and connect**, cancel, **Replace verified key and connect**, blocked shared/hashed and revoked cases, and that no console flashes during Windows background queries. Check that the **Try once** prompt appears only for compatible negotiation failures, retries without changing Settings, and never approves the host key. Native acceptance remains **NOT TESTED** for this prompt: check first use, cancellation, repeated trusted connection, mismatch, and a key change between approval and retry on macOS, Windows and Linux. Verify the known-host file and that saved credentials are not requested on cancellation or mismatch.

- **Unit & Integration:** Destination/IPv6/port validation (`shellumi-core`), SFTP protocol framing, directory listing, and remote editor dirty-state/save over cross-platform loopback TCP sockets (`crates/shellumi-core/src/sftp/tests.rs`).
- **Live `sshd` Verification:** Opt-in live SSH/SFTP integration tests against an `sshd` container or local daemon verify real key exchange, TOFU `known_hosts` enforcement, password/key/agent auth, and port forwarding. Run manually when an `sshd` target is configured.

## Mosh

- **Implemented:** Domain model and capability flags (`ProtocolCapabilities` in `crates/shellumi-core/src/protocol.rs`) and CLI/app dispatch scaffolding.
- **Live Mosh Server Verification:** `NOT TESTED` against a live `mosh-server` in CI.

## VNC (`shellumi-vnc`)

- **Deterministic Tests:** Mock RFB server handshake, security-type negotiation, pixel format conversion, framebuffer rectangle decoding, and malformed-frame rejection run in `cargo test -p shellumi-vnc`.
- **Live VNC Server Verification:** `NOT TESTED` in automated CI against TigerVNC, TightVNC, RealVNC, or Apple Screen Sharing.

## RDP (`shellumi-rdp`)

- **Deterministic Tests:** IronRDP integration state transitions, framebuffer sizing, and error mapping in `cargo test -p shellumi-rdp`.
- **Live RDP Server Verification:** `NOT TESTED` in automated CI against Windows RDP, xrdp, or FreeRDP.

## Google Drive Sync

- **Deterministic Tests:** Revision protocol state machine, encrypted payload serialization, and conflict/manifest handling in `shellumi-storage`.
- **Live Google Drive API Verification:** `NOT TESTED` in automated CI against live Google OAuth + Drive v3 endpoints.

## Shellumi Server Sync

- **Deterministic Tests:** Transaction atomicity, mutation queue replay, cross-device object-identifier resolution, and conflict-resolution tests in `crates/shellumi-storage/src/server_sync.rs`.
- **Live Shellumi Server Verification:** `NOT TESTED` in automated CI against a live Shellumi Server instance; see [Known Issues](../project/known-issues.md) for remaining multi-device edge cases.


### Desktop WinRM HTTP and HTTPS (manual, not tested)

On a disposable Windows listener, configure a certificate trusted and matching
the hostname on the test Windows client. Save a WinRM host in the Host
inspector, connect with a test account, and run a harmless hostname query.
Verify the result is from the remote host. Repeat with a wrong password, a
hostname mismatch and an untrusted certificate: none should reach Connected
by default. On the disposable untrusted listener only, check that enabling
**Allow skipping TLS verification** in the host editor, save, then use the Inspector’s
**Connect without TLS verification** action for that explicit attempt over HTTPS. Confirm the connected tab continues showing the warning.
Disconnect and try again without enabling the option: the next attempt must
verify the certificate. Verify a failed attempt also consumes the opt-in and
opening a second tab with Connect starts with verification enabled. Confirm a saved password starts without a second Connect click and an unsaved password uses the centered prompt.
Then choose HTTP on a disposable listener that supports encrypted Negotiate
and verify the default port is 5985 and the authenticated command works.
Confirm HTTP never offers a TLS exception, existing hosts still open HTTPS by
default, and no attempt retries with a different scheme. Check that changing
the address or port disables the saved exception and that disabling the option
removes the separate Inspector button.

For HTTP, also check a disposable domain endpoint via its verified DNS name, and a
non-domain or IP-only setup whose Windows client policy does not trust that host.
A trust or Kerberos failure should give separate DNS/domain or HTTPS guidance
without changing client policy or displaying the raw PowerShell error.
Verify WinRM opens beside other session tabs without a new window, and remains
connected when switching tabs. Verify closing the tab, locking its vault, and
switching to another vault stop its worker during connection and after login. Confirm no credential
appears in process arguments, logs or the saved host metadata. Repeat using
**Save in Vault** and an encrypted credential backup restored into a clean
personal vault. Enable monitoring only after confirming the initial
connection: observe CPU, RAM, and conditional network traffic and verify
sampling stops on disconnect. The fixture tests and
Windows runner bridge checks do not replace this live acceptance.

### WinRM prompt in the desktop tab

For live Windows acceptance, connect with a supported WinRM account. Run
`Get-Location`, change to a harmless existing directory, then run `Get-Location`
again. Verify the prompt tracks the remote location, the earlier output is still
visible, and Up/Down restores the command and any unsent draft. Check the
prompt label is visible before the first command, during execution, and after
output. The graphical harness checks that the label has nonzero layout bounds
in all three states. Compare the heading, pane frame, and toolbar with SSH. Change the
terminal colors/font and return to the live tab without reconnecting. Verify
`Exit-PSSession` and vault-lock clean up the session without keeping history on
disk. Check an endpoint that does not return its location still shows `PS>`.
Live Windows acceptance is not covered by the synthetic bridge fixture.
