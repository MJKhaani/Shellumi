# Configuration & Database Reference

[Docs Home](../README.md) / [Reference](README.md) / Configuration

---

## Persistent Files

| File | Location | Contents |
| :--- | :--- | :--- |
| **Vault Databases** | `<data_dir>/vaults/default.db`, `<data_dir>/vaults/<vault-id>.db` | AES-256-GCM encrypted Turso SQLite databases (`SCHEMA_VERSION = 33`) |
| **Vault Manifests** | `<data_dir>/vault_manifests/<vault-id>.manifest.json` | Format v2 Argon2id + AES-256-GCM wrapped primary & recovery DEK envelopes |
| **Preferences** | `database.with_extension("preferences.json")` (e.g., `default.preferences.json`) | Non-secret desktop UI/terminal preferences (`crates/shellumi-storage/src/desktop.rs`) |
| **Fallback Credential File** | `SHELLUMI_VAULT_PATH` (default `<base>/Shellumi/credentials.enc`) | Opt-in AES-256-GCM + PBKDF2-HMAC-SHA256 credential store when `SHELLUMI_CREDENTIAL_VAULT_PASSPHRASE` (>= 12 chars) is set (`crates/shellumi-core/src/credential.rs`) |

## `Preferences` Schema (`crates/shellumi-storage/src/desktop.rs`)

| Field | Type | Default | Valid Range |
| --- | --- | --- | --- |
| `terminal_font` | enum | `jet_brains_mono` | `jet_brains_mono`, `fira_code`, `hack`, `system` |
| `terminal_line_height_percent` | `u16` | `150` | `100..=200` |
| `terminal_font_size` | `u16` | `14` | `10..=24` |
| `ui_font_size` | `u16` | `13` | `11..=18` |
| `scrollback_lines` | `usize` | `5000` | `100..=50000` |
| `show_hidden_files` | `bool` | `false` | `true` / `false` |
| `startup_overview` | `bool` | `false` | `true` / `false` |

## Portable vs. Device-Local Host Config

- **`PortableProtocolSettings`:** Synchronized across devices (`auth_mode`, `local_credentials_required`, `required_credential_kind`, `domain`, `width`, `height`, `color_depth`, `view_only`, `strict_tls`, `audio`, `mic`, `dynamic_resize`, Mosh/Serial/Telnet options).
- **Device-local fields (excluded from incremental server sync):** `host_secret_ref`, `host_passphrase_ref`, `host_key_path` (see [`SYNC-004`](../project/known-issues.md#sync-004--full-vault-exportimport-does-not-consistently-preserve-stable-object-associations) regarding full-vault export).

## Database Schema Version (`32`)

- **Schemas 1–19:** Hosts, groups, identities, snippets, tunnels, workspaces, SFTP transfers, recordings, cloud providers, discovered hosts, `vault_contexts`, `vault_id` scoping.
- **Schemas 20–30:** Vault-scoped groups/recordings, `vault_server_connections`, `vault_mutations`, `vault_sync_state`, `enrolled_devices`, `device_replacements`, and enrollment operation journaling.
- **Schema 31:** `credential_operations` crash-safe credential journal.
- **Schema 32:** Immutable `sync_id` on `identities` & `hosts`, plus `unresolved_identity_sync_id`, `unresolved_identity_name`, and `auth_dependency_unresolved` on `hosts` & `groups`.

Terminal palette preference: `terminal_theme` accepts `shellumi` (default), `dracula`, `nord`, `solarized_dark`, and `solarized_light`. New preferences default to Overview; existing explicit startup choices are retained.

The app color scheme is saved as a non-secret device preference in the base database path with extension `.appearance`. Valid values: `system`, `dark` (legacy fallback when no preference exists), `light`, `midnight`. It is not included in vault sync. First-time setup defaults to `system`. The setup wizard’s Personalize step updates this same app color scheme and the existing device-local terminal palette and legacy SSHv2 preferences. Unchanged settings and the separate SSHv1 option are not overwritten.

### Device-local monitoring preferences

The base device preferences file stores `terminal_resources_enabled`, `terminal_resources_seconds`, `terminal_resources_opacity_percent`, `host_reachability_enabled` and `host_reachability_seconds`. Missing enable flags default to off. The opacity is device-local, accepts 0–100, and defaults to 65; hovering a graph always restores full opacity. Settings validates the intervals and the wizard merges only explicitly changed toggles; neither intervals nor samples are synchronized through vaults.

The device-wide `host_logo_detection_enabled` toggle defaults to false. Automatic findings are held in memory; they are not exported or synchronized. An explicit logo is saved as the allowlisted `host_logo` identifier in a host’s protocol metadata and is carried by the portable settings encoder. No file paths, URLs, or credential fields are accepted as logos.
