# <img src="../../resources/icon_pack/icons/48/regular/session_record.png" width="24" height="24" alt="Session Recording"> Session Recording & History

[Docs Home](../README.md) / [User Guide](README.md) / Session Recording

---

Shellumi records and plays back terminal sessions in asciicast (`.cast`) format (`CastPlaybackEngine`, `SessionRecordingRecord`), storing recordings inside your encrypted vault database.

## Prerequisites & Access

- **GUI:** Open **Session Logs** from the left navigation rail or the Command Palette to browse recordings in the unlocked active vault. Use the toolbar’s view icon to switch between Grid and List, and search by recording title or ID. Shellumi remembers the selected view on this device. Choose **Play** on a recording, then use **Back to recordings** at the top or press Escape to return to the same list without leaving Session Logs. Replay fills the available space and uses your configured terminal font and color scheme. Click anywhere on the timeline to seek; when the timeline has keyboard focus, Left/Right skip five seconds, Home/End seek to the edges, and Space toggles playback.
- **CLI:** Use `shellumi-cli <database-path> session ...` for full import, playback, export, and deletion workflows.

---

## Recording, Playback & Import/Export (GUI vs. CLI)

| Capability | Desktop GUI | `shellumi-cli` |
| --- | --- | --- |
| **Browse / List Recordings** | **Session Logs** view (filtered by active vault) | `session list [--host-id <id>]` |
| **Inspect Metadata** | Recording entry details | `session show <id>` |
| **Playback (`.cast`)** | Isolated terminal emulator playback with 60ms scheduler, seek/step/speed | `session play <id> [--speed <multiplier>] [--raw]` |
| **Import `.cast` File** | Not exposed in the desktop inventory | `session import <cast-file> --title <title> [--host-id <id>] [--redact]` |
| **Export `.cast` File** | Save dialog (`export_session_recording_ui`) with atomic `0600` write | `session export <id> [--out <path>]` |
| **Delete Recording** | Delete action on a recording | `session delete <id>` |

### Practical CLI Examples

```bash
# Import an asciicast recording with best-effort secret redaction
shellumi-cli ~/vault.db session import deploy.cast --title "Prod Deploy #42" --host-id <host-id> --redact

# Play back at 1.5x speed
shellumi-cli ~/vault.db session play <session-id> --speed 1.5

# Export to a .cast file
shellumi-cli ~/vault.db session export <session-id> --out exported.cast
```

---

## Security, Redaction Limitations & Storage

- **Storage Location:** Recordings are stored inside your encrypted vault database (`<data_dir>/vaults/<vault-id>.db`), never as unencrypted plaintext files by default.
- **Redaction Limitations:** `SessionRedactor` applies best-effort pattern redaction when `--redact` is used, **but automated redaction is not foolproof**. Interactive output, custom prompts, or binary/base64 dumps can still capture sensitive data. Disable recording during sensitive credential operations.
