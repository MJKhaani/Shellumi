[Documentation Home](../README.md) > [Getting Started](README.md) > **First Launch**

# First Launch & Setup Wizard

When you launch Shellumi for the first time, the **Setup Wizard** guides you through initializing your local-first vault without requiring any cloud account or internet connection.

## 1. Choose Your Operating Mode

1. **Standalone Local Vault (Recommended to Start):** Stores your encrypted vault database locally (`Shellumi/vaults/default.db`) with no external sync.
2. **Google Drive Personal Sync:** Opt-in end-to-end encrypted synchronization using your own Google Drive account. See [Google Drive Sync](../synchronization/google-drive.md).
3. **Self-Hosted Shellumi Server:** Connect to a self-hosted Shellumi Server for multi-device sync and team collaboration. See [Shellumi Server](../synchronization/shellumi-server.md).

## 2. Create a Vault Password & Recovery Code

- Shellumi generates an independent random 256-bit Data Encryption Key (DEK) for your vault and wraps it using **Argon2id** (`m=64 MiB, t=3, p=1`) + **AES-256-GCM**.
- Save your **Recovery Code** in a secure offline location. Because Shellumi is zero-knowledge, lost passwords cannot be reset by any server or support team.

## 3. Optional OS Keychain Integration

You can optionally store vault unlock material or server credentials in your operating system's native secret store:
- **macOS:** Keychain (`MacOsKeychainStore`)
- **Windows:** Credential Manager (`PasswordVault` — `NOT TESTED` interactively)
- **Linux:** Secret Service (`secret-tool` — `NOT TESTED` interactively)

## 4. Personalize Shellumi

On the **Personalize** step, choose an app theme (Follow system, Graphite Dark, Light, or Midnight Blue) and preview a terminal palette independently. The same page shows labeled examples of terminal resource graphs and Hosts reachability indicators. Both are independent opt-ins. An additional **Detect host logos automatically** toggle shows sample logos and stays off unless you enable it. Setup never contacts hosts for the previews. You can use **Keep current settings** to skip the step, or use **Back** from the review screen to adjust your choices.

**Legacy SSH compatibility** is off by default on a new installation. Turn it on only for trusted older devices that require legacy SSHv2 algorithms. The wizard does not enable SSHv1 or relax host-key checks. Changes are saved locally during setup finalization; reopening the wizard starts with the device’s current settings. App theme, terminal style, and SSH compatibility can also be changed in Settings.

## Next Steps

- Follow the [Quick Start Guide](quick-start.md) to add your first SSH host and open a terminal.
