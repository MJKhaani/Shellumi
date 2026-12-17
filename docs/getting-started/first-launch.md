[Documentation Home](../README.md) > [Getting Started](README.md) > **First Launch**

# First Launch & Setup Wizard

When you launch Shellumi for the first time, the **Setup Wizard** guides you through initializing your local-first vault without requiring any cloud account or internet connection.


On smaller windows, scroll the center of **Appearance** or **Connection Options** to reach all controls. The footer stays visible, and terminal style buttons stay in place when you change the selection.

## 1. Choose Your Operating Mode

1. **Standalone Local Vault (Recommended to Start):** Stores your encrypted vault database locally (`Shellumi/vaults/default.db`) with no external sync.
2. **Google Drive Personal Sync:** Opt-in end-to-end encrypted synchronization using your own Google Drive account. See [Google Drive Sync](../synchronization/google-drive.md).
3. **Self-Hosted Shellumi Server:** Connect to a self-hosted Shellumi Server for multi-device sync and team collaboration. See [Shellumi Server](../synchronization/shellumi-server.md).

When Setup opens for an existing Default Vault, it shows **Google Drive** before the application’s vault-password screen. An OS Keychain prompt may still appear while Shellumi checks stored authorization. With a connected account, Setup lists backups and compares their vault history identifier with the local manifest without unlocking or changing vault data. A history match does not mean the backup contains the same current data. **Skip** keeps the local path available, and the vault must still pass the normal unlock and verification before continuing.

## 2. Restore or Create the Default Vault

Choose **Check Google Drive** before setting a new vault password, or **Start fresh offline** to skip sign-in. If Shellumi finds backups, select the one you want by name and date, enter its existing vault password, and choose **Restore Selected Vault**. A supported older snapshot is imported into the current encrypted database and reopened for verification. Shellumi then attempts to add an upgraded Drive revision without replacing the original. If the upload fails, keep working with the restored vault and retry via **Settings → Synchronization → Sync Now** after enabling sync.

If a backup is unreadable or uses an unsupported format, choose **Start fresh and keep backups**. A new default vault has its own Drive backup history if you later enable sync. Existing Drive backups are not moved, renamed, or deleted.

### Vault password and recovery code

- Shellumi generates an independent random 256-bit Data Encryption Key (DEK) for your vault and wraps it using **Argon2id** (`m=64 MiB, t=3, p=1`) + **AES-256-GCM**.
- Save your **Recovery Code** in a secure offline location. Because Shellumi is zero-knowledge, lost passwords cannot be reset by any server or support team.

Setup creates the default encrypted vault for local inventory and the registry of other vaults. Adding or connecting another vault creates a separate encrypted database.

## 3. Optional OS Keychain Integration

Remembering your vault unlock in Keychain does not put host login passwords there. Legacy OS-only login passwords are not migrated or reused; enter them again to save them in the selected vault.

You can optionally store vault unlock material or server credentials in your operating system's native secret store:
- **macOS:** Keychain (`MacOsKeychainStore`)
- **Windows:** Credential Manager (`PasswordVault` — `NOT TESTED` interactively)
- **Linux:** Secret Service (`secret-tool` — `NOT TESTED` interactively)

## 4. Personalize Shellumi

On the **Appearance** step, choose an app theme (Follow system, Graphite Dark, Light, or Midnight Blue) and preview a terminal palette independently. On first launch, the wizard follows your operating system’s light or dark appearance. Choosing an app theme immediately previews it throughout the wizard; other windows and the saved setting stay unchanged until you finish. Theme transitions respect the interface animation preference. The separate **Connection Options** step shows labeled examples of terminal resource graphs and Hosts reachability indicators. Both are independent opt-ins. An additional **Detect host logos automatically** toggle shows sample logos and stays off unless you enable it. Setup never contacts hosts for the previews. You can use **Keep current settings** to skip either step without changing the other, or use **Back** from the review screen to adjust your choices.

**Legacy SSH compatibility** is off by default on a new installation. Turn it on only for trusted older devices that require legacy SSHv2 algorithms. The wizard does not enable SSHv1 or relax host-key checks. Changes are saved locally during setup finalization; reopening the wizard starts with the device’s current settings. App theme, terminal style, and SSH compatibility can also be changed in Settings.

## 5. Review Local SSH Keys (Optional)

The wizard skips **SSH Keys** if none need a decision. Once the default personal vault is unlocked, this step lists undecided supported OpenSSH key files from the device's `~/.ssh` folder by filename and public fingerprint. Keys already linked or imported in this vault, and fingerprints you marked **Never store** on this device, are excluded. Each key requires its own choice:

- **Use on this device** creates an identity linked to the original key file. No private key is copied.
- **Import into vault** is offered for supported OpenSSH Ed25519 and RSA software keys in the encrypted Default Personal vault. Keys are included when Google Drive sync is enabled. A file passphrase is optional; existing passphrases are preserved. [Credential backup](../security/credential-storage.md) covers portability and limits.
- **Never store** remembers the public fingerprint on this device, including after renaming the file. It neither deletes the file nor prevents its use outside Shellumi. **Skip remaining keys** makes no decisions and leaves them available for later review in Keychain.

Shellumi never automatically stores discovered files, reads agent-only keys into the vault, or copies private keys into team vaults through this review.

## 6. Review and launch

The **Finish** page uses your application theme. Review vault and recovery status,
Google Drive sync, and the vault count. The second card lists the application
theme, terminal style, and connection options separately. Use **Back** to
change a choice, then choose **Launch Shellumi** once the default vault is verified.

## Next Steps

- Follow the [Quick Start Guide](quick-start.md) to add your first SSH host and open a terminal.
