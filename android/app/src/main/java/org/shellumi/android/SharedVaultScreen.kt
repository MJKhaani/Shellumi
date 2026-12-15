package org.shellumi.android

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Home
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.List
import androidx.compose.material.icons.filled.Settings
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File

private fun message(code: String): String = when (code) {
    "InvalidPassword", "invalid_password" -> "Use a password meeting the desktop vault password policy."
    "UnlockFailed" -> "Incorrect password or recovery code."
    "AlreadyExists", "MissingOrIncomplete" -> "Existing or incomplete vault data was preserved. No files were replaced."
    "InvalidBackup" -> "The backup could not be verified. Check the password, backup code (if required), network access and snapshot compatibility."
    "InvalidManifest" -> "The vault manifest cannot be read or is incompatible."
    "vault_busy" -> "The previous vault operation is still closing. Try again."
    "locked" -> "The vault was locked."
    "default_required" -> "Open the default vault to manage other vaults."
    "invalid_vault", "InvalidVaultId" -> "Choose a registered local vault from the default vault."
    "credential_unavailable" -> "The saved password is unavailable on this device. Create a local password identity."
    "identity_required" -> "Assign a password identity to this host or a parent group first."
    "invalid_key" -> "Choose a supported passphrase-encrypted OpenSSH private key. Unencrypted keys are not accepted."
    "key_unavailable" -> "The encrypted SSH key could not be read from this vault."
    "passphrase_required" -> "Enter the imported SSH key passphrase."
    "unsupported_identity" -> "This identity uses an authentication method not supported in the preview."
    "invalid_identity" -> "Check the identity name, username and password."
    "verified_pin_required" -> "Verify the SSH server fingerprint first."
    "unsupported_edit" -> "This record has desktop settings that this preview cannot safely edit."
    "dependent_records" -> "Move or remove dependent records before deleting this item."
    "invalid_group" -> "Check the group name and parent."
    "save_failed" -> "The shared database rejected the change. Existing records were preserved."
    else -> "The operation failed. Existing vault data was not intentionally replaced."
}

@Composable
internal fun SharedVaultRoot(foreground: Boolean, onPicking: (Boolean) -> Unit, onLock: () -> Unit, deviceUnlock: DeviceVaultUnlock) {
    val context = LocalContext.current
    val root = remember { File(context.noBackupFilesDir, "shared-vault").absolutePath }
    val backend = remember { AndroidCredentialBackend(context.applicationContext) }
    val scope = rememberCoroutineScope()
    var diskState by remember { mutableStateOf("checking") }
    var restoringBackup by remember { mutableStateOf(false) }
    var restoredRecoveryCode by remember { mutableStateOf("") }
    var reviewRestored by remember { mutableStateOf(false) }
    var recoveryAcknowledged by remember { mutableStateOf(false) }
    var selectedVaultId by remember { mutableStateOf("") }
    var selectedVaultName by remember { mutableStateOf("Default") }
    var token by remember { mutableLongStateOf(0L) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }
    var page by remember { mutableIntStateOf(0) }
    var name by remember { mutableStateOf("Default") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var revision by remember { mutableIntStateOf(0) }
    var enrollDevice by remember { mutableStateOf(true) }
    var automaticPrompted by remember(selectedVaultId) { mutableStateOf(false) }
    var cloudChoice by remember { mutableStateOf("local") }
    var deviceEnabled by remember { mutableStateOf(false) }
    var deviceAvailable by remember { mutableStateOf(false) }
    var deviceNotice by remember { mutableStateOf("") }

    LaunchedEffect(foreground, selectedVaultId, revision) {
        if (foreground) {
            deviceAvailable = deviceUnlock.available()
            deviceEnabled = deviceUnlock.enabled(selectedVaultId)
        }
    }
    DisposableEffect(deviceUnlock) { onDispose { deviceUnlock.cancel() } }

    LaunchedEffect(foreground, revision) {
        if (foreground && token == 0L && !busy) {
            diskState = if (selectedVaultId.isNotEmpty()) "ready" else withContext(Dispatchers.IO) { VaultNative.state(root) }
        }
    }

    fun open(create: Boolean, backup: ByteArray = ByteArray(0), publication: String = "",
             backupPassword: String? = null, deviceSecret: ByteArray? = null, deviceEpoch: Long? = null,
             driveAccess: ByteArray = ByteArray(0), driveHistory: String = "", driveCode: String = "") {
        if (!foreground || busy) { backup.fill(0); deviceSecret?.fill(0); driveAccess.fill(0); return }
        val epoch = deviceEpoch ?: VaultNative.epoch()
        if (VaultNative.epoch() != epoch) { backup.fill(0); deviceSecret?.fill(0); driveAccess.fill(0); return }
        val bytes = deviceSecret ?: (backupPassword ?: password).toByteArray(Charsets.UTF_8)
        val isRestore = backup.isNotEmpty() || driveHistory.isNotEmpty()
        val shouldEnroll = enrollDevice && deviceSecret == null && deviceAvailable && !deviceEnabled
        val vaultId = selectedVaultId
        password = ""
        confirm = ""
        busy = true
        notice = ""
        scope.launch {
            var handedOff = false
            try {
                val result = withContext(Dispatchers.IO) {
                    JSONObject(VaultNative.open(root, name.trim(), bytes, create, epoch, backend, vaultId, backup, publication, driveAccess, driveHistory, driveCode))
                }
                if (VaultNative.epoch() != epoch) return@launch
                if (result.optBoolean("ok")) {
                    restoredRecoveryCode = if (result.isNull("recovery_code")) "" else result.optString("recovery_code")
                    reviewRestored = isRestore
                    recoveryAcknowledged = false
                    if (driveHistory.isNotEmpty()) cloudChoice = "drive_restored"
                    val opened = result.getLong("token")
                    if (shouldEnroll) {
                        // The native engine has verified the supplied unlock secret.
                        // Keep the workspace hidden until the optional prompt finishes.
                        val verified = bytes.copyOf()
                        handedOff = true
                        deviceUnlock.enroll(root, vaultId, verified, epoch) { failure ->
                            if (VaultNative.epoch() == epoch) {
                                deviceEnabled = deviceUnlock.enabled(vaultId)
                                deviceNotice = failure ?: "Device unlock enabled on this device."
                                enrollDevice = false
                                token = opened
                                busy = false
                            }
                        }
                    } else {
                        token = opened
                    }
                } else {
                    notice = message(result.optString("error"))
                    if (deviceSecret != null) notice = "Device unlock did not open the vault. Enter the vault password or recovery code."
                    diskState = if (vaultId.isNotEmpty()) "ready" else withContext(Dispatchers.IO) { VaultNative.state(root) }
                    page = if (diskState == "missing" && !isRestore) 1 else 0
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                notice = "Could not open the shared vault."
                diskState = if (vaultId.isNotEmpty()) "ready" else withContext(Dispatchers.IO) { VaultNative.state(root) }
            } finally {
                bytes.fill(0)
                backup.fill(0)
                driveAccess.fill(0)
                if (!handedOff) busy = false
            }
        }
    }

    fun unlockWithDevice() {
        if (!foreground || busy || !deviceEnabled || !deviceAvailable) return
        val epoch = VaultNative.epoch()
        val id = selectedVaultId
        busy = true
        notice = ""
        password = ""
        confirm = ""
        deviceUnlock.unlock(root, id, epoch) { secret, failure ->
            if (VaultNative.epoch() != epoch || selectedVaultId != id) {
                secret?.fill(0)
                return@unlock
            }
            busy = false
            if (secret != null) open(false, deviceSecret = secret, deviceEpoch = epoch)
            else notice = failure ?: "Use your vault password."
        }
    }

    LaunchedEffect(foreground, diskState, deviceEnabled, deviceAvailable, selectedVaultId, token) {
        if (foreground && token == 0L && diskState == "ready" && deviceEnabled && deviceAvailable && !automaticPrompted && !busy) {
            automaticPrompted = true
            unlockWithDevice()
        }
    }

    if (token > 0L && reviewRestored) {
        Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
            horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
            Image(painterResource(R.drawable.shellumi_logo), "Shellumi", Modifier.size(72.dp))
            Text("Vault restored", style = MaterialTheme.typography.headlineMedium)
            Text("Your encrypted default vault was restored and opened successfully.")
            Text("Device unlock: " + if (deviceEnabled) "Enabled" else "Password / recovery code")
            if (deviceNotice.isNotEmpty()) Text(deviceNotice, style = MaterialTheme.typography.bodySmall)
            if (restoredRecoveryCode.isNotEmpty()) {
                Text("New recovery code", style = MaterialTheme.typography.titleMedium)
                Text(restoredRecoveryCode, style = MaterialTheme.typography.bodyLarge)
                Text("Keep this code securely outside Shellumi. Your existing vault or backup password remains valid.")
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = recoveryAcknowledged, onCheckedChange = { recoveryAcknowledged = it })
                    Text("I have saved the recovery code")
                }
            }
            if (cloudChoice == "drive_restored") Text("Drive restore is complete. Automatic synchronization and additional vault restoration are not enabled in this preview.", style = MaterialTheme.typography.bodySmall)
            Button(enabled = foreground && (restoredRecoveryCode.isEmpty() || recoveryAcknowledged), onClick = {
                restoredRecoveryCode = ""
                deviceNotice = ""
                reviewRestored = false
            }, modifier = Modifier.fillMaxWidth()) { Text("Finish setup") }
        }
        return
    }

    if (token > 0L) {
        key(token) {
            VaultWorkspace(token, foreground, onPicking, onLock, selectedVaultName, selectedVaultId.isEmpty(),
                deviceEnabled, deviceAvailable, KnownHostTrust(backend, selectedVaultId), cloudChoice == "drive", onDeviceSettings = {
                    if (deviceEnabled) {
                        deviceNotice = if (deviceUnlock.disable(selectedVaultId)) "Device unlock disabled. Your vault password is unchanged." else "Could not remove device unlock. Try again."
                        deviceEnabled = deviceUnlock.enabled(selectedVaultId)
                    } else {
                        deviceNotice = ""
                        // Enabling requires a new verified password open, not just an unlocked UI.
                        onLock()
                    }
                }, onSwitch = { id, label ->
                token = 0L
                selectedVaultId = id
                selectedVaultName = label
                enrollDevice = false
                deviceEnabled = deviceUnlock.enabled(id)
                deviceNotice = ""
                password = ""
                confirm = ""
                notice = ""
                diskState = "ready"
            })
        }
        if (deviceNotice.isNotEmpty() && restoredRecoveryCode.isEmpty()) {
            AlertDialog(onDismissRequest = { deviceNotice = "" }, title = { Text("Device unlock") },
                text = { Text(deviceNotice) }, confirmButton = { TextButton(onClick = { deviceNotice = "" }) { Text("OK") } })
        }
        if (restoredRecoveryCode.isNotEmpty()) {
            AlertDialog(onDismissRequest = {}, title = { Text("Save your new recovery code") },
                text = { Column {
                    Text(restoredRecoveryCode, style = MaterialTheme.typography.titleLarge)
                    Text("Store this securely outside Shellumi. Your backup password is now the primary vault password.")
                } },
                confirmButton = { TextButton(onClick = { restoredRecoveryCode = "" }) { Text("I have saved the code") } })
        }
        return
    }

    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Image(painterResource(R.drawable.shellumi_logo), "Shellumi", Modifier.size(80.dp))
        Text("Shellumi", style = MaterialTheme.typography.headlineMedium)
        Text("Shared vault preview", color = MaterialTheme.colorScheme.primary)
        when (diskState) {
            "checking" -> CircularProgressIndicator()
            "missing" -> {
                Text("Setup wizard · Step ${page + 1} of 3", style = MaterialTheme.typography.labelMedium)
                when (page) {
                    0 -> {
                        DriveSetupStep(backend, foreground, busy, onPicking,
                            onContinue = { checkedDrive ->
                                cloudChoice = if (checkedDrive) "drive_checked" else "local"
                                notice = ""
                                page = 1
                            },
                            onLocalRestore = { restoringBackup = true },
                            onRestore = { access, history, code, secret ->
                                open(true, backupPassword = secret, driveAccess = access, driveHistory = history, driveCode = code)
                            },
                            deviceOption = {
                                DeviceUnlockOption(enrollDevice, deviceAvailable && !busy, deviceUnlock.methodsLabel()) { enrollDevice = it }
                            })
                    }
                    1 -> {
                        Text("Vault security", style = MaterialTheme.typography.titleLarge)
                        OutlinedTextField(name, { name = it }, label = { Text("Vault name *") }, singleLine = true, enabled = !busy)
                        OutlinedTextField(password, { password = it }, label = { Text("Vault password *") },
                            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            enabled = !busy, singleLine = true)
                        OutlinedTextField(confirm, { confirm = it }, label = { Text("Confirm password *") },
                            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            enabled = !busy, singleLine = true)
                        Text("Use at least 12 characters with uppercase, lowercase, a number and a symbol. The shared engine verifies the actual policy.")
                        DeviceUnlockOption(enrollDevice, deviceAvailable && !busy, deviceUnlock.methodsLabel()) { enrollDevice = it }
                        Button(enabled = foreground && !busy && name.isNotBlank() && password.length >= 12 && password == confirm,
                            onClick = { page = 2 }, modifier = Modifier.fillMaxWidth()) { Text("Continue") }
                        TextButton(onClick = { password = ""; confirm = ""; page = 0 }, enabled = !busy) { Text("Back") }
                    }
                    else -> {
                        Text("Review and finish", style = MaterialTheme.typography.titleLarge)
                        Text("Vault: $name")
                        Text(if (cloudChoice == "drive_checked") "Mode: new local vault · Drive checked, no backup found. Live synchronization is not enabled yet." else "Mode: local encrypted vault")
                        Text("Device unlock: " + if (enrollDevice) "Enable after setup (system authentication required)" else "Off")
                        Text("The vault will lock when the app leaves the foreground. Keep your password safe. You can generate a recovery code from the Vaults section after setup.")
                        Button(enabled = foreground && !busy, onClick = { open(true) }, modifier = Modifier.fillMaxWidth()) { Text("Initialize vault") }
                        TextButton(enabled = !busy, onClick = { page = 1 }) { Text("Back") }
                    }
                }
            }
            "ready" -> {
                Text("Unlock " + selectedVaultName, style = MaterialTheme.typography.titleLarge)
                if (deviceEnabled) {
                    Button(enabled = foreground && !busy && deviceAvailable, onClick = { unlockWithDevice() }, modifier = Modifier.fillMaxWidth()) { Text("Unlock with device security") }
                    Text(deviceUnlock.methodsLabel(), style = MaterialTheme.typography.bodySmall)
                    TextButton(enabled = foreground && !busy, onClick = {
                        notice = if (deviceUnlock.disable(selectedVaultId)) "Device unlock disabled. Enter your vault password to re-enable it." else "Could not remove the device shortcut."
                        deviceEnabled = deviceUnlock.enabled(selectedVaultId)
                    }) { Text("Remove device unlock") }
                }
                OutlinedTextField(password, { password = it }, label = { Text("Vault password or recovery code") },
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    enabled = !busy, singleLine = true)
                if (!deviceEnabled) DeviceUnlockOption(enrollDevice, deviceAvailable && !busy, deviceUnlock.methodsLabel()) { enrollDevice = it }
                Button(enabled = foreground && !busy && password.isNotEmpty(), onClick = { open(false) },
                    modifier = Modifier.fillMaxWidth()) { Text("Unlock") }
                if (selectedVaultId.isNotEmpty()) TextButton(enabled = !busy, onClick = onLock) { Text("Return to default vault") }
            }
            else -> {
                Text("Vault requires attention", style = MaterialTheme.typography.titleLarge)
                Text("Storage is incomplete or inaccessible. No existing vault will be overwritten. Recovery tooling is not yet available in this preview.")
                OutlinedButton(enabled = foreground && !busy, onClick = { revision++ }) { Text("Check again") }
            }
        }
        if (busy) CircularProgressIndicator()
        if (notice.isNotEmpty()) Text(notice, color = MaterialTheme.colorScheme.error)
    }
    if (restoringBackup && diskState == "missing") {
        BackupRestoreDialog(foreground, onPicking, onDismiss = { restoringBackup = false },
            onRestore = { bytes, code, secret ->
                restoringBackup = false
                open(true, bytes, code, secret)
            })
    }
}

private data class VaultHost(val id: Long, val name: String, val target: String, val protocol: String, val group: String?, val direct: Boolean, val editable: Boolean, val identityId: Long?)
private data class VaultSession(val id: Long, val title: String, val sftp: Boolean)
private data class ConnectionRequest(val target: String, val label: String, val sftp: Boolean, val hostId: Long? = null)

@Composable
private fun VaultWorkspace(token: Long, foreground: Boolean, onPicking: (Boolean) -> Unit, onLock: () -> Unit, vaultName: String, isDefault: Boolean,
    deviceEnabled: Boolean, deviceAvailable: Boolean, trust: KnownHostTrust, showBackupAfterSetup: Boolean, onDeviceSettings: () -> Unit, onSwitch: (String, String) -> Unit) {
    val scope = rememberCoroutineScope()
    var inventory by remember { mutableStateOf<JSONObject?>(null) }
    var directory by remember { mutableStateOf(emptyList<JSONObject>()) }
    var creatingVault by remember { mutableStateOf(false) }
    var recoveryDialog by remember { mutableStateOf(false) }
    var exportingBackup by remember { mutableStateOf(showBackupAfterSetup && isDefault) }
    var directoryError by remember { mutableStateOf("") }
    var notice by remember { mutableStateOf("") }
    var revision by remember { mutableIntStateOf(0) }
    var saving by remember { mutableStateOf(false) }
    var adding by remember { mutableStateOf(false) }
    var editingHost by remember { mutableStateOf<VaultHost?>(null) }
    var editingGroup by remember { mutableStateOf<JSONObject?>(null) }
    var editingSnippet by remember { mutableStateOf<JSONObject?>(null) }
    var addingIdentity by remember { mutableStateOf(false) }
    var importingKey by remember { mutableStateOf(false) }
    var editingIdentity by remember { mutableStateOf<JSONObject?>(null) }
    var deletingIdentity by remember { mutableStateOf<JSONObject?>(null) }
    var deleting by remember { mutableStateOf<JSONObject?>(null) }
    var dialogError by remember { mutableStateOf("") }
    var section by remember { mutableStateOf("Hosts") }
    var groupFilter by remember { mutableStateOf<String?>(null) }
    val currentForeground by rememberUpdatedState(foreground)
    var search by remember { mutableStateOf("") }
    var connect by remember { mutableStateOf<ConnectionRequest?>(null) }
    var sessions by remember { mutableStateOf(emptyList<VaultSession>()) }
    var selected by remember { mutableStateOf<Long?>(null) }
    var statuses by remember { mutableStateOf(emptyMap<Long, SessionStatus>()) }

    LaunchedEffect(token, revision) {
        if (isDefault) {
            try {
                val result = withContext(Dispatchers.IO) { JSONObject(VaultNative.vaultDirectory(token)) }
                val items = result.optJSONArray("vaults")
                directory = if (items == null) emptyList() else List(items.length()) { items.getJSONObject(it) }
                directoryError = if (result.optBoolean("ok")) "" else message(result.optString("error"))
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                directoryError = "Could not read the vault directory."
            }
        }
        try {
            val value = withContext(Dispatchers.IO) { JSONObject(VaultNative.inventory(token)) }
            if (value.optBoolean("ok")) { inventory = value; notice = "" }
            else { inventory = null; notice = message(value.optString("error")) }
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            inventory = null
            notice = "Could not read the shared inventory."
        }
    }
    LaunchedEffect(foreground, sessions, selected) {
        if (!foreground) return@LaunchedEffect
        while (true) {
            statuses = withContext(Dispatchers.Default) {
                sessions.associate { it.id to SessionStatus.read(it.id, it.id == selected) }
            }
            delay(if (selected == null) 350 else 80)
        }
    }
    fun mutate(payload: JSONObject, success: () -> Unit) {
        if (saving || !foreground) return
        saving = true
        dialogError = ""
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) { JSONObject(VaultNative.mutate(token, payload.toString())) }
                if (result.optBoolean("ok")) { success(); revision++ }
                else dialogError = message(result.optString("error"))
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                dialogError = "Could not save the shared vault record."
            } finally { saving = false }
        }
    }
    fun records(key: String): List<JSONObject> {
        val a = inventory?.optJSONArray(key) ?: return emptyList()
        return List(a.length()) { a.getJSONObject(it) }
    }
    val groupNames = records("groups").map { it.getString("name") }
    val passwordIdentities = records("identities").filter { it.optBoolean("password") || it.optBoolean("portable_key") }
    fun close(id: Long) {
        NativeBridge.stop(id)
        sessions = sessions.filterNot { it.id == id }
        if (selected == id) selected = sessions.lastOrNull()?.id
    }
    BackHandler(selected != null || section !in listOf("Hosts", "Identities", "Sessions", "More") || groupFilter != null) {
        when {
            selected != null -> { selected = null; section = "Sessions" }
            section !in listOf("Hosts", "Identities", "Sessions", "More") -> section = "More"
            section == "Hosts" && groupFilter != null -> groupFilter = records("groups").firstOrNull { it.getString("name") == groupFilter }?.let { if (it.isNull("parent")) null else it.getString("parent") }
            else -> { section = "Hosts"; groupFilter = null }
        }
    }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(8.dp)) {
        val active = sessions.firstOrNull { it.id == selected }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(active?.title ?: vaultName, modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleLarge, maxLines = 1)
            if (active != null) {
                TextButton(onClick = { selected = null; section = "Hosts" }) { Text("Hosts") }
                TextButton(onClick = { close(active.id) }) { Text("Close") }
            } else TextButton(onClick = onLock) { Text("Lock") }
        }
        if (active != null) {
            Column(Modifier.weight(1f).fillMaxWidth()) {
                key(active.id) {
                    val status = statuses[active.id] ?: SessionStatus("connecting", "Negotiating SSH")
                    if (active.sftp) SftpScreen(active.id, status, onPicking) else TerminalScreen(active.id, status)
                }
            }
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                TextButton(onClick = { selected = null; section = "Sessions" }) { Text("Sessions") }
                sessions.forEach { s -> FilterChip(selected = s.id == selected, onClick = { selected = s.id }, label = { Text(s.title.take(24)) }) }
            }
        } else {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(when (section) { "Identities" -> "Keychain"; "Vaults", "Sync" -> "Settings"; else -> section }, style = MaterialTheme.typography.headlineSmall)
                Spacer(Modifier.weight(1f))
            }
            if (notice.isNotEmpty()) {
                Text(notice, color = MaterialTheme.colorScheme.error)
                TextButton(onClick = { revision++ }) { Text("Retry") }
            }
            if (section == "More") {
                LazyColumn(Modifier.weight(1f)) {
                    items(listOf("Snippets", "Workspaces", "Tunnels", "Vaults", "Sync")) { destination ->
                        ListItem(headlineContent = { Text(when (destination) { "Vaults" -> "Vaults & security"; "Sync" -> "Backup & synchronization"; else -> destination }) }, trailingContent = { Text("›") }, modifier = Modifier.clickable { section = destination })
                    }
                }
            } else if (section == "Sessions") {
                LazyColumn(Modifier.weight(1f)) {
                    if (sessions.isEmpty()) item { Text("No active connections.", Modifier.padding(16.dp)) }
                    items(sessions, key = { it.id }) { session ->
                        ListItem(headlineContent = { Text(session.title) }, supportingContent = { Text(statuses[session.id]?.state ?: "connecting") }, modifier = Modifier.clickable { selected = session.id }, trailingContent = { TextButton(onClick = { close(session.id) }) { Text("Close") } })
                    }
                }
            } else if (section == "Hosts") {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Button(enabled = foreground && inventory != null && !saving, onClick = { editingHost = null; dialogError = ""; adding = true }) { Text("+ Host") }
                    TextButton(enabled = foreground && inventory != null && !saving, onClick = { editingGroup = JSONObject(); dialogError = "" }) { Text("+ Group") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SSH", false) }) { Text("SSH") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SFTP", true) }) { Text("SFTP") }
                }
                OutlinedTextField(search, { search = it }, label = { Text("Search hosts") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                val array = inventory?.optJSONArray("hosts")
                val hosts = if (array == null) emptyList() else List(array.length()) { index ->
                    val h = array.getJSONObject(index)
                    VaultHost(h.getLong("id"), h.getString("name"), h.getString("target"), h.getString("protocol"),
                        h.optString("group").takeUnless { h.isNull("group") }, h.optBoolean("direct"), h.optBoolean("editable"), h.optLong("identity_id").takeIf { it > 0 })
                }
                val visible = hosts.filter { (if (search.isNotBlank()) true else it.group == groupFilter) && (it.name.contains(search, true) || it.target.contains(search, true)) }
                val groups = records("groups").filter { g -> if (search.isNotBlank()) g.getString("name").contains(search, true) else (if (g.isNull("parent")) null else g.getString("parent")) == groupFilter }
                if (groupFilter != null) TextButton(onClick = {
                    groupFilter = records("groups").firstOrNull { it.getString("name") == groupFilter }?.let { if (it.isNull("parent")) null else it.getString("parent") }
                }) { Text("‹  " + groupFilter) }
                LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(groups, key = { "group-" + it.getString("name") }) { group ->
                        ListItem(headlineContent = { Text(group.getString("name")) }, leadingContent = { Text("▣") }, modifier = Modifier.clickable { groupFilter = group.getString("name"); search = "" }, trailingContent = {
                            Row { TextButton(onClick = { editingGroup = group; dialogError = "" }) { Text("Edit") }; TextButton(onClick = { deleting = JSONObject().put("op", "delete_group").put("name", group.getString("name")).put("label", group.getString("name")); dialogError = "" }) { Text("Delete") } }
                        })
                    }
                    if (visible.isEmpty() && groups.isEmpty()) item { Text("No hosts or groups here.", Modifier.padding(12.dp)) }
                    items(visible, key = { it.id }) { host ->
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(host.name, style = MaterialTheme.typography.titleMedium, modifier = Modifier.clickable(enabled = host.editable && foreground && sessions.size < 6) { connect = ConnectionRequest(host.target, host.name, false, if (host.direct) null else host.id) })
                                Text(host.target)
                                Text(host.protocol.uppercase() + (host.group?.let { " · $it" } ?: ""))
                                if (host.editable) Row {
                                    TextButton(enabled = foreground && sessions.size < 6,
                                        onClick = { connect = ConnectionRequest(host.target, host.name, false, if (host.direct) null else host.id) }) { Text("SSH") }
                                    TextButton(enabled = foreground && sessions.size < 6,
                                        onClick = { connect = ConnectionRequest(host.target, host.name, true, if (host.direct) null else host.id) }) { Text("SFTP") }
                                } else Text("Connection settings require shared credential/protocol integration.", style = MaterialTheme.typography.bodySmall)
                                if (host.editable) Row {
                                    TextButton(enabled = !saving, onClick = { editingHost = host; dialogError = ""; adding = true }) { Text("Edit") }
                                    TextButton(enabled = !saving, onClick = { dialogError = ""; deleting = JSONObject().put("op", "delete_host").put("id", host.id).put("label", host.name) }) { Text("Delete") }
                                }
                            }
                        }
                    }
                }
            } else if (section == "Groups" || section == "Snippets") {
                val isGroup = section == "Groups"
                Button(enabled = foreground && inventory != null && !saving, onClick = {
                    dialogError = ""
                    if (isGroup) editingGroup = JSONObject() else editingSnippet = JSONObject()
                }) { Text(if (isGroup) "+ Group" else "+ Snippet") }
                LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    items(records(if (isGroup) "groups" else "snippets")) { record ->
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(record.getString("name"), style = MaterialTheme.typography.titleMedium)
                                if (isGroup && !record.isNull("parent")) Text("Parent: " + record.getString("parent"))
                                if (!isGroup && !record.isNull("description")) Text(record.getString("description"))
                                Row {
                                    TextButton(enabled = !saving && (isGroup || record.optBoolean("editable")), onClick = {
                                        dialogError = ""
                                        if (isGroup) editingGroup = record else editingSnippet = record
                                    }) { Text("Edit") }
                                    if (isGroup) TextButton(enabled = !saving, onClick = {
                                        dialogError = ""
                                        deleting = JSONObject().put("op", "delete_group").put("name", record.getString("name")).put("label", record.getString("name"))
                                    }) { Text("Delete") }
                                }
                                if (!isGroup && !record.optBoolean("editable")) Text("Variable editor not available yet.", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            } else if (section == "Identities") {
                Button(enabled = foreground && !saving && inventory != null, onClick = {
                    dialogError = ""
                    editingIdentity = null
                    addingIdentity = true
                }) { Text("+ Password identity") }
                OutlinedButton(enabled = foreground && !saving && inventory != null, onClick = {
                    dialogError = ""; importingKey = true
                }) { Text("Import encrypted SSH key") }
                LazyColumn(Modifier.weight(1f)) {
                    items(records("identities")) { identity ->
                        ListItem(headlineContent = { Text(identity.getString("name")) },
                            supportingContent = { Text(identity.getString("username") + when {
                                identity.optBoolean("password") -> " · Password"
                                identity.optBoolean("portable_key") -> " · Encrypted SSH key"
                                else -> " · Other authentication"
                            }) },
                            trailingContent = {
                                if (identity.optBoolean("password")) Row {
                                    TextButton(enabled = foreground && !saving, onClick = {
                                        editingIdentity = identity
                                        dialogError = ""
                                        addingIdentity = true
                                    }) { Text("Edit") }
                                    TextButton(enabled = foreground && !saving, onClick = {
                                        deletingIdentity = identity
                                        dialogError = ""
                                    }) { Text("Delete") }
                                }
                            })
                    }
                }
                Text("Passwords are encrypted using Android Keystore. Vault records contain references only.", style = MaterialTheme.typography.bodySmall)
            } else if (section == "Vaults") {
                Text("Current vault: " + vaultName, style = MaterialTheme.typography.titleMedium)
                Text("Device unlock: " + if (deviceEnabled) "Enabled on this device" else "Off")
                if (!deviceEnabled) Text("To enable, lock the vault, unlock using your password, and select the device unlock option.", style = MaterialTheme.typography.bodySmall)
                OutlinedButton(enabled = foreground && !saving && (deviceEnabled || deviceAvailable), onClick = onDeviceSettings) {
                    Text(if (deviceEnabled) "Disable device unlock" else "Lock to enable device unlock")
                }
                OutlinedButton(enabled = foreground && !saving, onClick = { dialogError = ""; recoveryDialog = true }) { Text("Generate recovery code") }
                if (!isDefault) {
                    Text("Vault directory is stored in the default vault. Switching locks the current vault and closes sessions.")
                    Button(enabled = foreground && !saving, onClick = onLock) { Text("Return to default vault") }
                    Spacer(Modifier.weight(1f))
                } else {
                    Button(enabled = foreground && !saving, onClick = {
                        dialogError = ""
                        creatingVault = true
                    }) { Text("+ Local vault") }
                    if (directoryError.isNotBlank()) Text(directoryError, color = MaterialTheme.colorScheme.error)
                    LazyColumn(Modifier.weight(1f)) {
                        items(directory) { entry ->
                            val label = entry.getString("name")
                            val state = entry.getString("state")
                            ListItem(headlineContent = { Text(label) },
                                supportingContent = { Text(when (state) {
                                    "ready" -> "Local · password required"
                                    "remote" -> "Remote · enrollment not yet available"
                                    else -> "Incomplete or unavailable · data preserved"
                                }) },
                                trailingContent = {
                                    TextButton(enabled = foreground && !saving && state == "ready", onClick = {
                                        saving = true
                                        directoryError = ""
                                        scope.launch {
                                            try {
                                                val result = withContext(Dispatchers.IO) {
                                                    JSONObject(VaultNative.selectVault(token, entry.getString("id")))
                                                }
                                                if (result.optBoolean("ok")) onSwitch(entry.getString("id"), label)
                                                else directoryError = message(result.optString("error"))
                                            } catch (e: Exception) {
                                                if (e is kotlinx.coroutines.CancellationException) throw e
                                                directoryError = "Could not switch vault."
                                            } finally { saving = false }
                                        }
                                    }) { Text("Open") }
                                })
                        }
                    }
                }
            } else if (section == "Sync") {
                Text("Google Drive and Shellumi Server", style = MaterialTheme.typography.titleLarge)
                Text("Live cloud synchronization is not yet available. Local encrypted credential backup is independent from Drive synchronization.")
                if (isDefault) OutlinedButton(enabled = foreground && !saving, onClick = { exportingBackup = true }) { Text("Save encrypted backup (Google Drive or local)") }
                Spacer(Modifier.weight(1f))
            } else {
                Text("Read-only shared vault records", style = MaterialTheme.typography.labelMedium)
                val array = inventory?.optJSONArray(section.lowercase(java.util.Locale.ROOT))
                val names = if (array == null) emptyList() else List(array.length()) { index -> array.getJSONObject(index).getString("name") }
                LazyColumn(Modifier.weight(1f)) {
                    if (names.isEmpty()) item { Text("No records", Modifier.padding(12.dp)) }
                    items(names) { name -> ListItem(headlineContent = { Text(name) }) }
                }
            }
            NavigationBar {
                listOf("Hosts", "Identities", "Sessions", "More").forEach { destination ->
                    val selectedDestination = if (section in listOf("Hosts", "Identities", "Sessions")) section else "More"
                    NavigationBarItem(selected = destination == selectedDestination, onClick = { section = destination; search = "" },
                        icon = { Icon(when (destination) {
                            "Hosts" -> Icons.Default.Home
                            "Identities" -> Icons.Default.Lock
                            "Sessions" -> Icons.Default.List
                            else -> Icons.Default.Settings
                        }, contentDescription = null) },
                        label = { Text(when (destination) { "Identities" -> "Keychain"; else -> destination }) })
                }
            }
        }
    }

    if (adding) {
        val existing = editingHost
        var name by remember(existing) { mutableStateOf(existing?.name.orEmpty()) }
        var target by remember(existing) { mutableStateOf(existing?.target.orEmpty()) }
        var group by remember(existing) { mutableStateOf(if (existing == null) groupFilter.orEmpty() else existing.group.orEmpty()) }
        var identity by remember(existing) { mutableStateOf(existing?.identityId) }
        AlertDialog(onDismissRequest = { if (!saving) adding = false }, title = { Text(if (existing == null) "Add SSH host" else "Edit SSH host") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    OutlinedTextField(name, { name = it }, label = { Text("Name *") }, enabled = !saving, singleLine = true)
                    OutlinedTextField(target, { target = it }, label = { Text("user@host:port *") }, enabled = !saving, singleLine = true)
                    VaultGroupPicker(group, groupNames, !saving) { group = it }
                    Text("SSH identity")
                    VaultIdentityPicker(identity, passwordIdentities, !saving) { identity = it }
                    if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
                    if (saving) CircularProgressIndicator()
                }
            },
            confirmButton = {
                TextButton(enabled = foreground && !saving && name.isNotBlank() && target.isNotBlank(), onClick = {
                    val payload = JSONObject().put("op", "save_host").put("name", name.trim()).put("target", target.trim()).put("group", group).put("identity_id", identity ?: JSONObject.NULL)
                    if (existing != null) payload.put("id", existing.id)
                    mutate(payload) { adding = false; editingHost = null }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(enabled = !saving, onClick = { adding = false }) { Text("Cancel") } })
    }
    editingGroup?.let { record ->
        val original = record.optString("name")
        var name by remember(record) { mutableStateOf(original) }
        var parent by remember(record) { mutableStateOf(if (!record.has("name")) groupFilter.orEmpty() else if (record.isNull("parent")) "" else record.optString("parent")) }
        var identity by remember(record) { mutableStateOf(record.optLong("identity_id").takeIf { it > 0 }) }
        AlertDialog(onDismissRequest = { if (!saving) editingGroup = null }, title = { Text(if (original.isEmpty()) "New group" else "Edit group") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(name, { name = it }, label = { Text("Group name *") }, singleLine = true, enabled = !saving)
                Text("Parent group")
                VaultGroupPicker(parent, groupNames.filter { it != original }, !saving) { parent = it }
                Text("SSH identity")
                VaultIdentityPicker(identity, passwordIdentities, !saving) { identity = it }
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && name.isNotBlank(), onClick = {
                val payload = JSONObject().put("op", "save_group").put("name", name.trim()).put("parent", parent).put("identity_id", identity ?: JSONObject.NULL)
                if (original.isNotEmpty()) payload.put("original", original)
                mutate(payload) { editingGroup = null }
            }) { Text("Save") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { editingGroup = null }) { Text("Cancel") } })
    }
    editingSnippet?.let { record ->
        var name by remember(record) { mutableStateOf(record.optString("name")) }
        var command by remember(record) { mutableStateOf(record.optString("command")) }
        var description by remember(record) { mutableStateOf(if (record.isNull("description")) "" else record.optString("description")) }
        AlertDialog(onDismissRequest = { if (!saving) editingSnippet = null }, title = { Text("Snippet") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(name, { name = it }, label = { Text("Name *") }, enabled = !saving, singleLine = true)
                OutlinedTextField(command, { command = it }, label = { Text("Command *") }, enabled = !saving, minLines = 3)
                OutlinedTextField(description, { description = it }, label = { Text("Description") }, enabled = !saving)
                Text("Saved only; commands are never executed automatically.")
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && name.isNotBlank() && command.isNotBlank(), onClick = {
                val payload = JSONObject().put("op", "save_snippet").put("name", name.trim()).put("command", command).put("description", description)
                if (record.has("id")) payload.put("id", record.getLong("id"))
                mutate(payload) { editingSnippet = null }
            }) { Text("Save") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { editingSnippet = null }) { Text("Cancel") } })
    }
    deleting?.let { record ->
        AlertDialog(onDismissRequest = { if (!saving) deleting = null }, title = { Text("Delete " + record.getString("label") + "?") },
            text = { Column {
                Text("This removes the record from the current local vault.")
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving, onClick = { mutate(record) { deleting = null } }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deleting = null }) { Text("Cancel") } })
    }
    if (recoveryDialog) {
        var primaryPassword by remember { mutableStateOf("") }
        var code by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!saving) { primaryPassword = ""; code = ""; recoveryDialog = false } },
            title = { Text(if (code.isEmpty()) "Generate or rotate recovery code" else "Save your recovery code") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                if (code.isEmpty()) {
                    Text("Enter the primary vault password. Generating a new code invalidates the previous recovery code.")
                    OutlinedTextField(primaryPassword, { primaryPassword = it }, label = { Text("Vault password *") }, enabled = !saving, singleLine = true,
                        visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                } else {
                    Text(code, style = MaterialTheme.typography.titleLarge)
                    Text("Write this down or store it securely outside Shellumi. It is displayed once and is not saved in plaintext.")
                }
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && (primaryPassword.isNotEmpty() || code.isNotEmpty()), onClick = {
                if (code.isNotEmpty()) {
                    code = ""
                    recoveryDialog = false
                } else {
                    val bytes = primaryPassword.toByteArray(Charsets.UTF_8)
                    primaryPassword = ""
                    saving = true
                    dialogError = ""
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.IO) {
                                try { JSONObject(VaultNative.recoveryCode(token, bytes)) }
                                finally { bytes.fill(0) }
                            }
                            if (result.optBoolean("ok")) code = result.getString("code")
                            else dialogError = message(result.optString("error"))
                        } catch (e: Exception) {
                            if (e is kotlinx.coroutines.CancellationException) throw e
                            dialogError = "Could not generate recovery code."
                        } finally { bytes.fill(0); saving = false }
                    }
                }
            }) { Text(if (code.isEmpty()) "Generate" else "I have saved the code") } },
            dismissButton = { TextButton(enabled = !saving && code.isEmpty(), onClick = { primaryPassword = ""; recoveryDialog = false }) { Text("Cancel") } })
    }
    if (creatingVault) {
        var label by remember { mutableStateOf("") }
        var secret by remember { mutableStateOf("") }
        var confirmation by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!saving) { secret = ""; confirmation = ""; creatingVault = false } },
            title = { Text("Create independent local vault") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(label, { label = it }, label = { Text("Vault name *") }, singleLine = true, enabled = !saving)
                OutlinedTextField(secret, { secret = it }, label = { Text("Vault password *") }, singleLine = true, enabled = !saving,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                OutlinedTextField(confirmation, { confirmation = it }, label = { Text("Confirm password *") }, singleLine = true, enabled = !saving,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                Text("This vault has its own database, encryption key and password. Its directory entry is stored in the default vault. Cloud sync is not enabled.")
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && label.isNotBlank() && secret.length >= 12 && secret == confirmation, onClick = {
                val bytes = secret.toByteArray(Charsets.UTF_8)
                secret = ""
                confirmation = ""
                saving = true
                dialogError = ""
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            try { JSONObject(VaultNative.createVault(token, label.trim(), bytes)) }
                            finally { bytes.fill(0) }
                        }
                        if (result.optBoolean("ok")) creatingVault = false
                        else dialogError = message(result.optString("error"))
                        revision++
                    } catch (e: Exception) {
                        if (e is kotlinx.coroutines.CancellationException) throw e
                        dialogError = "Could not create the vault."
                    } finally { bytes.fill(0); saving = false }
                }
            }) { Text("Create") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { secret = ""; confirmation = ""; creatingVault = false }) { Text("Cancel") } })
    }
    if (exportingBackup) {
        BackupExportDialog(token, foreground, onPicking, onDismiss = { exportingBackup = false })
    }
    if (importingKey) {
        EncryptedKeyImportDialog(token, foreground, onPicking, onDismiss = { importingKey = false },
            onImported = { importingKey = false; revision++ })
    }
    if (addingIdentity) {
        val existing = editingIdentity
        var name by remember(existing) { mutableStateOf(existing?.optString("name").orEmpty()) }
        var username by remember(existing) { mutableStateOf(existing?.optString("username").orEmpty()) }
        var password by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!saving) { password = ""; addingIdentity = false } }, title = { Text(if (existing == null) "New password identity" else "Update password identity") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(name, { name = it }, label = { Text("Name *") }, enabled = !saving, singleLine = true)
                OutlinedTextField(username, { username = it }, label = { Text("Username *") }, enabled = !saving, singleLine = true)
                OutlinedTextField(password, { password = it }, label = { Text("Password *") }, enabled = !saving, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                Text("The password stays on this device in Keystore-encrypted storage.")
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && name.isNotBlank() && username.isNotBlank() && password.isNotEmpty(), onClick = {
                val bytes = password.toByteArray(Charsets.UTF_8)
                password = ""
                saving = true
                dialogError = ""
                scope.launch {
                    try {
                        val value = withContext(Dispatchers.IO) {
                            try { JSONObject(VaultNative.savePassword(token, existing?.getLong("id") ?: 0L, name.trim(), username.trim(), bytes)) }
                            finally { bytes.fill(0) }
                        }
                        if (value.optBoolean("ok")) { addingIdentity = false; revision++ }
                        else dialogError = message(value.optString("error"))
                    } catch (e: Exception) {
                        if (e is kotlinx.coroutines.CancellationException) throw e
                        dialogError = "Could not save the password identity."
                    } finally { bytes.fill(0); saving = false }
                }
            }) { Text("Save") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { password = ""; addingIdentity = false }) { Text("Cancel") } })
    }
    deletingIdentity?.let { record ->
        AlertDialog(onDismissRequest = { if (!saving) deletingIdentity = null },
            title = { Text("Delete " + record.getString("name") + "?") },
            text = { Column {
                Text("The saved password and identity will be removed only if no host or group depends on it.")
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving, onClick = {
                saving = true
                dialogError = ""
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            JSONObject(VaultNative.deleteIdentity(token, record.getLong("id")))
                        }
                        if (result.optBoolean("ok")) { deletingIdentity = null; revision++ }
                        else dialogError = message(result.optString("error"))
                    } catch (e: Exception) {
                        if (e is kotlinx.coroutines.CancellationException) throw e
                        dialogError = "Could not delete identity."
                    } finally { saving = false }
                }
            }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deletingIdentity = null }) { Text("Cancel") } })
    }
    connect?.let { request ->
        var target by remember(request) { mutableStateOf(request.target) }
        var password by remember(request) { mutableStateOf("") }
        var error by remember(request) { mutableStateOf("") }
        var connecting by remember(request) { mutableStateOf(false) }
        var useSaved by remember(request) { mutableStateOf(request.hostId != null) }
        var observed by remember(request) { mutableStateOf("") }
        var previous by remember(request) { mutableStateOf<String?>(null) }
        var endpoint by remember(request) { mutableStateOf("") }
        var keyType by remember(request) { mutableStateOf("") }
        var confirmForget by remember(request) { mutableStateOf(false) }
        var probeId by remember(request) { mutableLongStateOf(0L) }
        DisposableEffect(request) {
            onDispose { if (probeId > 0L) NativeBridge.stop(probeId) }
        }
        fun resetTrust() {
            observed = ""; previous = null; endpoint = ""; keyType = ""; confirmForget = false; error = ""
        }
        suspend fun launchWithPin(pin: String, epoch: Long) {
            if (!currentForeground || VaultNative.epoch() != epoch || sessions.size >= 6) return
            if (!useSaved && password.isEmpty()) {
                resetTrust()
                error = "Enter the SSH password."
                return
            }
            val bytes = password.toByteArray(Charsets.UTF_8)
            password = ""
            error = ""
            var launched = 0L
            try {
                if (useSaved && request.hostId != null) {
                    val result = withContext(Dispatchers.IO) {
                        JSONObject(VaultNative.connectSaved(token, request.hostId, pin, request.sftp, bytes))
                    }
                    if (!result.optBoolean("ok")) {
                        resetTrust()
                        error = message(result.optString("error"))
                        return
                    }
                    launched = result.getLong("session_id")
                } else {
                    if (!currentForeground || VaultNative.epoch() != epoch) return
                    launched = NativeBridge.start(target.trim(), pin, bytes, ByteArray(0), request.sftp, 80, 24)
                }
                if (launched <= 0L) {
                    resetTrust()
                    error = "Could not start the session."
                } else if (currentForeground && VaultNative.epoch() == epoch) {
                    sessions = sessions + VaultSession(launched, request.label, request.sftp)
                    selected = launched
                    launched = 0L
                    connect = null
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                resetTrust()
                error = "Could not start the SSH session."
            } finally {
                if (launched > 0L) NativeBridge.stop(launched)
                bytes.fill(0)
            }
        }
        fun checkServer() {
            if (!currentForeground || connecting || !validTarget(target.trim())) {
                error = "Check the SSH destination."
                return
            }
            if (!useSaved && password.isEmpty()) { error = "Enter the SSH password."; return }
            resetTrust()
            val address = target.trim()
            val epoch = VaultNative.epoch()
            connecting = true
            scope.launch {
                try {
                    val account = trust.endpoint(address)
                    val saved = withContext(Dispatchers.IO) { trust.read(account) }
                    if (!currentForeground || VaultNative.epoch() != epoch) return@launch
                    // Probe the key before supplying credentials. The native
                    // engine refuses authentication with an empty pin.
                    val id = NativeBridge.start(address, "", ByteArray(0), ByteArray(0), request.sftp, 80, 24)
                    if (id <= 0L) { error = "Could not inspect the server key."; return@launch }
                    probeId = id
                    var state: SessionStatus? = null
                    val result = kotlinx.coroutines.withTimeoutOrNull(30_000L) {
                        while (true) {
                            if (!currentForeground || VaultNative.epoch() != epoch) return@withTimeoutOrNull null
                            val snapshot = withContext(Dispatchers.IO) { SessionStatus.read(id, false) }
                            if (snapshot.fingerprint.isNotEmpty() || !snapshot.running) {
                                state = snapshot
                                return@withTimeoutOrNull snapshot
                            }
                            delay(150)
                        }
                        @Suppress("UNREACHABLE_CODE")
                        null
                    }
                    NativeBridge.stop(id)
                    probeId = 0L
                    if (!currentForeground || VaultNative.epoch() != epoch) return@launch
                    val fingerprint = result?.fingerprint.orEmpty()
                    if (!KnownHostTrust.validFingerprint(fingerprint)) {
                        error = state?.message ?: "Server key inspection timed out."
                        return@launch
                    }
                    endpoint = account
                    observed = fingerprint
                    keyType = result?.hostKeyType.orEmpty()
                    previous = saved
                    if (saved == fingerprint) launchWithPin(fingerprint, epoch)
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    error = "Could not read trusted host keys or inspect the server. No authentication was attempted."
                } finally {
                    if (probeId > 0L) { NativeBridge.stop(probeId); probeId = 0L }
                    connecting = false
                }
            }
        }
        val mismatch = observed.isNotEmpty() && previous != null && previous != observed
        AlertDialog(onDismissRequest = { if (!connecting) { password = ""; connect = null } },
            title = { Text(if (mismatch) "Server identity changed" else if (observed.isNotEmpty() && previous == null) "Trust this host?" else if (request.sftp) "Connect with SFTP" else "Connect with SSH") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (observed.isEmpty()) {
                        if (request.hostId != null) Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            FilterChip(selected = useSaved, enabled = !connecting, onClick = { useSaved = true; target = request.target; password = ""; resetTrust() }, label = { Text("Saved identity") })
                            FilterChip(selected = !useSaved, enabled = !connecting, onClick = { useSaved = false; password = ""; resetTrust() }, label = { Text("Manual") })
                        }
                        OutlinedTextField(target, { target = it; password = ""; resetTrust() }, label = { Text("user@host:port *") }, singleLine = true, enabled = !useSaved && !connecting)
                        OutlinedTextField(password, { password = it }, label = { Text(if (useSaved) "Key passphrase (if needed)" else "Password *") }, singleLine = true, enabled = !connecting,
                            visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                        Text("Shellumi checks the server identity before sending credentials.")
                    } else {
                        Text(target)
                        if (keyType.isNotBlank()) Text(keyType)
                        Text("Presented fingerprint", style = MaterialTheme.typography.labelMedium)
                        Text(observed)
                        if (mismatch) {
                            Text("Previously trusted fingerprint", style = MaterialTheme.typography.labelMedium)
                            Text(previous.orEmpty())
                            Text("Authentication blocked. This could indicate a server change or interception. Verify the new key through a trusted channel before removing the old key.", color = MaterialTheme.colorScheme.error)
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Checkbox(checked = confirmForget, onCheckedChange = { confirmForget = it }, enabled = !connecting)
                                Text("I independently verified the server change.")
                            }
                        } else {
                            Text("Compare this fingerprint with the server administrator or another trusted source. Accept it once to remember this server on this device.")
                            Text("The key is checked again before authentication.", style = MaterialTheme.typography.bodySmall)
                        }
                    }
                    if (connecting) CircularProgressIndicator()
                    if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
                }
            },
            confirmButton = {
                TextButton(enabled = foreground && !connecting && sessions.size < 6 && (!mismatch || confirmForget), onClick = {
                    if (observed.isEmpty()) checkServer()
                    else if (mismatch) {
                        val old = previous ?: return@TextButton
                        val epoch = VaultNative.epoch()
                        connecting = true
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { trust.forget(endpoint, old) }
                                if (currentForeground && VaultNative.epoch() == epoch) {
                                    resetTrust()
                                    error = "Old key removed. Connect again to verify and trust the new key."
                                }
                            } catch (e: Exception) {
                                if (e is kotlinx.coroutines.CancellationException) throw e
                                error = "Could not remove the previous trusted key."
                            } finally { connecting = false }
                        }
                    } else {
                        val pin = observed
                        val epoch = VaultNative.epoch()
                        connecting = true
                        scope.launch {
                            try {
                                withContext(Dispatchers.IO) { trust.accept(endpoint, pin) }
                                if (currentForeground && VaultNative.epoch() == epoch) launchWithPin(pin, epoch)
                            } catch (e: Exception) {
                                if (e is kotlinx.coroutines.CancellationException) throw e
                                error = "Could not save this trusted host key. No authentication was attempted."
                            } finally { connecting = false }
                        }
                    }
                }) { Text(if (observed.isEmpty()) "Connect" else if (mismatch) "Forget old key" else if (previous == observed) "Retry connection" else "Trust and connect") }
            },
            dismissButton = { TextButton(enabled = !connecting, onClick = { password = ""; connect = null }) { Text("Cancel") } })
    }
}

@Composable
private fun VaultGroupPicker(selected: String, groups: List<String>, enabled: Boolean, select: (String) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(enabled = enabled, onClick = { expanded = true }) { Text(selected.ifBlank { "No group" }) }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            DropdownMenuItem(text = { Text("No group") }, onClick = { select(""); expanded = false })
            groups.forEach { group ->
                DropdownMenuItem(text = { Text(group) }, onClick = { select(group); expanded = false })
            }
        }
    }
}

@Composable
private fun VaultIdentityPicker(selected: Long?, identities: List<JSONObject>, enabled: Boolean, select: (Long?) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val label = identities.firstOrNull { it.optLong("id") == selected }?.optString("name")
        ?: if (selected == null) "Inherit / none" else "Existing identity (unsupported)"
    Box {
        OutlinedButton(enabled = enabled, onClick = { expanded = true }) { Text(label) }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            DropdownMenuItem(text = { Text("Inherit / none") }, onClick = { select(null); expanded = false })
            identities.forEach { record ->
                DropdownMenuItem(text = { Text(record.getString("name")) }, onClick = { select(record.getLong("id")); expanded = false })
            }
        }
    }
}

@Composable
private fun EncryptedKeyImportDialog(
    token: Long,
    foreground: Boolean,
    onPicking: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    onImported: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf("") }
    var username by remember { mutableStateOf("") }
    var armored by remember { mutableStateOf<ByteArray?>(null) }
    var fingerprint by remember { mutableStateOf("") }
    var accepted by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    DisposableEffect(Unit) {
        onDispose { armored?.fill(0) }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onPicking(false)
        if (uri != null) {
            armored?.fill(0)
            armored = null
            fingerprint = ""
            accepted = false
            busy = true
            error = ""
            scope.launch {
                var buffer: ByteArray? = null
                try {
                    val result = withContext(Dispatchers.IO) {
                        val bytes = ByteArray(65537)
                        buffer = bytes
                        val count = context.contentResolver.openInputStream(uri)?.use { input ->
                            var offset = 0
                            while (offset < bytes.size) {
                                val n = input.read(bytes, offset, bytes.size - offset)
                                if (n <= 0) break
                                offset += n
                            }
                            offset
                        } ?: 0
                        if (count !in 1..65536) throw IllegalArgumentException("Unsupported key size")
                        val data = bytes.copyOf(count)
                        try {
                            val info = JSONObject(VaultNative.inspectSshKey(data))
                            if (!info.optBoolean("ok")) throw IllegalArgumentException("Unsupported key")
                            data to info.getString("fingerprint")
                        } catch (e: Exception) { data.fill(0); throw e }
                    }
                    armored = result.first
                    fingerprint = result.second
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    error = "Could not read a supported passphrase-encrypted OpenSSH key."
                } finally { buffer?.fill(0); busy = false }
            }
        }
    }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Import encrypted SSH key") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(name, { name = it }, label = { Text("Identity name *") }, singleLine = true, enabled = !busy)
                OutlinedTextField(username, { username = it }, label = { Text("Username *") }, singleLine = true, enabled = !busy)
                OutlinedButton(enabled = foreground && !busy, onClick = {
                    onPicking(true)
                    try { picker.launch(arrayOf("*/*")) }
                    catch (_: Exception) { onPicking(false); error = "File picker unavailable." }
                }) { Text(if (armored == null) "Choose private key file" else "Choose another file") }
                if (fingerprint.isNotEmpty()) {
                    Text("Public key fingerprint")
                    Text(fingerprint, style = MaterialTheme.typography.bodyMedium)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = accepted, onCheckedChange = { accepted = it }, enabled = !busy)
                        Text("I have checked this is the intended key.")
                    }
                }
                Text("Only passphrase-encrypted OpenSSH keys are supported. The original encrypted key is wrapped again by the vault. The passphrase is entered when connecting and is not saved.")
                if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
                if (busy) CircularProgressIndicator()
            }
        },
        confirmButton = {
            TextButton(enabled = foreground && !busy && accepted && armored != null && name.isNotBlank() && username.isNotBlank(), onClick = {
                val bytes = armored?.copyOf() ?: return@TextButton
                busy = true
                error = ""
                scope.launch {
                    try {
                        val result = withContext(Dispatchers.IO) {
                            try { JSONObject(VaultNative.importSshKey(token, name.trim(), username.trim(), fingerprint, bytes)) }
                            finally { bytes.fill(0) }
                        }
                        if (result.optBoolean("ok")) onImported()
                        else error = message(result.optString("error"))
                    } catch (e: Exception) {
                        if (e is kotlinx.coroutines.CancellationException) throw e
                        error = "Could not import the encrypted SSH identity."
                    } finally { bytes.fill(0); busy = false }
                }
            }) { Text("Import") }
        },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") } }
    )
}

private const val BACKUP_LIMIT = 16 * 1024 * 1024

@Composable
private fun BackupExportDialog(
    token: Long, foreground: Boolean, onPicking: (Boolean) -> Unit, onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var snapshot by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var acknowledged by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/json")) { uri ->
        onPicking(false)
        if (uri != null && snapshot.isNotEmpty()) {
            busy = true
            error = ""
            val content = snapshot
            scope.launch {
                try {
                    withContext(Dispatchers.IO) {
                        val bytes = content.toByteArray(Charsets.UTF_8)
                        try {
                            check(bytes.size <= BACKUP_LIMIT)
                            val stream = context.contentResolver.openOutputStream(uri, "w") ?: throw IllegalStateException("No output")
                            stream.use { it.write(bytes); it.flush() }
                        } finally { bytes.fill(0) }
                    }
                    saved = true
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    error = "Backup file could not be written completely. Try again."
                } finally { busy = false }
            }
        }
    }
    AlertDialog(onDismissRequest = { if (!busy) onDismiss() },
        title = { Text("Encrypted default-vault backup") },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (snapshot.isEmpty()) {
                Text("Creates a signed recovery publication using Shellumi's desktop credential-backup format. Supported inventory, saved passwords and encrypted SSH keys are included. Other vaults, cloud accounts and device enrollment are not included.")
                OutlinedTextField(password, { password = it }, label = { Text("Backup password *") }, enabled = !busy, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                OutlinedTextField(confirmation, { confirmation = it }, label = { Text("Confirm backup password *") }, enabled = !busy, singleLine = true,
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                Text("Use a strong password. The restored vault will use this password.")
            } else {
                Text("Backup verification code")
                Text(code, style = MaterialTheme.typography.bodyMedium)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = acknowledged, onCheckedChange = { acknowledged = it }, enabled = !busy)
                    Text("I have stored the code and password separately from the backup file.")
                }
                if (saved) Text("Backup file written. Keep it in a secure location.")
            }
            if (busy) CircularProgressIndicator()
            if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
        } },
        confirmButton = { TextButton(enabled = foreground && !busy && (if (snapshot.isEmpty()) password.length >= 12 && password == confirmation else acknowledged),
            onClick = {
                if (snapshot.isNotEmpty()) {
                    onPicking(true)
                    try { picker.launch("shellumi-recovery-" + code.take(12) + ".json") }
                    catch (_: Exception) { onPicking(false); error = "File picker unavailable." }
                } else {
                    val bytes = password.toByteArray(Charsets.UTF_8)
                    password = ""; confirmation = ""; busy = true; error = ""
                    scope.launch {
                        try {
                            val result = withContext(Dispatchers.IO) {
                                try { JSONObject(VaultNative.exportBackup(token, bytes)) }
                                finally { bytes.fill(0) }
                            }
                            if (result.optBoolean("ok")) {
                                snapshot = result.getString("snapshot")
                                code = result.getString("code")
                            } else error = message(result.optString("error"))
                        } catch (e: Exception) {
                            if (e is kotlinx.coroutines.CancellationException) throw e
                            error = "Could not prepare backup."
                        } finally { bytes.fill(0); busy = false }
                    }
                }
            }) { Text(if (snapshot.isEmpty()) "Prepare backup" else "Save file") } },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text(if (saved) "Done" else "Cancel") } })
}

@Composable
private fun BackupRestoreDialog(
    foreground: Boolean, onPicking: (Boolean) -> Unit, onDismiss: () -> Unit,
    onRestore: (ByteArray, String, String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var bytes by remember { mutableStateOf<ByteArray?>(null) }
    var publication by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    DisposableEffect(Unit) { onDispose { bytes?.fill(0) } }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onPicking(false)
        if (uri != null) {
            busy = true
            bytes?.fill(0)
            bytes = null
            error = ""
            scope.launch {
                var buffer: ByteArray? = null
                try {
                    val selected = withContext(Dispatchers.IO) {
                        val inputBuffer = ByteArray(BACKUP_LIMIT + 1)
                        buffer = inputBuffer
                        val count = context.contentResolver.openInputStream(uri)?.use { input ->
                            var offset = 0
                            while (offset < inputBuffer.size) {
                                val n = input.read(inputBuffer, offset, inputBuffer.size - offset)
                                if (n <= 0) break
                                offset += n
                            }
                            offset
                        } ?: 0
                        require(count in 1..BACKUP_LIMIT)
                        inputBuffer.copyOf(count)
                    }
                    bytes = selected
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    error = "Could not read the backup file (maximum 16 MiB)."
                } finally { buffer?.fill(0); busy = false }
            }
        }
    }
    AlertDialog(onDismissRequest = { if (!busy) onDismiss() }, title = { Text("Restore encrypted backup") },
        text = { Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Fresh default vault only. Select the signed recovery file and enter its verification code from your trusted backup record, not from the file.")
            OutlinedButton(enabled = foreground && !busy, onClick = {
                onPicking(true)
                try { picker.launch(arrayOf("*/*")) }
                catch (_: Exception) { onPicking(false); error = "File picker unavailable." }
            }) { Text(if (bytes == null) "Choose backup file" else "Choose another file") }
            OutlinedTextField(publication, { publication = it }, label = { Text("64-character verification code *") }, singleLine = true, enabled = !busy)
            OutlinedTextField(password, { password = it }, label = { Text("Backup password *") }, singleLine = true, enabled = !busy,
                visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
            if (busy) CircularProgressIndicator()
            if (error.isNotBlank()) Text(error, color = MaterialTheme.colorScheme.error)
        } },
        confirmButton = { TextButton(enabled = foreground && !busy && bytes != null && publication.trim().matches(Regex("[0-9a-f]{64}")) && password.isNotEmpty(),
            onClick = {
                val payload = bytes?.copyOf() ?: return@TextButton
                val secret = password
                password = ""
                onRestore(payload, publication.trim(), secret)
            }) { Text("Verify and restore") } },
        dismissButton = { TextButton(enabled = !busy, onClick = onDismiss) { Text("Cancel") } })
}

@Composable
private fun DeviceUnlockOption(checked: Boolean, enabled: Boolean, methods: String, onChange: (Boolean) -> Unit) {
    Column {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = checked && enabled, onCheckedChange = onChange, enabled = enabled)
            Text("Enable device security unlock")
        }
        Text(if (enabled) methods + ". Optional, device-local. Keep the vault password and recovery code."
            else "Set up a supported screen lock or strong biometric in Android settings to enable this option.",
            style = MaterialTheme.typography.bodySmall)
    }
}
