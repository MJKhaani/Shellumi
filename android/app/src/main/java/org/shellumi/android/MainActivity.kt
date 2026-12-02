package org.shellumi.android

import android.app.Activity
import android.app.KeyguardManager
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.TextFieldValue
import androidx.compose.ui.input.key.*
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.coroutines.launch
import org.json.JSONObject

class MainActivity : ComponentActivity() {
    private var foreground by mutableStateOf(false)
    private var access by mutableStateOf(AppAccess.SETUP)
    private var accessNotice by mutableStateOf("")
    private var authPending by mutableStateOf(false)
    private var lockEnabled = false
    private var configuringLock = false
    private val preferences by lazy { getSharedPreferences("shellumi-onboarding-v1", MODE_PRIVATE) }
    private val deviceSecurity by lazy { getSystemService(KeyguardManager::class.java) }
    private val credentialPrompt = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        authPending = false
        val setup = configuringLock
        configuringLock = false
        if (result.resultCode == Activity.RESULT_OK && deviceSecurity.isDeviceSecure) {
            val permitted = if (setup && access == AppAccess.SETUP) saveSetup(true)
                else access == AppAccess.LOCKED && lockEnabled && preferences.getBoolean("completed", false)
            if (permitted) { accessNotice = ""; access = AppAccess.OPEN }
            else accessNotice = "Authentication context expired. Try again."
        } else accessNotice = "Device authentication was canceled or unavailable. Shellumi remains locked."
    }

    private fun saveSetup(enableLock: Boolean): Boolean {
        if (!preferences.edit().putBoolean("device_lock", enableLock).putBoolean("completed", true).commit()) {
            accessNotice = "Could not save setup. Try again."
            return false
        }
        lockEnabled = enableLock
        return true
    }

    @Suppress("DEPRECATION")
    private fun requestUnlock(setup: Boolean) {
        if (authPending) return
        if (!deviceSecurity.isDeviceSecure) {
            accessNotice = "Configure a PIN, pattern or password in Android settings first."
            return
        }
        val intent = deviceSecurity.createConfirmDeviceCredentialIntent("Unlock Shellumi", "Confirm your Android device credential")
        if (intent == null) { accessNotice = "Device authentication unavailable."; return }
        if (setup && access == AppAccess.OPEN) { closeNative(); access = AppAccess.SETUP }
        configuringLock = setup
        authPending = true
        accessNotice = ""
        try { credentialPrompt.launch(intent) }
        catch (_: Exception) { authPending = false; configuringLock = false; accessNotice = "Could not open device authentication." }
    }

    private fun lockApp() {
        pickerPending = false
        retainingPicker = false
        closeNative()
        if (lockEnabled) access = AppAccess.LOCKED
    }
    private var retainingPicker by mutableStateOf(false)
    private var pickerPending = false
    private val pickerHandler = Handler(Looper.getMainLooper())
    private val pickerExpiry = Runnable { lockApp() }

    private fun pickerChanged(active: Boolean) { pickerPending = active }
    private fun closeNative() {
        try { NativeBridge.stopAll() } catch (_: LinkageError) {
            Log.e("Shellumi", "event=native_stop_unavailable")
        }
    }
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        lockEnabled = preferences.getBoolean("device_lock", false)
        access = if (!preferences.getBoolean("completed", false)) AppAccess.SETUP
            else if (lockEnabled) AppAccess.LOCKED else AppAccess.OPEN
        val nativeReady = try { NativeBridge.snapshot(0, false); true }
        catch (_: LinkageError) {
            Log.e("Shellumi", "event=native_library_unavailable")
            false
        }
        setContent {
            MaterialTheme(colorScheme = darkColorScheme(
                primary = Color(0xFF79E3BA), background = Color(0xFF11191F),
                surface = Color(0xFF1B272F)
            )) {
                Surface(Modifier.fillMaxSize()) {
                    if (nativeReady && access != AppAccess.OPEN) {
                        AccessScreen(access, accessNotice, authPending,
                            onEnable = { requestUnlock(true) },
                            onSkip = { if (!authPending && access == AppAccess.SETUP && saveSetup(false)) access = AppAccess.OPEN },
                            onUnlock = { requestUnlock(false) })
                    } else if (nativeReady) {
                        val store = remember { HostStore(applicationContext) }
                        val identities = remember { IdentityStore(applicationContext) }
                        ShellumiApp(store, identities, foreground, retainingPicker, ::pickerChanged, lockEnabled,
                            onLock = { lockApp() }, onEnableLock = { requestUnlock(true) })
                    }
                    else Text("Native engine could not load. Reinstall a complete APK.",
                        Modifier.safeDrawingPadding().padding(24.dp))
                }
            }
        }
    }
    override fun onStart() {
        super.onStart()
        pickerHandler.removeCallbacks(pickerExpiry)
        foreground = true
        retainingPicker = false
    }
    override fun onStop() {
        retainingPicker = pickerPending
        foreground = false
        if (retainingPicker) pickerHandler.postDelayed(pickerExpiry, 120_000L)
        else lockApp()
        super.onStop()
    }
    override fun onDestroy() {
        pickerHandler.removeCallbacks(pickerExpiry)
        closeNative()
        super.onDestroy()
    }
}

internal data class SessionStatus(
    val state: String = "idle",
    val message: String = "",
    val fingerprint: String = "",
    val frame: TerminalFrame? = null,
    val hostKeyType: String = "",
    val browser: BrowserFrame? = null
) {
    val running get() = state == "connected" || state == "connecting"
    companion object {
        fun read(id: Long, includeFrame: Boolean): SessionStatus {
            val o = JSONObject(NativeBridge.snapshot(id, includeFrame))
            return SessionStatus(o.getString("state"), o.getString("message"),
                o.getString("fingerprint"), o.optJSONObject("frame")?.let { TerminalFrame.parse(it) }, o.optString("host_key_type"), o.optJSONObject("browser")?.let { BrowserFrame.parse(it) })
        }
    }
}

private data class SessionTab(val id: Long, val label: String, val target: String, val sftp: Boolean)
private const val MAX_SESSIONS = 6

@Composable
private fun ShellumiApp(store: HostStore, identities: IdentityStore, foreground: Boolean, retainingPicker: Boolean, onPicking: (Boolean) -> Unit,
                        lockEnabled: Boolean, onLock: () -> Unit, onEnableLock: () -> Unit) {
    val scope = rememberCoroutineScope()
    var inventory by remember { mutableStateOf(Inventory()) }
    val hosts = inventory.hosts
    var groupEditor by remember { mutableStateOf<HostGroup?>(null) }
    var securityDialog by remember { mutableStateOf(false) }
    var deletingGroup by remember { mutableStateOf<HostGroup?>(null) }
    var groupFilter by remember { mutableStateOf<String?>(null) }
    var identityLabels by remember { mutableStateOf(emptyList<IdentityLabel>()) }
    var identityReadFailed by remember { mutableStateOf(false) }
    var loaded by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }
    var search by remember { mutableStateOf("") }
    var editor by remember { mutableStateOf<Host?>(null) }
    var connect by remember { mutableStateOf<Host?>(null) }
    var deleting by remember { mutableStateOf<Host?>(null) }
    var tabs by remember { mutableStateOf(emptyList<SessionTab>()) }
    var selected by remember { mutableStateOf<Long?>(null) }
    var statuses by remember { mutableStateOf(emptyMap<Long, SessionStatus>()) }
    var localVersion by remember { mutableIntStateOf(0) }

    LaunchedEffect(localVersion) {
        try {
            inventory = withContext(Dispatchers.IO) { store.loadInventory() }
            loaded = true
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Log.e("Shellumi", "event=inventory_load_failed")
            notice = "Encrypted inventory could not be opened. Existing data was not overwritten."
            loaded = false
        }
    }
    LaunchedEffect(foreground, editor, groupEditor, connect) {
        if (foreground) {
            try {
                identityLabels = withContext(Dispatchers.IO) { identities.labels() }
                identityReadFailed = false
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                identityReadFailed = true
                identityLabels = emptyList()
            }
        }
    }
    LaunchedEffect(foreground, retainingPicker, tabs, selected) {
        if (!foreground) {
            if (retainingPicker) return@LaunchedEffect
            connect = null
            editor = null
            groupEditor = null
            deleting = null
            deletingGroup = null
            tabs = emptyList()
            selected = null
            statuses = emptyMap()
            return@LaunchedEffect
        }
        while (true) {
            val ids = tabs.map { it.id }
            val activeId = selected
            val result = withContext(Dispatchers.Default) {
                ids.associateWith { SessionStatus.read(it, it == activeId) }
            }
            statuses = result
            delay(if (activeId != null) 80 else 350)
        }
    }

    fun close(id: Long) {
        NativeBridge.stop(id)
        tabs = tabs.filterNot { it.id == id }
        statuses = statuses - id
        if (selected == id) selected = tabs.lastOrNull()?.id
    }

    fun persist(next: Inventory, onSuccess: () -> Unit) {
        if (!loaded || saving) return
        saving = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { store.saveInventory(next) }
                inventory = next
                notice = ""
                onSuccess()
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                Log.e("Shellumi", "event=inventory_save_failed")
                notice = "Could not save encrypted inventory. Previous data remains intact."
            } finally { saving = false }
        }
    }

    BackHandler(selected != null) { selected = null }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(12.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Shellumi", style = MaterialTheme.typography.headlineMedium)
            if (selected != null) TextButton(onClick = { selected = null }) { Text("Hosts") }
            else TextButton(onClick = { editor = Host(name = "", target = "", pin = "", groupId = groupFilter) },
                enabled = loaded && !saving) { Text("+ Host") }
        }
        if (tabs.isNotEmpty()) {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                tabs.forEach { tab ->
                    FilterChip(selected = selected == tab.id, onClick = { selected = tab.id },
                        label = { Text(tab.label.take(24) + " · " + (statuses[tab.id]?.state ?: "connecting")) })
                }
            }
        }
        selected?.let { id ->
            val tab = tabs.firstOrNull { it.id == id }
            if (tab != null) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                    Text(tab.target, modifier = Modifier.weight(1f), style = MaterialTheme.typography.labelMedium)
                    TextButton(onClick = { close(id) }) { Text("Close session") }
                }
                key(id) {
                    val status = statuses[id] ?: SessionStatus("connecting", "Negotiating SSH")
                    if (tab.sftp) SftpScreen(id, status, onPicking) else TerminalScreen(id, status)
                }
                return@Column
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(enabled = loaded && !saving, onClick = { groupEditor = HostGroup(name = "", parentId = groupFilter) }) { Text("+ Group") }
            TextButton(enabled = groupFilter != null, onClick = { groupFilter = null }) { Text("All hosts") }
            TextButton(onClick = { securityDialog = true }) { Text("Security") }
        }
        Text("LOCAL INVENTORY  •  ANDROID ALPHA", color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelMedium)
        if (notice.isNotEmpty()) {
            Text(notice, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(vertical = 8.dp))
            if (!loaded) TextButton(onClick = { localVersion++ }) { Text("Retry loading") }
        }
        Button(onClick = { connect = Host(name = "Quick Connect", target = "", pin = "") },
            enabled = tabs.size < MAX_SESSIONS, modifier = Modifier.fillMaxWidth()) { Text("Quick connect") }
        if (tabs.size >= MAX_SESSIONS) Text("Session limit reached. Close a tab to connect again.")
        OutlinedTextField(search, { search = it }, label = { Text("Search hosts or groups") },
            singleLine = true, modifier = Modifier.fillMaxWidth())
        if (!loaded) {
            if (notice.isEmpty()) CircularProgressIndicator(Modifier.padding(16.dp))
        } else {
            val visibleIds = groupFilter?.let { inventory.descendants(it) }
            val visibleGroups = inventory.groups.filter {
                (visibleIds == null || it.id in visibleIds) &&
                    (search.isBlank() || inventory.groupPath(it.id).contains(search, true))
            }.sortedBy { inventory.groupPath(it.id).lowercase() }
            val groups = hosts.filter {
                (visibleIds == null || it.groupId in visibleIds) &&
                    (it.name.contains(search, true) || it.target.contains(search, true) ||
                        inventory.groupPath(it.groupId).contains(search, true))
            }.groupBy { it.groupId }.entries.sortedBy { inventory.groupPath(it.key).lowercase() }
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(vertical = 12.dp)) {
                if (groupFilter != null) item { Text("Group: " + inventory.groupPath(groupFilter), color = MaterialTheme.colorScheme.primary) }
                items(visibleGroups, key = { "group-" + it.id }) { group ->
                    ElevatedCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(10.dp)) {
                            Text(inventory.groupPath(group.id), style = MaterialTheme.typography.titleSmall)
                            Row(Modifier.horizontalScroll(rememberScrollState())) {
                                TextButton(onClick = { groupFilter = group.id }) { Text("Open") }
                                TextButton(enabled = !saving, onClick = { groupEditor = group }) { Text("Edit") }
                                TextButton(enabled = !saving, onClick = { deletingGroup = group }) { Text("Delete") }
                            }
                        }
                    }
                }
                if (groups.isEmpty()) item {
                    Text("No matching hosts. Add a host or use Quick connect.",
                        modifier = Modifier.padding(12.dp))
                }
                groups.forEach { (group, entries) ->
                    item { Text(inventory.groupPath(group).ifBlank { "Ungrouped" }, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary) }
                    items(entries.sortedBy { it.name }, key = { it.id }) { host ->
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(host.name, style = MaterialTheme.typography.titleMedium)
                                Text(host.target, style = MaterialTheme.typography.bodyMedium)
                                inventory.inheritedIdentity(host)?.let { id ->
                                    Text("SSH identity: " + (identityLabels.firstOrNull { it.id == id }?.name ?: "Unavailable"), style = MaterialTheme.typography.labelSmall)
                                }
                                Text(if (host.pin.isBlank()) "Host key not configured" else "Pinned host key",
                                    style = MaterialTheme.typography.labelSmall)
                                Row(Modifier.horizontalScroll(rememberScrollState())) {
                                    TextButton(enabled = tabs.size < MAX_SESSIONS, onClick = { connect = host }) { Text("Connect") }
                                    TextButton(enabled = !saving, onClick = { editor = host }) { Text("Edit") }
                                    TextButton(enabled = !saving, onClick = { deleting = host }) { Text("Delete") }
                                }
                            }
                        }
                    }
                }
            }
        }
        Text("Passwords are not saved. Sessions close when the app leaves the foreground, except a two-minute file-picker grace period.",
            style = MaterialTheme.typography.bodySmall)
    }

    if (securityDialog) {
        AlertDialog(onDismissRequest = { securityDialog = false }, title = { Text("App security") },
            text = { Text(if (lockEnabled) "Device credential lock is enabled. Locking closes every active session."
                else "Enable device credential lock to protect access when the app is backgrounded. This does not add a separate vault password or change encrypted storage.") },
            confirmButton = { TextButton(onClick = {
                securityDialog = false
                if (lockEnabled) onLock() else onEnableLock()
            }) { Text(if (lockEnabled) "Lock now" else "Enable lock") } },
            dismissButton = { TextButton(onClick = { securityDialog = false }) { Text("Cancel") } })
    }
    editor?.let { host ->
        HostEditor(host, inventory, identityLabels, identityReadFailed, saving, { if (!saving) editor = null }) { updated ->
            persist(inventory.copy(hosts = hosts.filterNot { it.id == updated.id } + updated)) { editor = null }
        }
    }
    groupEditor?.let { group ->
        GroupEditor(group, inventory, identityLabels, identityReadFailed, saving, { if (!saving) groupEditor = null }) { updated ->
            persist(inventory.putGroup(updated)) { groupEditor = null }
        }
    }
    deletingGroup?.let { group ->
        val empty = inventory.groups.none { it.parentId == group.id } && hosts.none { it.groupId == group.id }
        AlertDialog(onDismissRequest = { if (!saving) deletingGroup = null },
            title = { Text("Delete group?") },
            text = { Text(if (empty) inventory.groupPath(group.id) else "Move hosts and subgroups out of this group first.") },
            confirmButton = { TextButton(enabled = empty && !saving, onClick = {
                persist(inventory.removeGroup(group.id)) {
                    if (groupFilter == group.id) groupFilter = null
                    deletingGroup = null
                }
            }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deletingGroup = null }) { Text("Cancel") } })
    }
    deleting?.let { host ->
        AlertDialog(onDismissRequest = { if (!saving) deleting = null },
            title = { Text("Delete host?") }, text = { Text(host.name) },
            confirmButton = { TextButton(enabled = !saving, onClick = {
                persist(inventory.copy(hosts = hosts.filterNot { it.id == host.id })) { deleting = null }
            }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deleting = null }) { Text("Cancel") } })
    }
    connect?.let { host ->
        ConnectDialog(host, identities, inventory.inheritedIdentity(host), onPicking = onPicking, onDismiss = { connect = null }) { target, pin, password, privateKey, sftp ->
            val bytes = password.toByteArray(Charsets.UTF_8)
            val id = try { NativeBridge.start(target, pin, bytes, privateKey, sftp, 80, 24) } finally { bytes.fill(0) }
            if (id > 0) {
                val label = if (host.name == "Quick Connect") target else host.name
                tabs = tabs + SessionTab(id, if (sftp) "$label · Files" else label, target, sftp)
                statuses = statuses + (id to SessionStatus("connecting", "Negotiating SSH"))
                connect = null
                selected = id
            } else Log.w("Shellumi", "event=session_start_rejected")
            id > 0
        }
    }
}

private fun validTarget(value: String): Boolean =
    value.length <= 1024 && JSONObject(NativeBridge.validate(value)).optBoolean("ok")

internal fun validPinShape(value: String): Boolean =
    value.isEmpty() || Regex("SHA256:[A-Za-z0-9+/]{43}").matches(value)

@Composable
private fun HostEditor(host: Host, inventory: Inventory, identities: List<IdentityLabel>, identityReadFailed: Boolean, busy: Boolean, dismiss: () -> Unit, save: (Host) -> Unit) {
    var name by remember(host.id) { mutableStateOf(host.name) }
    var target by remember(host.id) { mutableStateOf(host.target) }
    var pin by remember(host.id) { mutableStateOf(host.pin) }
    var group by remember(host.id) { mutableStateOf(host.groupId) }
    var identity by remember(host.id) { mutableStateOf(host.identityId) }
    var disableInherited by remember(host.id) { mutableStateOf(host.disableInheritedIdentity) }
    var error by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = dismiss, title = { Text("Host") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            OutlinedTextField(name, { name = it }, label = { Text("Name *") }, singleLine = true)
            OutlinedTextField(target, { if (target != it) pin = ""; target = it }, label = { Text("user@host:port *") }, singleLine = true)
            ChoiceField("Group", group, inventory.groups.sortedBy { inventory.groupPath(it.id) }.map { it.id to inventory.groupPath(it.id) }, "Ungrouped") { group = it }
            ChoiceField("SSH identity", identity, identities.map { it.id to it.name }, "Use group identity") {
                identity = it
                disableInherited = false
            }
            if (identity == null) Row {
                Checkbox(checked = disableInherited, onCheckedChange = { disableInherited = it })
                Text("Use password / manual credentials instead of group identity")
            }
            if (identityReadFailed) Text("Saved identity store unavailable; existing references retained.")
            OutlinedTextField(pin, { pin = it }, label = { Text("SHA256 host fingerprint") }, singleLine = true)
            Text("A blank pin permits discovery only. Verify a fingerprint independently before saving it.")
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
    }, confirmButton = {
        TextButton(enabled = !busy, onClick = {
            if (!Inventory.validName(name.trim()) || !validTarget(target.trim()) || !validPinShape(pin.trim()))
                error = "Enter a valid name, destination and optional SHA256 fingerprint."
            else save(host.copy(name = name.trim(), target = target.trim(), pin = pin.trim(), group = "", groupId = group, identityId = identity, disableInheritedIdentity = disableInherited))
        }) { Text("Save") }
    }, dismissButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("Cancel") } })
}

@Composable
private fun ConnectDialog(
    host: Host,
    identities: IdentityStore,
    preferredIdentity: String?,
    onPicking: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    start: (String, String, String, ByteArray, Boolean) -> Boolean
) {
    var target by remember { mutableStateOf(host.target) }
    var pin by remember { mutableStateOf(host.pin) }
    var password by remember { mutableStateOf("") }
    var keyMode by remember { mutableStateOf(preferredIdentity != null) }
    var sftp by remember { mutableStateOf(false) }
    var privateKey by remember { mutableStateOf(ByteArray(0)) }
    var savedLabel by remember { mutableStateOf<IdentityLabel?>(null) }
    var preferredPending by remember { mutableStateOf(preferredIdentity != null) }
    var labels by remember { mutableStateOf(emptyList<IdentityLabel>()) }
    var manageKeys by remember { mutableStateOf(false) }
    var saveKey by remember { mutableStateOf(false) }
    var identityName by remember { mutableStateOf("") }
    var deleteKey by remember { mutableStateOf<IdentityLabel?>(null) }
    var loading by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    fun clearKey() { privateKey.fill(0); privateKey = ByteArray(0); savedLabel = null }
    DisposableEffect(Unit) { onDispose { privateKey.fill(0); onPicking(false) } }
    suspend fun reloadLabels() { labels = withContext(Dispatchers.IO) { identities.labels() } }
    fun identityTask(task: suspend () -> Unit) {
        if (loading) return
        loading = true
        scope.launch {
            try { task(); error = "" }
            catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                Log.e("Shellumi", "event=identity_operation_failed")
                error = "Identity operation failed. Check name, storage and key availability."
            } finally { loading = false }
        }
    }
    LaunchedEffect(preferredIdentity, pin) {
        if (preferredPending && preferredIdentity != null && validPinShape(pin.trim()) && pin.isNotBlank()) {
            preferredPending = false
            identityTask {
                reloadLabels()
                val label = labels.firstOrNull { it.id == preferredIdentity }
                    ?: throw IllegalStateException("Assigned identity unavailable")
                withContext(Dispatchers.IO) {
                    val bytes = identities.load(label.id)
                    try {
                        withContext(Dispatchers.Main) {
                            clearKey()
                            privateKey = bytes.copyOf()
                            savedLabel = label
                        }
                    } finally { bytes.fill(0) }
                }
            }
        }
    }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onPicking(false)
        if (uri != null) {
            loading = true
            scope.launch {
                try {
                    val bytes = withContext(Dispatchers.IO) {
                        context.contentResolver.openInputStream(uri)?.use { stream ->
                            val buffer = ByteArray(256 * 1024 + 1)
                            try {
                                var size = 0
                                while (size < buffer.size) {
                                    val n = stream.read(buffer, size, buffer.size - size)
                                    if (n <= 0) break
                                    size += n
                                }
                                require(size in 1..256 * 1024)
                                buffer.copyOf(size)
                            } finally { buffer.fill(0) }
                        } ?: throw IllegalArgumentException("No key data")
                    }
                    clearKey()
                    privateKey = bytes
                    error = ""
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    Log.e("Shellumi", "event=private_key_read_failed")
                    clearKey()
                    error = "Cannot read key file (maximum 256 KiB)."
                } finally { loading = false }
            }
        }
    }
    fun dismiss() { password = ""; clearKey(); onDismiss() }
    AlertDialog(onDismissRequest = { if (!loading) dismiss() }, title = { Text("SSH connection") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(selected = !sftp, onClick = { sftp = false }, label = { Text("Terminal") })
                FilterChip(selected = sftp, onClick = { sftp = true }, label = { Text("SFTP files") })
            }
            OutlinedTextField(target, { target = it; pin = ""; password = ""; preferredPending = false; clearKey() },
                label = { Text("user@host:port *") }, enabled = !loading, singleLine = true)
            OutlinedTextField(pin, { pin = it; password = ""; if (it.isBlank()) clearKey() },
                label = { Text("Verified SHA256 host fingerprint") }, enabled = !loading, singleLine = true)
            if (pin.isBlank()) Text("Discovery only: the connection will stop before authentication and show the fingerprint.")
            else {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(selected = !keyMode, enabled = !loading, onClick = { keyMode = false; preferredPending = false; clearKey(); password = "" }, label = { Text("Password") })
                    FilterChip(selected = keyMode, enabled = !loading, onClick = { keyMode = true; password = "" }, label = { Text("Private key") })
                }
                if (keyMode) {
                    OutlinedButton(enabled = !loading, onClick = {
                        password = ""
                        clearKey()
                        onPicking(true)
                        try { picker.launch(arrayOf("*/*")) }
                        catch (_: Exception) {
                            onPicking(false)
                            error = "Document picker could not be opened."
                        }
                    }) { Text(if (loading) "Reading key..." else if (privateKey.isNotEmpty()) "Replace selected key" else "Select private key file") }
                    if (preferredIdentity != null && privateKey.isEmpty()) Text("Assigned identity not loaded. Select a saved key or explicitly switch to password.")
                    Text(savedLabel?.let { "Saved identity: " + it.name } ?:
                        if (privateKey.isNotEmpty()) "Key loaded in memory. Not saved." else "Select PEM or OpenSSH private key.")
                    TextButton(enabled = !loading, onClick = {
                        identityTask { reloadLabels(); manageKeys = true }
                    }) { Text("Saved identities") }
                    if (privateKey.isNotEmpty() && savedLabel == null) {
                        TextButton(enabled = !loading, onClick = { identityName = ""; saveKey = true }) { Text("Save as identity") }
                    }
                }
                OutlinedTextField(password, { password = it },
                    label = { Text(if (keyMode) "Key passphrase (optional)" else "SSH password *") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), singleLine = true)
            }
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
    }, confirmButton = {
        TextButton(enabled = !loading, onClick = {
            if (!validTarget(target.trim()) || !validPinShape(pin.trim()) ||
                (pin.isNotBlank() && (if (keyMode) privateKey.isEmpty() else password.isEmpty()))) {
                error = "Check destination, fingerprint and credentials."
            } else {
                if (!start(target.trim(), pin.trim(), if (pin.isBlank()) "" else password,
                        if (pin.isNotBlank() && keyMode) privateKey else ByteArray(0), sftp))
                    error = "Session limit reached or a closing connection is still stopping."
                password = ""
                clearKey()
            }
        }) { Text(if (pin.isBlank()) "Discover key" else "Connect") }
    }, dismissButton = { TextButton(enabled = !loading, onClick = { dismiss() }) { Text("Cancel") } })
    if (manageKeys) {
        AlertDialog(onDismissRequest = { if (!loading) manageKeys = false },
            title = { Text("Saved SSH identities") },
            text = { Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                if (labels.isEmpty()) Text("No saved identities. Select a key file and save it first.")
                labels.forEach { label ->
                    Row(Modifier.fillMaxWidth()) {
                        TextButton(enabled = !loading, modifier = Modifier.weight(1f), onClick = {
                            identityTask {
                                withContext(Dispatchers.IO) {
                                    val bytes = identities.load(label.id)
                                    try {
                                        withContext(Dispatchers.Main) {
                                            clearKey()
                                            privateKey = bytes.copyOf()
                                        }
                                    } finally { bytes.fill(0) }
                                }
                                savedLabel = label
                                password = ""
                                manageKeys = false
                            }
                        }) { Text(label.name) }
                        TextButton(enabled = !loading, onClick = { deleteKey = label }) { Text("Delete") }
                    }
                }
                Text("Keys are encrypted on this device only. Passphrases are never saved.")
            } },
            confirmButton = { TextButton(enabled = !loading, onClick = { manageKeys = false }) { Text("Close") } })
    }
    if (saveKey) {
        AlertDialog(onDismissRequest = { if (!loading) saveKey = false },
            title = { Text("Save private-key identity?") },
            text = { Column {
                Text("The key will be encrypted using Android Keystore. It will be available to anyone who can open this app on your unlocked device. No separate biometric or vault-password gate yet.")
                OutlinedTextField(identityName, { identityName = it }, label = { Text("Identity name") }, singleLine = true)
            } },
            confirmButton = { TextButton(enabled = !loading && IdentityStore.validLabel(identityName.trim()), onClick = {
                identityTask {
                    val bytes = privateKey.copyOf()
                    try {
                        savedLabel = withContext(Dispatchers.IO) { identities.save(identityName.trim(), bytes) }
                        saveKey = false
                    } finally { bytes.fill(0) }
                }
            }) { Text("Save encrypted key") } },
            dismissButton = { TextButton(enabled = !loading, onClick = { saveKey = false }) { Text("Cancel") } })
    }
    deleteKey?.let { label ->
        AlertDialog(onDismissRequest = { if (!loading) deleteKey = null },
            title = { Text("Delete saved identity?") },
            text = { Text("Remove " + label.name + " from this device. Existing SSH sessions are not affected.") },
            confirmButton = { TextButton(enabled = !loading, onClick = {
                identityTask {
                    withContext(Dispatchers.IO) { identities.delete(label.id) }
                    if (savedLabel?.id == label.id) { clearKey(); password = "" }
                    deleteKey = null
                    reloadLabels()
                }
            }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !loading, onClick = { deleteKey = null }) { Text("Cancel") } })
    }
}

@Composable
private fun ColumnScope.TerminalScreen(id: Long, status: SessionStatus) {
    var input by remember { mutableStateOf(TextFieldValue("")) }
    var inputError by remember { mutableStateOf("") }
    var hidden by remember { mutableStateOf(true) }
    var live by remember { mutableStateOf(true) }
    var ctrl by remember { mutableStateOf(false) }
    var alt by remember { mutableStateOf(false) }
    var history by remember { mutableStateOf(false) }
    var confirmPaste by remember { mutableStateOf(false) }
    var pasteText by remember { mutableStateOf("") }
    val clipboard = LocalClipboardManager.current
    val connected = status.state == "connected"
    LaunchedEffect(connected) {
        if (!connected) { input = TextFieldValue(""); ctrl = false; alt = false; pasteText = ""; confirmPaste = false }
    }
    fun result(ok: Boolean): Boolean {
        inputError = if (ok) "" else "Input not sent. Session busy or closed."
        return ok
    }
    fun send(bytes: ByteArray): Boolean {
        return try { result(NativeBridge.send(id, bytes)) } finally { bytes.fill(0) }
    }
    fun key(name: String): Boolean {
        val mods = (if (ctrl) 1 else 0) or (if (alt) 2 else 0)
        val ok = result(NativeBridge.key(id, name, mods))
        if (ok) { ctrl = false; alt = false }
        return ok
    }
    fun sendText(text: String): Boolean {
        if (text.isEmpty()) return true
        if (text.any { it.isISOControl() }) {
            inputError = "Use Paste to confirm text containing line breaks or control characters."
            return false
        }
        if (ctrl || alt) {
            if (text.length != 1 || text[0].code > 127) {
                inputError = "Use one ASCII character with Ctrl or Alt."
                return false
            }
            return key(text)
        }
        return send(text.toByteArray())
    }
    Text(status.message, color = if (status.state == "error") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
    if (!connected && status.fingerprint.isNotBlank()) {
        Text("Observed " + status.hostKeyType + " fingerprint (not automatically trusted):", style = MaterialTheme.typography.labelMedium)
        Text(status.fingerprint, fontFamily = FontFamily.Monospace)
        TextButton(onClick = { clipboard.setText(androidx.compose.ui.text.AnnotatedString(status.fingerprint)) }) { Text("Copy fingerprint") }
    }
    BoxWithConstraints(Modifier.weight(1f).fillMaxWidth().padding(vertical = 8.dp)) {
        val metrics = terminalMetrics()
        val cols = ((maxWidth.value - 12) / metrics.cellWidthDp).toInt().coerceIn(20, 200)
        val rows = ((maxHeight.value - 12) / metrics.lineHeightDp).toInt().coerceIn(5, 100)
        LaunchedEffect(cols, rows, connected) {
            if (connected) {
                delay(120)
                if (!NativeBridge.resize(id, cols, rows)) inputError = "Terminal resize not queued."
            }
        }
        TerminalViewport(status.frame, history, metrics, Modifier.fillMaxSize())
    }
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        FilterChip(selected = ctrl, onClick = { ctrl = !ctrl }, enabled = connected, label = { Text("Ctrl") })
        FilterChip(selected = alt, onClick = { alt = !alt }, enabled = connected, label = { Text("Alt") })
        listOf("Esc" to "esc", "Tab" to "tab", "↑" to "up", "↓" to "down", "←" to "left",
            "→" to "right", "Home" to "home", "End" to "end", "PgUp" to "pgup", "PgDn" to "pgdn",
            "Del" to "delete", "⌫" to "backspace", "Enter" to "enter", "|" to "|", "~" to "~").forEach { (label, name) ->
            OutlinedButton(enabled = connected, onClick = { key(name) }) { Text(label) }
        }
    }
    OutlinedTextField(input, { next ->
        if (next.text.length <= 2048) {
            if (next.composition == null && next.text.any { it.isISOControl() }) {
                pasteText = next.text
                confirmPaste = true
                input = TextFieldValue("")
            } else {
            input = next
            if (live && next.composition == null && next.text.isNotEmpty() && sendText(next.text)) input = TextFieldValue("")
            }
        }
    }, modifier = Modifier.fillMaxWidth().onPreviewKeyEvent { event ->
        if (!connected || event.type != KeyEventType.KeyDown) false
        else {
            val name = when (event.key) {
                Key.Enter -> "enter"
                Key.Tab -> "tab"
                Key.Escape -> "esc"
                Key.DirectionUp -> "up"
                Key.DirectionDown -> "down"
                Key.DirectionLeft -> "left"
                Key.DirectionRight -> "right"
                Key.Backspace -> if (input.text.isEmpty()) "backspace" else null
                else -> null
            }
            if (name != null) {
                if (name == "enter" && input.text.isNotEmpty()) {
                    if (sendText(input.text)) { input = TextFieldValue(""); key("enter") }
                } else key(name)
                true
            } else false
        }
    }, enabled = connected, singleLine = true,
        label = { Text(if (live) "Live keyboard" else "Buffered terminal input") },
        visualTransformation = if (hidden) PasswordVisualTransformation() else VisualTransformation.None,
        keyboardOptions = KeyboardOptions(keyboardType = if (hidden) KeyboardType.Password else KeyboardType.Text,
            imeAction = ImeAction.Send),
        keyboardActions = KeyboardActions(onSend = {
            if (sendText(input.text)) { input = TextFieldValue(""); key("enter") }
        }))
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        FilterChip(selected = live, onClick = { live = !live }, label = { Text(if (live) "Live" else "Buffered") })
        FilterChip(selected = history, onClick = { history = !history }, label = { Text("History") })
        TextButton(onClick = { hidden = !hidden }) { Text(if (hidden) "Show input" else "Hide input") }
        TextButton(enabled = connected && input.text.isNotEmpty(), onClick = {
            if (sendText(input.text)) input = TextFieldValue("")
        }) { Text("Send") }
        TextButton(enabled = connected, onClick = {
            pasteText = clipboard.getText()?.text.orEmpty()
            if (pasteText.toByteArray().size > 8192) { pasteText = ""; inputError = "Clipboard exceeds the 8 KiB paste limit." }
            else if (pasteText.isNotEmpty()) confirmPaste = true else inputError = "Clipboard is empty."
        }) { Text("Paste") }
    }
    if (confirmPaste) {
        AlertDialog(onDismissRequest = { confirmPaste = false; pasteText = "" },
            title = { Text("Paste into remote terminal?") },
            text = { Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                Text("Clipboard text may execute commands on the remote host. Review all text before continuing.")
                Text(pasteText, fontFamily = FontFamily.Monospace)
            } },
            confirmButton = { TextButton(onClick = {
                val bytes = pasteText.toByteArray()
                try { result(NativeBridge.paste(id, bytes)) } finally { bytes.fill(0); pasteText = ""; confirmPaste = false }
            }) { Text("Paste") } },
            dismissButton = { TextButton(onClick = { confirmPaste = false; pasteText = "" }) { Text("Cancel") } })
    }
    if (inputError.isNotEmpty()) Text(inputError, color = MaterialTheme.colorScheme.error)
}
