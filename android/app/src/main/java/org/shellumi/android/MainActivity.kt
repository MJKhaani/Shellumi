package org.shellumi.android

import android.os.Bundle
import android.util.Log
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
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
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        enableEdgeToEdge()
        val nativeReady = try { NativeBridge.snapshot(); true }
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
                    if (nativeReady) {
                        val store = remember { HostStore(applicationContext) }
                        ShellumiApp(store, foreground)
                    }
                    else Text("Native engine could not load. Reinstall a complete APK.",
                        Modifier.safeDrawingPadding().padding(24.dp))
                }
            }
        }
    }
    override fun onStart() { super.onStart(); foreground = true }
    override fun onStop() {
        foreground = false
        try { NativeBridge.stop() } catch (_: LinkageError) {
            Log.e("Shellumi", "event=native_stop_unavailable")
        }
        super.onStop()
    }
}

private data class SessionStatus(
    val state: String = "idle",
    val message: String = "",
    val fingerprint: String = "",
    val screen: String = ""
) {
    val running get() = state == "connected" || state == "connecting"
    companion object {
        fun read(): SessionStatus {
            val o = JSONObject(NativeBridge.snapshot())
            return SessionStatus(o.getString("state"), o.getString("message"),
                o.getString("fingerprint"), o.getString("screen"))
        }
    }
}

@Composable
private fun ShellumiApp(store: HostStore, foreground: Boolean) {
    val scope = rememberCoroutineScope()
    var hosts by remember { mutableStateOf(emptyList<Host>()) }
    var loaded by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }
    var search by remember { mutableStateOf("") }
    var editor by remember { mutableStateOf<Host?>(null) }
    var connect by remember { mutableStateOf<Host?>(null) }
    var deleting by remember { mutableStateOf<Host?>(null) }
    var terminal by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf(SessionStatus()) }
    var localVersion by remember { mutableIntStateOf(0) }

    LaunchedEffect(localVersion) {
        try {
            hosts = withContext(Dispatchers.IO) { store.load() }
            loaded = true
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Log.e("Shellumi", "event=inventory_load_failed")
            notice = "Encrypted inventory could not be opened. Existing data was not overwritten."
            loaded = false
        }
    }
    LaunchedEffect(foreground, terminal) {
        if (!foreground) {
            connect = null
            terminal = false
            status = SessionStatus()
            return@LaunchedEffect
        }
        while (true) {
            status = SessionStatus.read()
            delay(if (terminal) 80 else 350)
        }
    }

    fun persist(next: List<Host>, onSuccess: () -> Unit) {
        if (!loaded || saving) return
        saving = true
        scope.launch {
            try {
                withContext(Dispatchers.IO) { store.save(next) }
                hosts = next
                notice = ""
                onSuccess()
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                Log.e("Shellumi", "event=inventory_save_failed")
                notice = "Could not save encrypted inventory. Previous data remains intact."
            } finally { saving = false }
        }
    }

    BackHandler(terminal) { NativeBridge.stop(); terminal = false }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(12.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text("Shellumi", style = MaterialTheme.typography.headlineMedium)
            if (terminal) TextButton(onClick = { NativeBridge.stop(); terminal = false }) { Text("Close session") }
            else TextButton(onClick = { editor = Host(name = "", target = "", pin = "") },
                enabled = loaded && !saving) { Text("+ Host") }
        }
        if (terminal) {
            TerminalScreen(status)
            return@Column
        }
        Text("LOCAL INVENTORY  •  ANDROID ALPHA", color = MaterialTheme.colorScheme.primary,
            style = MaterialTheme.typography.labelMedium)
        if (notice.isNotEmpty()) {
            Text(notice, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(vertical = 8.dp))
            if (!loaded) TextButton(onClick = { localVersion++ }) { Text("Retry loading") }
        }
        if (status.running) {
            Button(onClick = { terminal = true }) { Text("Return to session") }
            TextButton(onClick = { NativeBridge.stop() }) { Text("Disconnect") }
        } else {
            Button(onClick = { connect = Host(name = "Quick Connect", target = "", pin = "") },
                modifier = Modifier.fillMaxWidth()) { Text("Quick connect") }
        }
        OutlinedTextField(search, { search = it }, label = { Text("Search hosts or groups") },
            singleLine = true, modifier = Modifier.fillMaxWidth())
        if (!loaded) {
            if (notice.isEmpty()) CircularProgressIndicator(Modifier.padding(16.dp))
        } else {
            val groups = hosts.filter {
                it.name.contains(search, true) || it.target.contains(search, true) || it.group.contains(search, true)
            }.groupBy { it.group.ifBlank { "Ungrouped" } }.toSortedMap()
            LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(vertical = 12.dp)) {
                if (groups.isEmpty()) item {
                    Text("No matching hosts. Add a host or use Quick connect.",
                        modifier = Modifier.padding(12.dp))
                }
                groups.forEach { (group, entries) ->
                    item { Text(group, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary) }
                    items(entries.sortedBy { it.name }, key = { it.id }) { host ->
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(host.name, style = MaterialTheme.typography.titleMedium)
                                Text(host.target, style = MaterialTheme.typography.bodyMedium)
                                Text(if (host.pin.isBlank()) "Host key not configured" else "Pinned host key",
                                    style = MaterialTheme.typography.labelSmall)
                                Row(Modifier.horizontalScroll(rememberScrollState())) {
                                    TextButton(enabled = !status.running, onClick = { connect = host }) { Text("Connect") }
                                    TextButton(enabled = !saving, onClick = { editor = host }) { Text("Edit") }
                                    TextButton(enabled = !saving, onClick = { deleting = host }) { Text("Delete") }
                                }
                            }
                        }
                    }
                }
            }
        }
        Text("Passwords are not saved. Sessions close when the app leaves the foreground.",
            style = MaterialTheme.typography.bodySmall)
    }

    editor?.let { host ->
        HostEditor(host, saving, { if (!saving) editor = null }) { updated ->
            persist(hosts.filterNot { it.id == updated.id } + updated) { editor = null }
        }
    }
    deleting?.let { host ->
        AlertDialog(onDismissRequest = { if (!saving) deleting = null },
            title = { Text("Delete host?") }, text = { Text(host.name) },
            confirmButton = { TextButton(enabled = !saving, onClick = {
                persist(hosts.filterNot { it.id == host.id }) { deleting = null }
            }) { Text("Delete") } },
            dismissButton = { TextButton(enabled = !saving, onClick = { deleting = null }) { Text("Cancel") } })
    }
    connect?.let { host ->
        ConnectDialog(host, onDismiss = { connect = null }) { target, pin, password ->
            val bytes = password.toByteArray(Charsets.UTF_8)
            val started = try { NativeBridge.start(target, pin, bytes, 80, 24) } finally { bytes.fill(0) }
            if (started) {
                status = SessionStatus("connecting", "Negotiating SSH")
                connect = null
                terminal = true
            } else Log.w("Shellumi", "event=session_start_rejected")
            started
        }
    }
}

private fun validTarget(value: String): Boolean =
    value.length <= 1024 && JSONObject(NativeBridge.validate(value)).optBoolean("ok")

internal fun validPinShape(value: String): Boolean =
    value.isEmpty() || Regex("SHA256:[A-Za-z0-9+/]{43}").matches(value)

@Composable
private fun HostEditor(host: Host, busy: Boolean, dismiss: () -> Unit, save: (Host) -> Unit) {
    var name by remember(host.id) { mutableStateOf(host.name) }
    var target by remember(host.id) { mutableStateOf(host.target) }
    var pin by remember(host.id) { mutableStateOf(host.pin) }
    var group by remember(host.id) { mutableStateOf(host.group) }
    var error by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = dismiss, title = { Text("Host") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            OutlinedTextField(name, { name = it }, label = { Text("Name *") }, singleLine = true)
            OutlinedTextField(target, { if (target != it) pin = ""; target = it }, label = { Text("user@host:port *") }, singleLine = true)
            OutlinedTextField(group, { group = it }, label = { Text("Group label") }, singleLine = true)
            OutlinedTextField(pin, { pin = it }, label = { Text("SHA256 host fingerprint") }, singleLine = true)
            Text("A blank pin permits discovery only. Verify a fingerprint independently before saving it.")
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
    }, confirmButton = {
        TextButton(enabled = !busy, onClick = {
            if (name.isBlank() || name.length > 128 || group.length > 128 || !validTarget(target.trim()) || !validPinShape(pin.trim()))
                error = "Enter a valid name, destination and optional SHA256 fingerprint."
            else save(host.copy(name = name.trim(), target = target.trim(), pin = pin.trim(), group = group.trim()))
        }) { Text("Save") }
    }, dismissButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("Cancel") } })
}

@Composable
private fun ConnectDialog(host: Host, onDismiss: () -> Unit, start: (String, String, String) -> Boolean) {
    var target by remember { mutableStateOf(host.target) }
    var pin by remember { mutableStateOf(host.pin) }
    var password by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    AlertDialog(onDismissRequest = { password = ""; onDismiss() }, title = { Text("SSH connection") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            OutlinedTextField(target, { target = it; pin = ""; password = "" }, label = { Text("user@host:port *") }, singleLine = true)
            OutlinedTextField(pin, { pin = it; if (it.isBlank()) password = "" },
                label = { Text("Verified SHA256 host fingerprint") }, singleLine = true)
            if (pin.isBlank()) Text("Discovery only: the connection will stop before authentication and show the fingerprint.")
            else OutlinedTextField(password, { password = it }, label = { Text("SSH password *") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), singleLine = true)
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
    }, confirmButton = {
        TextButton(onClick = {
            if (!validTarget(target.trim()) || !validPinShape(pin.trim()) || (pin.isNotBlank() && password.isEmpty())) {
                error = "Check destination, fingerprint and password."
            } else {
                if (!start(target.trim(), pin.trim(), if (pin.isBlank()) "" else password))
                    error = "Cannot start another session yet."
                password = ""
            }
        }) { Text(if (pin.isBlank()) "Discover key" else "Connect") }
    }, dismissButton = { TextButton(onClick = { password = ""; onDismiss() }) { Text("Cancel") } })
}

@Composable
private fun ColumnScope.TerminalScreen(status: SessionStatus) {
    var input by remember { mutableStateOf("") }
    var inputError by remember { mutableStateOf("") }
    var hidden by remember { mutableStateOf(true) }
    val connected = status.state == "connected"
    LaunchedEffect(connected) { if (!connected) input = "" }
    fun send(bytes: ByteArray): Boolean {
        return try {
            NativeBridge.send(bytes).also { inputError = if (it) "" else "Input not sent. Session busy or closed." }
        } finally { bytes.fill(0) }
    }
    Text(status.message, color = if (status.state == "error") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
    if (!connected && status.fingerprint.isNotBlank()) {
        Text("Observed fingerprint (not automatically trusted):", style = MaterialTheme.typography.labelMedium)
        Text(status.fingerprint, fontFamily = FontFamily.Monospace)
    }
    BoxWithConstraints(Modifier.weight(1f).fillMaxWidth().padding(vertical = 8.dp)) {
        val cols = (maxWidth.value / 8).toInt().coerceIn(20, 200)
        val rows = (maxHeight.value / 17).toInt().coerceIn(5, 100)
        LaunchedEffect(cols, rows, connected) {
            if (connected) {
                delay(120)
                if (!NativeBridge.resize(cols, rows)) inputError = "Terminal resize not queued."
            }
        }
        Surface(color = Color(0xFF090F14), modifier = Modifier.fillMaxSize()) {
            Text(status.screen, fontFamily = FontFamily.Monospace, fontSize = 12.sp,
                lineHeight = 17.sp, color = Color(0xFFDCE9E6), softWrap = false,
                modifier = Modifier.padding(6.dp).horizontalScroll(rememberScrollState()).verticalScroll(rememberScrollState()))
        }
    }
    Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        val keys = listOf("Esc" to "\u001b", "Tab" to "\t", "^C" to "\u0003", "^D" to "\u0004",
            "^Z" to "\u001a", "↑" to "\u001b[A", "↓" to "\u001b[B", "←" to "\u001b[D",
            "→" to "\u001b[C", "Backspace" to "\u007f", "Enter" to "\r")
        keys.forEach { (label, bytes) ->
            OutlinedButton(enabled = connected, onClick = { send(bytes.toByteArray()) }) { Text(label) }
        }
    }
    OutlinedTextField(input, { if (it.length <= 2048) input = it },
        modifier = Modifier.fillMaxWidth(), enabled = connected, singleLine = true,
        label = { Text("Terminal input") },
        visualTransformation = if (hidden) PasswordVisualTransformation() else androidx.compose.ui.text.input.VisualTransformation.None,
        keyboardOptions = KeyboardOptions(keyboardType = if (hidden) KeyboardType.Password else KeyboardType.Text))
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(onClick = { hidden = !hidden }) { Text(if (hidden) "Show input" else "Hide input") }
        TextButton(enabled = connected && input.isNotEmpty(), onClick = {
            if (send(input.toByteArray())) input = ""
        }) { Text("Send") }
        Button(enabled = connected, onClick = {
            if (send((input + "\r").toByteArray())) input = ""
        }) { Text("Send + Enter") }
    }
    if (inputError.isNotEmpty()) Text(inputError, color = MaterialTheme.colorScheme.error)
}
