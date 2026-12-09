package org.shellumi.android

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.Image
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
    "InvalidManifest" -> "The vault manifest cannot be read or is incompatible."
    "vault_busy" -> "The previous vault operation is still closing. Try again."
    "locked" -> "The vault was locked."
    else -> "The operation failed. Existing vault data was not intentionally replaced."
}

@Composable
internal fun SharedVaultRoot(foreground: Boolean, onPicking: (Boolean) -> Unit, onLock: () -> Unit) {
    val context = LocalContext.current
    val root = remember { File(context.noBackupFilesDir, "shared-vault").absolutePath }
    val scope = rememberCoroutineScope()
    var diskState by remember { mutableStateOf("checking") }
    var token by remember { mutableLongStateOf(0L) }
    var busy by remember { mutableStateOf(false) }
    var notice by remember { mutableStateOf("") }
    var page by remember { mutableIntStateOf(0) }
    var name by remember { mutableStateOf("Default") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var revision by remember { mutableIntStateOf(0) }

    LaunchedEffect(foreground, revision) {
        if (foreground && token == 0L && !busy) {
            diskState = withContext(Dispatchers.IO) { VaultNative.state(root) }
        }
    }

    fun open(create: Boolean) {
        if (!foreground || busy) return
        val epoch = VaultNative.epoch()
        val bytes = password.toByteArray(Charsets.UTF_8)
        password = ""
        confirm = ""
        busy = true
        notice = ""
        scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    try { JSONObject(VaultNative.open(root, name.trim(), bytes, create, epoch)) }
                    finally { bytes.fill(0) }
                }
                if (result.optBoolean("ok")) token = result.getLong("token")
                else {
                    notice = message(result.optString("error"))
                    diskState = withContext(Dispatchers.IO) { VaultNative.state(root) }
                    page = if (diskState == "missing") 1 else 0
                }
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                notice = "Could not open the shared vault."
                diskState = withContext(Dispatchers.IO) { VaultNative.state(root) }
            } finally {
                bytes.fill(0)
                busy = false
            }
        }
    }

    if (token > 0L) {
        VaultWorkspace(token, foreground, onPicking, onLock)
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
                        Text("Create your default vault", style = MaterialTheme.typography.titleLarge)
                        Text("This preview uses the desktop encrypted database and password-wrapped key. No account is required.")
                        Text("Google Drive restore and server enrollment are not yet available. This preview installs separately and does not import the earlier Android inventory.")
                        Button(enabled = foreground && !busy, onClick = { page = 1 }, modifier = Modifier.fillMaxWidth()) { Text("Create local vault") }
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
                        Button(enabled = foreground && !busy && name.isNotBlank() && password.length >= 12 && password == confirm,
                            onClick = { page = 2 }, modifier = Modifier.fillMaxWidth()) { Text("Review") }
                        TextButton(onClick = { password = ""; confirm = ""; page = 0 }, enabled = !busy) { Text("Back") }
                    }
                    else -> {
                        Text("Review and finish", style = MaterialTheme.typography.titleLarge)
                        Text("Vault: $name")
                        Text("Mode: local encrypted vault. Cloud providers are not configured.")
                        Text("The vault will lock when the app leaves the foreground. Keep your password safe: recovery-code setup is not available in this preview.")
                        Button(enabled = foreground && !busy, onClick = { open(true) }, modifier = Modifier.fillMaxWidth()) { Text("Initialize vault") }
                        TextButton(enabled = !busy, onClick = { page = 1 }) { Text("Back") }
                    }
                }
            }
            "ready" -> {
                Text("Unlock your vault", style = MaterialTheme.typography.titleLarge)
                OutlinedTextField(password, { password = it }, label = { Text("Vault password or recovery code") },
                    visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    enabled = !busy, singleLine = true)
                Button(enabled = foreground && !busy && password.isNotEmpty(), onClick = { open(false) },
                    modifier = Modifier.fillMaxWidth()) { Text("Unlock") }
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
}

private data class VaultHost(val id: Long, val name: String, val target: String, val protocol: String, val group: String?, val direct: Boolean)
private data class VaultSession(val id: Long, val title: String, val sftp: Boolean)
private data class ConnectionRequest(val target: String, val label: String, val sftp: Boolean)

@Composable
private fun VaultWorkspace(token: Long, foreground: Boolean, onPicking: (Boolean) -> Unit, onLock: () -> Unit) {
    val scope = rememberCoroutineScope()
    var inventory by remember { mutableStateOf<JSONObject?>(null) }
    var notice by remember { mutableStateOf("") }
    var revision by remember { mutableIntStateOf(0) }
    var saving by remember { mutableStateOf(false) }
    var adding by remember { mutableStateOf(false) }
    var section by remember { mutableStateOf("Hosts") }
    var search by remember { mutableStateOf("") }
    var connect by remember { mutableStateOf<ConnectionRequest?>(null) }
    var sessions by remember { mutableStateOf(emptyList<VaultSession>()) }
    var selected by remember { mutableStateOf<Long?>(null) }
    var statuses by remember { mutableStateOf(emptyMap<Long, SessionStatus>()) }

    LaunchedEffect(token, revision) {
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
    fun close(id: Long) {
        NativeBridge.stop(id)
        sessions = sessions.filterNot { it.id == id }
        if (selected == id) selected = sessions.lastOrNull()?.id
    }
    BackHandler(selected != null) { selected = null }
    Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding().padding(8.dp)) {
        val active = sessions.firstOrNull { it.id == selected }
        Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
            Text(active?.title ?: "Default vault", modifier = Modifier.weight(1f), style = MaterialTheme.typography.titleLarge, maxLines = 1)
            if (active != null) {
                TextButton(onClick = { selected = null }) { Text("Hosts") }
                TextButton(onClick = { close(active.id) }) { Text("Close") }
            } else TextButton(onClick = onLock) { Text("Lock") }
        }
        if (sessions.isNotEmpty() && (active == null || sessions.size > 1)) {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                sessions.forEach { s -> FilterChip(selected = s.id == selected, onClick = { selected = s.id }, label = { Text(s.title.take(24)) }) }
            }
        }
        if (active != null) {
            key(active.id) {
                val status = statuses[active.id] ?: SessionStatus("connecting", "Negotiating SSH")
                if (active.sftp) SftpScreen(active.id, status, onPicking) else TerminalScreen(active.id, status)
            }
        } else {
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                listOf("Hosts", "Groups", "Identities", "Snippets", "Workspaces", "Tunnels", "Sync").forEach { item ->
                    FilterChip(selected = section == item, onClick = { section = item; search = "" }, label = { Text(item) })
                }
            }
            if (notice.isNotEmpty()) {
                Text(notice, color = MaterialTheme.colorScheme.error)
                TextButton(onClick = { revision++ }) { Text("Retry") }
            }
            if (section == "Hosts") {
                Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Button(enabled = foreground && inventory != null && !saving, onClick = { adding = true }) { Text("+ Host") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SSH", false) }) { Text("SSH") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SFTP", true) }) { Text("SFTP") }
                }
                OutlinedTextField(search, { search = it }, label = { Text("Search hosts") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                val array = inventory?.optJSONArray("hosts")
                val hosts = if (array == null) emptyList() else List(array.length()) { index ->
                    val h = array.getJSONObject(index)
                    VaultHost(h.getLong("id"), h.getString("name"), h.getString("target"), h.getString("protocol"),
                        h.optString("group").takeUnless { h.isNull("group") }, h.optBoolean("direct"))
                }
                val visible = hosts.filter { it.name.contains(search, true) || it.target.contains(search, true) }
                LazyColumn(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (visible.isEmpty()) item { Text("No matching hosts in the shared vault.", Modifier.padding(12.dp)) }
                    items(visible, key = { it.id }) { host ->
                        ElevatedCard(Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(12.dp)) {
                                Text(host.name, style = MaterialTheme.typography.titleMedium)
                                Text(host.target)
                                Text(host.protocol.uppercase() + (host.group?.let { " · $it" } ?: ""))
                                if (host.direct) Row {
                                    TextButton(enabled = foreground && sessions.size < 6,
                                        onClick = { connect = ConnectionRequest(host.target, host.name, false) }) { Text("SSH") }
                                    TextButton(enabled = foreground && sessions.size < 6,
                                        onClick = { connect = ConnectionRequest(host.target, host.name, true) }) { Text("SFTP") }
                                } else Text("Connection settings require shared credential/protocol integration.", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            } else if (section == "Sync") {
                Text("Google Drive and Shellumi Server", style = MaterialTheme.typography.titleLarge)
                Text("Not available in this preview. The encrypted local vault is not being synchronized.")
            } else {
                Text("Read-only shared vault records", style = MaterialTheme.typography.labelMedium)
                val array = inventory?.optJSONArray(section.lowercase(java.util.Locale.ROOT))
                val names = if (array == null) emptyList() else List(array.length()) { index -> array.getJSONObject(index).getString("name") }
                LazyColumn(Modifier.weight(1f)) {
                    if (names.isEmpty()) item { Text("No records", Modifier.padding(12.dp)) }
                    items(names) { name -> ListItem(headlineContent = { Text(name) }) }
                }
            }
        }
    }

    if (adding) {
        var name by remember { mutableStateOf("") }
        var target by remember { mutableStateOf("") }
        AlertDialog(onDismissRequest = { if (!saving) adding = false }, title = { Text("Add SSH host") },
            text = {
                Column {
                    OutlinedTextField(name, { name = it }, label = { Text("Name *") }, enabled = !saving, singleLine = true)
                    OutlinedTextField(target, { target = it }, label = { Text("user@host:port *") }, enabled = !saving, singleLine = true)
                    Text("Saved to the desktop-format encrypted vault.")
                    if (saving) CircularProgressIndicator()
                }
            },
            confirmButton = {
                TextButton(enabled = foreground && !saving && name.isNotBlank() && target.isNotBlank(), onClick = {
                    saving = true
                    scope.launch {
                        try {
                            val value = withContext(Dispatchers.IO) { JSONObject(VaultNative.addSsh(token, name.trim(), target.trim())) }
                            if (value.optBoolean("ok")) { adding = false; revision++ }
                            else notice = message(value.optString("error"))
                        } catch (e: Exception) {
                            if (e is kotlinx.coroutines.CancellationException) throw e
                            notice = "Could not save host."
                        } finally { saving = false }
                    }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(enabled = !saving, onClick = { adding = false }) { Text("Cancel") } })
    }
    connect?.let { request ->
        var target by remember(request) { mutableStateOf(request.target) }
        var pin by remember(request) { mutableStateOf("") }
        var password by remember(request) { mutableStateOf("") }
        var error by remember(request) { mutableStateOf("") }
        AlertDialog(onDismissRequest = { password = ""; connect = null }, title = { Text(if (request.sftp) "SFTP" else "SSH") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    OutlinedTextField(target, { target = it; pin = ""; password = "" }, label = { Text("user@host:port *") }, singleLine = true)
                    OutlinedTextField(pin, { pin = it; password = "" }, label = { Text("Verified SHA256 host fingerprint") }, singleLine = true)
                    if (pin.isBlank()) Text("Blank fingerprint: discover the server key without authentication. Compare it independently before reconnecting.")
                    else OutlinedTextField(password, { password = it }, label = { Text("Password *") }, singleLine = true,
                        visualTransformation = PasswordVisualTransformation(), keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password))
                    Text("Manual password authentication only in this preview.")
                    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
                }
            },
            confirmButton = {
                TextButton(enabled = foreground && sessions.size < 6, onClick = {
                    if (!validTarget(target.trim()) || !validPinShape(pin.trim()) || (pin.isNotBlank() && password.isEmpty())) {
                        error = "Check the destination, fingerprint and password."
                    } else {
                        val bytes = if (pin.isBlank()) ByteArray(0) else password.toByteArray()
                        val id = try { NativeBridge.start(target.trim(), pin.trim(), bytes, ByteArray(0), request.sftp, 80, 24) }
                        finally { bytes.fill(0); password = "" }
                        if (id > 0L) {
                            sessions = sessions + VaultSession(id, request.label, request.sftp)
                            selected = id
                            connect = null
                        } else error = "Could not start the session."
                    }
                }) { Text(if (pin.isBlank()) "Discover key" else "Connect") }
            },
            dismissButton = { TextButton(onClick = { password = ""; connect = null }) { Text("Cancel") } })
    }
}
