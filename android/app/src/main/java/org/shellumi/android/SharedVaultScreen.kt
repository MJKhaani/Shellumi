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
    "unsupported_edit" -> "This record has desktop settings that this preview cannot safely edit."
    "dependent_records" -> "Move or remove dependent records before deleting this item."
    "invalid_group" -> "Check the group name and parent."
    "save_failed" -> "The shared database rejected the change. Existing records were preserved."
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

private data class VaultHost(val id: Long, val name: String, val target: String, val protocol: String, val group: String?, val direct: Boolean, val editable: Boolean)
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
    var editingHost by remember { mutableStateOf<VaultHost?>(null) }
    var editingGroup by remember { mutableStateOf<JSONObject?>(null) }
    var editingSnippet by remember { mutableStateOf<JSONObject?>(null) }
    var deleting by remember { mutableStateOf<JSONObject?>(null) }
    var dialogError by remember { mutableStateOf("") }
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
                    Button(enabled = foreground && inventory != null && !saving, onClick = { editingHost = null; dialogError = ""; adding = true }) { Text("+ Host") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SSH", false) }) { Text("SSH") }
                    OutlinedButton(enabled = foreground && sessions.size < 6, onClick = { connect = ConnectionRequest("", "Quick SFTP", true) }) { Text("SFTP") }
                }
                OutlinedTextField(search, { search = it }, label = { Text("Search hosts") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                val array = inventory?.optJSONArray("hosts")
                val hosts = if (array == null) emptyList() else List(array.length()) { index ->
                    val h = array.getJSONObject(index)
                    VaultHost(h.getLong("id"), h.getString("name"), h.getString("target"), h.getString("protocol"),
                        h.optString("group").takeUnless { h.isNull("group") }, h.optBoolean("direct"), h.optBoolean("editable"))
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
        val existing = editingHost
        var name by remember(existing) { mutableStateOf(existing?.name.orEmpty()) }
        var target by remember(existing) { mutableStateOf(existing?.target.orEmpty()) }
        var group by remember(existing) { mutableStateOf(existing?.group.orEmpty()) }
        AlertDialog(onDismissRequest = { if (!saving) adding = false }, title = { Text(if (existing == null) "Add SSH host" else "Edit SSH host") },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    OutlinedTextField(name, { name = it }, label = { Text("Name *") }, enabled = !saving, singleLine = true)
                    OutlinedTextField(target, { target = it }, label = { Text("user@host:port *") }, enabled = !saving, singleLine = true)
                    VaultGroupPicker(group, groupNames, !saving) { group = it }
                    if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
                    if (saving) CircularProgressIndicator()
                }
            },
            confirmButton = {
                TextButton(enabled = foreground && !saving && name.isNotBlank() && target.isNotBlank(), onClick = {
                    val payload = JSONObject().put("op", "save_host").put("name", name.trim()).put("target", target.trim()).put("group", group)
                    if (existing != null) payload.put("id", existing.id)
                    mutate(payload) { adding = false; editingHost = null }
                }) { Text("Save") }
            },
            dismissButton = { TextButton(enabled = !saving, onClick = { adding = false }) { Text("Cancel") } })
    }
    editingGroup?.let { record ->
        val original = record.optString("name")
        var name by remember(record) { mutableStateOf(original) }
        var parent by remember(record) { mutableStateOf(if (record.isNull("parent")) "" else record.optString("parent")) }
        AlertDialog(onDismissRequest = { if (!saving) editingGroup = null }, title = { Text(if (original.isEmpty()) "New group" else "Edit group") },
            text = { Column(Modifier.verticalScroll(rememberScrollState())) {
                OutlinedTextField(name, { name = it }, label = { Text("Group name *") }, singleLine = true, enabled = !saving)
                Text("Parent group")
                VaultGroupPicker(parent, groupNames.filter { it != original }, !saving) { parent = it }
                if (dialogError.isNotBlank()) Text(dialogError, color = MaterialTheme.colorScheme.error)
            } },
            confirmButton = { TextButton(enabled = foreground && !saving && name.isNotBlank(), onClick = {
                val payload = JSONObject().put("op", "save_group").put("name", name.trim()).put("parent", parent)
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
