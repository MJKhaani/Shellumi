package org.shellumi.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

@Composable
internal fun ChoiceField(title: String, selected: String?, choices: List<Pair<String, String>>, emptyLabel: String, choose: (String?) -> Unit) {
    var open by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(onClick = { open = true }, modifier = Modifier.fillMaxWidth()) {
            Text(title + ": " + (if (selected == null) emptyLabel else choices.firstOrNull { it.first == selected }?.second ?: "Unavailable (retained)"))
        }
        DropdownMenu(expanded = open, onDismissRequest = { open = false }) {
            DropdownMenuItem(text = { Text(emptyLabel) }, onClick = { choose(null); open = false })
            choices.forEach { (id, name) ->
                DropdownMenuItem(text = { Text(name) }, onClick = { choose(id); open = false })
            }
        }
    }
}

@Composable
internal fun GroupEditor(group: HostGroup, inventory: Inventory, identities: List<IdentityLabel>, identityReadFailed: Boolean,
                         busy: Boolean, dismiss: () -> Unit, save: (HostGroup) -> Unit) {
    var name by remember(group.id) { mutableStateOf(group.name) }
    var parent by remember(group.id) { mutableStateOf(group.parentId) }
    var identity by remember(group.id) { mutableStateOf(group.sshIdentityId) }
    var error by remember { mutableStateOf("") }
    val excluded = inventory.descendants(group.id)
    AlertDialog(onDismissRequest = dismiss, title = { Text("Group") }, text = {
        Column(Modifier.verticalScroll(rememberScrollState())) {
            OutlinedTextField(name, { name = it }, label = { Text("Name *") }, singleLine = true)
            ChoiceField("Parent", parent, inventory.groups.filter { it.id !in excluded }.sortedBy { inventory.groupPath(it.id) }
                .map { it.id to inventory.groupPath(it.id) }, "Root") { parent = it }
            ChoiceField("SSH identity", identity, identities.map { it.id to it.name }, "Inherit from parent") { identity = it }
            Text("Hosts inherit the nearest SSH identity unless they specify their own. Windows/RDP credentials are not supported yet.")
            if (identityReadFailed) Text("Saved identity store unavailable; existing references retained.")
            if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
        }
    }, confirmButton = {
        TextButton(enabled = !busy, onClick = {
            val updated = group.copy(name = name.trim(), parentId = parent, sshIdentityId = identity)
            try { inventory.putGroup(updated); save(updated) }
            catch (_: IllegalArgumentException) { error = "Invalid name, duplicate sibling, missing parent or excessive nesting." }
        }) { Text("Save") }
    }, dismissButton = { TextButton(enabled = !busy, onClick = dismiss) { Text("Cancel") } })
}
