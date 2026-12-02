package org.shellumi.android

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.json.JSONObject

internal data class BrowserEntry(val name: String, val path: String, val kind: String, val size: Long?, val permissions: Int?)
internal data class BrowserFrame(
    val path: String, val entries: List<BrowserEntry>, val busy: Boolean,
    val truncated: Boolean, val skipped: Int, val error: String,
    val previewName: String?, val previewText: String?
) {
    companion object {
        fun parse(o: JSONObject): BrowserFrame {
            val a = o.getJSONArray("entries")
            return BrowserFrame(o.getString("path"), List(a.length()) { i ->
                val item = a.getJSONObject(i)
                BrowserEntry(item.getString("name"), item.getString("path"), item.getString("kind"),
                    if (item.isNull("size")) null else item.getLong("size"),
                    if (item.isNull("permissions")) null else item.getInt("permissions"))
            }, o.getBoolean("busy"), o.getBoolean("truncated"), o.getInt("skipped"), o.getString("error"),
                if (o.isNull("preview_name")) null else o.getString("preview_name"),
                if (o.isNull("preview_text")) null else o.getString("preview_text"))
        }
    }
}

@Composable
internal fun ColumnScope.SftpScreen(id: Long, status: SessionStatus) {
    val frame = status.browser
    val connected = status.state == "connected"
    val clipboard = LocalClipboardManager.current
    var path by remember { mutableStateOf("/") }
    var notice by remember { mutableStateOf("") }
    var dismissedPreview by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(frame?.path) { if (frame != null) path = frame.path }
    LaunchedEffect(frame?.busy) { if (frame?.busy == true) dismissedPreview = null }
    fun request(remote: String, preview: Boolean = false) {
        if (NativeBridge.browse(id, remote, preview)) {
            notice = ""
            dismissedPreview = null
        } else notice = "Operation not queued. Check path and connection."
    }
    Text(status.message, color = if (status.state == "error") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary)
    if (!connected && status.fingerprint.isNotBlank()) {
        Text("Observed " + status.hostKeyType + " fingerprint (not automatically trusted):")
        Text(status.fingerprint, fontFamily = FontFamily.Monospace)
        TextButton(onClick = { clipboard.setText(AnnotatedString(status.fingerprint)) }) { Text("Copy fingerprint") }
    }
    if (frame == null) return
    Text("REMOTE FILES • READ ONLY", style = MaterialTheme.typography.labelMedium)
    OutlinedTextField(path, { path = it }, label = { Text("Remote directory") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(enabled = connected && !frame.busy, onClick = { request(path.trim()) }) { Text("Go") }
        OutlinedButton(enabled = connected && !frame.busy && frame.path != "/", onClick = {
            request(frame.path.substringBeforeLast('/', "").ifEmpty { "/" })
        }) { Text("Up") }
        OutlinedButton(enabled = connected && !frame.busy, onClick = { request(frame.path) }) { Text("Refresh") }
    }
    if (frame.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
    if (frame.error.isNotEmpty()) Text(frame.error, color = MaterialTheme.colorScheme.error)
    if (notice.isNotEmpty()) Text(notice, color = MaterialTheme.colorScheme.error)
    if (frame.truncated) Text("Directory is capped at about 500 entries.")
    if (frame.skipped > 0) Text(frame.skipped.toString() + " names could not be displayed safely.")
    LazyColumn(Modifier.weight(1f), contentPadding = PaddingValues(vertical = 8.dp)) {
        if (frame.entries.isEmpty() && !frame.busy) item { Text("No displayed files") }
        items(frame.entries) { entry ->
            val canOpen = connected && !frame.busy && (entry.kind == "directory" || entry.kind == "file")
            TextButton(enabled = canOpen, modifier = Modifier.fillMaxWidth(),
                onClick = { request(entry.path, entry.kind == "file") }) {
                Column(Modifier.fillMaxWidth()) {
                    Text(if (entry.kind == "directory") entry.name + "/" else entry.name, fontFamily = FontFamily.Monospace)
                    Text(buildString {
                        append(entry.kind)
                        entry.size?.let { append(" · "); append(it); append(" bytes") }
                        entry.permissions?.let { append(" · "); append((it and 511).toString(8)) }
                    }, style = MaterialTheme.typography.labelSmall)
                }
            }
            HorizontalDivider()
        }
    }
    val previewName = frame.previewName
    if (connected && previewName != null && dismissedPreview != previewName) {
        AlertDialog(onDismissRequest = { dismissedPreview = previewName },
            title = { Text(previewName) },
            text = { Column(Modifier.heightIn(max = 360.dp).verticalScroll(rememberScrollState())) {
                Text(frame.previewText.orEmpty(), fontFamily = FontFamily.Monospace)
            } },
            confirmButton = { TextButton(onClick = { dismissedPreview = previewName }) { Text("Close") } })
    }
}
