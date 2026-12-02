package org.shellumi.android

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import org.json.JSONObject

internal data class BrowserEntry(val name: String, val path: String, val kind: String, val size: Long?, val permissions: Int?)
internal data class BrowserFrame(
    val path: String, val entries: List<BrowserEntry>, val busy: Boolean,
    val truncated: Boolean, val skipped: Int, val error: String,
    val previewName: String?, val previewText: String?,
    val transferDone: Long, val transferTotal: Long, val downloadToken: Long?, val downloadName: String?, val notice: String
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
                if (o.isNull("preview_text")) null else o.getString("preview_text"),
                o.optLong("transfer_done"), o.optLong("transfer_total"),
                if (o.isNull("download_token")) null else o.getLong("download_token"),
                if (o.isNull("download_name")) null else o.getString("download_name"), o.optString("notice"))
        }
    }
}

@Composable
internal fun ColumnScope.SftpScreen(id: Long, status: SessionStatus, onPicking: (Boolean) -> Unit) {
    val frame = status.browser
    val connected = status.state == "connected"
    val clipboard = LocalClipboardManager.current
    var path by remember { mutableStateOf("/") }
    var notice by remember { mutableStateOf("") }
    var dismissedPreview by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var localBusy by remember { mutableStateOf(false) }
    var selectedUpload by remember { mutableStateOf<android.net.Uri?>(null) }
    var uploadDirectory by remember { mutableStateOf("") }
    var uploadName by remember { mutableStateOf("") }
    var saveToken by remember { mutableStateOf<Long?>(null) }
    var consumedToken by remember { mutableStateOf<Long?>(null) }
    val pickUpload = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        onPicking(false)
        if (uri != null) {
            selectedUpload = uri
            uploadName = ""
        }
    }
    val saveDownload = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        onPicking(false)
        val token = saveToken
        saveToken = null
        if (uri != null && token != null) {
            localBusy = true
            scope.launch {
                try {
                    val bytes = withContext(Dispatchers.IO) { NativeBridge.takeDownload(id, token) }
                        ?: throw IllegalStateException("Download expired")
                    try {
                        consumedToken = token
                        withContext(Dispatchers.IO) {
                            context.contentResolver.openOutputStream(uri, "wt")?.use { it.write(bytes); it.flush() }
                                ?: throw IllegalStateException("Cannot open destination")
                        }
                        notice = "File saved to selected document."
                    } finally { bytes.fill(0) }
                } catch (e: Exception) {
                    if (e is kotlinx.coroutines.CancellationException) throw e
                    notice = "Save failed or download expired. The destination provider may contain a partial file."
                } finally { localBusy = false }
            }
        }
    }
    val available = connected && !localBusy && frame?.busy == false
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
    Text("REMOTE FILES • 8 MiB transfer limit", style = MaterialTheme.typography.labelMedium)
    OutlinedTextField(path, { path = it }, label = { Text("Remote directory") }, modifier = Modifier.fillMaxWidth(), singleLine = true)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(enabled = available, onClick = { request(path.trim()) }) { Text("Go") }
        OutlinedButton(enabled = available && frame.path != "/", onClick = {
            request(frame.path.substringBeforeLast('/', "").ifEmpty { "/" })
        }) { Text("Up") }
        OutlinedButton(enabled = available, onClick = { request(frame.path) }) { Text("Refresh") }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(enabled = available, onClick = {
            uploadDirectory = frame.path
            onPicking(true)
            try { pickUpload.launch(arrayOf("*/*")) }
            catch (_: Exception) { onPicking(false); notice = "Cannot open document picker." }
        }) { Text("Upload file") }
        val token = frame.downloadToken
        val name = frame.downloadName
        if (token != null && name != null && token != consumedToken) {
            Button(enabled = available, onClick = {
                saveToken = token
                onPicking(true)
                try { saveDownload.launch(name) }
                catch (_: Exception) { onPicking(false); saveToken = null; notice = "Cannot open save picker." }
            }) { Text("Save to device") }
        }
    }
    if (frame.busy || localBusy) {
        if (frame.transferTotal > 0) {
            LinearProgressIndicator(progress = { (frame.transferDone.toDouble() / frame.transferTotal).toFloat().coerceIn(0f, 1f) },
                modifier = Modifier.fillMaxWidth())
            Text(frame.transferDone.toString() + " / " + frame.transferTotal + " bytes")
        } else LinearProgressIndicator(Modifier.fillMaxWidth())
        Text("Close session to cancel a remote operation. A remote partial file may remain.")
    }
    if (frame.notice.isNotEmpty()) Text(frame.notice)
    if (frame.error.isNotEmpty()) Text(frame.error, color = MaterialTheme.colorScheme.error)
    if (notice.isNotEmpty()) Text(notice, color = MaterialTheme.colorScheme.error)
    if (frame.truncated) Text("Directory is capped at about 500 entries.")
    if (frame.skipped > 0) Text(frame.skipped.toString() + " names could not be displayed safely.")
    LazyColumn(Modifier.weight(1f), contentPadding = PaddingValues(vertical = 8.dp)) {
        if (frame.entries.isEmpty() && !frame.busy) item { Text("No displayed files") }
        items(frame.entries) { entry ->
            val canOpen = available && (entry.kind == "directory" || entry.kind == "file")
            Row(Modifier.fillMaxWidth()) {
            TextButton(enabled = canOpen, modifier = Modifier.weight(1f),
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
                if (entry.kind == "file") TextButton(enabled = available && (entry.size ?: Long.MAX_VALUE) <= 8L * 1024 * 1024,
                    onClick = { if (!NativeBridge.download(id, entry.path)) notice = "Download not queued." }) { Text("Download") }
            }
            HorizontalDivider()
        }
    }
    selectedUpload?.let { uri ->
        AlertDialog(onDismissRequest = { selectedUpload = null },
            title = { Text("Upload to " + uploadDirectory) },
            text = { Column {
                Text("Choose a new remote filename. Existing files are not overwritten on compliant SFTP servers.")
                OutlinedTextField(uploadName, { uploadName = it }, label = { Text("Remote filename") }, singleLine = true)
            } },
            confirmButton = { TextButton(enabled = available && uploadName.isNotBlank(), onClick = {
                val name = uploadName.trim()
                val directory = uploadDirectory
                selectedUpload = null
                localBusy = true
                scope.launch {
                    try {
                        val bytes = withContext(Dispatchers.IO) {
                            context.contentResolver.openInputStream(uri)?.use { stream ->
                                val buffer = ByteArray(8 * 1024 * 1024 + 1)
                                try {
                                    var size = 0
                                    while (size < buffer.size) {
                                        val n = stream.read(buffer, size, buffer.size - size)
                                        if (n < 0) break
                                        if (n == 0) throw IllegalStateException("Stalled document stream")
                                        size += n
                                    }
                                    require(size <= 8 * 1024 * 1024)
                                    buffer.copyOf(size)
                                } finally { buffer.fill(0) }
                            } ?: throw IllegalStateException("Cannot read document")
                        }
                        try {
                            val nonce = UUID.randomUUID().toString().replace("-", "")
                            val accepted = withContext(Dispatchers.IO) { NativeBridge.upload(id, directory, name, nonce, bytes) }
                            notice = if (accepted) "Upload queued." else "Upload rejected. Check name, directory and connection."
                        } finally { bytes.fill(0) }
                    } catch (e: Exception) {
                        if (e is kotlinx.coroutines.CancellationException) throw e
                        notice = "Cannot read selected document (8 MiB limit)."
                    } finally { localBusy = false }
                }
            }) { Text("Upload") } },
            dismissButton = { TextButton(onClick = { selectedUpload = null }) { Text("Cancel") } })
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
