package org.shellumi.android

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.google.android.gms.auth.api.identity.AuthorizationRequest
import com.google.android.gms.auth.api.identity.AuthorizationResult
import com.google.android.gms.auth.api.identity.Identity
import com.google.android.gms.common.api.Scope
import com.google.android.gms.common.api.ApiException
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.compose.foundation.text.selection.SelectionContainer
import java.security.MessageDigest
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

private const val DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.appdata"

private fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

internal fun driveAuthorizationError(status: Int?): String = when (status) {
    10 -> "Google rejected the Android OAuth client. Verify the package name and signing SHA-1 in the Shellumi Google Cloud project."
    7 -> "Google authorization encountered a network error. Check connectivity and retry."
    4 -> "Google requires account sign-in. Sign in on this device and retry."
    16, 12501 -> "Google authorization returned cancellation. If you selected an account without cancelling, verify the OAuth registration and consent-screen permissions."
    12500 -> "Google sign-in failed. Check OAuth registration, consent-screen access and Google Play services."
    8, 13, 17 -> "Google Play services could not complete authorization. Check account access and OAuth registration, then retry."
    else -> "Google authorization did not complete. Verify account access, OAuth registration and Google Play services."
} + if (status != null) " (Google status: $status)" else ""

@Suppress("DEPRECATION")
private fun signingSha1(context: Context): String = try {
    val pm = context.packageManager
    val signatures = if (Build.VERSION.SDK_INT >= 28) {
        pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            .signingInfo?.apkContentsSigners
    } else {
        pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
    }
    signatures.orEmpty().joinToString("\n") { signature ->
        MessageDigest.getInstance("SHA-1").digest(signature.toByteArray())
            .joinToString(":") { String.format(Locale.ROOT, "%02X", it.toInt() and 255) }
    }
} catch (_: Exception) { "" }

@Composable
internal fun DriveSetupStep(
    backend: AndroidCredentialBackend,
    foreground: Boolean,
    busy: Boolean,
    onPicking: (Boolean) -> Unit,
    onContinue: (Boolean) -> Unit,
    onLocalRestore: () -> Unit,
    onRestore: (ByteArray, String, String, String) -> Unit,
    deviceOption: @Composable () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val currentForeground by rememberUpdatedState(foreground)
    val active = remember { java.util.concurrent.atomic.AtomicBoolean(true) }
    var checking by remember { mutableStateOf(false) }
    var checked by remember { mutableStateOf(false) }
    var access by remember { mutableStateOf<ByteArray?>(null) }
    var backups by remember { mutableStateOf(emptyList<JSONObject>()) }
    var unsupported by remember { mutableIntStateOf(0) }
    var selected by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var code by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var showDiagnostics by remember { mutableStateOf(false) }
    val certificate = remember(context) { signingSha1(context) }
    var confirmFresh by remember { mutableStateOf(false) }
    var requestEpoch by remember { mutableLongStateOf(-1L) }

    DisposableEffect(Unit) {
        onDispose {
            active.set(false)
            access?.fill(0)
            password = ""
            code = ""
            onPicking(false)
        }
    }

    fun reportAuthorizationFailure(failure: Throwable, stage: String) {
        val status = (failure as? ApiException)?.statusCode
        // Log only the API status and stage, never Intent contents or credentials.
        Log.w("Shellumi", "event=drive_authorization_failed stage=$stage status=$status")
        checking = false
        error = driveAuthorizationError(status)
        showDiagnostics = true
    }

    fun receive(result: AuthorizationResult) {
        if (!active.get() || VaultNative.epoch() != requestEpoch) return
        val secret = result.accessToken
        if (secret.isNullOrBlank()) {
            checking = false
            error = "Google Drive permission was not granted."
            return
        }
        access?.fill(0)
        access = secret.toByteArray(Charsets.UTF_8)
        val bytes = access!!.copyOf()
        val epoch = requestEpoch
        scope.launch {
            try {
                val data = withContext(Dispatchers.IO) {
                    try { JSONObject(VaultNative.listDriveBackups(backend, bytes)) }
                    finally { bytes.fill(0) }
                }
                if (!active.get() || VaultNative.epoch() != epoch) return@launch
                if (!data.optBoolean("ok")) {
                    access?.fill(0)
                    access = null
                    error = "Could not read Google Drive. Check authorization and network access, then retry."
                    return@launch
                }
                val array = data.getJSONArray("backups")
                backups = List(array.length()) { array.getJSONObject(it) }
                    .sortedByDescending { it.optString("modified") }
                unsupported = data.optInt("unsupported")
                selected = if (backups.size == 1) backups[0].getString("history") else ""
                checked = true
                error = ""
            } catch (e: Exception) {
                if (e is kotlinx.coroutines.CancellationException) throw e
                error = "Google Drive backup discovery failed."
            } finally { bytes.fill(0); checking = false }
        }
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.StartIntentSenderForResult()) { returned ->
        onPicking(false)
        if (active.get() && VaultNative.epoch() == requestEpoch) {
            // Google's result parser carries the real ApiException status,
            // including failures returned with RESULT_CANCELED.
            val data = returned.data
            if (data == null) {
                checking = false
                error = "Google returned no authorization result (activity result: ${returned.resultCode}). If you did not cancel, check the Android OAuth client and consent-screen access."
                showDiagnostics = true
                Log.w("Shellumi", "event=drive_authorization_no_result result=${returned.resultCode}")
            } else {
                try {
                    val result = Identity.getAuthorizationClient(context).getAuthorizationResultFromIntent(data)
                    if (returned.resultCode == Activity.RESULT_OK) receive(result)
                    else {
                        checking = false
                        error = "Google did not confirm authorization (activity result: ${returned.resultCode}). Retry and check OAuth registration."
                        showDiagnostics = true
                    }
                } catch (e: Exception) {
                    reportAuthorizationFailure(e, "resolution")
                }
            }
        }
    }

    fun authorize() {
        val activity = context.findActivity()
        if (activity == null) { error = "Google authorization is unavailable."; return }
        if (!currentForeground || checking || busy) return
        requestEpoch = VaultNative.epoch()
        val epoch = requestEpoch
        checking = true
        checked = false
        backups = emptyList()
        unsupported = 0
        selected = ""
        access?.fill(0)
        access = null
        error = ""
        password = ""
        code = ""
        try {
            Identity.getAuthorizationClient(activity)
                .authorize(AuthorizationRequest.builder().setRequestedScopes(listOf(Scope(DRIVE_SCOPE))).build())
                .addOnSuccessListener { result ->
                    if (active.get() && VaultNative.epoch() == epoch) {
                        if (result.hasResolution()) {
                            try {
                                val pending = requireNotNull(result.pendingIntent)
                                onPicking(true)
                                launcher.launch(IntentSenderRequest.Builder(pending.intentSender).build())
                            } catch (_: Exception) {
                                onPicking(false)
                                checking = false
                                error = "Google account selection could not be opened."
                            }
                        } else receive(result)
                    }
                }
                .addOnFailureListener { e ->
                    if (active.get() && VaultNative.epoch() == epoch) {
                        onPicking(false)
                        reportAuthorizationFailure(e, "request")
                    }
                }
        } catch (e: Exception) {
            reportAuthorizationFailure(e, "launch")
        }
    }

    Text("Connect Google Drive", style = MaterialTheme.typography.titleLarge)
    Text("Check your existing Shellumi vault before creating anything. Access is limited to Shellumi's private application data.")
    if (!checked) {
        Button(enabled = foreground && !busy && !checking, onClick = { authorize() }, modifier = Modifier.fillMaxWidth()) {
            Text(if (checking) "Checking Google Drive…" else "Connect Google Drive & check backups")
        }
    } else if (backups.isEmpty()) {
        if (unsupported == 0) {
            Text("No Shellumi backup was found in this account.")
            Button(enabled = foreground && !busy, onClick = { onContinue(true) }, modifier = Modifier.fillMaxWidth()) {
                Text("Continue with new vault")
            }
        } else {
            Text("Shellumi data exists, but this version cannot identify a restorable default vault. Existing cloud data will not be changed.", color = MaterialTheme.colorScheme.error)
        }
    } else {
        Text("Existing backups", style = MaterialTheme.typography.titleMedium)
        Text("Select a history to restore. The native engine verifies the encrypted records and rejects conflicting or unsupported histories.")
        backups.forEach { item ->
            val history = item.getString("history")
            val label = when {
                history == "legacy" -> "Default vault"
                item.optString("kind") == "credential" -> "Credential backup · " + history.removePrefix("shellumi_recovery_v3_").take(12)
                else -> "Separate default vault · " + history.removePrefix("shellumi_default_").take(8)
            }
            Row(Modifier.fillMaxWidth()) {
                RadioButton(selected = selected == history, enabled = !busy && !checking, onClick = {
                    selected = history
                    password = ""
                    code = ""
                })
                Column(Modifier.weight(1f).padding(top = 8.dp)) {
                    Text(label)
                    Text(item.optString("modified") + " · " + item.optInt("count") + " file(s)", style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (unsupported > 0) Text("Additional vault files detected. Their contents are not restored in this step.", style = MaterialTheme.typography.bodySmall)
        if (selected.isNotEmpty()) {
            val credential = selected.startsWith("shellumi_recovery_v3_")
            OutlinedTextField(password, { password = it }, label = { Text("Existing vault / backup password *") },
                singleLine = true, enabled = !busy, visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password), modifier = Modifier.fillMaxWidth())
            if (credential) {
                OutlinedTextField(code, { code = it }, label = { Text("Trusted backup verification code *") }, singleLine = true, enabled = !busy, modifier = Modifier.fillMaxWidth())
                Text("Use the code previously saved outside Drive, not a code copied from the file name.", style = MaterialTheme.typography.bodySmall)
            }
            deviceOption()
            Button(enabled = foreground && !busy && !checking && password.isNotEmpty() && access != null &&
                (!credential || code.trim().matches(Regex("[0-9a-f]{64}"))), onClick = {
                val token = access?.copyOf() ?: return@Button
                val secret = password
                password = ""
                onRestore(token, selected, if (credential) code.trim() else "", secret)
            }, modifier = Modifier.fillMaxWidth()) { Text("Restore vault & continue") }
        }
    }
    if (checking) CircularProgressIndicator()
    if (error.isNotEmpty()) Text(error, color = MaterialTheme.colorScheme.error)
    TextButton(onClick = { showDiagnostics = !showDiagnostics }) {
        Text(if (showDiagnostics) "Hide OAuth configuration" else "Show OAuth configuration")
    }
    if (showDiagnostics) {
        SelectionContainer {
            Text("Android package: ${context.packageName}\nSigning SHA-1: ${certificate.ifEmpty { "Unavailable" }}", style = MaterialTheme.typography.bodySmall)
        }
        Text("Register these exact values as an Android OAuth client in the same Google Cloud project as Shellumi Desktop. Check Drive API and consent-screen test users.", style = MaterialTheme.typography.bodySmall)
    }
    if (checked) TextButton(enabled = foreground && !busy && !checking, onClick = { authorize() }) { Text("Check Drive again") }
    OutlinedButton(enabled = foreground && !busy && !checking, onClick = onLocalRestore, modifier = Modifier.fillMaxWidth()) {
        Text("Restore a local encrypted file instead")
    }
    TextButton(enabled = foreground && !busy && !checking, onClick = {
        if (checked && backups.isEmpty() && unsupported == 0) onContinue(false)
        else confirmFresh = true
    }) { Text("Skip Google Drive") }
    if (confirmFresh) AlertDialog(onDismissRequest = { confirmFresh = false },
        title = { Text("Continue without Google Drive?") },
        text = { Text("Create a separate local vault without restoring any existing cloud data. Nothing will be uploaded or overwritten.") },
        confirmButton = { TextButton(onClick = { confirmFresh = false; onContinue(false) }) { Text("Start locally") } },
        dismissButton = { TextButton(onClick = { confirmFresh = false }) { Text("Cancel") } })
}
