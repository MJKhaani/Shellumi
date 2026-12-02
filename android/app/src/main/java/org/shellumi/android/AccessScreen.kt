package org.shellumi.android

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

internal enum class AppAccess { SETUP, LOCKED, OPEN }

@Composable
internal fun AccessScreen(access: AppAccess, notice: String, pending: Boolean,
                          onEnable: () -> Unit, onSkip: () -> Unit, onUnlock: () -> Unit) {
    Column(Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center) {
        Image(painterResource(R.drawable.shellumi_logo), contentDescription = "Shellumi", modifier = Modifier.size(88.dp))
        Spacer(Modifier.height(20.dp))
        Text(if (access == AppAccess.SETUP) "Welcome to Shellumi" else "Shellumi is locked",
            style = MaterialTheme.typography.headlineMedium, textAlign = TextAlign.Center)
        Spacer(Modifier.height(12.dp))
        Text(if (access == AppAccess.SETUP)
            "Your host inventory and saved private keys are encrypted on this device. Choose whether to require your Android device credential when returning to the app."
            else "Confirm your Android device credential to access local hosts and SSH identities.",
            textAlign = TextAlign.Center)
        Spacer(Modifier.height(16.dp))
        if (access == AppAccess.SETUP) {
            Button(enabled = !pending, modifier = Modifier.fillMaxWidth(), onClick = onEnable) { Text("Enable device lock") }
            OutlinedButton(enabled = !pending, modifier = Modifier.fillMaxWidth(), onClick = onSkip) { Text("Continue without app lock") }
            Text("No account or network is required. Existing local inventory is preserved. Desktop vault passwords and sync are not configured here.",
                style = MaterialTheme.typography.bodySmall, textAlign = TextAlign.Center)
        } else {
            Button(enabled = !pending, modifier = Modifier.fillMaxWidth(), onClick = onUnlock) { Text("Unlock") }
        }
        if (pending) CircularProgressIndicator(Modifier.padding(12.dp))
        if (notice.isNotBlank()) Text(notice, color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(top = 12.dp))
    }
}
