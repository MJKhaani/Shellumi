package org.shellumi.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Device-local, per-vault unlock material. A fresh system authentication is
 * required for every encrypt/decrypt operation, not just an app-level boolean.
 * The shared native engine still verifies the vault password or recovery code.
 */
internal class DeviceVaultUnlock(private val activity: FragmentActivity) {
    private val context: Context = activity.applicationContext
    private var prompt: BiometricPrompt? = null
    private var cancelOperation: (() -> Unit)? = null
    private var generation = 0L

    private val authenticators: Int
        get() = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            (if (Build.VERSION.SDK_INT >= 30) BiometricManager.Authenticators.DEVICE_CREDENTIAL else 0)

    fun available(): Boolean = try {
        BiometricManager.from(context).canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    } catch (_: Exception) { false }

    fun methodsLabel(): String = if (Build.VERSION.SDK_INT >= 30)
        "Fingerprint, supported face unlock, or device PIN/pattern/password"
    else "Fingerprint or other supported strong biometrics"

    private fun digest(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    private fun scope(id: String): String {
        require(id.isEmpty() || id.matches(Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")))
        return id.ifEmpty { "legacy-local" }
    }
    private fun alias(id: String) = "shellumi-device-vault-v1-" + scope(id)
    private fun file(id: String) = AtomicFile(File(context.noBackupFilesDir, "device-unlock-v1/" + scope(id)))
    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    // Bind to both envelopes. Password/recovery rotation or replacement of a
    // manifest invalidates the local shortcut, never the vault itself.
    private fun binding(root: String, id: String): ByteArray {
        val manifest = File(root, "vault_manifests/" + scope(id) + ".manifest.json")
        require(manifest.isFile && manifest.length() in 1..262144)
        val raw = manifest.readBytes()
        require(raw.size <= 262144)
        val parsed = JSONObject(raw.toString(Charsets.UTF_8))
        require(parsed.getString("vault_id") == scope(id))
        val text = "shellumi-device-unlock-v1:" + scope(id) + ":" +
            parsed.getJSONObject("primary_envelope").toString() + ":" +
            (parsed.optJSONObject("recovery_envelope")?.toString() ?: "")
        return digest(text.toByteArray(Charsets.UTF_8))
    }

    fun enabled(id: String): Boolean = try {
        file(id).openRead().use { true } && keyStore().containsAlias(alias(id))
    } catch (_: Exception) { false }

    fun disable(id: String): Boolean {
        cancel()
        // Remove the auth-bound key first. An orphaned ciphertext is harmless.
        return try {
            val keys = keyStore()
            keys.deleteEntry(alias(id))
            check(!keys.containsAlias(alias(id)))
            file(id).delete()
            true
        } catch (_: Exception) { false }
    }

    private fun createKey(id: String): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            alias(id), KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        ).setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
        if (Build.VERSION.SDK_INT >= 30) {
            builder.setUserAuthenticationParameters(
                0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
            builder.setInvalidatedByBiometricEnrollment(true)
        }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(builder.build())
            generateKey()
        }
    }

    private fun authenticate(
        cipher: Cipher, title: String, onCancel: () -> Unit,
        success: (Cipher) -> Unit, failure: (String) -> Unit
    ) {
        val request = ++generation
        cancelOperation = onCancel
        try {
            val next = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (request != generation) return
                        generation++
                        cancelOperation = null
                        prompt = null
                        val authenticated = result.cryptoObject?.cipher
                        if (authenticated == null) {
                            onCancel()
                            failure("Device authentication did not authorize the vault key.")
                        } else {
                            success(authenticated)
                        }
                    }
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (request != generation) return
                        generation++
                        cancelOperation = null
                        prompt = null
                        onCancel()
                        failure("Device authentication was cancelled or unavailable. Use the vault password.")
                    }
                    // Failed biometric samples may be retried by the system.
                })
            prompt = next
            val builder = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle("Shellumi vault protection")
                .setAllowedAuthenticators(authenticators)
                .setConfirmationRequired(true)
            if (Build.VERSION.SDK_INT < 30) builder.setNegativeButtonText("Use vault password")
            next.authenticate(builder.build(), BiometricPrompt.CryptoObject(cipher))
        } catch (_: Exception) {
            if (request == generation) {
                generation++
                cancelOperation = null
                prompt = null
                onCancel()
                failure("Device authentication is unavailable. Use the vault password.")
            }
        }
    }

    /** Takes ownership of a byte array from a successful native password open. */
    fun enroll(root: String, id: String, verified: ByteArray, epoch: Long, result: (String?) -> Unit) {
        cancel()
        if (!available() || verified.isEmpty() || verified.size > 1024 || VaultNative.epoch() != epoch) {
            verified.fill(0)
            result("Device unlock is unavailable. Your vault password remains active.")
            return
        }
        // Do not replace an existing working shortcut without explicit removal.
        if (enabled(id)) {
            verified.fill(0)
            result(null)
            return
        }
        val associated: ByteArray
        val cipher: Cipher
        try {
            check(disable(id))
            associated = binding(root, id)
            cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, createKey(id))
        } catch (_: Exception) {
            verified.fill(0)
            disable(id)
            result("Could not prepare device unlock. Your vault password remains active.")
            return
        }
        authenticate(cipher, "Enable device unlock",
            onCancel = { verified.fill(0); disable(id) },
            success = { authorized ->
                var saved = false
                try {
                    check(VaultNative.epoch() == epoch)
                    check(binding(root, id).contentEquals(associated))
                    authorized.updateAAD(associated)
                    val encrypted = authorized.doFinal(verified)
                    check(authorized.iv.size == 12)
                    val target = file(id)
                    check(target.baseFile.parentFile?.let { it.isDirectory || it.mkdirs() } == true)
                    val output = target.startWrite()
                    try {
                        output.write(DeviceUnlockEnvelope.encode(associated, authorized.iv, encrypted))
                        target.finishWrite(output)
                        saved = true
                    } catch (e: Exception) { target.failWrite(output); throw e }
                } catch (_: Exception) {
                    disable(id)
                } finally { verified.fill(0) }
                result(if (saved) null else "Could not enable device unlock. Use the vault password.")
            }, failure = result)
    }

    fun unlock(root: String, id: String, epoch: Long, result: (ByteArray?, String?) -> Unit) {
        cancel()
        if (!available() || !enabled(id)) {
            result(null, "Device unlock is unavailable. Use the vault password.")
            return
        }
        try {
            val associated = binding(root, id)
            val bytes = file(id).openRead().use { input ->
                val buffer = ByteArray(DeviceUnlockEnvelope.MAX_BYTES + 1)
                var count = 0
                while (count < buffer.size) {
                    val n = input.read(buffer, count, buffer.size - count)
                    if (n <= 0) break
                    count += n
                }
                buffer.copyOf(count)
            }
            val envelope = DeviceUnlockEnvelope.decode(bytes, associated)
            val key = keyStore().getKey(alias(id), null) as? SecretKey ?: error("Missing key")
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, envelope.iv))
            cipher.updateAAD(associated)
            authenticate(cipher, "Unlock Shellumi vault", onCancel = {},
                success = { authorized ->
                    var plaintext: ByteArray? = null
                    try {
                        check(VaultNative.epoch() == epoch)
                        check(binding(root, id).contentEquals(associated))
                        authorized.updateAAD(associated)
                        plaintext = authorized.doFinal(envelope.ciphertext)
                        require(plaintext.size in 1..1024)
                    } catch (_: Exception) {
                        plaintext?.fill(0)
                        plaintext = null
                    }
                    if (plaintext != null) result(plaintext, null)
                    else result(null, "Device unlock could not decrypt this vault shortcut. Use the vault password.")
                }, failure = { result(null, it) })
        } catch (_: Exception) {
            result(null, "Device unlock needs to be re-enabled after a security or vault change. Use the vault password.")
        }
    }

    /** Activity lock, background or disposal invalidates every pending callback. */
    fun cancel() {
        generation++
        val previous = prompt
        prompt = null
        val cleanup = cancelOperation
        cancelOperation = null
        try { previous?.cancelAuthentication() } catch (_: Exception) { /* Native lock must still proceed. */ }
        try { cleanup?.invoke() } catch (_: Exception) { /* Cleanup is best effort; no plaintext is persisted. */ }
    }
}

/** Small, versioned binary format; the binding is also authenticated as GCM AAD. */
internal object DeviceUnlockEnvelope {
    const val MAX_BYTES = 1085
    data class Parts(val iv: ByteArray, val ciphertext: ByteArray)

    fun encode(binding: ByteArray, iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(binding.size == 32 && iv.size == 12 && ciphertext.size in 17..1040)
        return byteArrayOf(1) + binding + iv + ciphertext
    }

    fun decode(bytes: ByteArray, binding: ByteArray): Parts {
        require(binding.size == 32 && bytes.size in 62..MAX_BYTES && bytes[0] == 1.toByte())
        require(MessageDigest.isEqual(bytes.copyOfRange(1, 33), binding))
        return Parts(bytes.copyOfRange(33, 45), bytes.copyOfRange(45, bytes.size))
    }
}
