package org.shellumi.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Shared CredentialStore backend: only opaque references live in the vault database. */
internal class AndroidCredentialBackend(context: Context) {
    private val root = File(context.noBackupFilesDir, "shared-credentials-v1")
    private val alias = "shellumi-shared-credentials-v1"
    private fun digest(value: String): String =
        MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun identifier(service: String, account: String): String {
        require(service.isNotBlank() && account.isNotBlank() && service.length <= 512 && account.length <= 512)
        require(service.none { it.isISOControl() } && account.none { it.isISOControl() })
        return digest(service) + "-" + digest(account)
    }

    private fun key(create: Boolean): SecretKey {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (store.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create && root.listFiles()?.isEmpty() == true) { "Credential key unavailable" }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build())
            generateKey()
        }
    }

    // The Rust worker calls these methods using JNI; exceptions are translated
    // to generic storage failures, never returned as secret-bearing messages.
    fun setSecret(service: String, account: String, secret: ByteArray) = synchronized(lock) {
        try {
            require(secret.size in 1..8192)
            val id = identifier(service, account)
            check(root.isDirectory || root.mkdirs())
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            cipher.updateAAD(id.toByteArray(Charsets.UTF_8))
            require(cipher.iv.size == 12)
            val encrypted = byteArrayOf(1) + cipher.iv + cipher.doFinal(secret)
            val file = AtomicFile(File(root, id))
            val output = file.startWrite()
            try { output.write(encrypted); file.finishWrite(output) }
            catch (e: Exception) { file.failWrite(output); throw e }
        } finally { secret.fill(0) }
    }

    fun getSecret(service: String, account: String): ByteArray? = synchronized(lock) {
        val id = identifier(service, account)
        val file = AtomicFile(File(root, id))
        val encrypted = try {
            file.openRead().use {
                val bytes = it.readBytes()
                require(bytes.size in 30..8221 && bytes[0] == 1.toByte())
                bytes
            }
        } catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            return@synchronized null
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, encrypted.copyOfRange(1, 13)))
        cipher.updateAAD(id.toByteArray(Charsets.UTF_8))
        cipher.doFinal(encrypted, 13, encrypted.size - 13)
    }

    fun deleteSecret(service: String, account: String): Boolean = synchronized(lock) {
        val file = AtomicFile(File(root, identifier(service, account)))
        val existed = try { file.openRead().use { true } }
        catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            false
        }
        file.delete()
        check(!file.baseFile.exists())
        existed
    }

    // Read-only network bridge for the shared Rust Drive client. Never follow
    // redirects or transmit an OAuth token to an arbitrary host.
    fun driveGet(url: String, bearer: ByteArray): ByteArray {
        try {
            val uri = java.net.URI(url)
            require(uri.scheme == "https" && uri.host == "www.googleapis.com" &&
                uri.port == -1 && uri.rawUserInfo == null && uri.rawFragment == null)
            require(uri.path == "/drive/v3/files" ||
                uri.path.matches(Regex("/drive/v3/files/[A-Za-z0-9_-]+")))
            require(bearer.size in 1..8192)
            val token = bearer.toString(Charsets.UTF_8)
            require(token.none { it.isWhitespace() || it.isISOControl() })
            val connection = uri.toURL().openConnection() as javax.net.ssl.HttpsURLConnection
            try {
                connection.instanceFollowRedirects = false
                connection.connectTimeout = 15000
                connection.readTimeout = 20000
                connection.requestMethod = "GET"
                connection.setRequestProperty("Authorization", "Bearer " + token)
                connection.setRequestProperty("Accept", "application/json")
                val status = connection.responseCode
                val output = java.io.ByteArrayOutputStream()
                output.write(status shr 8)
                output.write(status and 255)
                if (status == 200) {
                    connection.inputStream.use { input ->
                        val buffer = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val count = input.read(buffer)
                            if (count == -1) break
                            total += count
                            check(total <= 16 * 1024 * 1024) { "Drive response too large" }
                            output.write(buffer, 0, count)
                        }
                    }
                }
                return output.toByteArray()
            } finally { connection.disconnect() }
        } finally { bearer.fill(0) }
    }

    companion object { private val lock = Any() }
}
