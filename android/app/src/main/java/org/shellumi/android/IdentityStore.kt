package org.shellumi.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileNotFoundException
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal data class IdentityLabel(val id: String, val name: String)

/** Device-local private keys. Passphrases are never persisted. Not a shared Shellumi vault. */
internal class IdentityStore(context: Context, namespace: String = "identities-v1") {
    init { require(Regex("[a-zA-Z0-9-]{1,80}").matches(namespace)) }
    private val file = AtomicFile(File(context.noBackupFilesDir, "$namespace.enc"))
    private val alias = "shellumi-android-$namespace"
    private val lock = synchronized(locks) { locks.getOrPut(alias) { Any() } }
    private val aad = ("shellumi-android:identities:v1:" + namespace).toByteArray()
    private data class Entry(val label: IdentityLabel, val key: ByteArray)
    private class WipingOutput : ByteArrayOutputStream(MAX_IDENTITIES * (MAX_KEY + 1024) + 4) {
        override fun close() { buf.fill(0); reset() }
    }

    private fun key(create: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create && !file.baseFile.exists()) { "Identity key unavailable" }
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").run {
            init(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setKeySize(256)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true).build())
            generateKey()
        }
    }

    private fun read(): MutableList<Entry> {
        val encrypted = try {
            file.openRead().use {
                require(file.baseFile.length() <= MAX_ENVELOPE)
                it.readBytes()
            }
        } catch (e: FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            return mutableListOf()
        }
        require(encrypted.size in 29..MAX_ENVELOPE && encrypted[0] == 1.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, encrypted.copyOfRange(1, 13)))
        cipher.updateAAD(aad)
        val clear = cipher.doFinal(encrypted, 13, encrypted.size - 13)
        val entries = mutableListOf<Entry>()
        try {
            DataInputStream(ByteArrayInputStream(clear)).use { input ->
                val count = input.readInt()
                require(count in 0..MAX_IDENTITIES)
                repeat(count) {
                    val id = input.readUTF()
                    require(UUID.fromString(id).toString() == id && entries.none { it.label.id == id })
                    val name = input.readUTF()
                    require(validLabel(name))
                    val size = input.readInt()
                    require(size in 1..MAX_KEY)
                    val bytes = ByteArray(size)
                    try {
                        input.readFully(bytes)
                        entries.add(Entry(IdentityLabel(id, name), bytes))
                    } catch (e: Exception) { bytes.fill(0); throw e }
                }
                require(input.read() == -1)
            }
            return entries
        } catch (e: Exception) {
            entries.forEach { it.key.fill(0) }
            throw e
        } finally { clear.fill(0) }
    }

    private fun write(entries: List<Entry>) {
        require(entries.size <= MAX_IDENTITIES)
        val output = WipingOutput()
        val clear = try {
            val data = DataOutputStream(output)
            data.writeInt(entries.size)
            entries.forEach { entry ->
                data.writeUTF(entry.label.id)
                data.writeUTF(entry.label.name)
                data.writeInt(entry.key.size)
                data.write(entry.key)
            }
            data.flush()
            output.toByteArray()
        } finally { output.close() }
        val encrypted = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            cipher.updateAAD(aad)
            require(cipher.iv.size == 12)
            byteArrayOf(1) + cipher.iv + cipher.doFinal(clear)
        } finally { clear.fill(0) }
        require(encrypted.size <= MAX_ENVELOPE)
        val stream = file.startWrite()
        try {
            stream.write(encrypted)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }

    fun labels(): List<IdentityLabel> = synchronized(lock) {
        val entries = read()
        try { entries.map { it.label }.sortedBy { it.name.lowercase() } }
        finally { entries.forEach { it.key.fill(0) } }
    }

    fun load(id: String): ByteArray = synchronized(lock) {
        val entries = read()
        try { entries.firstOrNull { it.label.id == id }?.key?.copyOf() ?: error("Identity unavailable") }
        finally { entries.forEach { it.key.fill(0) } }
    }

    fun save(name: String, key: ByteArray): IdentityLabel = synchronized(lock) {
        require(validLabel(name) && key.size in 1..MAX_KEY)
        val entries = read()
        try {
            require(entries.size < MAX_IDENTITIES)
            require(entries.none { it.label.name.equals(name, ignoreCase = true) }) { "Duplicate identity name" }
            val label = IdentityLabel(UUID.randomUUID().toString(), name)
            entries.add(Entry(label, key.copyOf()))
            write(entries)
            label
        } finally { entries.forEach { it.key.fill(0) } }
    }

    fun delete(id: String): Unit = synchronized(lock) {
        val entries = read()
        try {
            require(entries.any { it.label.id == id })
            write(entries.filterNot { it.label.id == id })
        } finally { entries.forEach { it.key.fill(0) } }
    }

    companion object {
        private val locks = mutableMapOf<String, Any>()
        const val MAX_IDENTITIES = 16
        const val MAX_KEY = 256 * 1024
        private const val MAX_ENVELOPE = 5 * 1024 * 1024
        fun validLabel(name: String): Boolean = name.isNotBlank() && name.length <= 128 &&
            name == name.trim() && name.none { it.isISOControl() || it in '\u202a'..'\u202e' || it in '\u2066'..'\u2069' }
    }
}
