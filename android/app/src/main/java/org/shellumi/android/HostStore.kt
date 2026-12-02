package org.shellumi.android

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal data class Host(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val target: String,
    val pin: String,
    val group: String = ""
)
internal class HostStore(context: Context, namespace: String = "hosts-v1") {
    init { require(Regex("[a-zA-Z0-9-]{1,80}").matches(namespace)) }
    private val file = AtomicFile(File(context.noBackupFilesDir, "$namespace.enc"))
    private val alias = "shellumi-android-$namespace"
    private val aad = "shellumi-android:hosts:v1".toByteArray()
    private fun key(create: Boolean): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(alias, null) as? SecretKey)?.let { return it }
        check(create && !file.baseFile.exists()) { "Inventory key unavailable" }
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
    @Synchronized fun load(): List<Host> {
        val encrypted = try { file.openRead().use {
            require(file.baseFile.length() <= 2 * 1024 * 1024)
            it.readBytes()
        } }
        catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            return emptyList()
        }
        require(encrypted.size in 29..(2 * 1024 * 1024) && encrypted[0] == 1.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, encrypted.copyOfRange(1, 13)))
        cipher.updateAAD(aad)
        val clear = cipher.doFinal(encrypted, 13, encrypted.size - 13)
        try {
            val array = JSONArray(clear.toString(Charsets.UTF_8))
            return List(array.length()) { i ->
                val o = array.getJSONObject(i)
                Host(o.getString("id"), o.getString("name"), o.getString("target"), o.getString("pin"), o.getString("group"))
            }
        } finally { clear.fill(0) }
    }
    @Synchronized fun save(hosts: List<Host>) {
        require(hosts.size <= 1000)
        val array = JSONArray()
        hosts.forEach { h ->
            array.put(JSONObject().put("id", h.id).put("name", h.name).put("target", h.target)
                .put("pin", h.pin).put("group", h.group))
        }
        val clear = array.toString().toByteArray()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val encrypted = try {
            require(clear.size <= 1024 * 1024)
            cipher.init(Cipher.ENCRYPT_MODE, key(true))
            cipher.updateAAD(aad)
            require(cipher.iv.size == 12)
            byteArrayOf(1) + cipher.iv + cipher.doFinal(clear)
        } finally { clear.fill(0) }
        val stream = file.startWrite()
        try {
            stream.write(encrypted)
            file.finishWrite(stream)
        } catch (e: Exception) {
            file.failWrite(stream)
            throw e
        }
    }
}
