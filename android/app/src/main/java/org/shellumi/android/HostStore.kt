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
    val group: String = "", // legacy v1 field, not used after migration
    val groupId: String? = null,
    val identityId: String? = null,
    val disableInheritedIdentity: Boolean = false
)
internal class HostStore(context: Context, namespace: String = "hosts-v1") {
    init { require(Regex("[a-zA-Z0-9-]{1,80}").matches(namespace)) }
    private val file = AtomicFile(File(context.noBackupFilesDir, "$namespace.enc"))
    private val alias = "shellumi-android-$namespace"
    private val lock = synchronized(locks) { locks.getOrPut(alias) { Any() } }
    private val aad = "shellumi-android:hosts:v1".toByteArray()
    companion object { private val locks = mutableMapOf<String, Any>() }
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
    fun load(): List<Host> = loadInventory().hosts
    fun loadInventory(): Inventory = synchronized(lock) {
        val encrypted = try { file.openRead().use {
            require(file.baseFile.length() <= 2 * 1024 * 1024)
            it.readBytes()
        } }
        catch (e: java.io.FileNotFoundException) {
            if (file.baseFile.exists()) throw e
            return Inventory()
        }
        require(encrypted.size in 29..(2 * 1024 * 1024) && encrypted[0] == 1.toByte())
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key(false), GCMParameterSpec(128, encrypted.copyOfRange(1, 13)))
        cipher.updateAAD(aad)
        val clear = cipher.doFinal(encrypted, 13, encrypted.size - 13)
        try {
            val text = clear.toString(Charsets.UTF_8)
            fun decodeHosts(array: JSONArray): List<Host> {
                require(array.length() <= 1000)
                return List(array.length()) { i ->
                    val o = array.getJSONObject(i)
                    Host(o.getString("id"), o.getString("name"), o.getString("target"), o.getString("pin"),
                        o.optString("group"), o.nullableString("group_id"), o.nullableString("identity_id"),
                        o.optBoolean("disable_inherited_identity"))
                }
            }
            if (text.trimStart().startsWith("[")) return Inventory.migrateLegacy(decodeHosts(JSONArray(text)))
            val root = JSONObject(text)
            require(root.getInt("version") == 2)
            val groupArray = root.getJSONArray("groups")
            require(groupArray.length() <= 256)
            val groups = List(groupArray.length()) { index ->
                val o = groupArray.getJSONObject(index)
                HostGroup(o.getString("id"), o.getString("name"), o.nullableString("parent_id"), o.nullableString("ssh_identity_id"))
            }
            return Inventory(decodeHosts(root.getJSONArray("hosts")), groups).validated()
        } finally { clear.fill(0) }
    }
    fun save(hosts: List<Host>) = synchronized(lock) { saveInventory(loadInventory().copy(hosts = hosts)) }
    fun saveInventory(inventory: Inventory): Unit = synchronized(lock) {
        inventory.validated()
        // Fail closed on existing corruption / missing key. Never replace unreadable data.
        loadInventory()
        val array = JSONArray()
        inventory.hosts.forEach { h ->
            array.put(JSONObject().put("id", h.id).put("name", h.name).put("target", h.target)
                .put("pin", h.pin).put("group_id", h.groupId ?: JSONObject.NULL)
                .put("identity_id", h.identityId ?: JSONObject.NULL).put("disable_inherited_identity", h.disableInheritedIdentity))
        }
        val groups = JSONArray()
        inventory.groups.forEach { g ->
            groups.put(JSONObject().put("id", g.id).put("name", g.name)
                .put("parent_id", g.parentId ?: JSONObject.NULL).put("ssh_identity_id", g.sshIdentityId ?: JSONObject.NULL))
        }
        val clear = JSONObject().put("version", 2).put("hosts", array).put("groups", groups).toString().toByteArray()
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

private fun JSONObject.nullableString(key: String): String? = if (isNull(key)) null else getString(key)
