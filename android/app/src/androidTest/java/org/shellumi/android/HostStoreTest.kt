package org.shellumi.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.SecretKey
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class HostStoreTest {
    @Test fun legacyEnvelopeMigratesOnSaveAndRetainsHierarchy() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "migration-test-" + UUID.randomUUID().toString()
        val path = File(context.noBackupFilesDir, "$namespace.enc")
        val alias = "shellumi-android-$namespace"
        try {
            val store = HostStore(context, namespace)
            store.save(emptyList()) // create the original compatible key and envelope
            val key = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.getKey(alias, null) as SecretKey
            val hostId = UUID.randomUUID().toString()
            val oldJson = org.json.JSONArray().put(org.json.JSONObject()
                .put("id", hostId).put("name", "Legacy").put("target", "dev@localhost:22")
                .put("pin", "").put("group", "Old / Literal"))
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)
            cipher.updateAAD("shellumi-android:hosts:v1".toByteArray())
            path.writeBytes(byteArrayOf(1) + cipher.iv + cipher.doFinal(oldJson.toString().toByteArray()))
            val migrated = store.loadInventory()
            assertEquals(hostId, migrated.hosts.single().id)
            assertEquals("Old / Literal", migrated.groups.single().name)
            assertNull(migrated.groups.single().parentId)
            val child = HostGroup(name = "Child", parentId = migrated.groups.single().id)
            val next = migrated.putGroup(child)
            store.saveInventory(next)
            assertEquals(next, HostStore(context, namespace).loadInventory())
        } finally {
            path.delete()
            File(path.path + ".bak").delete()
            File(path.path + ".new").delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(alias) }
        }
    }

    @Test fun encryptedInventorySurvivesReopenAndRejectsTampering() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "test-" + UUID.randomUUID().toString()
        val path = File(context.noBackupFilesDir, "$namespace.enc")
        val keyAlias = "shellumi-android-$namespace"
        try {
            val store = HostStore(context, namespace)
            assertTrue(store.load().isEmpty())
            val host = Host(name = "test-sentinel-unique-host", target = "dev@127.0.0.1:22", pin = "")
            store.save(listOf(host))
            assertEquals(listOf(host), HostStore(context, namespace).load())
            val first = path.readBytes()
            assertFalse(first.toString(Charsets.UTF_8).contains(host.name))
            store.save(listOf(host))
            val second = path.readBytes()
            assertFalse(first.contentEquals(second))
            second[second.lastIndex] = (second.last().toInt() xor 1).toByte()
            path.writeBytes(second)
            try {
                HostStore(context, namespace).load()
                fail("Tampered encrypted data was accepted")
            } catch (_: javax.crypto.AEADBadTagException) {
                assertTrue(path.readBytes().contentEquals(second))
            }
            try { store.save(listOf(host)); fail("Corrupt inventory overwritten") } catch (_: javax.crypto.AEADBadTagException) {}
            assertArrayEquals(second, path.readBytes())
        } finally {
            path.delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry(keyAlias) }
        }
    }
}
