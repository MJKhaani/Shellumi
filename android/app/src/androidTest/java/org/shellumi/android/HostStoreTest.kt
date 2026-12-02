package org.shellumi.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class HostStoreTest {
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
