package org.shellumi.android

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.UUID

@RunWith(AndroidJUnit4::class)
class IdentityStoreTest {
    @Test fun encryptedRoundTripDuplicateAndDelete() {
        val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
        val namespace = "identity-test-" + UUID.randomUUID().toString()
        val file = File(context.noBackupFilesDir, "$namespace.enc")
        val key = "test-key-not-a-production-secret".toByteArray()
        try {
            val store = IdentityStore(context, namespace)
            assertTrue(store.labels().isEmpty())
            val label = store.save("Lab", key)
            assertFalse(file.readBytes().toString(Charsets.ISO_8859_1).contains(String(key)))
            val reopened = IdentityStore(context, namespace)
            assertEquals(listOf(label), reopened.labels())
            val loaded = reopened.load(label.id)
            try { assertArrayEquals(key, loaded) } finally { loaded.fill(0) }
            try { reopened.save("lab", key); fail("Duplicate name accepted") } catch (_: IllegalArgumentException) {}
            val original = file.readBytes()
            val corrupt = original.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
            file.writeBytes(corrupt)
            try { reopened.labels(); fail("Tampered identity store opened") } catch (_: javax.crypto.AEADBadTagException) {}
            try { reopened.save("Other", key); fail("Corrupt store overwritten") } catch (_: javax.crypto.AEADBadTagException) {}
            assertArrayEquals(corrupt, file.readBytes())
            file.writeBytes(original)
            reopened.delete(label.id)
            assertTrue(reopened.labels().isEmpty())
            try { reopened.load(label.id); fail("Deleted key loaded") } catch (_: IllegalStateException) {}
        } finally {
            key.fill(0)
            file.delete()
            File(file.path + ".bak").delete()
            File(file.path + ".new").delete()
            KeyStore.getInstance("AndroidKeyStore").apply { load(null); deleteEntry("shellumi-android-$namespace") }
        }
    }
}
