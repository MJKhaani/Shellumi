package org.shellumi.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

@RunWith(AndroidJUnit4::class)
class SharedVaultTest {
    @Test fun realVaultCreateLockReopenAndStaleEpochFence() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val root = File(context.noBackupFilesDir, "vault-test-" + java.util.UUID.randomUUID())
        val password = "Test-password-123!".toByteArray()
        fun open(create: Boolean, key: ByteArray = password): JSONObject =
            JSONObject(VaultNative.open(root.absolutePath, "Default", key, create, VaultNative.epoch()))
        fun awaitClosed() {
            // JNI close fences immediately, but the storage worker may still be checkpointing.
            for (attempt in 0 until 100) {
                val result = open(false, "wrong password".toByteArray())
                assertFalse(result.optBoolean("ok"))
                if (result.optString("error") != "vault_busy") return
                Thread.sleep(100)
            }
            fail("Vault worker did not close")
        }
        try {
            VaultNative.closeAll()
            val stale = VaultNative.epoch()
            VaultNative.closeAll()
            assertFalse(JSONObject(VaultNative.open(root.absolutePath, "Default", password, true, stale)).optBoolean("ok"))
            assertEquals("missing", VaultNative.state(root.absolutePath))
            val created = open(true)
            assertTrue(created.toString(), created.optBoolean("ok"))
            val token = created.getLong("token")
            assertTrue(JSONObject(VaultNative.addSsh(token, "Test host", "admin@example.invalid:22")).optBoolean("ok"))
            val hosts = JSONObject(VaultNative.inventory(token)).getJSONArray("hosts")
            assertEquals(1, hosts.length())
            assertEquals("Test host", hosts.getJSONObject(0).getString("name"))
            VaultNative.closeAll()
            assertFalse(JSONObject(VaultNative.inventory(token)).optBoolean("ok"))
            awaitClosed()
            assertEquals("ready", VaultNative.state(root.absolutePath))
            var reopened = open(false)
            repeat(100) {
                if (reopened.optString("error") == "vault_busy") {
                    Thread.sleep(100)
                    reopened = open(false)
                }
            }
            assertTrue(reopened.toString(), reopened.optBoolean("ok"))
            val next = reopened.getLong("token")
            assertNotEquals(token, next)
            assertEquals(1, JSONObject(VaultNative.inventory(next)).getJSONArray("hosts").length())
            assertFalse(JSONObject(VaultNative.addSsh(token, "Stale host", "admin@example.invalid")).optBoolean("ok"))
        } finally {
            VaultNative.closeAll()
            password.fill(0)
            // Keep test data under an isolated no-backup root until the worker exits.
            // Never delete the application vault.
        }
    }
}
