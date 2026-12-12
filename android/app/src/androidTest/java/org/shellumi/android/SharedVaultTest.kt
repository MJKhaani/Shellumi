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
    @Test fun knownHostTrustPersistsAndRejectsSilentReplacement() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val backend = AndroidCredentialBackend(context)
        val vault = java.util.UUID.randomUUID().toString()
        val trust = KnownHostTrust(backend, vault)
        val other = KnownHostTrust(backend, java.util.UUID.randomUUID().toString())
        val endpoint = KnownHostTrust.endpointKey("example.invalid", 22)
        val first = "SHA256:" + "A".repeat(43)
        val second = "SHA256:" + "B".repeat(42) + "A"
        try {
            assertNull(trust.read(endpoint))
            trust.accept(endpoint, first)
            assertEquals(first, KnownHostTrust(backend, vault).read(endpoint))
            assertNull(other.read(endpoint))
            assertTrue(runCatching { trust.accept(endpoint, second) }.isFailure)
            assertEquals(first, trust.read(endpoint))
            trust.forget(endpoint, first)
            trust.accept(endpoint, second)
            assertEquals(second, trust.read(endpoint))
        } finally {
            trust.read(endpoint)?.let { trust.forget(endpoint, it) }
        }
    }

    @Test fun keystoreBackendRoundTripAndIsolation() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val backend = AndroidCredentialBackend(context)
        val account = java.util.UUID.randomUUID().toString()
        val original = "Example-password-456!".toByteArray()
        val expected = original.copyOf()
        try {
            backend.setSecret("shellumi-test", account, original)
            assertTrue(original.all { it == 0.toByte() })
            val recovered = backend.getSecret("shellumi-test", account)!!
            try { assertArrayEquals(expected, recovered) } finally { recovered.fill(0) }
            assertNull(backend.getSecret("other-service", account))
            assertTrue(backend.deleteSecret("shellumi-test", account))
            assertNull(backend.getSecret("shellumi-test", account))
        } finally {
            expected.fill(0)
            original.fill(0)
            backend.deleteSecret("shellumi-test", account)
        }
    }

    @Test fun signedCredentialBackupRestoresOnlyIntoFreshVault() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val source = File(context.noBackupFilesDir, "backup-source-" + java.util.UUID.randomUUID())
        val target = File(context.noBackupFilesDir, "backup-target-" + java.util.UUID.randomUUID())
        val backend = AndroidCredentialBackend(context)
        val primary = "Test-password-123!".toByteArray()
        val backupPassword = "Backup-password-456!".toByteArray()
        val secret = "Credential-password-789!".toByteArray()
        fun open(root: File, key: ByteArray, backup: ByteArray = ByteArray(0), code: String = ""): JSONObject {
            repeat(100) {
                val result = JSONObject(VaultNative.open(root.absolutePath, "Default", key, true, VaultNative.epoch(), backend, "", backup, code))
                if (result.optString("error") != "vault_busy") return result
                Thread.sleep(100)
            }
            throw AssertionError("Previous vault did not close")
        }
        try {
            VaultNative.closeAll()
            val created = open(source, primary)
            assertTrue(created.toString(), created.optBoolean("ok"))
            val token = created.getLong("token")
            val identity = JSONObject(VaultNative.savePassword(token, 0L, "Backup login", "admin", secret))
            assertTrue(identity.optBoolean("ok"))
            assertTrue(JSONObject(VaultNative.addSsh(token, "Backup host", "admin@example.invalid")).optBoolean("ok"))
            val exported = JSONObject(VaultNative.exportBackup(token, backupPassword))
            assertTrue(exported.optString("error"), exported.optBoolean("ok"))
            val snapshot = exported.getString("snapshot").toByteArray(Charsets.UTF_8)
            val code = exported.getString("code")
            assertFalse(exported.getString("snapshot").contains("Credential-password-789!"))
            VaultNative.closeAll()
            assertFalse(open(target, backupPassword, snapshot, "0".repeat(64)).optBoolean("ok"))
            assertEquals("missing", VaultNative.state(target.absolutePath))
            val restored = open(target, backupPassword, snapshot, code)
            assertTrue(restored.optString("error"), restored.optBoolean("ok"))
            assertTrue(restored.optString("recovery_code").isNotEmpty())
            val data = JSONObject(VaultNative.inventory(restored.getLong("token")))
            assertEquals("Backup host", data.getJSONArray("hosts").getJSONObject(0).getString("name"))
            assertEquals("Backup login", data.getJSONArray("identities").getJSONObject(0).getString("name"))
            VaultNative.closeAll()
            assertFalse(open(target, backupPassword, snapshot, code).optBoolean("ok"))
            snapshot.fill(0)
        } finally {
            VaultNative.closeAll()
            primary.fill(0)
            backupPassword.fill(0)
            secret.fill(0)
        }
    }

    @Test fun independentVaultDirectoryAndSwitch() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val root = File(context.noBackupFilesDir, "vault-test-" + java.util.UUID.randomUUID())
        val backend = AndroidCredentialBackend(context)
        val primary = "Test-password-123!".toByteArray()
        val secondary = "Second-password-456!".toByteArray()
        fun open(create: Boolean, secret: ByteArray, id: String = ""): JSONObject {
            repeat(100) {
                val result = JSONObject(VaultNative.open(root.absolutePath, "Default", secret, create, VaultNative.epoch(), backend, id))
                if (result.optString("error") != "vault_busy") return result
                Thread.sleep(100)
            }
            throw AssertionError("Previous vault did not close")
        }
        try {
            VaultNative.closeAll()
            val first = open(true, primary)
            assertTrue(first.toString(), first.optBoolean("ok"))
            val token = first.getLong("token")
            val created = JSONObject(VaultNative.createVault(token, "Company", secondary))
            assertTrue(created.toString(), created.optBoolean("ok"))
            val id = created.getString("id")
            val entries = JSONObject(VaultNative.vaultDirectory(token)).getJSONArray("vaults")
            assertEquals(1, entries.length())
            assertEquals("ready", entries.getJSONObject(0).getString("state"))
            assertTrue(JSONObject(VaultNative.selectVault(token, id)).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.inventory(token)).optBoolean("ok"))
            assertFalse(open(false, primary, id).optBoolean("ok"))
            val second = open(false, secondary, id)
            assertTrue(second.toString(), second.optBoolean("ok"))
            val other = second.getLong("token")
            assertTrue(JSONObject(VaultNative.addSsh(other, "Company host", "admin@example.invalid")).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.vaultDirectory(other)).optBoolean("ok"))
            VaultNative.closeAll()
            val reopened = open(false, primary)
            assertTrue(reopened.toString(), reopened.optBoolean("ok"))
            assertEquals(0, JSONObject(VaultNative.inventory(reopened.getLong("token"))).getJSONArray("hosts").length())
        } finally {
            VaultNative.closeAll()
            primary.fill(0)
            secondary.fill(0)
        }
    }

    @Test fun realVaultCreateLockReopenAndStaleEpochFence() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val root = File(context.noBackupFilesDir, "vault-test-" + java.util.UUID.randomUUID())
        val password = "Test-password-123!".toByteArray()
        fun open(create: Boolean, key: ByteArray = password): JSONObject =
            JSONObject(VaultNative.open(root.absolutePath, "Default", key, create, VaultNative.epoch(), AndroidCredentialBackend(context), ""))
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
            assertFalse(JSONObject(VaultNative.open(root.absolutePath, "Default", password, true, stale, AndroidCredentialBackend(context), "")).optBoolean("ok"))
            assertEquals("missing", VaultNative.state(root.absolutePath))
            val created = open(true)
            assertTrue(created.toString(), created.optBoolean("ok"))
            val token = created.getLong("token")
            assertTrue(JSONObject(VaultNative.addSsh(token, "Test host", "admin@example.invalid:22")).optBoolean("ok"))
            val hosts = JSONObject(VaultNative.inventory(token)).getJSONArray("hosts")
            assertEquals(1, hosts.length())
            assertEquals("Test host", hosts.getJSONObject(0).getString("name"))
            val id = hosts.getJSONObject(0).getLong("id")
            fun mutate(payload: JSONObject): JSONObject = JSONObject(VaultNative.mutate(token, payload.toString()))
            val secret = "Example-password-456!".toByteArray()
            val identity = try { JSONObject(VaultNative.savePassword(token, 0L, "Company login", "admin", secret)) }
            finally { secret.fill(0) }
            assertTrue(identity.toString(), identity.optBoolean("ok"))
            val identityId = identity.getLong("id")
            val invalidKey = "not an encrypted SSH key".toByteArray()
            assertFalse(JSONObject(VaultNative.inspectSshKey(invalidKey)).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.importSshKey(token, "Bad key", "admin", "SHA256:invalid", invalidKey)).optBoolean("ok"))
            invalidKey.fill(0)
            val replacement = "Replacement-password-789!".toByteArray()
            val rotated = try { JSONObject(VaultNative.savePassword(token, identityId, "Company login", "admin", replacement)) }
            finally { replacement.fill(0) }
            assertTrue(rotated.toString(), rotated.optBoolean("ok"))
            assertEquals(identityId, rotated.getLong("id"))
            assertTrue(mutate(JSONObject().put("op", "save_group").put("name", "Company").put("identity_id", identityId)).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.deleteIdentity(token, identityId)).optBoolean("ok"))
            assertTrue(mutate(JSONObject().put("op", "save_group").put("name", "Servers").put("parent", "Company")).optBoolean("ok"))
            assertFalse(mutate(JSONObject().put("op", "save_group").put("original", "Company").put("name", "Company").put("parent", "Servers")).optBoolean("ok"))
            assertTrue(mutate(JSONObject().put("op", "save_host").put("id", id).put("name", "Renamed host").put("target", "admin@example.invalid:2222").put("group", "Servers")).optBoolean("ok"))
            assertFalse(mutate(JSONObject().put("op", "delete_group").put("name", "Servers")).optBoolean("ok"))
            assertTrue(mutate(JSONObject().put("op", "save_snippet").put("name", "Show version").put("command", "show version").put("description", "Manual CLI command")).optBoolean("ok"))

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
            val persisted = JSONObject(VaultNative.inventory(next))
            assertEquals(1, persisted.getJSONArray("hosts").length())
            assertEquals("Renamed host", persisted.getJSONArray("hosts").getJSONObject(0).getString("name"))
            assertEquals(2, persisted.getJSONArray("groups").length())
            assertEquals(1, persisted.getJSONArray("snippets").length())
            assertEquals(identityId, persisted.getJSONArray("identities").getJSONObject(0).getLong("id"))
            assertFalse(persisted.toString().contains("Example-password-456!"))
            assertFalse(JSONObject(VaultNative.connectSaved(next, id, "", false, ByteArray(0))).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.connectSaved(token, id, "", false, ByteArray(0))).optBoolean("ok"))
            assertFalse(JSONObject(VaultNative.addSsh(token, "Stale host", "admin@example.invalid")).optBoolean("ok"))
        } finally {
            VaultNative.closeAll()
            password.fill(0)
            // Keep test data under an isolated no-backup root until the worker exits.
            // Never delete the application vault.
        }
    }
}
