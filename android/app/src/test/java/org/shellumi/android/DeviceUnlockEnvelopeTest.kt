package org.shellumi.android

import org.junit.Assert.*
import org.junit.Test

class DeviceUnlockEnvelopeTest {
    private val binding = ByteArray(32) { it.toByte() }
    private val iv = ByteArray(12) { (it + 32).toByte() }
    private val ciphertext = ByteArray(48) { (it + 44).toByte() }

    @Test fun roundTrip() {
        val record = DeviceUnlockEnvelope.encode(binding, iv, ciphertext)
        val decoded = DeviceUnlockEnvelope.decode(record, binding)
        assertArrayEquals(iv, decoded.iv)
        assertArrayEquals(ciphertext, decoded.ciphertext)
    }

    @Test fun rejectsOtherVaultOrRotatedManifest() {
        val record = DeviceUnlockEnvelope.encode(binding, iv, ciphertext)
        val changed = binding.copyOf().apply { this[0] = 99 }
        assertThrows(IllegalArgumentException::class.java) {
            DeviceUnlockEnvelope.decode(record, changed)
        }
    }

    @Test fun rejectsTruncationUnknownVersionAndOversize() {
        val record = DeviceUnlockEnvelope.encode(binding, iv, ciphertext)
        for (bad in listOf(record.copyOf(61), record.copyOf().apply { this[0] = 2 }, ByteArray(1086))) {
            assertThrows(IllegalArgumentException::class.java) {
                DeviceUnlockEnvelope.decode(bad, binding)
            }
        }
    }
}
