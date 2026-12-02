package org.shellumi.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class NativeBridgeTest {
    @Test fun sharedCoreValidatesDestinationAndJniLoads() {
        val parsed = JSONObject(NativeBridge.validate("admin@127.0.0.1:2222"))
        assertTrue(parsed.getBoolean("ok"))
        assertEquals(2222, parsed.getJSONObject("data").getInt("port"))
        assertFalse(JSONObject(NativeBridge.validate("not a destination")).getBoolean("ok"))
        assertFalse(NativeBridge.send(Long.MAX_VALUE, byteArrayOf(65)))
        assertFalse(NativeBridge.resize(Long.MAX_VALUE, 80, 24))
        assertFalse(NativeBridge.key(Long.MAX_VALUE, "enter", 0))
        assertEquals("idle", JSONObject(NativeBridge.snapshot(Long.MAX_VALUE, true)).getString("state"))
        assertFalse(NativeBridge.browse(Long.MAX_VALUE, "/", false))
        assertFalse(NativeBridge.download(Long.MAX_VALUE, "/test"))
        assertNull(NativeBridge.takeDownload(Long.MAX_VALUE, 1))
        assertFalse(NativeBridge.upload(Long.MAX_VALUE, "/", "../bad", "0123456789abcdef0123456789abcdef", byteArrayOf(1)))
        NativeBridge.stop(Long.MAX_VALUE)
    }
}
