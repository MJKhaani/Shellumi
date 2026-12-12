package org.shellumi.android

import org.junit.Assert.*
import org.junit.Test

class KnownHostTrustTest {
    @Test fun canonicalEndpointIncludesPortAndNotHostCase() {
        assertEquals(KnownHostTrust.endpointKey("Example.COM", 22), KnownHostTrust.endpointKey("example.com", 22))
        assertNotEquals(KnownHostTrust.endpointKey("example.com", 22), KnownHostTrust.endpointKey("example.com", 2222))
        assertEquals(KnownHostTrust.endpointKey("[2001:db8::1]", 22), KnownHostTrust.endpointKey("2001:db8::1", 22))
    }
    @Test fun fingerprintMustHaveSha256Shape() {
        assertTrue(KnownHostTrust.validFingerprint("SHA256:" + "A".repeat(43)))
        assertFalse(KnownHostTrust.validFingerprint("SHA256:" + "A".repeat(42)))
        assertFalse(KnownHostTrust.validFingerprint("MD5:" + "A".repeat(43)))
        assertFalse(KnownHostTrust.validFingerprint("SHA256:" + "A".repeat(42) + "="))
    }
}
