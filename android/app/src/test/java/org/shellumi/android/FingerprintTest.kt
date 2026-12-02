package org.shellumi.android

import org.junit.Assert.*
import org.junit.Test

class FingerprintTest {
    @Test fun onlyAcceptsBlankOrSha256Shape() {
        assertTrue(validPinShape(""))
        assertTrue(validPinShape("SHA256:" + "A".repeat(43)))
        assertFalse(validPinShape("SHA256:short"))
        assertFalse(validPinShape("MD5:" + "A".repeat(43)))
        assertFalse(validPinShape("SHA256:" + "!".repeat(43)))
    }
}
