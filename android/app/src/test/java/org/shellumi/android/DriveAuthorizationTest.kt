package org.shellumi.android

import org.junit.Assert.*
import org.junit.Test

class DriveAuthorizationTest {
    @Test fun developerErrorIsNotReportedAsCancellation() {
        val message = driveAuthorizationError(10)
        assertTrue(message.contains("SHA-1"))
        assertTrue(message.contains("Google status: 10"))
        assertFalse(message.contains("cancellation"))
    }

    @Test fun cancellationAndNetworkErrorsHaveDistinctMessages() {
        assertTrue(driveAuthorizationError(16).contains("cancellation"))
        assertTrue(driveAuthorizationError(7).contains("network error"))
        assertTrue(driveAuthorizationError(null).contains("did not complete"))
    }
}
