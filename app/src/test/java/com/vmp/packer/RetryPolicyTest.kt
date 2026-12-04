package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Test

class RetryPolicyTest {

    @Test
    fun unchangedInputsAreAllowed() {
        assertEquals(
            RetryPolicy.Verdict.Allowed,
            RetryPolicy.check("file:///a.apk", "fp1", "file:///a.apk", "fp1", false, false)
        )
    }

    @Test
    fun aNewInputApkBlocksRetry() {
        assertEquals(
            RetryPolicy.Verdict.InputChanged,
            RetryPolicy.check("file:///a.apk", "fp1", "file:///b.apk", "fp1", false, false)
        )
    }

    @Test
    fun changingTheMappingBlocksRetry() {
        assertEquals(
            RetryPolicy.Verdict.MappingChanged,
            RetryPolicy.check("file:///a.apk", "fp1", "file:///a.apk", "fp2", false, false)
        )
        assertEquals(
            RetryPolicy.Verdict.MappingChanged,
            RetryPolicy.check("file:///a.apk", null, "file:///a.apk", "fp1", false, false)
        )
    }

    @Test
    fun aKeystorePackNeedsItsPassword() {
        assertEquals(
            RetryPolicy.Verdict.PasswordMissing,
            RetryPolicy.check("file:///a.apk", null, "file:///a.apk", null, true, false)
        )
        assertEquals(
            RetryPolicy.Verdict.Allowed,
            RetryPolicy.check("file:///a.apk", null, "file:///a.apk", null, true, true)
        )
    }

    @Test
    fun aChangedInputIsReportedBeforeAMissingPassword() {
        assertEquals(
            RetryPolicy.Verdict.InputChanged,
            RetryPolicy.check("file:///a.apk", null, "file:///b.apk", null, true, false)
        )
    }
}
