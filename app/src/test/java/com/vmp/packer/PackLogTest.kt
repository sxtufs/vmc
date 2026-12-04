package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackLogTest {

    @Test
    fun appendsWhileUnderTheLimit() {
        val log = PackLog(maxChars = 32)
        log.append("one\n")
        log.append("two\n")
        assertEquals("one\ntwo\n", log.text)
        assertFalse(log.truncated)
    }

    @Test
    fun truncatesOnceAndLeavesAMarker() {
        val log = PackLog(maxChars = 10)
        log.append("1234567890") // exactly at the limit
        assertEquals("1234567890", log.text)
        assertFalse(log.truncated)

        log.append("x") // would overflow
        assertTrue(log.truncated)
        assertEquals("1234567890" + PackLog.MARKER, log.text)

        log.append("ignored\n")
        assertEquals("1234567890" + PackLog.MARKER, log.text)
    }

    @Test
    fun clearResetsTextAndTruncation() {
        val log = PackLog(maxChars = 4)
        log.append("overflow")
        assertTrue(log.truncated)
        log.clear()
        assertEquals("", log.text)
        assertFalse(log.truncated)
        log.append("ok\n")
        assertEquals("ok\n", log.text)
    }

    @Test
    fun defaultLimitMatchesTheOldViewLimit() {
        assertEquals(256 * 1024, PackLog.MAX_UI_LOG_CHARS)
    }
}
