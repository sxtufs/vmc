package com.vmp.packer

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Goldens are computed from the documented rule by a separate implementation, so
 * this test and the native one pin both sides to the same bytes. A drift on either
 * side corrupts every string in every packed app, which is why the vectors matter
 * more than the round-trip below.
 */
class StringCipherTest {

    private fun hex(s: String): ByteArray =
        s.split(" ").map { it.toInt(16).toByte() }.toByteArray()

    private fun decode(enc: String, off: Int): ByteArray =
        StringCipher.decode(hex(enc), off)

    @Test
    fun decodesTheShortVector() {
        assertEquals("probe", String(decode("e6 df df 8f d8", 0), Charsets.UTF_8))
    }

    @Test
    fun decodesAtANonZeroOffset() {
        val enc = "79 c4 9c e3 9c e6 9a e3 a3 e2 db dd c9 d8 5c c8 ab a6 63 67 b2"
        assertEquals("Lcom/vmp/probe/Probe;", String(decode(enc, 12), Charsets.UTF_8))
    }

    @Test
    fun decodesAnotherVector() {
        assertEquals("hello", String(decode("de d2 dc 99 e2", 0), Charsets.UTF_8))
    }

    @Test
    fun encodingRoundTripsAndKeepsTerminators() {
        val section = byteArrayOf(0, 'a'.code.toByte(), 'b'.code.toByte(), 0, 0, -1, 0x40, 0)
        val enc = StringCipher.encodeSection(section)
        assertEquals(section.size, enc.size)
        for (i in section.indices) {
            if (section[i].toInt() == 0) {
                assertEquals("terminator at $i changed", 0, enc[i].toInt())
            } else {
                assertTrue("byte $i became a terminator", enc[i].toInt() != 0)
            }
        }
        assertArrayEquals(section, StringCipher.decode(enc, 0))
    }

    @Test
    fun keystreamVariesWithOffset() {
        assertTrue(StringCipher.shift(0) != StringCipher.shift(1))
    }
}
