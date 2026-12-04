package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanCacheKeyTest {

    @Test
    fun keyCarriesEveryInput() {
        val lines = listOf("com/foo/", "!bar")
        val key = ScanCacheKey.of("abc123", 42L, lines)
        assertEquals("10:abc123:42:${ScanCacheKey.policyCrc(lines)}:-", key)
    }

    @Test
    fun mappingFingerprintIsPartOfTheKey() {
        val plain = ScanCacheKey.of("abc", 1L, listOf("a"))
        val mapped = ScanCacheKey.of("abc", 1L, listOf("a"), "fp")
        assertNotEquals(plain, mapped)
        assertTrue(mapped.endsWith(":fp"))
    }

    @Test
    fun policyCrcIsOrderSensitive() {
        assertNotEquals(
            ScanCacheKey.policyCrc(listOf("a", "b")),
            ScanCacheKey.policyCrc(listOf("b", "a")),
        )
    }

    @Test
    fun policyCrcDetectsLineBoundaryChanges() {
        assertNotEquals(
            ScanCacheKey.policyCrc(listOf("ab", "c")),
            ScanCacheKey.policyCrc(listOf("a", "bc")),
        )
    }

    @Test
    fun identicalInputsGiveIdenticalKeys() {
        assertEquals(
            ScanCacheKey.of("abc", 1L, listOf("a", "b")),
            ScanCacheKey.of("abc", 1L, listOf("a", "b")),
        )
    }
}
