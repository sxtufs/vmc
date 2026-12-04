package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PackIdentityTest {

    @Test
    fun namesFitTheirFixedPatchSlots() {
        repeat(50) {
            val id = PackIdentity.draw()
            assertEquals(3, id.libName.length)
            assertTrue(id.containerAsset.length in 1..10)
            assertEquals(12, id.loaderClassSlash.length)
            assertTrue(Regex("""com/[a-z][a-z0-9]{4}/[a-z][a-z0-9]""").matches(id.loaderClassSlash))
            assertEquals("L${id.loaderClassSlash};", id.loaderClassDesc)
            assertTrue(Regex("""attachBaseContext_[a-z0-9]{6}""").matches(id.attachOrigName))
        }
    }

    @Test
    fun tagsNeverStartWithADigit() {
        repeat(50) {
            val id = PackIdentity.draw()
            assertTrue(id.loaderClassSlash.drop(4).first().isLetter())
        }
    }

    @Test
    fun separatePacksDrawDifferentNames() {
        val ids = List(20) { PackIdentity.draw() }
        assertEquals(ids.size, ids.map { it.containerAsset }.toSet().size)
        assertEquals(ids.size, ids.map { it.loaderClassSlash }.toSet().size)
    }
}
