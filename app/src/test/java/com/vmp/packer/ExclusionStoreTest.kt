package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ExclusionStoreTest {

    private val store = ExclusionStore(FakeSharedPreferences())

    @Test
    fun keyScopesPackageAndMapping() {
        assertEquals("com.a|mapping:none", store.key("com.a", null))
        assertEquals("com.a|mapping:abc123", store.key("com.a", "abc123"))
        assertEquals("|mapping:none", store.key(null, null))
    }

    @Test
    fun savedEntriesRoundTripPerMapping() {
        store.save("com.a", setOf("!com.a.ui", "!com.a.data.Deep"), "fp1")
        assertEquals(
            setOf("!com.a.ui", "!com.a.data.Deep"),
            store.savedFor("com.a", "fp1", null)
        )
        assertTrue("a different mapping must not inherit entries", store.savedFor("com.a", "fp2", null).isEmpty())
    }

    @Test
    fun savedEntriesAreFilteredToPathsThatStillExist() {
        store.save("com.a", setOf("!com.a.ui", "!com.a.gone"), "fp1")
        val filtered = store.savedFor("com.a", "fp1", setOf("com.a.ui", "com.a.other"))
        assertEquals(setOf("!com.a.ui"), filtered)
    }

    @Test
    fun mappinglessScanAlsoOffersEntriesSavedUnderAnotherMapping() {
        store.save("com.a", setOf("!com.a.ui"), "fp1")
        store.save("com.a", setOf("!com.a.legacy"), null)
        assertEquals(
            setOf("!com.a.ui", "!com.a.legacy"),
            store.scanExcludesFor("com.a", null).toSet()
        )
    }

    @Test
    fun mappedScanReadsOnlyItsOwnMapping() {
        store.save("com.a", setOf("!com.a.ui"), "fp1")
        store.save("com.a", setOf("!com.a.other"), "fp2")
        assertEquals(listOf("!com.a.ui"), store.scanExcludesFor("com.a", "fp1"))
    }

    @Test
    fun anotherPackageIsNeverLeaked() {
        store.save("com.b", setOf("!com.b.ui"), "fp1")
        assertTrue(store.scanExcludesFor("com.a", "fp1").isEmpty())
        assertTrue(store.savedFor("com.a", null, null).isEmpty())
    }

    @Test
    fun scanWithoutAKnownPackageReturnsNothing() {
        store.save("com.a", setOf("!com.a.ui"), null)
        assertTrue(store.scanExcludesFor(null, null).isEmpty())
    }
}
