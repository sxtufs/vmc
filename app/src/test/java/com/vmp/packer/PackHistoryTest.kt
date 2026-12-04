package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PackHistoryTest {

    private fun entry(name: String, path: String = "/cache/$name", ts: Long = 1000L) =
        PackHistory.Entry(name, path, "input.apk", ts, 2048L)

    @Test
    fun emptyStoreHasNoEntries() {
        assertTrue(PackHistory(FakeSharedPreferences()).entries().isEmpty())
    }

    @Test
    fun entriesRoundTripNewestFirst() {
        val history = PackHistory(FakeSharedPreferences())
        history.add(entry("a.apk", ts = 1))
        val listed = history.add(entry("b.apk", ts = 2))
        assertEquals(listOf("b.apk", "a.apk"), listed.map { it.name })
        assertEquals(listOf("b.apk", "a.apk"), history.entries().map { it.name })
        assertEquals(2048L, history.entries().first().sizeBytes)
        assertEquals("input.apk", history.entries().first().inputName)
    }

    @Test
    fun samePathMovesToFrontInsteadOfDuplicating() {
        val history = PackHistory(FakeSharedPreferences())
        history.add(entry("a.apk", ts = 1))
        history.add(entry("b.apk", ts = 2))
        val listed = history.add(entry("a.apk", ts = 3))
        assertEquals(listOf("a.apk", "b.apk"), listed.map { it.name })
        assertEquals(3L, listed.first().timestamp)
    }

    @Test
    fun limitDropsTheOldest() {
        val history = PackHistory(FakeSharedPreferences(), limit = 2)
        history.add(entry("a.apk", ts = 1))
        history.add(entry("b.apk", ts = 2))
        val listed = history.add(entry("c.apk", ts = 3))
        assertEquals(listOf("c.apk", "b.apk"), listed.map { it.name })
    }

    @Test
    fun separatorsAndPercentsSurviveEncoding() {
        val tricky = PackHistory.Entry(
            name = "a|b%7C.apk",
            path = "/cache/dir|with%sep/a.apk",
            inputName = "in|put.apk",
            timestamp = 42,
            sizeBytes = 7
        )
        val history = PackHistory(FakeSharedPreferences())
        history.add(tricky)
        assertEquals(tricky, history.entries().single())
    }

    @Test
    fun malformedLinesAreIgnoredRatherThanCrashing() {
        val prefs = FakeSharedPreferences()
        prefs.edit().putString("entries", "garbage\n\n1|2|a|b|c").apply()
        val entries = PackHistory(prefs).entries()
        assertEquals(1, entries.size)
        assertEquals("c", entries.single().path)
    }

    @Test
    fun clearRemovesEverything() {
        val history = PackHistory(FakeSharedPreferences())
        history.add(entry("a.apk"))
        history.clear()
        assertTrue(history.entries().isEmpty())
    }

    @Test
    fun ageUsesTheCoarsestSensibleUnit() {
        val now = 10_000_000_000L
        assertEquals("just now", PackHistory.describeAge(now - 30_000, now))
        assertEquals("5m ago", PackHistory.describeAge(now - 5 * 60_000, now))
        assertEquals("3h ago", PackHistory.describeAge(now - 3 * 3_600_000, now))
        assertEquals("2d ago", PackHistory.describeAge(now - 2 * 86_400_000L, now))
        assertEquals("just now", PackHistory.describeAge(now + 60_000, now))
    }

    @Test
    fun sizeIsShortAndReadable() {
        assertEquals("512 B", PackHistory.describeSize(512))
        assertEquals("2 KB", PackHistory.describeSize(2048))
        assertEquals("8.7 MB", PackHistory.describeSize(9_120_000))
        assertEquals("", PackHistory.describeSize(-1))
    }
}
