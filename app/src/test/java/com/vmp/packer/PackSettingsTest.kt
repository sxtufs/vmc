package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PackSettingsTest {

    @Test
    fun defaultsMatchThePreviousInlinePrefs() {
        val settings = PackSettings(FakeSharedPreferences())
        assertFalse(settings.debugMode)
        assertEquals("", settings.identityTag)
        assertNull(settings.lastScanPackage)
    }

    @Test
    fun valuesRoundTripAndIdentityIsTrimmed() {
        val prefs = FakeSharedPreferences()
        val settings = PackSettings(prefs)
        settings.debugMode = true
        settings.identityTag = "  com.example.app  "
        settings.lastScanPackage = "com.example"
        assertEquals(true, prefs.getBoolean("debugMode", false))
        assertEquals("com.example.app", prefs.getString("identityTag", null))
        assertEquals("com.example", prefs.getString("lastScanPkg", null))
        assertTrue(settings.debugMode)
        assertEquals("com.example.app", settings.identityTag)
        assertEquals("com.example", settings.lastScanPackage)
    }

    @Test
    fun clearingThePackageRemovesTheKey() {
        val prefs = FakeSharedPreferences()
        val settings = PackSettings(prefs)
        settings.lastScanPackage = "com.example"
        settings.lastScanPackage = null
        assertFalse(prefs.contains("lastScanPkg"))
        assertNull(settings.lastScanPackage)
    }

    @Test
    fun unsetPackageIsStoredAsAbsentRatherThanASentinel() {
        val prefs = FakeSharedPreferences()
        PackSettings(prefs).lastScanPackage = null
        assertFalse(prefs.contains("lastScanPkg"))
    }
}
