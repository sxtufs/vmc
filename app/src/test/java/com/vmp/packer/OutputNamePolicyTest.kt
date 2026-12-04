package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class OutputNamePolicyTest {

    @Test
    fun acceptsPlainApkNames() {
        assertTrue(OutputNamePolicy.isSafeFileName("app.apk"))
        assertTrue(OutputNamePolicy.isSafeFileName("my-app_2.1.apk"))
    }

    @Test
    fun rejectsPathTraversalAndSeparators() {
        assertFalse(OutputNamePolicy.isSafeFileName("../app.apk"))
        assertFalse(OutputNamePolicy.isSafeFileName("a/b.apk"))
        assertFalse(OutputNamePolicy.isSafeFileName(".apk"))
        assertFalse(OutputNamePolicy.isSafeFileName(""))
    }

    @Test
    fun rejectsNonApkAndOverlongNames() {
        assertFalse(OutputNamePolicy.isSafeFileName("app.zip"))
        assertFalse(OutputNamePolicy.isSafeFileName("a" + "b".repeat(130) + ".apk"))
    }

    @Test
    fun derivesNameFromPackage() {
        assertEquals("com.example.app.apk", OutputNamePolicy.fromPackage("com.example.app"))
        assertEquals("com.example.app.apk", OutputNamePolicy.fromPackage("  com.example.app  "))
    }

    @Test
    fun refusesUnsafeOrEmptyPackage() {
        assertNull(OutputNamePolicy.fromPackage(null))
        assertNull(OutputNamePolicy.fromPackage("   "))
        assertNull(OutputNamePolicy.fromPackage("com/example/app"))
    }

    @Test
    fun splitSetNamesUseTheSameRules() {
        assertTrue(OutputNamePolicy.isSafeSetFileName("com.example.app.apks"))
        assertFalse(OutputNamePolicy.isSafeSetFileName("com.example.app.apk"))
        assertFalse(OutputNamePolicy.isSafeSetFileName("../set.apks"))
        assertEquals("com.example.app.apks", OutputNamePolicy.fromPackageSet("com.example.app"))
        assertNull(OutputNamePolicy.fromPackageSet("com/example/app"))
    }
}
