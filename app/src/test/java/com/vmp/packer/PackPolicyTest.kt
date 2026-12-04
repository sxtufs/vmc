package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PackPolicyTest {

    private fun policy(prefixes: Set<String>) =
        PackPolicy(targetPrefixes = prefixes, targetsConfigured = prefixes.isNotEmpty())

    @Test
    fun withoutAWhitelistOnlyThirdPartyClassesAreTargets() {
        val legacy = PackPolicy()
        assertTrue(legacy.isTargetAppClass("Lcom/acme/app/Main;"))
        assertFalse(legacy.isTargetAppClass("Landroidx/appcompat/Widget;"))
        assertFalse(legacy.isTargetAppClass("Lcom/google/firebase/FirebaseApp;"))
        assertFalse(legacy.isTargetAppClass("Lkotlin/collections/MapsKt;"))
    }

    @Test
    fun whitelistConfinesPackingToTheAppPackage() {
        val app = policy(setOf("Lcom/acme/app/"))
        assertTrue(app.isTargetAppClass("Lcom/acme/app/data/Repo;"))
        assertFalse(app.isTargetAppClass("Lcom/acme/other/Helper;"))
        assertFalse(app.isTargetAppClass("Lcom/acme/apple/Fake;"))
    }

    @Test
    fun derivePicksUpManifestPackageApplicationAndExclusions() {
        val derived = PackPolicy.derive(
            manifestPackage = "com.acme.app",
            applicationClass = "com.acme.app.App",
            extraLines = listOf("!com.acme.app.Legacy", "com.acme.shared", "# comment"),
        )
        assertTrue(derived.targetsConfigured)
        assertTrue(derived.targetPrefixes.contains("Lcom/acme/app/"))
        assertTrue(derived.targetPrefixes.contains("Lcom/acme/app/App;"))
        assertTrue(derived.targetPrefixes.contains("Lcom/acme/shared/"))
        assertTrue(derived.isTargetAppClass("Lcom/acme/shared/Util;"))
        assertTrue(derived.excludeClassPrefixes.contains("Lcom/acme/app/Legacy;"))
        assertTrue(derived.excludeClassPrefixes.contains("Lcom/acme/app/Legacy\$"))
        assertFalse(
            derived.shouldVirtualize("Lcom/acme/app/Legacy;", "run", "", "V", false, false, 9, 1, 0, 0, SkipLog())
        )
        assertFalse(
            derived.shouldVirtualize("Lcom/acme/app/Legacy\$Inner;", "run", "", "V", false, false, 9, 1, 0, 0, SkipLog())
        )
    }

    @Test
    fun methodExclusionUsesDescriptorForm() {
        val derived = PackPolicy.derive(
            manifestPackage = "com.acme.app",
            applicationClass = null,
            extraLines = listOf("!com.acme.app.Cache->load"),
        )
        assertTrue(derived.excludeMethods.contains("Lcom/acme/app/Cache;->load"))
    }

    @Test
    fun emptyManifestLeavesWhitelistInactive() {
        assertFalse(PackPolicy.derive(null, null).targetsConfigured)
        assertFalse(PackPolicy.derive("  ", "").targetsConfigured)
    }

    @Test
    fun eligibilityHonoursShapeAndSizeRules() {
        val skips = SkipLog()
        val app = policy(setOf("Lcom/acme/app/"))
        assertTrue(app.shouldVirtualize("Lcom/acme/app/A;", "a", "", "I", false, false, 10, 2, 1, 0, skips))
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "a", "", "I", true, false, 10, 2, 1, 0, skips))
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "<init>", "", "V", false, true, 10, 2, 1, 0, skips))
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "a", "", "I", false, false, 10, 2, 3, 0, skips))
        assertTrue(skips.frameSkipped.contains("Lcom/acme/app/A;->a"))
    }

    @Test
    fun shortMethodsAreSkippedUnlessTheyReturnBoolean() {
        val skips = SkipLog()
        val app = policy(setOf("Lcom/acme/app/"))
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "tiny", "", "V", false, false, 2, 1, 0, 0, skips))
        assertTrue(skips.floorSkipped.contains("Lcom/acme/app/A;->tiny"))
        assertTrue(app.shouldVirtualize("Lcom/acme/app/A;", "tinyBool", "", "Z", false, false, 2, 1, 0, 0, skips))
        assertTrue(app.shouldVirtualize("Lcom/acme/app/A;", "empty", "", "V", false, false, 0, 1, 0, 0, skips))
    }

    @Test
    fun unsupportedOpcodesAreLoggedOncePerMethod() {
        val skips = SkipLog()
        val app = policy(setOf("Lcom/acme/app/"))
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "a", "", "V", false, false, 10, 2, 1, 0, skips, "CONST_METHOD_HANDLE"))
        assertEquals(listOf("Lcom/acme/app/A;->a (CONST_METHOD_HANDLE)"), skips.unsupportedOpcodeSkipped.toList())
    }

    @Test
    fun clinitExemptMethodsAreDeclined() {
        val app = policy(setOf("Lcom/acme/app/")).withClinitExempt(setOf("Lcom/acme/app/A;-><clinit>"))
        val skips = SkipLog()
        assertFalse(app.shouldVirtualize("Lcom/acme/app/A;", "<clinit>", "", "V", false, false, 10, 1, 0, 0, skips))
    }

    @Test
    fun syntheticMethodsAreDeclined() {
        val skips = SkipLog()
        val app = policy(setOf("Lcom/acme/app/"))
        assertFalse(
            app.shouldVirtualize("Lcom/acme/app/A;", "lambda\$main\$0", "", "V", false, false, 10, 2, 1, 0, skips, isSynthetic = true)
        )
    }
}
