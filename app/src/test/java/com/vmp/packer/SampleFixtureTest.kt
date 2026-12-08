package com.vmp.packer

import com.android.tools.smali.dexlib2.DexFileFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.zip.ZipFile

/**
 * The instrumentation smoke pack packs this exact file, so it has to stay a valid,
 * packable APK: a fixture that silently rots would make the CI job meaningless.
 */
class SampleFixtureTest {

    private val apk = File("src/androidTest/assets/sample.apk")

    private fun entry(name: String): ByteArray = ZipFile(apk).use { zip ->
        val e = zip.getEntry(name) ?: error("$name missing from the fixture")
        zip.getInputStream(e).use { it.readBytes() }
    }

    @Test
    fun fixtureExists() {
        assertTrue("run ci/fixture/build.sh to regenerate it", apk.isFile)
        assertTrue(apk.length() < 64 * 1024)
    }

    @Test
    fun manifestNamesTheLauncher() {
        val targets = AxmlPatcher.readTargets(entry("AndroidManifest.xml"))
        assertEquals("com.vmp.probe", targets.manifestPackage)
        assertTrue(targets.componentClasses.any { it.contains("ProbeActivity") })
    }

    @Test
    fun manifestDeclaresTheLoaderInjectionTarget() {
        val targets = AxmlPatcher.readTargets(entry("AndroidManifest.xml"))
        assertEquals(listOf(".ProbeActivity"), targets.contextComponentClasses)
        assertEquals("com.vmp.probe", targets.manifestPackage)
    }

    @Test
    fun dexIsReadableAndCarriesCode() {
        val dex = entry("classes.dex")
        val version = DexVersion.read(dex)
        assertNotNull("fixture dex has no magic", version)
        assertTrue("fixture dex version $version", version!! >= DexVersion.BASE)
        val file = DexFileFactory.loadDexFile(apk, DexVersion.opcodesFor(version))
        val methods = file.classes.flatMap { it.methods }.filter { it.implementation != null }
        assertTrue("bodies: " + methods.map { it.name }, methods.size >= 3)
        assertNotNull(methods.first { it.name == "banner" })
    }

    @Test
    fun declaresTheDefaultAbis() {
        assertEquals(AbiPreflight.DEFAULT_ABIS, AbiPreflight.declaredAbis(apk))
    }
}
