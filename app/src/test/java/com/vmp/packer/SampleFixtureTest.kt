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
    fun dexCarriesTheConformanceProbe() {
        val dex = entry("classes.dex")
        val version = DexVersion.read(dex)
        assertNotNull("fixture dex has no magic", version)
        val file = DexFileFactory.loadDexFile(apk, DexVersion.opcodesFor(version!!))
        val bodies = file.classes.flatMap { it.methods }
            .filter { it.implementation != null }
            .map { it.name }
        for (required in listOf(
            "banner", "branchChain", "tableswitch", "lookupswitch",
            "guarded", "wide", "arrays", "interfaceCall", "score"
        )) {
            assertTrue("$required missing from the probe bodies: $bodies", required in bodies)
        }
    }

    @Test
    fun policyVirtualizesTheConformanceProbe() {
        val parser = DexParser(
            entry("classes.dex"),
            PackPolicy.derive("com.vmp.probe", null),
            SkipLog()
        )
        val keys = parser.virtualizableKeys()
        for (required in listOf(
            "branchChain", "tableswitch", "lookupswitch", "guarded", "wide", "arrays", "score"
        )) {
            val hit = keys.filter { it.split('|').getOrElse(1) { "" } == required }
            assertEquals("$required is not virtualized, so the smoke would grade ART: $keys",
                1, hit.size)
        }
        assertTrue("the probe needs at least 8 virtualized methods for the smoke guard: $keys",
            keys.size >= 8)
    }

    @Test
    fun containerBuildsFromTheConformanceProbe() {
        val parser = DexParser(
            entry("classes.dex"),
            PackPolicy.derive("com.vmp.probe", null),
            SkipLog()
        )
        val blob = VmcWriter(parser, PackConfig(VmcWriter.ENCRYPTED_STRINGS_CAP)).build()
        assertEquals("VMP", String(blob, 0, 3, Charsets.US_ASCII))
        assertTrue("container carries no code table: ${blob.size} bytes", blob.size > 1024)
    }

    @Test
    fun declaresTheDefaultAbis() {
        assertEquals(AbiPreflight.DEFAULT_ABIS, AbiPreflight.declaredAbis(apk))
    }

    // A workflow_run filter matches the watched workflow's `name:` exactly. Watch a name
    // that no workflow declares and the smoke job is never triggered at all, silently.
    @Test
    fun smokeWatchesAWorkflowThatExists() {
        val workflows = File("../.github/workflows")
        val declared = workflows.listFiles { f -> f.extension == "yml" }
            ?.mapNotNull { Regex("(?m)^name:\\s*(.+)$").find(it.readText()) }
            ?.map { it.groupValues[1].trim().trim('"', '\'') }
            ?: emptyList()
        assertTrue("no workflow names found under .github/workflows", declared.size >= 3)

        val smoke = File(workflows, "pack-smoke.yml")
        assertTrue("pack-smoke.yml is gone", smoke.isFile)
        val watched = Regex("workflows:\\s*\\[([^\\]]*)\\]").find(smoke.readText())
        assertNotNull("pack-smoke.yml has no inline workflow_run name list", watched)
        for (name in watched!!.groupValues[1].split(',').map { it.trim().trim('"') }) {
            assertTrue("the smoke watches \"$name\", which no workflow declares: $declared",
                name in declared)
        }
    }
}
