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

    // One pipeline, and every `needs:` names a job that exists. A typo there makes GitHub
    // skip the dependent job silently instead of failing, which is how a lane goes dark.
    @Test
    fun ciIsOneWorkflowWithResolvableNeeds() {
        val workflows = File("../.github/workflows")
        val files = workflows.listFiles { f -> f.extension == "yml" }.orEmpty()
        assertEquals("workflows: ${files.map { it.name }}", 1, files.size)

        val ci = files.single()
        val jobsBlock = ci.readText().substringAfter("\njobs:")
        val jobs = Regex("(?m)^  ([A-Za-z0-9_-]+):").findAll(jobsBlock)
            .map { it.groupValues[1] }.toSet()
        assertTrue("no jobs parsed out of ${ci.name}: $jobs", jobs.size >= 5)

        val needs = Regex("needs:\\s*(\\[[^\\]]*\\]|[A-Za-z0-9_-]+)").findAll(jobsBlock)
        var seen = 0
        for (m in needs) {
            for (id in m.groupValues[1].trim('[', ']').split(',').map { it.trim() }) {
                seen++
                assertNotNull("${ci.name} needs \"$id\", which is not a job: $jobs",
                    jobs.firstOrNull { it == id })
            }
        }
        assertTrue("no needs: found in ${ci.name}", seen >= 4)
    }
}
