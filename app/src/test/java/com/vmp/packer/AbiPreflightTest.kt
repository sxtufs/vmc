package com.vmp.packer

import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AbiPreflightTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun apkWithEntries(vararg names: String): File {
        val file = tmp.newFile("input.apk")
        ZipOutputStream(file.outputStream()).use { zip ->
            names.forEach { name ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(byteArrayOf(0))
                zip.closeEntry()
            }
        }
        return file
    }

    @Test
    fun everySupportedAbiHasAnAsset() {
        AbiPreflight.DEFAULT_ABIS.forEach { abi ->
            val asset = AbiPreflight.vmcAssetFor(abi)
            assertEquals("vmp/libVMP-$abi.so", asset)
        }
        assertNull(AbiPreflight.vmcAssetFor("mips"))
    }

    @Test
    fun declaredAbisAreDedupedAndOrdered() {
        val apk = apkWithEntries(
            "lib/arm64-v8a/libfoo.so",
            "lib/x86_64/libbar.so",
            "lib/arm64-v8a/libbaz.so",
            "classes.dex",
        )
        assertEquals(listOf("arm64-v8a", "x86_64"), AbiPreflight.declaredAbis(apk))
    }

    @Test
    fun javaOnlyInputCoversAllRuntimeAbis() {
        val apk = apkWithEntries("classes.dex", "AndroidManifest.xml")
        assertEquals(AbiPreflight.DEFAULT_ABIS, AbiPreflight.declaredAbis(apk))
    }

    @Test
    fun uncoveredReportsMissingAssetAndUnknownAbi() {
        val uncovered = AbiPreflight.uncovered(
            listOf("arm64-v8a", "mips", "x86"),
            listOf("libVMP-arm64-v8a.so", "libVMP-x86.so"),
        )
        assertEquals(
            listOf("mips: no libVMP build exists for this ABI"),
            uncovered,
        )

        val missingAsset = AbiPreflight.uncovered(
            listOf("armeabi-v7a"),
            listOf("libVMP-arm64-v8a.so"),
        )
        assertEquals(
            listOf("armeabi-v7a: vmp/libVMP-armeabi-v7a.so is not in the packer assets"),
            missingAsset,
        )
    }

    @Test
    fun refusalNamesEveryGap() {
        val text = AbiPreflight.refusal(listOf("x86: no libVMP build exists for this ABI"))
        assertTrue(text.startsWith("Unsupported ABI coverage:"))
        assertTrue(text.contains("  - x86: no libVMP build exists for this ABI"))
        assertTrue(text.contains("Packing is refused"))
    }
}
