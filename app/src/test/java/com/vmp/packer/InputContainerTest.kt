package com.vmp.packer

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class InputContainerTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun zip(name: String, entries: List<Pair<String, ByteArray>>): File {
        val out = File(tmp.root, name)
        ZipOutputStream(out.outputStream()).use { zos ->
            for ((entryName, bytes) in entries) {
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return out
    }

    private fun entriesOf(file: File): List<String> =
        ZipFile(file).use { zip -> zip.entries().toList().map { it.name } }

    private fun apkBytes(vararg dexNames: String): ByteArray {
        val buffer = ByteArrayOutputStream()
        ZipOutputStream(buffer).use { zos ->
            for ((i, dex) in dexNames.withIndex()) {
                zos.putNextEntry(ZipEntry(dex))
                zos.write(ByteArray(32) { (i + 1).toByte() })
                zos.closeEntry()
            }
            zos.putNextEntry(ZipEntry("AndroidManifest.xml"))
            zos.write(ByteArray(16) { 0x03 })
            zos.closeEntry()
        }
        return buffer.toByteArray()
    }

    private fun work() = File(tmp.root, "work").apply { mkdirs() }

    @Test
    fun plainApkIsReturnedAsIs() {
        val apk = File(tmp.root, "app.apk").apply { writeBytes(apkBytes("classes.dex")) }
        val resolved = InputContainer.resolve(apk, work())
        assertTrue(resolved is InputContainer.Resolved.Apk)
        assertEquals(apk.absolutePath, resolved.base.absolutePath)
    }

    @Test
    fun splitSetPicksTheModuleWithDex() {
        val set = zip(
            "bundle.apks",
            listOf(
                "splits/base-master.apk" to apkBytes("classes.dex", "classes2.dex"),
                "splits/base-xxhdpi.apk" to apkBytes(),
                "toc.pb" to ByteArray(4)
            )
        )
        val resolved = InputContainer.resolve(set, work())
        assertTrue(resolved is InputContainer.Resolved.SplitSet)
        val splitSet = resolved as InputContainer.Resolved.SplitSet
        assertEquals("base-master.apk", splitSet.baseEntryName)
        assertEquals(listOf("base-xxhdpi.apk"), splitSet.splits.map { it.name })
        assertTrue(entriesOf(splitSet.base).contains("classes2.dex"))
        assertTrue(splitSet.splits.single().file.exists())
    }

    @Test
    fun singleApkInsideContainerIsNotASet() {
        val container = zip("single.apks", listOf("base.apk" to apkBytes("classes.dex")))
        val resolved = InputContainer.resolve(container, work())
        assertTrue(resolved is InputContainer.Resolved.Apk)
    }

    /**
     * A hand-built `aapt.pb.XmlNode` for `<manifest xmlns:android=... package=... android:versionCode=N/>`,
     * using the field numbers from `aapt.pb.Resources.proto`.
     */
    private fun manifestProto(versionCode: Int): ByteArray {
        val androidNs = "http://schemas.android.com/apk/res/android"
        val namespace = pbText(1, "android") + pbText(2, androidNs)
        val primitive = pbInt(6, versionCode)
        val versionAttr = pbText(1, androidNs) + pbText(2, "versionCode") + pbText(3, "$versionCode") +
            pbInt(5, 0x0101021b) + pbBytes(6, pbBytes(7, primitive))
        val packageAttr = pbText(2, "package") + pbText(3, "com.example.probe")
        val element = pbBytes(1, namespace) + pbText(3, "manifest") +
            pbBytes(4, packageAttr) + pbBytes(4, versionAttr)
        return pbBytes(1, element)
    }

    private fun varint(value: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var v = value
        while (v and -128 != 0) {
            out.write((v and 0x7F) or 0x80)
            v = v ushr 7
        }
        out.write(v)
        return out.toByteArray()
    }

    private fun pbInt(field: Int, value: Int) = varint(field shl 3) + varint(value)

    private fun pbBytes(field: Int, bytes: ByteArray) =
        varint((field shl 3) or 2) + varint(bytes.size) + bytes

    private fun pbText(field: Int, text: String) = pbBytes(field, text.toByteArray(Charsets.UTF_8))

    private fun u16(bytes: ByteArray, at: Int) =
        (bytes[at].toInt() and 0xFF) or ((bytes[at + 1].toInt() and 0xFF) shl 8)

    private fun u32(bytes: ByteArray, at: Int) = u16(bytes, at) or (u16(bytes, at + 2) shl 16)

    @Test
    fun aabIsConvertedIntoABaseApkWithAValidBinaryManifest() {
        val aab = zip(
            "app.aab",
            listOf(
                "BundleConfig.pb" to ByteArray(4),
                "base/manifest/AndroidManifest.xml" to manifestProto(42),
                "base/dex/classes.dex" to ByteArray(32) { 1 }
            )
        )
        val resolved = InputContainer.resolve(aab, work())
        assertTrue(resolved is InputContainer.Resolved.Apk)
        val apk = (resolved as InputContainer.Resolved.Apk).base
        assertTrue(entriesOf(apk).contains("classes.dex"))

        val xml = ZipFile(apk).use { z -> z.getInputStream(z.getEntry("AndroidManifest.xml")).readBytes() }
        assertEquals(0x0003, u16(xml, 0)) // RES_XML_TYPE
        var off = u16(xml, 2)
        while (off < xml.size && u16(xml, off) != 0x0102) off += u32(xml, off + 4)
        assertEquals("no start element in the compiled manifest", 0x0102, u16(xml, off))
        // ResXMLTree_node header is 16 bytes; the chunk is that plus a fixed 20-byte attrExt
        // and 20 bytes per attribute.
        assertEquals(16, u16(xml, off + 2))
        assertEquals(36 + 20 * 2, u32(xml, off + 4))
        assertEquals(20, u16(xml, off + 24))
        assertEquals(2, u16(xml, off + 28))

        // Attributes sort with the id-less one last, so android:versionCode comes first.
        val version = off + 36
        assertEquals(0x10, xml[version + 15].toInt() and 0xFF) // TYPE_INT_DEC
        assertEquals(42, u32(xml, version + 16))
        assertEquals(0, u16(xml, off + 30)) // idIndex: no android:id attribute
    }

    @Test
    fun brokenBundleManifestIsRefusedWithClearMessage() {
        val aab = zip(
            "broken.aab",
            listOf(
                "BundleConfig.pb" to ByteArray(4),
                "base/manifest/AndroidManifest.xml" to byteArrayOf(0x0A, 0x7F),
                "base/dex/classes.dex" to ByteArray(4)
            )
        )
        val error = runCatching { InputContainer.resolve(aab, work()) }.exceptionOrNull()
        assertTrue(error is InputContainer.UnsupportedInput)
        assertTrue(error!!.message!!.contains("Cannot convert"))
    }

    @Test
    fun nonZipIsRefusedWithClearMessage() {
        val junk = File(tmp.root, "app.apk").apply { writeText("not a zip") }
        val error = runCatching { InputContainer.resolve(junk, work()) }.exceptionOrNull()
        assertTrue(error is InputContainer.UnsupportedInput)
        assertTrue(error!!.message!!.contains("Not an APK or zip"))
    }

    @Test
    fun containerWithoutApksIsRefused() {
        val container = zip("stuff.zip", listOf("readme.txt" to "hi".toByteArray()))
        val error = runCatching { InputContainer.resolve(container, work()) }.exceptionOrNull()
        assertTrue(error is InputContainer.UnsupportedInput)
    }

    @Test
    fun pathTraversalEntryStaysInsideWorkDir() {
        val container = zip(
            "evil.apks",
            listOf(
                "../../evil.apk" to apkBytes("classes.dex"),
                "base.apk" to apkBytes("classes.dex")
            )
        )
        val resolved = InputContainer.resolve(container, work())
        assertTrue(resolved is InputContainer.Resolved.SplitSet)
        val set = resolved as InputContainer.Resolved.SplitSet
        val files = listOf(set.base) + set.splits.map { it.file }
        val root = work().canonicalPath
        files.forEach { assertTrue(it.canonicalPath.startsWith(root)) }
        assertFalse(File(tmp.root.parentFile, "evil.apk").exists())
        assertFalse(File(tmp.root, "evil.apk").exists())
    }

    @Test
    fun splitSetWithoutDexIsRefused() {
        val container = zip(
            "nodes.apks",
            listOf(
                "base.apk" to apkBytes(),
                "config.apk" to apkBytes()
            )
        )
        val error = runCatching { InputContainer.resolve(container, work()) }.exceptionOrNull()
        assertTrue(error is InputContainer.UnsupportedInput)
        assertTrue(error!!.message!!.contains("dex"))
    }

    @Test
    fun baseIsPickedByDexCountNotName() {
        val container = zip(
            "odd.apks",
            listOf(
                "split-a.apk" to apkBytes(),
                "main.apk" to apkBytes("classes.dex")
            )
        )
        val resolved = InputContainer.resolve(container, work())
        assertTrue(resolved is InputContainer.Resolved.SplitSet)
        assertEquals("main.apk", (resolved as InputContainer.Resolved.SplitSet).baseEntryName)
    }
}
