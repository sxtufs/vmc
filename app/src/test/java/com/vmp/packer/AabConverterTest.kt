package com.vmp.packer

import org.junit.Assert.assertArrayEquals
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

/**
 * Converts a bundle built byte by byte in the test itself, so the resource table,
 * proto XML and ZIP layout the converter produces are all checked without a
 * multi-megabyte fixture checked into the repository.
 */
class AabConverterTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val androidNs = "http://schemas.android.com/apk/res/android"
    private val packageName = "com.example.probe"
    private val protoXml = byteArrayOf(1, 2, 3, 4)
    private val rawBytes = byteArrayOf(9, 8, 7)

    // ---------------------------------------------------------------- protobuf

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

    /** `aapt.pb.XmlNode` for `<manifest xmlns:android=... package=... android:versionCode=N/>`. */
    private fun manifestProto(versionCode: Int): ByteArray {
        val namespace = pbText(1, "android") + pbText(2, androidNs)
        val versionAttr = pbText(1, androidNs) + pbText(2, "versionCode") + pbText(3, "$versionCode") +
            pbInt(5, 0x0101021b) + pbBytes(6, pbBytes(7, pbInt(6, versionCode)))
        val packageAttr = pbText(2, "package") + pbText(3, packageName)
        val element = pbBytes(1, namespace) + pbText(3, "manifest") +
            pbBytes(4, packageAttr) + pbBytes(4, versionAttr)
        return pbBytes(1, element)
    }

    /** `aapt.pb.XmlNode` for `<LinearLayout xmlns:android=... android:orientation="vertical"/>`. */
    private fun layoutProto(): ByteArray {
        val namespace = pbText(1, "android") + pbText(2, androidNs)
        val orientation = pbText(1, androidNs) + pbText(2, "orientation") + pbText(3, "vertical")
        val element = pbBytes(1, namespace) + pbText(3, "LinearLayout") + pbBytes(4, orientation)
        return pbBytes(1, element)
    }

    /**
     * `aapt.pb.ResourceTable` for one package holding two file-backed entries:
     * a proto-encoded layout (type 3) and a plain raw file (type 0).
     */
    private fun tableProto(): ByteArray {
        val layoutFile = pbText(1, "res/xml/probe_layout.xml") + pbInt(2, 3)
        val rawFile = pbText(1, "res/raw/blob.bin") + pbInt(2, 0)
        val xmlType = pbBytes(1, pbInt(1, 1)) + pbText(2, "xml") +
            pbBytes(3, entryProto(0, "probe_layout", layoutFile))
        val rawType = pbBytes(1, pbInt(1, 2)) + pbText(2, "raw") +
            pbBytes(3, entryProto(0, "blob", rawFile))
        val pkg = pbBytes(1, pbInt(1, 0x7f)) + pbText(2, packageName) +
            pbBytes(3, xmlType) + pbBytes(3, rawType)
        return pbBytes(2, pkg)
    }

    private fun entryProto(id: Int, name: String, file: ByteArray): ByteArray {
        val item = pbBytes(5, file)
        val value = pbBytes(4, item)
        val configValue = pbBytes(2, value)
        return pbBytes(1, pbInt(1, id)) + pbText(2, name) + pbBytes(6, configValue)
    }

    // ------------------------------------------------------------------- zip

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

    private fun bundle(name: String = "app.aab", withFeatureModule: Boolean = true): File {
        val entries = mutableListOf(
            "BundleConfig.pb" to ByteArray(4),
            "base/manifest/AndroidManifest.xml" to manifestProto(7),
            "base/resources.pb" to tableProto(),
            "base/res/xml/probe_layout.xml" to layoutProto(),
            "base/res/raw/blob.bin" to rawBytes,
            "base/dex/classes.dex" to ByteArray(64) { 1 },
            "base/assets/data.txt" to "asset".toByteArray(),
            "base/lib/arm64-v8a/libprobe.so" to ByteArray(16) { 2 },
            "base/root/extra.txt" to "root".toByteArray()
        )
        if (withFeatureModule) {
            entries += "feature/manifest/AndroidManifest.xml" to manifestProto(7)
            entries += "feature/dex/classes.dex" to ByteArray(8) { 3 }
        }
        return zip(name, entries)
    }

    private fun work(name: String = "work") = File(tmp.root, name).apply { mkdirs() }

    private fun entriesOf(file: File): List<String> =
        ZipFile(file).use { zip -> zip.entries().toList().map { it.name } }

    private fun bytesOf(apk: File, name: String): ByteArray =
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry(name) ?: error("$name missing from ${apk.name}")
            zip.getInputStream(entry).use { it.readBytes() }
        }

    private fun u16(bytes: ByteArray, at: Int) =
        (bytes[at].toInt() and 0xFF) or ((bytes[at + 1].toInt() and 0xFF) shl 8)

    private fun u32(bytes: ByteArray, at: Int) = u16(bytes, at) or (u16(bytes, at + 2) shl 16)

    /**
     * Offset of [name]'s data inside the archive, read from the local file headers
     * the way the platform does before mmap'ing `resources.arsc`.
     */
    private fun dataOffset(bytes: ByteArray, name: String): Int {
        var off = 0
        while (off + 30 <= bytes.size) {
            if (u32(bytes, off) != 0x04034b50) {
                off++
                continue
            }
            val nameLen = u16(bytes, off + 26)
            val extraLen = u16(bytes, off + 28)
            val entryName = String(bytes, off + 30, nameLen, Charsets.UTF_8)
            if (entryName == name) return off + 30 + nameLen + extraLen
            off += 30 + nameLen + extraLen + u32(bytes, off + 18)
        }
        error("$name has no local header")
    }

    // ----------------------------------------------------------------- tests

    @Test
    fun baseModuleIsLaidOutAsAnApk() {
        val apk = AabConverter.convert(bundle(), work())
        val names = entriesOf(apk)
        listOf(
            "AndroidManifest.xml", "resources.arsc", "classes.dex",
            "res/xml/probe_layout.xml", "res/raw/blob.bin",
            "assets/data.txt", "lib/arm64-v8a/libprobe.so", "extra.txt"
        ).forEach { assertTrue("$it missing, got $names", names.contains(it)) }
        assertFalse("feature modules stay out of the base APK", names.any { it.startsWith("feature/") })
        assertArrayEquals(rawBytes, bytesOf(apk, "res/raw/blob.bin"))
        assertArrayEquals("root".toByteArray(), bytesOf(apk, "extra.txt"))
    }

    @Test
    fun protoXmlResourceIsConvertedToBinaryXml() {
        val apk = AabConverter.convert(bundle(), work())
        val xml = bytesOf(apk, "res/xml/probe_layout.xml")
        assertEquals(0x0003, u16(xml, 0)) // RES_XML_TYPE
        var off = u16(xml, 2)
        while (off < xml.size && u16(xml, off) != 0x0102) off += u32(xml, off + 4)
        assertEquals("no start element in the converted layout", 0x0102, u16(xml, off))
        var element = off + 36
        val attributeCount = u16(xml, off + 28)
        assertEquals(1, attributeCount)
        // The attribute's name must be pooled, not left empty.
        val nameIndex = u32(xml, element + 4)
        assertTrue("attribute name index $nameIndex points into the pool", nameIndex >= 0)
        assertTrue(String(xml, Charsets.UTF_8).contains("LinearLayout"))
    }

    @Test
    fun resourceTableIsStoredAndFourByteAligned() {
        val apk = AabConverter.convert(bundle(), work())
        ZipFile(apk).use { zip ->
            val entry = zip.getEntry("resources.arsc")
            assertEquals("the platform mmaps resources.arsc", ZipEntry.STORED, entry.method)
        }
        val raw = apk.readBytes()
        val offset = dataOffset(raw, "resources.arsc")
        assertEquals("resources.arsc data must start 4-byte aligned, was $offset", 0, offset % 4)

        val arsc = bytesOf(apk, "resources.arsc")
        assertEquals(0x0002, u16(arsc, 0)) // RES_TABLE_TYPE
        assertEquals(1, u32(arsc, 8)) // one package
        assertTrue(u32(arsc, 4) <= arsc.size)
    }

    @Test
    fun conversionIsReproducible() {
        val bundle = bundle()
        val first = AabConverter.convert(bundle, work("a"))
        val second = AabConverter.convert(bundle, work("b"))
        assertArrayEquals("two runs must produce identical bytes", first.readBytes(), second.readBytes())
    }

    @Test
    fun featureModuleIsReportedInTheLog() {
        val lines = mutableListOf<String>()
        AabConverter.convert(bundle(withFeatureModule = true), work()) { lines += it }
        assertTrue("log was $lines", lines.any { it.contains("feature") && it.contains("not virtualized") })
    }

    @Test
    fun bundleWithoutResourceTableStillConverts() {
        val aab = zip(
            "nores.aab",
            listOf(
                "BundleConfig.pb" to ByteArray(4),
                "base/manifest/AndroidManifest.xml" to manifestProto(1),
                "base/dex/classes.dex" to ByteArray(32) { 1 }
            )
        )
        val apk = AabConverter.convert(aab, work())
        val names = entriesOf(apk)
        assertTrue(names.contains("classes.dex"))
        assertFalse("no invented resource table", names.contains("resources.arsc"))
    }
}
