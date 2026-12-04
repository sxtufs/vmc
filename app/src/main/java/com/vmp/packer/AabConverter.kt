package com.vmp.packer

import java.io.File
import java.io.FileOutputStream
import java.io.OutputStream
import java.util.zip.CRC32
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

/**
 * Rebuilds an installable APK out of an Android App Bundle (`.aab`).
 *
 * The bundle keeps its manifest and resources in protobuf form, so they are
 * converted to the binary chunks Android reads at install time; everything else
 * (dex, native libraries, assets, `root/` files) is copied into APK paths.
 * Feature modules are not virtualized - only the base module is packed.
 */
internal object AabConverter {

    private const val MANIFEST = "base/manifest/AndroidManifest.xml"
    private const val RESOURCES = "base/resources.pb"
    private const val PROTO_XML = 3

    /** True when the archive is a bundle rather than an APK. */
    fun isBundle(zip: ZipFile): Boolean =
        zip.getEntry(MANIFEST) != null || zip.getEntry("BundleConfig.pb") != null

    /**
     * Converts [bundle] into an unsigned APK at [output] and returns it.
     *
     * @param workDir directory the caller owns; the APK is written there.
     */
    fun convert(bundle: File, workDir: File, onLog: (String) -> Unit = {}): File {
        val output = File(workDir, "bundle-base.apk")
        ZipFile(bundle).use { zip ->
            val manifestEntry = zip.getEntry(MANIFEST)
                ?: throw InputContainer.UnsupportedInput(
                    "Bundle has no base/manifest/AndroidManifest.xml; it cannot be turned into an APK"
                )
            val tableEntry = zip.getEntry(RESOURCES)
            val table = if (tableEntry != null) AabProto.table(read(zip, tableEntry)) else PbTable(emptyList())

            val manifest = AxmlWriter(table, utf16 = true).build(AabProto.xml(read(zip, manifestEntry)))
            val arsc = if (table.packages.isEmpty()) null else ArscBuilder(table).build()

            val entries = zip.entries().toList()
            val outputEntries = LinkedHashMap<String, ByteArray>()
            outputEntries["AndroidManifest.xml"] = manifest
            if (arsc != null) outputEntries["resources.arsc"] = arsc

            for (entry in entries.filter { it.name.startsWith("base/dex/") }.sortedBy { it.name }) {
                val name = entry.name.substringAfterLast('/')
                if (!name.endsWith(".dex")) continue
                outputEntries[name] = read(zip, entry)
            }
            for (entry in entries.filter { it.name.startsWith("base/res/") }.sortedBy { it.name }) {
                val path = entry.name.removePrefix("base/")
                val bytes = read(zip, entry)
                val type = table.fileTypes[path]
                outputEntries[path] = if (type == PROTO_XML || (type == null && path.endsWith(".xml"))) {
                    AxmlWriter(table, utf16 = false).build(AabProto.xml(bytes))
                } else {
                    bytes
                }
            }
            for (entry in entries.filter { it.name.startsWith("base/assets/") }.sortedBy { it.name }) {
                outputEntries[entry.name.removePrefix("base/")] = read(zip, entry)
            }
            for (entry in entries.filter { it.name.startsWith("base/lib/") }.sortedBy { it.name }) {
                outputEntries[entry.name.removePrefix("base/")] = read(zip, entry)
            }
            for (entry in entries.filter { it.name.startsWith("base/root/") }.sortedBy { it.name }) {
                outputEntries[entry.name.removePrefix("base/root/")] = read(zip, entry)
            }

            val modules = entries.map { it.name.substringBefore('/') }.distinct()
                .filter { it != "base" && it != "BundleConfig.pb" && !it.startsWith("BUNDLE-METADATA") }
            if (modules.isNotEmpty()) {
                onLog("Bundle modules ${modules.joinToString()} are not virtualized; only base is packed")
            }

            writeApk(output, outputEntries)
        }
        return output
    }

    private fun read(zip: ZipFile, entry: ZipEntry): ByteArray =
        zip.getInputStream(entry).use { it.readBytes() }

    /** 1980-01-01T00:00:00Z, the earliest time a zip DOS timestamp can hold. */
    private const val ZIP_TIME = 315532800000L

    private fun writeApk(output: File, entries: Map<String, ByteArray>) {
        output.parentFile?.mkdirs()
        val counter = CountingOutputStream(FileOutputStream(output))
        ZipOutputStream(counter).use { zos ->
            for ((name, bytes) in entries) {
                val entry = ZipEntry(name)
                // A DOS-representable fixed timestamp keeps the archive reproducible and stops
                // the JDK from adding an extended-timestamp extra field, which would move the
                // data offset the alignment padding below depends on.
                entry.time = ZIP_TIME
                if (name == "resources.arsc") {
                    // The platform memory-maps the resource table, so it stays uncompressed
                    // and its data must start on a 4-byte boundary.
                    entry.method = ZipEntry.STORED
                    entry.size = bytes.size.toLong()
                    val crc = CRC32()
                    crc.update(bytes)
                    entry.crc = crc.value
                    entry.extra = alignmentPadding(counter.count, name)
                }
                zos.putNextEntry(entry)
                zos.write(bytes)
                zos.closeEntry()
            }
        }
    }

    /**
     * Extra field that pushes the uncompressed data of [name] onto a 4-byte boundary.
     * A zip local header is 30 bytes plus the name, so the data offset is known before
     * writing; the field is the 4-byte header zipalign uses plus up to 3 pad bytes.
     */
    private fun alignmentPadding(written: Long, name: String): ByteArray {
        val dataOffset = written + 30 + name.length
        val pad = ((4 - ((dataOffset + 4) % 4)) % 4).toInt()
        return ByteArray(4 + pad).also {
            it[0] = 0x35
            it[1] = 0xD9.toByte()
            it[2] = pad.toByte()
        }
    }

    private class CountingOutputStream(private val delegate: OutputStream) : OutputStream() {
        var count = 0L
            private set

        override fun write(b: Int) {
            delegate.write(b)
            count++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            delegate.write(b, off, len)
            count += len
        }

        override fun flush() = delegate.flush()

        override fun close() = delegate.close()
    }
}
