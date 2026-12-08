package com.vmp.packer

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

class PackVerifyTest {

    private val dir: File = Files.createTempDirectory("packverify").toFile()

    @After
    fun cleanup() {
        dir.deleteRecursively()
    }

    private val classType = "Lcom/vmp/probe/Probe;"

    private fun dex(): ByteArray {
        val pool = DexPool(DexVersion.base)
        pool.internClass(
            ImmutableClassDef(
                classType, AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
                null, null, null, emptyList<ImmutableField>(),
                listOf(
                    ImmutableMethod(
                        classType, "run", emptyList(), "V",
                        AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                        emptySet(), emptySet(),
                        ImmutableMethodImplementation(
                            1, listOf(BuilderInstruction10x(Opcode.RETURN_VOID)), null, null
                        )
                    )
                )
            )
        )
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data
    }

    /** A dex that also defines the loader class, as a real pack does. */
    private fun dexWithLoader(): ByteArray {
        val pool = DexPool(DexVersion.base)
        fun intern(type: String) = pool.internClass(
            ImmutableClassDef(
                type, AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
                null, null, null, emptyList<ImmutableField>(),
                listOf(
                    ImmutableMethod(
                        type, "run", emptyList(), "V",
                        AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
                        emptySet(), emptySet(),
                        ImmutableMethodImplementation(
                            1, listOf(BuilderInstruction10x(Opcode.RETURN_VOID)), null, null
                        )
                    )
                )
            )
        )
        intern(classType)
        intern("Lcom/error/vm/Loader;")
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data
    }

    private fun container(count: Int = 1, payload: Int = 8): ByteArray {
        val header = 12 + 48 * count
        val buf = ByteBuffer.allocate(header + payload * count).order(ByteOrder.LITTLE_ENDIAN)
        buf.put("VMPC".toByteArray(Charsets.US_ASCII))
        buf.putInt(4)
        buf.putInt(count)
        var off = header
        repeat(count) {
            buf.putInt(off)
            buf.putInt(payload)
            buf.putInt(payload)
            buf.putInt(0)
            buf.put(ByteArray(32))
            off += payload
        }
        repeat(count) { buf.put(ByteArray(payload) { 1 }) }
        return buf.array()
    }

    private fun apk(name: String, entries: Map<String, ByteArray>): File {
        val f = File(dir, name)
        ZipOutputStream(f.outputStream().buffered()).use { zos ->
            for ((entryName, bytes) in entries) {
                zos.putNextEntry(ZipEntry(entryName))
                zos.write(bytes)
                zos.closeEntry()
            }
        }
        return f
    }

    private fun expect(dexCount: Int = 1, loaderIsApplication: Boolean = true) =
        PackVerify.Expect(dexCount, "vmp/c.bin", "vmp", "com/error/vm/Loader", loaderIsApplication)

    private val fixture = File("src/androidTest/assets/sample.apk")

    /** The fixture's manifest with the loader installed, as the packer would leave it. */
    private fun patchedManifest(): ByteArray {
        val raw = ZipFile(fixture).use { zip ->
            zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
        }
        return AxmlPatcher.patch(raw, "com.error.vm.Loader").bytes
    }

    private fun goodEntries(): MutableMap<String, ByteArray> = mutableMapOf(
        "AndroidManifest.xml" to patchedManifest(),
        "classes.dex" to dexWithLoader(),
        "assets/vmp/c.bin" to container(),
        "lib/arm64-v8a/libvmp.so" to byteArrayOf(0x7f, 0x45, 0x4c, 0x46)
    )

    @Test
    fun acceptsAWellFormedPack() {
        assertEquals(emptyList<String>(), PackVerify.check(apk("good.apk", goodEntries()), expect()))
    }

    @Test
    fun acceptsADexThatWentThroughTheRewriter() {
        val entries = goodEntries()
        entries["classes.dex"] = IndyExtractor.extract(entries.getValue("classes.dex")).dex
        assertEquals(emptyList<String>(), PackVerify.check(apk("rewritten.apk", entries), expect()))
    }

    @Test
    fun catchesAMissingLoaderClass() {
        val entries = goodEntries()
        entries["classes.dex"] = dex()
        val problems = PackVerify.check(apk("no-loader.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("loader class") })
    }

    @Test
    fun catchesAManifestWithoutTheLoader() {
        val entries = goodEntries()
        entries["AndroidManifest.xml"] = ZipFile(fixture).use { zip ->
            zip.getInputStream(zip.getEntry("AndroidManifest.xml")).use { it.readBytes() }
        }
        val problems = PackVerify.check(apk("manifest.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("as the Application") })
    }

    @Test
    fun catchesAMissingContainer() {
        val entries = goodEntries().apply { remove("assets/vmp/c.bin") }
        val problems = PackVerify.check(apk("no-container.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("container asset") })
    }

    @Test
    fun catchesACorruptedDexByte() {
        val entries = goodEntries()
        val broken = entries.getValue("classes.dex").copyOf()
        broken[broken.size - 1] = (broken[broken.size - 1].toInt() xor 0xff).toByte()
        entries["classes.dex"] = broken
        val problems = PackVerify.check(apk("broken-dex.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("checksum") })
        assertTrue(problems.toString(), problems.any { it.contains("signature") })
    }

    @Test
    fun catchesATruncatedDex() {
        val entries = goodEntries()
        entries["classes.dex"] = entries.getValue("classes.dex").copyOfRange(0, 0x80)
        val problems = PackVerify.check(apk("short-dex.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("declares") })
    }

    @Test
    fun catchesADroppedDex() {
        val problems = PackVerify.check(apk("dropped.apk", goodEntries()), expect(dexCount = 2))
        assertTrue(problems.toString(), problems.any { it.contains("expected 2") })
    }

    @Test
    fun catchesAContainerWithTheWrongBlobCount() {
        val entries = goodEntries()
        entries["assets/vmp/c.bin"] = container(count = 3)
        val problems = PackVerify.check(apk("blobs.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("3 blobs") })
    }

    @Test
    fun catchesAnAbsentNativeLibrary() {
        val entries = goodEntries().apply { remove("lib/arm64-v8a/libvmp.so") }
        val problems = PackVerify.check(apk("no-lib.apk", entries), expect())
        assertTrue(problems.toString(), problems.any { it.contains("no libvmp.so") })
    }

    @Test
    fun catchesAFileThatIsNotAZip() {
        val f = File(dir, "not.apk").apply { writeBytes(ByteArray(64)) }
        val problems = PackVerify.check(f, expect())
        assertTrue(problems.toString(), problems.any { it.contains("not a readable ZIP") })
    }
}
