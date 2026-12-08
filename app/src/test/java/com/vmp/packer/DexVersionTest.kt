package com.vmp.packer

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class DexVersionTest {

    private val classType = "Lcom/vmp/probe/Probe;"

    private fun oneMethodDex(opcodes: Opcodes): ByteArray {
        val pool = DexPool(opcodes)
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

    private fun stamp(dex: ByteArray): String =
        String(dex, 0, 7, Charsets.US_ASCII)

    @Test
    fun readsTheVersionDigits() {
        assertEquals(39, DexVersion.read(oneMethodDex(Opcodes.forApi(29))))
        assertEquals(35, DexVersion.read(oneMethodDex(DexVersion.base)))
    }

    @Test
    fun rejectsNonDexHeaders() {
        assertNull(DexVersion.read(ByteArray(0)))
        assertNull(DexVersion.read(byteArrayOf(0x50, 0x4b, 0x03, 0x04, 0x30, 0x33, 0x35, 0x00)))
        assertNull(DexVersion.read("dex\n03x\u0000".toByteArray(Charsets.US_ASCII)))
    }

    @Test
    fun writesBackTheSameVersionItRead() {
        for (version in listOf(35, 37, 38, 39, 40, 41)) {
            val written = oneMethodDex(DexVersion.opcodesFor(version))
            assertEquals(version, DexVersion.read(written))
            assertEquals("dex\n" + "%03d".format(version), stamp(written))
        }
    }

    @Test
    fun newerThanKnownKeepsTheHighestWritable() {
        assertEquals(41, DexVersion.read(oneMethodDex(DexVersion.opcodesFor(42))))
    }

    @Test
    fun unreadableHeaderFallsBackToTheDefault() {
        assertEquals(
            DexVersion.read(oneMethodDex(Opcodes.forApi(34))),
            DexVersion.read(oneMethodDex(DexVersion.opcodesFor(null)))
        )
    }

    @Test
    fun loaderDexIsWrittenAtTheLowestVersion() {
        assertEquals(DexVersion.BASE, DexVersion.read(oneMethodDex(DexVersion.base)))
    }

    @Test
    fun extractionKeepsTheInputVersion() {
        val input = oneMethodDex(Opcodes.forApi(29))
        assertEquals("039", stamp(input).substring(4, 7))
        val out = IndyExtractor.extract(input).dex
        assertEquals("039", stamp(out).substring(4, 7))
    }
}
