package com.vmp.packer

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableField
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The cipher is only worth anything if the container actually carries it, so this
 * checks the bytes a pack produces: plaintext when the runtime is too old to decode,
 * ciphertext once it is not.
 */
class VmcStringsTest {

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
                            2,
                            run {
                                val body = ArrayList<com.android.tools.smali.dexlib2.iface.instruction.Instruction>()
                                repeat(12) {
                                    body.add(BuilderInstruction11n(Opcode.CONST_4, 1, 0))
                                }
                                body.add(BuilderInstruction10x(Opcode.RETURN_VOID))
                                body
                            },
                            null, null
                        )
                    )
                )
            )
        )
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data
    }

    private fun container(cap: Int): ByteArray {
        val parser = DexParser(
            dex(),
            PackPolicy(targetPrefixes = setOf("Lcom/vmp/probe/"), targetsConfigured = true),
            SkipLog()
        )
        return VmcWriter(parser, PackConfig(runtimeMaxContainerVersion = cap)).build()
    }

    private fun hasAscii(blob: ByteArray, text: String): Boolean {
        val needle = text.toByteArray(Charsets.US_ASCII)
        outer@ for (i in 0..blob.size - needle.size) {
            for (j in needle.indices) if (blob[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    @Test
    fun oldRuntimeGetsPlaintextStrings() {
        assertTrue(
            "fixture did not reach the container: nothing to encrypt",
            hasAscii(container(cap = 1), "Lcom/vmp/probe/Probe;")
        )
    }

    @Test
    fun newRuntimeGetsCiphertextStrings() {
        assertFalse(
            "descriptor is readable in the container",
            hasAscii(container(cap = VmcWriter.ENCRYPTED_STRINGS_CAP), "Lcom/vmp/probe/Probe;")
        )
    }

    @Test
    fun featureBitIsSetOnlyWhenEncrypting() {
        val withBit = container(cap = VmcWriter.ENCRYPTED_STRINGS_CAP)
        val plain = container(cap = 1)
        assertTrue((le32(withBit, 20) and VmcWriter.FEATURE_ENCRYPTED_STRINGS) != 0)
        assertTrue((le32(plain, 20) and VmcWriter.FEATURE_ENCRYPTED_STRINGS) == 0)
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)
}
