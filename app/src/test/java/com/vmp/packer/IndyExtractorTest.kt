package com.vmp.packer

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.MethodHandleType
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11n
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction45cc
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.TryBlock
import com.android.tools.smali.dexlib2.iface.ExceptionHandler
import com.android.tools.smali.dexlib2.iface.debug.DebugItem
import com.android.tools.smali.dexlib2.iface.value.EncodedValue
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction45cc
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableCallSiteReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodHandleReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodProtoReference
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Structural checks on the call-site extraction pass: the dex it writes must
 * stay valid, keep every method's code addresses, and hand the instruction back
 * to ART through a helper in the same class.
 */
class IndyExtractorTest {

    private val classType = "Lcom/vmp/test/Caller;"

    private fun callSite(): CallSiteReference = ImmutableCallSiteReference(
        "site",
        ImmutableMethodHandleReference(
            MethodHandleType.INVOKE_STATIC,
            ImmutableMethodReference(
                "Ljava/lang/invoke/LambdaMetafactory;", "metafactory",
                listOf(
                    "Ljava/lang/invoke/MethodHandles\$Lookup;",
                    "Ljava/lang/String;",
                    "Ljava/lang/invoke/MethodType;",
                    "Ljava/lang/invoke/MethodType;",
                    "Ljava/lang/invoke/MethodHandle;",
                    "Ljava/lang/invoke/MethodType;"
                ),
                "Ljava/lang/invoke/CallSite;"
            )
        ),
        "run",
        ImmutableMethodProtoReference(emptyList(), "V"),
        emptyList<EncodedValue>()
    )

    private fun polyTarget() = ImmutableMethodReference(
        "Ljava/lang/invoke/MethodHandle;", "invokeExact", listOf("I"), "V"
    )

    private fun polyProto() = ImmutableMethodProtoReference(listOf("I"), "I")

    private fun impl(registers: Int, body: List<Instruction>) =
        ImmutableMethodImplementation(
            registers, body, emptyList<TryBlock<ExceptionHandler>>(), emptyList<DebugItem>()
        )

    private fun method(name: String, ret: String, registers: Int, body: List<Instruction>) =
        ImmutableMethod(
            classType, name, emptyList(), ret,
            AccessFlags.PUBLIC.value or AccessFlags.STATIC.value,
            emptySet(), emptySet(), impl(registers, body)
        )

    /** One dex with a call site, a polymorphic call, a plain method and a const-method-type. */
    private fun buildDex(): ByteArray {
        val callSite = callSite()
        val methods = listOf(
            method(
                "lambda", "V", 0,
                listOf(
                    BuilderInstruction35c(Opcode.INVOKE_CUSTOM, 0, 0, 0, 0, 0, 0, callSite),
                    BuilderInstruction10x(Opcode.RETURN_VOID)
                )
            ),
            method(
                "poly", "V", 2,
                listOf(
                    BuilderInstruction45cc(
                        Opcode.INVOKE_POLYMORPHIC, 2, 0, 1, 0, 0, 0,
                        polyTarget(), polyProto()
                    ),
                    BuilderInstruction11x(Opcode.MOVE_RESULT, 0),
                    BuilderInstruction10x(Opcode.RETURN_VOID)
                )
            ),
            method(
                "plain", "I", 1,
                listOf(
                    BuilderInstruction11n(Opcode.CONST_4, 0, 7),
                    BuilderInstruction11x(Opcode.RETURN, 0)
                )
            ),
            method(
                "withMethodType", "V", 1,
                listOf(
                    BuilderInstruction21c(Opcode.CONST_METHOD_TYPE, 0, polyProto()),
                    BuilderInstruction10x(Opcode.RETURN_VOID)
                )
            )
        )
        val pool = DexPool(Opcodes.forApi(28))
        pool.internClass(
            ImmutableClassDef(
                classType, AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
                emptyList<String>(), null, emptySet(), emptyList(), methods
            )
        )
        val store = MemoryDataStore()
        pool.writeTo(store)
        return store.data
    }

    private fun classes(dex: ByteArray): ClassDef =
        DexBackedDexFile(Opcodes.forApi(28), dex).classes.single()

    private fun methods(dex: ByteArray): Map<String, Method> =
        classes(dex).methods.associateBy { it.name }

    private fun opcodes(method: Method) =
        method.implementation!!.instructions.map { it.opcode }

    private fun codeUnits(method: Method) =
        method.implementation!!.instructions.sumOf { it.codeUnits }

    @Test
    fun `lifts invoke-custom into a static helper in the same class`() {
        val result = IndyExtractor.extract(buildDex())
        assertEquals(2, result.sites)

        val methods = methods(result.dex)
        val lambda = methods.getValue("lambda")
        assertEquals(listOf(Opcode.INVOKE_STATIC, Opcode.RETURN_VOID), opcodes(lambda))

        val call = lambda.implementation!!.instructions.first() as Instruction35c
        assertEquals(0, call.registerCount)
        val helperRef = call.reference as MethodReference
        assertEquals(classType, helperRef.definingClass)
        assertTrue(helperRef.name.startsWith("\$vmp\$h\$"))
        assertEquals(emptyList<String>(), helperRef.parameterTypes.toList())
        assertEquals("V", helperRef.returnType)

        val helper = methods.getValue(helperRef.name)
        assertEquals(0, helper.implementation!!.registerCount)
        assertEquals(listOf(Opcode.INVOKE_CUSTOM, Opcode.RETURN_VOID), opcodes(helper))
        assertTrue(helper.accessFlags and AccessFlags.STATIC.value != 0)
        assertTrue(helper.accessFlags and AccessFlags.SYNTHETIC.value != 0)

        val site = (helper.implementation!!.instructions.first() as Instruction35c)
            .reference as CallSiteReference
        assertEquals("run", site.methodName)
        assertEquals(
            "metafactory",
            ((site.methodHandle.memberReference) as MethodReference).name
        )
    }

    @Test
    fun `lifts invoke-polymorphic behind a nop without moving addresses`() {
        val original = buildDex()
        val before = codeUnits(methods(original).getValue("poly"))

        val result = IndyExtractor.extract(original)
        val poly = methods(result.dex).getValue("poly")

        assertEquals(6, before)
        assertEquals(before, codeUnits(poly))
        assertEquals(
            listOf(Opcode.NOP, Opcode.INVOKE_STATIC, Opcode.MOVE_RESULT, Opcode.RETURN_VOID),
            opcodes(poly)
        )

        val call = poly.implementation!!.instructions.toList()[1] as Instruction35c
        assertEquals(2, call.registerCount)
        val helperRef = call.reference as MethodReference
        assertEquals(
            listOf("Ljava/lang/invoke/MethodHandle;", "I"),
            helperRef.parameterTypes.toList()
        )

        val helper = methods(result.dex).getValue(helperRef.name)
        val site = helper.implementation!!.instructions.first() as Instruction45cc
        assertEquals(Opcode.INVOKE_POLYMORPHIC, site.opcode)
        assertEquals("invokeExact", (site.reference as MethodReference).name)
        assertEquals(listOf("I"), (site.reference2 as MethodProtoReference).parameterTypes.toList())
        assertEquals(listOf(Opcode.MOVE_RESULT, Opcode.RETURN),
            helper.implementation!!.instructions.drop(1).map { it.opcode })
    }

    @Test
    fun `leaves every other method byte for byte`() {
        val original = buildDex()
        val result = IndyExtractor.extract(original)
        val before = methods(original)
        val after = methods(result.dex)

        for (name in listOf("plain", "withMethodType")) {
            assertEquals(opcodes(before.getValue(name)), opcodes(after.getValue(name)))
            assertEquals(codeUnits(before.getValue(name)), codeUnits(after.getValue(name)))
        }
        assertEquals(Opcode.CONST_METHOD_TYPE, opcodes(after.getValue("withMethodType")).first())
        assertEquals(2, after.values.count { it.name.startsWith("\$vmp\$h\$") })
    }

    @Test
    fun `a dex with nothing to lift is returned unchanged`() {
        val pool = DexPool(Opcodes.forApi(28))
        pool.internClass(
            ImmutableClassDef(
                classType, AccessFlags.PUBLIC.value, "Ljava/lang/Object;",
                emptyList<String>(), null, emptySet(), emptyList(),
                listOf(
                    method(
                        "withMethodType", "V", 1,
                        listOf(
                            BuilderInstruction21c(Opcode.CONST_METHOD_TYPE, 0, polyProto()),
                            BuilderInstruction10x(Opcode.RETURN_VOID)
                        )
                    )
                )
            )
        )
        val store = MemoryDataStore()
        pool.writeTo(store)
        val dex = store.data

        val result = IndyExtractor.extract(dex)
        assertEquals(0, result.sites)
        assertSame(dex, result.dex)
    }

    @Test
    fun `keeps the input dex format version`() {
        val input = buildDex()
        val out = IndyExtractor.extract(input).dex
        assertEquals("039", String(input, 4, 3, Charsets.ISO_8859_1))
        assertEquals(
            input.copyOfRange(0, 8).toList(),
            out.copyOfRange(0, 8).toList()
        )
    }

    @Test
    fun `running twice does not nest helpers`() {
        val once = IndyExtractor.extract(buildDex())
        val twice = IndyExtractor.extract(once.dex)
        assertEquals(0, twice.sites)
        assertSame(once.dex, twice.dex)
    }

    @Test
    fun `extracted methods become supported by the interpreter policy`() {
        val result = IndyExtractor.extract(buildDex())
        val methods = methods(result.dex)

        assertEquals(null, InterpreterOpcodePolicy.firstUnsupported(
            methods.getValue("lambda").implementation!!.instructions.toList()
        ))
        assertEquals(null, InterpreterOpcodePolicy.firstUnsupported(
            methods.getValue("poly").implementation!!.instructions.toList()
        ))
        // Untouched because it keeps a 2-unit const-method-type.
        assertNotNull(InterpreterOpcodePolicy.firstUnsupported(
            methods.getValue("withMethodType").implementation!!.instructions.toList()
        ))
    }
}
