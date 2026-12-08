package com.vmp.packer

import com.android.tools.smali.dexlib2.AccessFlags
import com.android.tools.smali.dexlib2.HiddenApiRestriction
import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction10x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction35c
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction45cc
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction4rcc
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile
import com.android.tools.smali.dexlib2.iface.ClassDef
import com.android.tools.smali.dexlib2.iface.Method
import com.android.tools.smali.dexlib2.iface.MethodImplementation
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction35c
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction3rc
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction45cc
import com.android.tools.smali.dexlib2.iface.instruction.formats.Instruction4rcc
import com.android.tools.smali.dexlib2.iface.reference.CallSiteReference
import com.android.tools.smali.dexlib2.iface.reference.FieldReference
import com.android.tools.smali.dexlib2.iface.reference.MethodHandleReference
import com.android.tools.smali.dexlib2.iface.reference.MethodProtoReference
import com.android.tools.smali.dexlib2.iface.reference.MethodReference
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodImplementation
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableMethodReference
import com.android.tools.smali.dexlib2.writer.io.MemoryDataStore
import com.android.tools.smali.dexlib2.writer.pool.DexPool

/**
 * Moves `invoke-custom` and `invoke-polymorphic` out of packable method bodies.
 *
 * The native interpreter cannot execute these, and that is not a VM gap: linking
 * a call site and resolving a method handle both need the calling class's own
 * `MethodHandles.Lookup`, which native code outside that class cannot obtain.
 *
 * So the instruction is never executed by the VM. Each one is lifted into a
 * generated `static` helper in the *same* class, which keeps ART as its caller -
 * the bootstrap sees the original class, and private members stay reachable.
 * What replaces it in the original method is a plain `invoke-static` to that
 * helper, so the containing method becomes virtualizable while the helper stays
 * native.
 *
 * Every replacement keeps the code-unit width of the instruction it replaces
 * (a 4-unit `invoke-polymorphic` becomes `nop` + 3-unit `invoke-static`), so
 * code addresses, branch offsets, payload offsets and try ranges do not move.
 * That is what allows this pass to work on a parsed input dex without rebuilding
 * labels.
 *
 * Deliberately left alone:
 * - `const-method-handle` / `const-method-type`: 2 units wide with no same-width
 *   replacement, and in compiled code they appear as call-site bootstrap data,
 *   not in method bodies.
 * - interfaces: a synthetic static helper would change the class's runtime
 *   contract, and interface static members need API 24.
 */
object IndyExtractor {

    /** Call-site instructions this pass lifts into a helper. */
    private val EXTRACTABLE = setOf(
        Opcode.INVOKE_CUSTOM,
        Opcode.INVOKE_CUSTOM_RANGE,
        Opcode.INVOKE_POLYMORPHIC,
        Opcode.INVOKE_POLYMORPHIC_RANGE
    )

    /** Instructions with no same-width replacement: such a method stays native. */
    private val BLOCKING = setOf(Opcode.CONST_METHOD_HANDLE, Opcode.CONST_METHOD_TYPE)

    private const val HELPER_PREFIX = "\$vmp\$h\$"

    data class Result(
        /** Rewritten dex, or the input bytes when nothing was extracted. */
        val dex: ByteArray,
        /** Call-site instructions replaced by an invoke-static. */
        val sites: Int,
        /** Helper methods generated. */
        val helpers: Int,
        /** Classes that received at least one helper. */
        val classes: Int
    )

    fun extract(dex: ByteArray): Result {
        val opcodes = Opcodes.forApi(34)
        val file = DexBackedDexFile(opcodes, dex)
        val pool = DexPool(opcodes)
        var sites = 0
        var helpers = 0
        var classes = 0

        for (classDef in file.classes) {
            val isInterface = (classDef.accessFlags and AccessFlags.INTERFACE.value) != 0
            if (isInterface || classDef.methods.none { hasExtractable(it) }) {
                pool.internClass(classDef)
                continue
            }
            val ctx = ClassContext(classDef)
            val methods = classDef.methods.map { rewriteMethod(it, ctx) }
            if (ctx.sites == 0) {
                pool.internClass(classDef)
                continue
            }
            classes++
            sites += ctx.sites
            helpers += ctx.helpers.size
            pool.internClass(
                ImmutableClassDef(
                    classDef.type, classDef.accessFlags, classDef.superclass,
                    classDef.interfaces.map { it.toString() }, classDef.sourceFile,
                    classDef.annotations, classDef.fields, methods + ctx.helpers
                )
            )
        }

        if (sites == 0) return Result(dex, 0, 0, 0)
        val store = MemoryDataStore()
        pool.writeTo(store)
        // A pass must not raise the dex format version: dexlib2 writes the
        // version of its own opcode set (040 for api 34, which no released
        // Android accepts below 35). The input's version is valid for every
        // instruction this pass copies, and call sites only exist in 038+.
        val out = store.data
        System.arraycopy(dex, 0, out, 0, 8)
        return Result(out, sites, helpers, classes)
    }

    private fun hasExtractable(method: Method): Boolean {
        if (method.name.startsWith(HELPER_PREFIX)) return false
        val impl = method.implementation ?: return false
        var seen = false
        for (instruction in impl.instructions) {
            if (instruction.opcode in BLOCKING) return false
            if (instruction.opcode in EXTRACTABLE) seen = true
        }
        return seen
    }

    private fun rewriteMethod(method: Method, ctx: ClassContext): ImmutableMethod {
        val impl = method.implementation
        if (impl == null || !hasExtractable(method)) return copyOf(method, impl)

        val rewritten = ArrayList<Instruction>(impl.instructions.count())
        for (instruction in impl.instructions) {
            when (instruction.opcode) {
                Opcode.INVOKE_CUSTOM -> rewritten.addAll(liftCustom(instruction as Instruction35c, ctx))
                Opcode.INVOKE_CUSTOM_RANGE ->
                    rewritten.addAll(liftCustomRange(instruction as Instruction3rc, ctx))
                Opcode.INVOKE_POLYMORPHIC ->
                    rewritten.addAll(liftPoly(instruction as Instruction45cc, ctx))
                Opcode.INVOKE_POLYMORPHIC_RANGE ->
                    rewritten.addAll(liftPolyRange(instruction as Instruction4rcc, ctx))
                else -> rewritten.add(instruction)
            }
        }
        return copyOf(
            method,
            ImmutableMethodImplementation(
                impl.registerCount, rewritten, impl.tryBlocks.toList(), impl.debugItems
            )
        )
    }

    private fun copyOf(method: Method, impl: MethodImplementation?) = ImmutableMethod(
        method.definingClass, method.name, method.parameters, method.returnType,
        method.accessFlags, method.annotations, method.hiddenApiRestrictions, impl
    )

    /** `invoke-custom` (35c, 3 units) -> `invoke-static` (35c, 3 units). */
    private fun liftCustom(instruction: Instruction35c, ctx: ClassContext): List<Instruction> {
        val callSite = instruction.reference as CallSiteReference
        val proto = callSite.methodProto
        val params = proto.parameterTypes.map { it.toString() }
        val helper = ctx.helper(
            params = params,
            returnType = proto.returnType,
            impl = {
                val body = ArrayList<Instruction>()
                val words = paramWords(params)
                body.add(
                    BuilderInstruction35c(
                        Opcode.INVOKE_CUSTOM, words,
                        nibble(words, 0), nibble(words, 1), nibble(words, 2),
                        nibble(words, 3), nibble(words, 4), callSite
                    )
                )
                addReturn(body, proto.returnType)
                frame(words, proto.returnType, body)
            }
        )
        ctx.sites++
        return listOf(
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC, instruction.registerCount,
                instruction.registerC, instruction.registerD, instruction.registerE,
                instruction.registerF, instruction.registerG, helper
            )
        )
    }

    /** `invoke-custom/range` (3rc, 3 units) -> `invoke-static/range` (3rc, 3 units). */
    private fun liftCustomRange(instruction: Instruction3rc, ctx: ClassContext): List<Instruction> {
        val callSite = instruction.reference as CallSiteReference
        val proto = callSite.methodProto
        val params = proto.parameterTypes.map { it.toString() }
        val helper = ctx.helper(
            params = params,
            returnType = proto.returnType,
            impl = {
                val body = ArrayList<Instruction>()
                val words = paramWords(params)
                body.add(BuilderInstruction3rc(Opcode.INVOKE_CUSTOM_RANGE, 0, words, callSite))
                addReturn(body, proto.returnType)
                frame(words, proto.returnType, body)
            }
        )
        ctx.sites++
        return listOf(
            BuilderInstruction3rc(
                Opcode.INVOKE_STATIC_RANGE,
                instruction.startRegister, instruction.registerCount, helper
            )
        )
    }

    /**
     * `invoke-polymorphic` (45cc, 4 units) -> `nop` + `invoke-static` (3 units).
     * The nop keeps every later address in place; a branch to the site lands on
     * the nop and falls through into the call.
     */
    private fun liftPoly(instruction: Instruction45cc, ctx: ClassContext): List<Instruction> {
        val target = instruction.reference as MethodReference
        val proto = instruction.reference2 as MethodProtoReference
        val params = listOf(target.definingClass) + proto.parameterTypes.map { it.toString() }
        val helper = ctx.helper(
            params = params,
            returnType = proto.returnType,
            impl = {
                val body = ArrayList<Instruction>()
                val words = paramWords(params)
                body.add(
                    BuilderInstruction45cc(
                        Opcode.INVOKE_POLYMORPHIC, words,
                        nibble(words, 0), nibble(words, 1), nibble(words, 2),
                        nibble(words, 3), nibble(words, 4), target, proto
                    )
                )
                addReturn(body, proto.returnType)
                frame(words, proto.returnType, body)
            }
        )
        ctx.sites++
        return listOf(
            BuilderInstruction10x(Opcode.NOP),
            BuilderInstruction35c(
                Opcode.INVOKE_STATIC, instruction.registerCount,
                instruction.registerC, instruction.registerD, instruction.registerE,
                instruction.registerF, instruction.registerG, helper
            )
        )
    }

    /** `invoke-polymorphic/range` (4rcc, 4 units) -> `nop` + `invoke-static/range` (3 units). */
    private fun liftPolyRange(instruction: Instruction4rcc, ctx: ClassContext): List<Instruction> {
        val target = instruction.reference as MethodReference
        val proto = instruction.reference2 as MethodProtoReference
        val params = listOf(target.definingClass) + proto.parameterTypes.map { it.toString() }
        val helper = ctx.helper(
            params = params,
            returnType = proto.returnType,
            impl = {
                val body = ArrayList<Instruction>()
                val words = paramWords(params)
                body.add(
                    BuilderInstruction4rcc(Opcode.INVOKE_POLYMORPHIC_RANGE, 0, words, target, proto)
                )
                addReturn(body, proto.returnType)
                frame(words, proto.returnType, body)
            }
        )
        ctx.sites++
        return listOf(
            BuilderInstruction10x(Opcode.NOP),
            BuilderInstruction3rc(
                Opcode.INVOKE_STATIC_RANGE,
                instruction.startRegister, instruction.registerCount, helper
            )
        )
    }

    private fun frame(words: Int, returnType: String, body: List<Instruction>) =
        ImmutableMethodImplementation(
            words + returnWords(returnType), body, emptyList(), emptyList()
        )

    /** Returns through a register past the parameters, so no argument is clobbered. */
    private fun addReturn(body: MutableList<Instruction>, returnType: String) {
        val dest = paramWordsOf(body)
        if (returnType == "V") {
            body.add(BuilderInstruction10x(Opcode.RETURN_VOID))
        } else {
            body.add(BuilderInstruction11x(moveResult(returnType), dest))
            body.add(BuilderInstruction11x(returnOpcode(returnType), dest))
        }
    }

    /** Width of the register list the call in [body] consumes. */
    private fun paramWordsOf(body: List<Instruction>): Int {
        val first = body.firstOrNull() ?: return 0
        return when (first) {
            is Instruction35c -> first.registerCount
            is Instruction3rc -> first.registerCount
            is Instruction45cc -> first.registerCount
            is Instruction4rcc -> first.registerCount
            else -> 0
        }
    }

    private fun nibble(count: Int, index: Int) = if (index < count) index else 0

    private fun moveResult(returnType: String) = when {
        returnType == "J" || returnType == "D" -> Opcode.MOVE_RESULT_WIDE
        returnType.startsWith("L") || returnType.startsWith("[") -> Opcode.MOVE_RESULT_OBJECT
        else -> Opcode.MOVE_RESULT
    }

    private fun returnOpcode(returnType: String) = when {
        returnType == "V" -> Opcode.RETURN_VOID
        returnType == "J" || returnType == "D" -> Opcode.RETURN_WIDE
        returnType.startsWith("L") || returnType.startsWith("[") -> Opcode.RETURN_OBJECT
        else -> Opcode.RETURN
    }

    private fun paramWords(params: List<String>) = params.sumOf { wordsOf(it) }

    private fun returnWords(returnType: String) = if (returnType == "V") 0 else wordsOf(returnType)

    private fun wordsOf(type: String) = if (type == "J" || type == "D") 2 else 1

    private class ClassContext(private val classDef: ClassDef) {
        private val taken = classDef.methods
            .map { signature(it.name, it.parameters.map { parameter -> parameter.type }) }
            .toHashSet()
        val helpers = ArrayList<ImmutableMethod>()
        var sites = 0
        private var next = 0

        fun helper(
            params: List<String>,
            returnType: String,
            impl: () -> ImmutableMethodImplementation
        ): ImmutableMethodReference {
            var name: String
            do {
                name = "$HELPER_PREFIX${next++}"
            } while (!taken.add(signature(name, params)))
            helpers.add(
                ImmutableMethod(
                    classDef.type, name,
                    params.map { ImmutableMethodParameter(it, emptySet(), null) },
                    returnType,
                    AccessFlags.STATIC.value or AccessFlags.SYNTHETIC.value,
                    emptySet(), emptySet<HiddenApiRestriction>(), impl()
                )
            )
            return ImmutableMethodReference(classDef.type, name, params, returnType)
        }

        private fun signature(name: String, params: List<String>) =
            "$name|${params.joinToString("")}"
    }
}
