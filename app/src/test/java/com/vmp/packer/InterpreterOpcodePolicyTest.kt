package com.vmp.packer

import com.android.tools.smali.dexlib2.Opcode
import com.android.tools.smali.dexlib2.iface.instruction.Instruction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InterpreterOpcodePolicyTest {

    private fun insn(opcode: Opcode) = object : Instruction {
        override fun getOpcode(): Opcode = opcode
        override fun getCodeUnits(): Int = 3
    }

    @Test
    fun fusedMarkerFamiliesAreDeclined() {
        listOf(
            Opcode.INVOKE_POLYMORPHIC,
            Opcode.INVOKE_POLYMORPHIC_RANGE,
            Opcode.INVOKE_CUSTOM,
            Opcode.INVOKE_CUSTOM_RANGE,
            Opcode.CONST_METHOD_HANDLE,
            Opcode.CONST_METHOD_TYPE,
        ).forEach { opcode ->
            assertEquals(opcode.name.replace('/', '_').replace('-', '_').uppercase(), InterpreterOpcodePolicy.firstUnsupported(listOf(insn(opcode))))
        }
    }

    @Test
    fun ordinaryOpcodesPass() {
        assertNull(
            InterpreterOpcodePolicy.firstUnsupported(
                listOf(Opcode.NOP, Opcode.MOVE, Opcode.INVOKE_VIRTUAL, Opcode.INVOKE_STATIC_RANGE).map(::insn)
            )
        )
    }

    @Test
    fun firstOffenderWinsAndEmptyListsPass() {
        val list = listOf(Opcode.NOP, Opcode.CONST_METHOD_TYPE, Opcode.INVOKE_CUSTOM).map(::insn)
        assertEquals("CONST_METHOD_TYPE", InterpreterOpcodePolicy.firstUnsupported(list))
        assertNull(InterpreterOpcodePolicy.firstUnsupported(emptyList()))
    }
}
