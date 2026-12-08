package com.vmp.packer

import com.android.tools.smali.dexlib2.Opcodes
import com.android.tools.smali.dexlib2.VersionMap

/**
 * The version in a dex header is enforced on the device: the loader refuses a file
 * whose magic names a version its own table does not list, so rewriting an app's dex
 * at a higher version than its input carried narrows which Android releases can
 * install the result. Every writer therefore takes its opcodes from here.
 */
object DexVersion {

    /** Lowest version this packer writes; Android 8 already accepts it. */
    const val BASE = 35

    private const val HIGHEST_KNOWN = 41
    private const val DEFAULT_API = 34

    /** Version digits of a "dex\n035\0" header, or null when the magic is not a dex header. */
    fun read(dex: ByteArray): Int? {
        if (dex.size < 8) return null
        if (dex[0] != 0x64.toByte() || dex[1] != 0x65.toByte() ||
            dex[2] != 0x78.toByte() || dex[3] != 0x0a.toByte()
        ) {
            return null
        }
        var version = 0
        for (i in 4..6) {
            val digit = dex[i].toInt() and 0xff
            if (digit < 0x30 || digit > 0x39) return null
            version = version * 10 + (digit - 0x30)
        }
        return if (dex[7].toInt() == 0) version else null
    }

    /**
     * Opcodes whose writer stamps [version] back. A version newer than this dexlib2
     * knows keeps the highest one it can write; an unreadable header keeps the default,
     * so a malformed dex still fails inside dexlib2 with its own message.
     */
    fun opcodesFor(version: Int?): Opcodes {
        if (version == null) return Opcodes.forApi(DEFAULT_API)
        val api = VersionMap.mapDexVersionToApi(version)
        if (api != VersionMap.NO_VERSION && VersionMap.mapApiToDexVersion(api) == version) {
            return Opcodes.forApi(api)
        }
        if (version > HIGHEST_KNOWN) {
            return Opcodes.forApi(VersionMap.mapDexVersionToApi(HIGHEST_KNOWN))
        }
        return Opcodes.forApi(DEFAULT_API)
    }

    fun opcodesFor(dex: ByteArray): Opcodes = opcodesFor(read(dex))

    /** Opcodes for a dex this packer builds from scratch, such as the loader class. */
    val base: Opcodes = Opcodes.forApi(VersionMap.mapDexVersionToApi(BASE))
}
