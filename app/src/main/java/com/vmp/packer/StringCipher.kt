package com.vmp.packer

/**
 * Enciphers the container's string section so a decrypted container still does not
 * spell out the app's strings. MUTF-8 never contains 0x00 except the terminator, so
 * the transform stays inside the 255 non-zero byte values: lengths and NUL
 * termination are unchanged and the runtime needs no length table.
 *
 * The keystream depends on the absolute byte offset, so a dump of one string says
 * nothing about the next.
 */
object StringCipher {

    private val KEY = byteArrayOf(
        0x76, 0x6d, 0x70, 0x2d, 0x73, 0x74, 0x72, 0x2d,
        0x32, 0x30, 0x32, 0x36, 0x2d, 0x61, 0x2d, 0x76,
        0x6d, 0x70, 0x2d, 0x73, 0x74, 0x72, 0x69, 0x6e,
        0x67, 0x73, 0x2d, 0x78, 0x39, 0x37, 0x01, 0x02
    )

    private const val ALPHABET = 255

    internal fun shift(index: Int): Int =
        ((KEY[index and 31].toInt() and 0xff) + (index ushr 5)) % ALPHABET

    /** Encodes [section] in place-equivalent form; terminators stay zero. */
    fun encodeSection(section: ByteArray): ByteArray {
        val out = ByteArray(section.size)
        for (i in section.indices) {
            val b = section[i].toInt() and 0xff
            out[i] = if (b == 0) 0 else ((((b - 1) + shift(i)) % ALPHABET) + 1).toByte()
        }
        return out
    }

    /** Inverse of [encodeSection]; [offset] is where [part] starts in the section. */
    fun decode(part: ByteArray, offset: Int): ByteArray {
        val out = ByteArray(part.size)
        for (i in part.indices) {
            val b = part[i].toInt() and 0xff
            out[i] = if (b == 0) {
                0
            } else {
                ((((b - 1) - shift(offset + i)) % ALPHABET + ALPHABET) % ALPHABET + 1).toByte()
            }
        }
        return out
    }
}
