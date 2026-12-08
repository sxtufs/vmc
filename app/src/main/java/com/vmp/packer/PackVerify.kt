package com.vmp.packer

import java.io.File
import java.security.MessageDigest
import java.util.zip.ZipFile
import com.android.tools.smali.dexlib2.dexbacked.DexBackedDexFile

/**
 * Structural checks on the APK this packer just produced.
 *
 * Signing is already verified against Google's verifier, but that only covers the
 * signature block: a truncated dex or a missing container still signs cleanly and
 * only fails at install time, far from the pack that caused it. These checks read
 * the finished file the way the device will.
 */
object PackVerify {

    /** What this pack was supposed to put into the APK. */
    data class Expect(
        val dexCount: Int,
        val assetName: String,
        val libName: String,
        /** Slash form of the loader class the dexes must define. */
        val loaderSlash: String,
        /** True when the manifest was rewritten to name the loader as the Application. */
        val loaderIsApplication: Boolean
    )

    private val DEX_NAME = Regex("^classes\\d*\\.dex$")
    private const val DEX_HEADER = 0x70
    private const val ENDIAN_CONSTANT = 0x12345678
    private const val CONTAINER_MAGIC = "VMPC"
    private const val CONTAINER_VERSION = 4
    private const val CONTAINER_HEADER = 12
    private const val CONTAINER_SLOT = 48

    /** Runs every check on [apk]; an empty list means the file is what the device expects. */
    fun check(apk: File, expect: Expect): List<String> {
        val problems = ArrayList<String>()
        val names = LinkedHashSet<String>()
        try {
            ZipFile(apk).use { zip ->
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    if (!names.add(e.name)) problems += "duplicate ZIP entry ${e.name}"
                }
                if ("AndroidManifest.xml" !in names) problems += "no AndroidManifest.xml"

                val dexes = names.filter { DEX_NAME.matches(it) }.sorted()
                if (dexes.size != expect.dexCount) {
                    problems += "${dexes.size} dex entries, expected ${expect.dexCount}"
                }
                for (name in dexes) {
                    checkDex(name, zip.readBytes(name), problems)
                }
                val dexBytes = dexes.map { zip.readBytes(it) }
                if (!definesClass(dexBytes, expect.loaderSlash)) {
                    problems += "no dex defines the loader class L${expect.loaderSlash};"
                }
                if (expect.loaderIsApplication && "AndroidManifest.xml" in names) {
                    val want = expect.loaderSlash.replace('/', '.')
                    val named = try {
                        AxmlPatcher.readTargets(zip.readBytes("AndroidManifest.xml")).applicationClass
                    } catch (t: Exception) {
                        problems += "AndroidManifest.xml does not parse: ${t.message}"
                        null
                    }
                    if (named != want) {
                        problems += "manifest names ${named ?: "no Application"} as the Application, expected $want"
                    }
                }

                val assetPath = "assets/${expect.assetName}"
                val libs = names.filter { it.startsWith("lib/") && it.endsWith("/lib${expect.libName}.so") }
                if (libs.isEmpty()) {
                    problems += "no lib${expect.libName}.so for any ABI"
                }
                if (assetPath in names) {
                    checkContainer(assetPath, zip.readBytes(assetPath), dexes.size, problems)
                } else {
                    problems += "container asset $assetPath missing"
                }
            }
        } catch (t: Exception) {
            problems += "not a readable ZIP: ${t.message}"
        }
        return problems
    }

    /** Throws with the collected problems: a failed check must not end in "Pack complete". */
    fun require(apk: File, expect: Expect, onLog: (String) -> Unit) {
        val problems = check(apk, expect)
        if (problems.isNotEmpty()) {
            onLog("  verification failed on ${apk.name}:")
            for (p in problems) onLog("    - $p")
            error("packed APK failed verification (${problems.size} problem(s)): ${problems.first()}")
        }
    }

    private fun ZipFile.readBytes(name: String): ByteArray =
        getInputStream(getEntry(name)).use { it.readBytes() }

    /** The manifest names the loader, so a dex that does not define it fails every launch. */
    private fun definesClass(dexes: List<ByteArray>, loaderSlash: String): Boolean {
        val want = "L$loaderSlash;"
        for (dex in dexes) {
            val file = try {
                DexBackedDexFile(DexVersion.opcodesFor(dex), dex)
            } catch (t: Exception) {
                continue
            }
            if (file.classes.any { it.type == want }) return true
        }
        return false
    }

    private fun checkDex(name: String, dex: ByteArray, problems: MutableList<String>) {
        if (dex.size < DEX_HEADER) {
            problems += "$name is ${dex.size} bytes, shorter than a dex header"
            return
        }
        val version = DexVersion.read(dex)
        if (version == null) problems += "$name has no dex magic"
        if (le32(dex, 0x24) != DEX_HEADER) problems += "$name header_size is ${le32(dex, 0x24)}"
        if (le32(dex, 0x28) != ENDIAN_CONSTANT) problems += "$name endian tag is not 0x12345678"
        if (le32(dex, 0x20) != dex.size) {
            problems += "$name declares ${le32(dex, 0x20)} bytes but holds ${dex.size}"
        }
        val adler = java.util.zip.Adler32()
        adler.update(dex, 12, dex.size - 12)
        if (le32(dex, 0x08) != adler.value.toInt()) problems += "$name checksum does not match its bytes"
        val sha1 = MessageDigest.getInstance("SHA-1").digest(dex.copyOfRange(32, dex.size))
        if (!sha1.contentEquals(dex.copyOfRange(12, 32))) problems += "$name signature does not match its bytes"
        if (version != null && version < DexVersion.BASE) {
            problems += "$name is version $version, below the floor ${DexVersion.BASE}"
        }
    }

    private fun checkContainer(name: String, data: ByteArray, dexCount: Int, problems: MutableList<String>) {
        if (data.size < CONTAINER_HEADER) {
            problems += "$name is ${data.size} bytes, shorter than a container header"
            return
        }
        if (String(data, 0, 4, Charsets.US_ASCII) != CONTAINER_MAGIC) {
            problems += "$name does not start with $CONTAINER_MAGIC"
            return
        }
        if (le32(data, 4) != CONTAINER_VERSION) {
            problems += "$name carries container version ${le32(data, 4)}"
        }
        val count = le32(data, 8)
        if (count != dexCount) problems += "$name describes $count blobs for $dexCount dex entries"
        val headerSize = CONTAINER_HEADER + CONTAINER_SLOT * count
        if (headerSize > data.size) {
            problems += "$name header needs $headerSize bytes but holds ${data.size}"
            return
        }
        for (i in 0 until count) {
            val at = CONTAINER_HEADER + CONTAINER_SLOT * i
            val offset = le32(data, at)
            val payload = le32(data, at + 4)
            val blob = le32(data, at + 8)
            if (offset < headerSize || offset + payload > data.size) {
                problems += "$name blob $i spans $offset..${offset + payload} of ${data.size}"
            }
            if (payload <= 0 || blob <= 0) problems += "$name blob $i is empty"
        }
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xff) or
            ((b[off + 1].toInt() and 0xff) shl 8) or
            ((b[off + 2].toInt() and 0xff) shl 16) or
            ((b[off + 3].toInt() and 0xff) shl 24)
}
