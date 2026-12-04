package com.vmp.packer

import java.io.File
import java.util.zip.ZipFile

/**
 * Resolves what the user picked into an APK this packer can rebuild.
 *
 * Accepted shapes:
 *  - a plain APK,
 *  - a split APK set (.apks / .xapk / .apkm): the base APK is packed and every
 *    config split is re-signed with the same identity, then the set is emitted
 *    as a .apks zip,
 *  - an .aab is converted: the base module's proto manifest and resources are
 *    rebuilt as an installable base APK, which is then packed as usual.
 */
internal object InputContainer {

    const val MAX_SPLITS = 64

    sealed class Resolved {
        abstract val base: File

        class Apk(override val base: File) : Resolved()

        class SplitSet(
            override val base: File,
            val baseEntryName: String,
            val splits: List<Entry>
        ) : Resolved() {
            /** name = entry basename kept inside the output set. */
            class Entry(val name: String, val file: File)
        }
    }

    class UnsupportedInput(message: String) : Exception(message)

    fun resolve(input: File, workDir: File, onLog: (String) -> Unit = {}): Resolved {
        val entries = try {
            namesOf(input)
        } catch (t: Exception) {
            throw UnsupportedInput(
                "Not an APK or zip archive: ${input.name} (${t.javaClass.simpleName})"
            )
        }
        if ("AndroidManifest.xml" in entries) return Resolved.Apk(input)

        if (entries.any { it == "BundleConfig.pb" || it == "base/manifest/AndroidManifest.xml" }) {
            val bundleDir = File(workDir, "bundle").apply { mkdirs() }
            val apk = try {
                AabConverter.convert(input, bundleDir, onLog)
            } catch (t: AabFormatException) {
                throw UnsupportedInput("Cannot convert this bundle into an APK: ${t.message}")
            }
            onLog("App Bundle converted to a base APK (${apk.length() / 1024} KiB)")
            return Resolved.Apk(apk)
        }

        val apkEntries = entries.filter { it.endsWith(".apk", ignoreCase = true) }
        if (apkEntries.isEmpty()) {
            throw UnsupportedInput(
                "Not an APK and no .apk files inside ${input.name}. " +
                "Pick an APK, or an .apks/.xapk split set."
            )
        }
        if (apkEntries.size > MAX_SPLITS) {
            throw UnsupportedInput(
                "Split set contains ${apkEntries.size} APKs; the limit is $MAX_SPLITS."
            )
        }

        val splitDir = File(workDir, "splits").apply { mkdirs() }
        val extracted = ArrayList<Pair<String, File>>(apkEntries.size)
        ZipFile(input).use { zip ->
            for (entryName in apkEntries) {
                val baseName = requireSafeBaseName(entryName)
                val zipEntry = zip.getEntry(entryName)
                    ?: throw UnsupportedInput("Split set entry '$entryName' vanished while reading")
                val out = File(splitDir, baseName)
                require(out.canonicalFile.parentFile == splitDir.canonicalFile) {
                    "split entry '$entryName' does not stay inside the work directory"
                }
                zip.getInputStream(zipEntry).use { ins ->
                    out.outputStream().use { outs ->
                        ApkUtil.copyLimited(ins, outs, MAX_APK_BYTES)
                    }
                }
                extracted += entryName to out
            }
        }

        val withDex = extracted.map { (name, file) -> Triple(name, file, dexCountOf(file)) }
        val usable = withDex.filter { it.third > 0 }
        if (usable.isEmpty()) {
            throw UnsupportedInput(
                "No APK in this split set contains dex code; nothing to virtualize."
            )
        }
        // The base is the module that carries code; config splits never do.
        val (baseEntryName, baseFile, _) = usable.maxWithOrNull(
            compareBy<Triple<String, File, Int>> { it.third }.thenBy { it.second.length() }
        ) ?: throw UnsupportedInput("No base APK found in the split set")

        if (extracted.size == 1) {
            onLog("Input is a single APK inside ${input.name}")
            return Resolved.Apk(baseFile)
        }

        val baseNameOnly = requireSafeBaseName(baseEntryName)
        val splits = extracted
            .filterNot { it.second == baseFile }
            .map { (entryName, file) -> Resolved.SplitSet.Entry(requireSafeBaseName(entryName), file) }
        val othersWithDex = withDex.count { it.third > 0 && it.second != baseFile }
        if (othersWithDex > 0) {
            onLog("WARNING: $othersWithDex additional APK(s) in the set carry dex code " +
                    "(dynamic feature); they are re-signed but not virtualized")
        }
        onLog("Split set: base $baseNameOnly + ${splits.size} split(s)")
        return Resolved.SplitSet(baseFile, baseNameOnly, splits)
    }

    private fun namesOf(file: File): List<String> =
        ZipFile(file).use { zip ->
            zip.entries().toList().filterNot { it.isDirectory }.map { it.name }
        }

    private fun dexCountOf(apk: File): Int = try {
        ZipFile(apk).use { zip ->
            zip.entries().toList()
                .count { !it.isDirectory && Regex("classes\\d*\\.dex").matches(it.name) }
        }
    } catch (_: Exception) {
        0
    }

    /** Zip entry names are untrusted: keep only the basename, and only if safe. */
    private fun requireSafeBaseName(entryName: String): String {
        val baseName = entryName.substringAfterLast('/').substringAfterLast('\\')
        if (baseName.isBlank() || baseName == "." || baseName == ".." ||
            !SAFE_ENTRY.matches(baseName)
        ) {
            throw UnsupportedInput("Unsafe split entry name '$entryName'")
        }
        return baseName
    }

    private val SAFE_ENTRY = Regex("[A-Za-z0-9._-]{1,128}\\.apk")
}
