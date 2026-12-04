package com.vmp.packer

import android.content.SharedPreferences

/** Typed access to the "vmp_packer" preferences. */
class PackSettings(private val prefs: SharedPreferences) {

    var debugMode: Boolean
        get() = prefs.getBoolean(KEY_DEBUG, false)
        set(value) {
            prefs.edit().putBoolean(KEY_DEBUG, value).apply()
        }

    var identityTag: String
        get() = prefs.getString(KEY_IDENTITY, "") ?: ""
        set(value) {
            prefs.edit().putString(KEY_IDENTITY, value.trim()).apply()
        }

    /** Manifest package of the selected APK; scopes the exclusion lookup. */
    var lastScanPackage: String?
        get() = prefs.getString(KEY_LAST_PKG, null)
        set(value) {
            val edit = prefs.edit()
            if (value == null) edit.remove(KEY_LAST_PKG) else edit.putString(KEY_LAST_PKG, value)
            edit.apply()
        }

    companion object {
        const val FILE = "vmp_packer"
        private const val KEY_DEBUG = "debugMode"
        private const val KEY_IDENTITY = "identityTag"
        private const val KEY_LAST_PKG = "lastScanPkg"
    }
}

/**
 * Saved package/class exclusions, scoped to the manifest package and the exact
 * ProGuard mapping. A stored entry without a mapping also applies to mapped
 * scans of the same package, but only for paths that still exist.
 */
class ExclusionStore(private val prefs: SharedPreferences) {

    fun key(manifestPackage: String?, mappingFingerprint: String?): String =
        "${manifestPackage ?: ""}|mapping:${mappingFingerprint ?: "none"}"

    private fun storedForPackage(manifestPackage: String?): Set<String> {
        val packageKey = manifestPackage ?: ""
        val exactNoneKey = key(manifestPackage, null)
        return prefs.all.keys
            .filter {
                it == packageKey || it == exactNoneKey ||
                        it.startsWith("$packageKey|mapping:")
            }
            .flatMap { saved ->
                (prefs.all[saved] as? Set<*>)?.filterIsInstance<String>().orEmpty()
            }
            .toSet()
    }

    fun savedFor(
        manifestPackage: String?,
        mappingFingerprint: String?,
        availablePaths: Set<String>?
    ): Set<String> {
        val values = if (mappingFingerprint != null || availablePaths == null) {
            prefs.getStringSet(key(manifestPackage, mappingFingerprint), emptySet()) ?: emptySet()
        } else {
            // With no mapping, older mapped and legacy exclusions may still be
            // useful, but only when their path is present in this scan.
            storedForPackage(manifestPackage)
        }
        return if (availablePaths == null) values
        else values.filterTo(HashSet()) { availablePaths.contains(it.removePrefix("!")) }
    }

    /** Exclusions to apply before a scan; without a mapping, every stored one for the package. */
    fun scanExcludesFor(manifestPackage: String?, mappingFingerprint: String?): List<String> {
        if (manifestPackage == null) return emptyList()
        return if (mappingFingerprint != null) {
            savedFor(manifestPackage, mappingFingerprint, null).toList()
        } else {
            storedForPackage(manifestPackage).toList()
        }
    }

    fun save(manifestPackage: String?, values: Set<String>, mappingFingerprint: String?) {
        prefs.edit().putStringSet(key(manifestPackage, mappingFingerprint), values).apply()
    }

    companion object {
        const val FILE = "vmp_excludes"
    }
}
