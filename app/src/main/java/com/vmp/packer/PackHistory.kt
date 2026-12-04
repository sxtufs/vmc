package com.vmp.packer

import android.content.SharedPreferences

/**
 * Recently produced APKs. Packer output lives in the cache directory, so the
 * only durable handle on a previous pack is this small record; entries whose
 * file has since been evicted are pruned when read.
 */
class PackHistory(
    private val prefs: SharedPreferences,
    private val limit: Int = DEFAULT_LIMIT
) {

    data class Entry(
        val name: String,
        val path: String,
        val inputName: String,
        val timestamp: Long,
        val sizeBytes: Long
    )

    fun entries(): List<Entry> =
        (prefs.getString(KEY_ENTRIES, "") ?: "")
            .lineSequence()
            .filter { it.isNotBlank() }
            .mapNotNull(::decode)
            .toList()

    /** Newest first, one entry per output path. */
    fun add(entry: Entry): List<Entry> {
        val updated = (listOf(entry) + entries().filter { it.path != entry.path })
            .take(limit)
        prefs.edit().putString(KEY_ENTRIES, updated.joinToString("\n", transform = ::encode)).apply()
        return updated
    }

    fun record(entry: Entry) = add(entry)

    fun clear() {
        prefs.edit().remove(KEY_ENTRIES).apply()
    }

    private fun encode(entry: Entry): String {
        val values = arrayOf(
            entry.timestamp.toString(),
            entry.sizeBytes.toString(),
            escape(entry.name),
            escape(entry.inputName),
            escape(entry.path)
        )
        require(values.size == Field.entries.size) { "encoder and schema disagree" }
        return values.joinToString(FIELD_SEPARATOR)
    }

    private fun decode(line: String): Entry? {
        val parts = line.split(FIELD_SEPARATOR)
        if (parts.size != Field.entries.size) return null
        val timestamp = parts[Field.TIMESTAMP.ordinal].toLongOrNull() ?: return null
        val size = parts[Field.SIZE.ordinal].toLongOrNull() ?: return null
        return Entry(
            name = unescape(parts[Field.NAME.ordinal]),
            inputName = unescape(parts[Field.INPUT_NAME.ordinal]),
            path = unescape(parts[Field.PATH.ordinal]),
            timestamp = timestamp,
            sizeBytes = size
        )
    }

    /** Field order of a stored line; the schema, not a magic count. */
    private enum class Field { TIMESTAMP, SIZE, NAME, INPUT_NAME, PATH }

    companion object {
        const val FILE = "vmp_history"
        const val DEFAULT_LIMIT = 5
        private const val KEY_ENTRIES = "entries"
        private const val FIELD_SEPARATOR = "|"

        private fun escape(raw: String): String = raw
            .replace("%", "%25")
            .replace(FIELD_SEPARATOR, "%7C")
            .replace("\n", "%0A")

        private fun unescape(raw: String): String = raw
            .replace("%0A", "\n")
            .replace("%7C", FIELD_SEPARATOR)
            .replace("%25", "%")

        /** "just now", "12m ago", "3h ago", then the calendar date. */
        fun describeAge(timestamp: Long, now: Long): String {
            val delta = (now - timestamp).coerceAtLeast(0L)
            val minutes = delta / 60_000
            val hours = delta / 3_600_000
            val days = delta / 86_400_000
            return when {
                minutes < 1 -> "just now"
                minutes < 60 -> "${minutes}m ago"
                hours < 24 -> "${hours}h ago"
                days < 7 -> "${days}d ago"
                else -> java.text.SimpleDateFormat("d MMM", java.util.Locale.US)
                    .format(java.util.Date(timestamp))
            }
        }

        fun describeSize(bytes: Long): String = when {
            bytes < 0 -> ""
            bytes < 1024 -> "$bytes B"
            bytes < 1024 * 1024 -> String.format(java.util.Locale.US, "%.0f KB", bytes / 1024.0)
            else -> String.format(java.util.Locale.US, "%.1f MB", bytes / 1048576.0)
        }
    }
}
