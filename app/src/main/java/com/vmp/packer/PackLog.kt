package com.vmp.packer

/**
 * Bounded in-memory copy of the pack log. The full log also goes to vmc.log;
 * this copy only has to stay scrollable, so it stops growing at [maxChars]
 * after leaving a marker in place.
 */
class PackLog(private val maxChars: Int = MAX_UI_LOG_CHARS) {

    private val builder = StringBuilder()

    var truncated = false
        private set

    val text: String get() = builder.toString()

    fun append(line: String) {
        if (truncated) return
        if (builder.length + line.length <= maxChars) {
            builder.append(line)
        } else {
            builder.append(MARKER)
            truncated = true
        }
    }

    fun clear() {
        builder.setLength(0)
        truncated = false
    }

    companion object {
        const val MAX_UI_LOG_CHARS = 256 * 1024
        const val MARKER = "\n[Log view truncated; full bounded log is in vmc.log]\n"
    }
}
