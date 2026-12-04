package com.vmp.packer

/**
 * Writes the binary forms an APK needs - `resources.arsc` and compiled XML - from
 * the protobuf model produced by [AabProto]. The layouts follow AOSP
 * `androidfw/ResourceTypes.h` and the chunk ordering of aapt2's flattener.
 */

internal class ByteBuf(initial: Int = 4096) {

    private var data = ByteArray(initial)
    var size = 0
        private set

    private fun ensure(n: Int) {
        if (size + n <= data.size) return
        var capacity = data.size * 2
        while (capacity < size + n) capacity *= 2
        data = data.copyOf(capacity)
    }

    fun u8(value: Int) {
        ensure(1)
        data[size++] = value.toByte()
    }

    fun u16(value: Int) {
        u8(value and 0xFF)
        u8((value ushr 8) and 0xFF)
    }

    fun u32(value: Int) {
        u16(value and 0xFFFF)
        u16((value ushr 16) and 0xFFFF)
    }

    fun raw(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size - offset) {
        ensure(length)
        System.arraycopy(bytes, offset, data, size, length)
        size += length
    }

    fun align4() {
        while (size % 4 != 0) u8(0)
    }

    fun patchU16(at: Int, value: Int) {
        data[at] = value.toByte()
        data[at + 1] = (value ushr 8).toByte()
    }

    fun patchU32(at: Int, value: Int) {
        patchU16(at, value and 0xFFFF)
        patchU16(at + 2, (value ushr 16) and 0xFFFF)
    }

    fun patchBytes(at: Int, bytes: ByteArray, max: Int = bytes.size) {
        val count = minOf(max, bytes.size, size - at)
        if (count > 0) System.arraycopy(bytes, 0, data, at, count)
    }

    fun toByteArray(): ByteArray = data.copyOf(size)
}

/** String pool shared by the resource table: styled strings first, then plain ones. */
internal class ValueStringPool {

    val values = ArrayList<String>()
    private val index = HashMap<String, Int>()
    val styles = HashMap<Int, List<PbItem.StyledStr.Span>>()
    private val styleOrder = ArrayList<Int>()

    val styleCount: Int get() = styleOrder.size

    /** Registers a string that carries span information. Must run before [intern]. */
    fun styled(value: String, spans: List<PbItem.StyledStr.Span>): Int {
        val existing = index[value]
        if (existing != null) {
            if (!styles.containsKey(existing)) {
                styles[existing] = spans
                styleOrder += existing
            }
            return existing
        }
        val position = values.size
        values += value
        index[value] = position
        styles[position] = spans
        styleOrder += position
        return position
    }

    fun intern(value: String): Int {
        index[value]?.let { return it }
        val position = values.size
        values += value
        index[value] = position
        return position
    }

    fun encode(): ByteArray =
        encodeStringPool(values, styles, styleCount, { intern(it) }, utf8 = true)
}

private fun writeLength(out: ByteBuf, value: Int) {
    // StringPool_span lengths are a 15-bit big-endian pair, not a protobuf-style varint.
    if (value > 0x7F) {
        out.u8(0x80 or ((value ushr 8) and 0xFF))
        out.u8(value and 0xFF)
    } else {
        out.u8(value)
    }
}

private fun writePoolString(out: ByteBuf, value: String, utf8: Boolean) {
    if (utf8) {
        val bytes = value.toByteArray(Charsets.UTF_8)
        writeLength(out, value.length)
        writeLength(out, bytes.size)
        out.raw(bytes)
        out.u8(0)
    } else {
        // UTF-16 pools store the length as a 16-bit little-endian value.
        out.u16(value.length)
        for (c in value) out.u16(c.code)
        out.u16(0)
    }
}

/** Encodes a `ResStringPool` chunk. */
internal fun encodeStringPool(
    entries: List<String>,
    styles: Map<Int, List<PbItem.StyledStr.Span>>,
    styleCount: Int,
    spanNameIndex: (String) -> Int,
    utf8: Boolean
): ByteArray {
    val data = ByteBuf(entries.size * 16)
    val offsets = IntArray(entries.size)
    for ((i, value) in entries.withIndex()) {
        offsets[i] = data.size
        writePoolString(data, value, utf8)
    }
    val styleData = ByteBuf()
    val styleOffsets = IntArray(styleCount)
    for (i in 0 until styleCount) {
        styleOffsets[i] = styleData.size
        for (span in styles[i].orEmpty()) {
            styleData.u32(spanNameIndex(span.tag))
            styleData.u32(span.first)
            styleData.u32(span.last)
        }
        styleData.u32(-1)
        styleData.u32(-1)
        styleData.u32(-1)
    }

    val headerSize = 28
    val stringsStart = headerSize + 4 * entries.size + 4 * styleCount
    val out = ByteBuf(stringsStart + data.size + styleData.size + 8)
    out.u16(0x0001)
    out.u16(headerSize)
    out.u32(0)
    out.u32(entries.size)
    out.u32(styleCount)
    out.u32(if (utf8) 0x100 else 0)
    out.u32(stringsStart)
    out.u32(if (styleCount > 0) stringsStart + data.size else 0)
    for (offset in offsets) out.u32(offset)
    for (offset in styleOffsets) out.u32(offset)
    out.raw(data.toByteArray())
    out.raw(styleData.toByteArray())
    out.align4()
    out.patchU32(4, out.size)
    return out.toByteArray()
}

/** `ResTable_config` encoding and comparison. */
internal object ResConfig {

    const val SIZE = 64

    private const val CONFIG_MCC = 0x0001
    private const val CONFIG_MNC = 0x0002
    private const val CONFIG_LOCALE = 0x0004
    private const val CONFIG_TOUCHSCREEN = 0x0008
    private const val CONFIG_KEYBOARD = 0x0010
    private const val CONFIG_KEYBOARD_HIDDEN = 0x0020
    private const val CONFIG_NAVIGATION = 0x0040
    private const val CONFIG_ORIENTATION = 0x0080
    private const val CONFIG_DENSITY = 0x0100
    private const val CONFIG_SCREEN_SIZE = 0x0200
    private const val CONFIG_VERSION = 0x0400
    private const val CONFIG_SCREEN_LAYOUT = 0x0800
    private const val CONFIG_UI_MODE = 0x1000
    private const val CONFIG_SMALLEST_SCREEN_SIZE = 0x2000
    private const val CONFIG_LAYOUTDIR = 0x4000
    private const val CONFIG_COLOR_MODE = 0x00010000
    private const val CONFIG_GRAMMATICAL_GENDER = 0x00020000

    fun encode(config: PbConfig): ByteArray {
        val out = ByteBuf(SIZE)
        out.u32(SIZE)
        out.u16(config.mcc)
        out.u16(config.mnc)
        val locale = parseLocale(config.locale)
        out.u8(locale.language[0].toInt() and 0xFF)
        out.u8(locale.language[1].toInt() and 0xFF)
        out.u8(locale.region[0].toInt() and 0xFF)
        out.u8(locale.region[1].toInt() and 0xFF)
        out.u8(config.orientation)
        out.u8(config.touchscreen)
        out.u16(config.density and 0xFFFF)
        out.u8(config.keyboard)
        out.u8(config.navigation)
        out.u8(inputFlags(config))
        out.u8(config.grammaticalGender)
        out.u16(config.screenWidth)
        out.u16(config.screenHeight)
        out.u16(config.sdkVersion)
        out.u16(0)
        val layoutDir = when (config.layoutDirection) {
            1 -> 0x40
            2 -> 0x80
            else -> 0
        }
        val size = when (config.screenLayoutSize) {
            1 -> 0x01
            2 -> 0x02
            3 -> 0x03
            4 -> 0x04
            else -> 0
        }
        val long = when (config.screenLayoutLong) {
            1 -> 0x10
            2 -> 0x20
            else -> 0
        }
        out.u8(size or long or layoutDir)
        val uiMode = when (config.uiModeType) {
            in 1..7 -> config.uiModeType
            else -> 0
        }
        val night = when (config.uiModeNight) {
            1 -> 0x10
            2 -> 0x20
            else -> 0
        }
        out.u8(uiMode or night)
        out.u16(config.smallestScreenWidthDp)
        out.u16(config.screenWidthDp)
        out.u16(config.screenHeightDp)
        out.raw(locale.script)
        out.raw(locale.variant)
        out.u8(0)
        out.u8(0)
        out.u16(0)
        out.u8(0)
        out.raw(ByteArray(11))
        return out.toByteArray()
    }

    /** `ResTable_config::diff`: the config dimensions two entries disagree on. */
    fun diff(a: PbConfig, b: PbConfig): Int {
        var mask = 0
        if (a.mcc != b.mcc) mask = mask or CONFIG_MCC
        if (a.mnc != b.mnc) mask = mask or CONFIG_MNC
        if (a.locale != b.locale) mask = mask or CONFIG_LOCALE
        if (a.touchscreen != b.touchscreen) mask = mask or CONFIG_TOUCHSCREEN
        if (a.keyboard != b.keyboard) mask = mask or CONFIG_KEYBOARD
        if (inputFlags(a) != inputFlags(b)) mask = mask or CONFIG_KEYBOARD_HIDDEN
        if (a.navigation != b.navigation) mask = mask or CONFIG_NAVIGATION
        if (a.orientation != b.orientation) mask = mask or CONFIG_ORIENTATION
        if (a.density != b.density) mask = mask or CONFIG_DENSITY
        if (a.screenWidth != b.screenWidth || a.screenHeight != b.screenHeight) {
            mask = mask or CONFIG_SCREEN_SIZE
        }
        if (a.screenWidthDp != b.screenWidthDp || a.screenHeightDp != b.screenHeightDp) {
            mask = mask or CONFIG_SCREEN_SIZE
        }
        if (a.smallestScreenWidthDp != b.smallestScreenWidthDp) {
            mask = mask or CONFIG_SMALLEST_SCREEN_SIZE
        }
        if (a.sdkVersion != b.sdkVersion) mask = mask or CONFIG_VERSION
        if (a.screenLayoutSize != b.screenLayoutSize || a.screenLayoutLong != b.screenLayoutLong) {
            mask = mask or CONFIG_SCREEN_LAYOUT
        }
        if (a.layoutDirection != b.layoutDirection) mask = mask or CONFIG_LAYOUTDIR
        if (a.uiModeType != b.uiModeType || a.uiModeNight != b.uiModeNight) {
            mask = mask or CONFIG_UI_MODE
        }
        if (a.grammaticalGender != b.grammaticalGender) mask = mask or CONFIG_GRAMMATICAL_GENDER
        return mask
    }

    private fun inputFlags(config: PbConfig): Int = when (config.keysHidden) {
        1 -> 0x01
        2 -> 0x02
        3 -> 0x03
        else -> 0
    } or when (config.navHidden) {
        1 -> 0x04
        2 -> 0x08
        else -> 0
    }

    private class Locale(
        val language: ByteArray,
        val region: ByteArray,
        val script: ByteArray,
        val variant: ByteArray
    )

    private fun parseLocale(tag: String): Locale {
        val script = ByteArray(4)
        val variant = ByteArray(8)
        if (tag.isEmpty()) return Locale(ByteArray(2), ByteArray(2), script, variant)
        val parts = if (tag.startsWith("b+")) tag.substring(2).split('+') else tag.split('-')
        var language = ""
        var region = ""
        var scriptValue = ""
        var variantValue = ""
        for (part in parts) {
            when {
                part.isEmpty() -> Unit
                scriptValue.isEmpty() && part.length == 4 && part[0].isLetter() -> {
                    scriptValue = part
                    continue
                }
                region.isEmpty() && (
                    (part.length == 2 && (part[0].isLetter() || part[0].isDigit())) ||
                        (part.length == 3 && part.all { it.isDigit() })
                    ) -> {
                    region = part
                    continue
                }
                language.isEmpty() && part.length in 2..3 && part.all { it.isLetter() } -> {
                    language = part
                    continue
                }
                else -> if (variantValue.isEmpty()) variantValue = part
            }
        }
        if (language.isEmpty() && parts.isNotEmpty()) language = parts[0]
        for (i in 0 until minOf(scriptValue.length, 4)) script[i] = scriptValue[i].code.toByte()
        for (i in 0 until minOf(variantValue.length, 8)) variant[i] = variantValue[i].code.toByte()
        return Locale(packLanguage(language), packRegion(region), script, variant)
    }

    private fun packLanguage(value: String): ByteArray {
        val lower = value.lowercase()
        if (lower.length == 2) return byteArrayOf(lower[0].code.toByte(), lower[1].code.toByte())
        if (lower.length != 3) return ByteArray(2)
        val packed = ((lower[0] - 'a') shl 10) or ((lower[1] - 'a') shl 5) or (lower[2] - 'a')
        return byteArrayOf((packed and 0xFF).toByte(), ((packed ushr 8) and 0xFF).toByte())
    }

    private fun packRegion(value: String): ByteArray {
        val upper = value.uppercase()
        if (upper.length == 2) return byteArrayOf(upper[0].code.toByte(), upper[1].code.toByte())
        if (upper.length != 3) return ByteArray(2)
        val base = '0'
        val packed = ((upper[0] - base) shl 10) or ((upper[1] - base) shl 5) or (upper[2] - base)
        return byteArrayOf((packed and 0xFF).toByte(), ((packed ushr 8) and 0xFF).toByte())
    }
}

/** Builds a `ResTable` (resources.arsc) from the bundle's protobuf table. */
internal class ArscBuilder(private val table: PbTable) {

    private val pool = ValueStringPool()

    fun build(): ByteArray {
        for (pkg in table.packages) for (type in pkg.types) for (entry in type.entries) {
            for (configValue in entry.values) {
                val item = (configValue.value as? PbValue.Simple)?.item
                if (item is PbItem.StyledStr) pool.styled(item.value, item.spans)
            }
        }
        for (i in 0 until pool.styleCount) {
            for (span in pool.styles[i].orEmpty()) pool.intern(span.tag)
        }

        val packages = table.packages.map { packageChunk(it) }
        val poolBytes = pool.encode()
        var total = 12 + poolBytes.size
        for (pkg in packages) total += pkg.size

        val out = ByteBuf(total)
        out.u16(0x0002)
        out.u16(12)
        out.u32(total)
        out.u32(packages.size)
        out.raw(poolBytes)
        for (pkg in packages) out.raw(pkg)
        return out.toByteArray()
    }

    private fun packageChunk(pkg: PbPackage): ByteArray {
        val maxTypeId = pkg.types.maxOfOrNull { it.id } ?: 0
        val typeNames = ArrayList<String>(maxTypeId)
        for (id in 1..maxTypeId) {
            typeNames += pkg.types.firstOrNull { it.id == id }?.name ?: ""
        }
        val typePool = encodeStringPool(
            typeNames, emptyMap(), 0, { 0 }, utf8 = true
        )

        val keyNames = ArrayList<String>()
        val keyIndex = HashMap<String, Int>()
        for (type in pkg.types.sortedBy { it.id }) for (entry in type.entries.sortedBy { it.id }) {
            if (!keyIndex.containsKey(entry.name)) {
                keyIndex[entry.name] = keyNames.size
                keyNames += entry.name
            }
        }
        val keyPool = encodeStringPool(keyNames, emptyMap(), 0, { 0 }, utf8 = true)

        val body = ByteBuf()
        body.raw(ByteArray(288))
        val typeStringsOffset = body.size
        body.raw(typePool)
        val keyStringsOffset = body.size
        body.raw(keyPool)
        for (type in pkg.types.sortedBy { it.id }) {
            writeTypeSpec(body, type)
            writeTypeChunks(body, type, keyIndex)
        }
        body.align4()

        val nameBytes = pkg.name.take(127).toByteArray(Charsets.UTF_16LE)
        body.patchU16(0, 0x0200)
        body.patchU16(2, 288)
        body.patchU32(4, body.size)
        body.patchU32(8, pkg.id)
        body.patchBytes(12, nameBytes, 256)
        body.patchU32(268, typeStringsOffset)
        body.patchU32(272, 0)
        body.patchU32(276, keyStringsOffset)
        body.patchU32(280, 0)
        body.patchU32(284, 0)
        return body.toByteArray()
    }

    private fun writeTypeSpec(out: ByteBuf, type: PbType) {
        val entryCount = (type.entries.maxOfOrNull { it.id } ?: -1) + 1
        val flags = IntArray(entryCount)
        for (entry in type.entries) {
            if (entry.id < 0 || entry.id >= entryCount) continue
            var mask = 0
            for (i in entry.values.indices) {
                for (j in i + 1 until entry.values.size) {
                    mask = mask or ResConfig.diff(entry.values[i].config, entry.values[j].config)
                }
            }
            flags[entry.id] = mask
        }
        out.u16(0x0202)
        out.u16(16)
        out.u32(16 + 4 * entryCount)
        out.u8(type.id)
        out.u8(0)
        out.u16(0)
        out.u32(entryCount)
        for (flag in flags) out.u32(flag)
    }

    private fun writeTypeChunks(out: ByteBuf, type: PbType, keyIndex: Map<String, Int>) {
        val entryCount = (type.entries.maxOfOrNull { it.id } ?: -1) + 1
        val byConfig = LinkedHashMap<String, MutableList<PbConfigValue>>()
        val configs = LinkedHashMap<String, PbConfig>()
        for (entry in type.entries) {
            for (configValue in entry.values) {
                val key = String(ResConfig.encode(configValue.config), Charsets.ISO_8859_1)
                byConfig.getOrPut(key) { ArrayList() } += configValue
                configs[key] = configValue.config
            }
        }
        for ((key, _) in byConfig) {
            val config = configs.getValue(key)
            val valueByEntry = HashMap<Int, PbConfigValue>()
            for (entry in type.entries) {
                for (cv in entry.values) {
                    if (String(ResConfig.encode(cv.config), Charsets.ISO_8859_1) == key) {
                        valueByEntry[entry.id] = cv
                    }
                }
            }
            val offsets = IntArray(entryCount) { -1 }
            val entriesBlock = ByteBuf()
            val headerSize = 20 + ResConfig.SIZE
            val entriesStart = headerSize + 4 * entryCount
            for (entry in type.entries.sortedBy { it.id }) {
                val cv = valueByEntry[entry.id] ?: continue
                offsets[entry.id] = entriesBlock.size
                writeEntry(entriesBlock, keyIndex.getValue(entry.name), entry.isPublic, cv.value)
            }
            out.u16(0x0201)
            out.u16(headerSize)
            out.u32(entriesStart + entriesBlock.size)
            out.u8(type.id)
            out.u8(0)
            out.u16(0)
            out.u32(entryCount)
            out.u32(entriesStart)
            out.raw(ResConfig.encode(config))
            for (offset in offsets) out.u32(offset)
            out.raw(entriesBlock.toByteArray())
        }
    }

    private fun writeEntry(out: ByteBuf, key: Int, isPublic: Boolean, value: PbValue) {
        val publicFlag = if (isPublic) 0x0002 else 0
        when (value) {
            is PbValue.Simple -> {
                val (dataType, data) = flatten(value.item)
                out.u16(8)
                out.u16(publicFlag)
                out.u32(key)
                writeResValue(out, dataType, data)
            }
            is PbValue.Compound -> {
                val maps = compoundMaps(value.value)
                out.u16(16)
                out.u16(0x0001 or publicFlag)
                out.u32(key)
                out.u32(parentId(value.value))
                out.u32(maps.size)
                for (map in maps) {
                    out.u32(map.name)
                    writeResValue(out, map.dataType, map.data)
                }
            }
        }
    }

    private fun writeResValue(out: ByteBuf, dataType: Int, data: Int) {
        out.u16(8)
        out.u8(0)
        out.u8(dataType)
        out.u32(data)
    }

    private class MapValue(val name: Int, val dataType: Int, val data: Int)

    private fun parentId(compound: PbCompound): Int =
        (compound as? PbCompound.Style)?.parent?.let { table.idFor(it) } ?: 0

    private fun compoundMaps(compound: PbCompound): List<MapValue> = when (compound) {
        is PbCompound.Style -> compound.entries.map {
            val (dataType, data) = flatten(it.second)
            MapValue(table.idFor(it.first), dataType, data)
        }
        is PbCompound.Array -> compound.elements.mapIndexed { i, item ->
            val (dataType, data) = flatten(item)
            MapValue(ATTR_MIN + i, dataType, data)
        }
        is PbCompound.Plural -> compound.entries.map {
            val (dataType, data) = flatten(it.second)
            MapValue(ATTR_OTHER + it.first, dataType, data)
        }
        is PbCompound.Attr -> {
            val maps = ArrayList<MapValue>()
            if (compound.formatFlags != 0) {
                maps += MapValue(ATTR_TYPE, ResType.INT_DEC, compound.formatFlags)
            }
            if (compound.minInt != 0) maps += MapValue(ATTR_MIN, ResType.INT_DEC, compound.minInt)
            if (compound.maxInt != 0) maps += MapValue(ATTR_MAX, ResType.INT_DEC, compound.maxInt)
            for (symbol in compound.symbols) {
                maps += MapValue(table.idFor(symbol.name), symbol.dataType, symbol.value)
            }
            maps
        }
    }

    /** `Item` -> (Res_value data type, data word). */
    fun flatten(item: PbItem): Pair<Int, Int> = when (item) {
        is PbItem.Ref -> Pair(
            if (item.type == 1) ResType.ATTRIBUTE else ResType.REFERENCE,
            table.idFor(item)
        )
        is PbItem.Str -> Pair(ResType.STRING, pool.intern(item.value))
        is PbItem.StyledStr -> Pair(ResType.STRING, pool.styled(item.value, item.spans))
        is PbItem.File -> Pair(ResType.STRING, pool.intern(item.path))
        is PbItem.Id -> Pair(ResType.INT_BOOLEAN, 0)
        is PbItem.Prim -> Pair(item.dataType, item.data)
    }

    private companion object {
        const val ATTR_TYPE = 0x01000000
        const val ATTR_MIN = 0x01000001
        const val ATTR_MAX = 0x01000002
        const val ATTR_OTHER = 0x01000004
    }
}

/** Builds a binary `ResXMLTree` (compiled XML) from an `aapt.pb.XmlNode` tree. */
internal class AxmlWriter(private val table: PbTable?, private val utf16: Boolean) {

    private class NameEntry(val value: String, val id: Int)

    private companion object {
        /** `android:id`, the attribute whose position the node's idIndex records. */
        const val ATTR_ID = 0x01010003
    }

    private val names = ArrayList<NameEntry>()
    private val nameIndex = HashMap<String, Int>()
    private var finalOrder = IntArray(0)
    private val finalIndex = HashMap<Int, Int>()

    fun build(root: PbNode): ByteArray {
        collect(root)
        resolveOrder()
        val entries = finalOrder.map { names[it].value }
        val poolBytes = encodeStringPool(
            entries,
            emptyMap(),
            0,
            { 0 },
            utf8 = !utf16
        )
        val resourceIds = ArrayList<Int>()
        for (raw in finalOrder) {
            if (names[raw].id == 0) break
            resourceIds += names[raw].id
        }
        val body = ByteBuf()
        writeNode(body, root)
        val sections = ByteBuf()
        sections.u16(0x0003)
        sections.u16(8)
        sections.u32(8 + poolBytes.size + 8 + 4 * resourceIds.size + body.size)
        sections.raw(poolBytes)
        sections.u16(0x0180)
        sections.u16(8)
        sections.u32(8 + 4 * resourceIds.size)
        for (id in resourceIds) sections.u32(id)
        sections.raw(body.toByteArray())
        return sections.toByteArray()
    }

    private fun ref(value: String, id: Int = 0): Int {
        if (value.isEmpty()) return -1
        val key = "$id\u0000$value"
        nameIndex[key]?.let { return it }
        val position = names.size
        names += NameEntry(value, id)
        nameIndex[key] = position
        return position
    }

    private fun collect(node: PbNode) {
        when (node) {
            is PbNode.Text -> ref(node.text)
            is PbNode.Element -> {
                val element = node.element
                ref(element.name)
                if (element.namespaceUri.isNotEmpty()) ref(element.namespaceUri)
                for (ns in element.namespaces) {
                    if (ns.prefix.isNotEmpty()) ref(ns.prefix)
                    if (ns.uri.isNotEmpty()) ref(ns.uri)
                }
                for (attribute in element.attributes) {
                    if (attribute.namespaceUri.isNotEmpty()) ref(attribute.namespaceUri)
                    ref(attribute.name, attribute.resourceId)
                    ref(rawText(attribute))
                }
                for (child in element.children) collect(child)
            }
        }
    }

    private fun rawText(attribute: PbXmlAttribute): String {
        val compiled = attribute.compiled
        return when (compiled) {
            is PbItem.Str -> compiled.value
            is PbItem.StyledStr -> compiled.value
            null -> attribute.value
            else -> ""
        }
    }

    private fun resolveOrder() {
        val withId = names.indices.filter { names[it].id != 0 }.sortedByDescending { names[it].id }
        val plain = names.indices.filter { names[it].id == 0 }
        finalOrder = IntArray(names.size)
        var at = 0
        for (i in withId) {
            finalOrder[at] = i
            finalIndex[i] = at
            at++
        }
        for (i in plain) {
            finalOrder[at] = i
            finalIndex[i] = at
            at++
        }
    }

    private fun indexOf(raw: Int): Int = if (raw < 0) -1 else finalIndex.getValue(raw)

    private fun writeNode(out: ByteBuf, node: PbNode) {
        when (node) {
            is PbNode.Text -> {
                if (node.text.isEmpty()) return
                out.u16(0x0104)
                out.u16(16)
                out.u32(20)
                out.u32(0)
                out.u32(-1)
                out.u32(indexOf(ref(node.text)))
            }
            is PbNode.Element -> {
                val element = node.element
                for (ns in element.namespaces) writeStartNamespace(out, ns.prefix, ns.uri)
                writeStartElement(out, element)
                for (child in element.children) writeNode(out, child)
                writeEndElement(out, element.namespaceUri, element.name)
                for (ns in element.namespaces.reversed()) writeEndNamespace(out, ns.prefix, ns.uri)
            }
        }
    }

    private fun writeStartNamespace(out: ByteBuf, prefix: String, uri: String) {
        out.u16(0x0100)
        out.u16(16)
        out.u32(24)
        out.u32(0)
        out.u32(-1)
        out.u32(indexOf(ref(prefix)))
        out.u32(indexOf(ref(uri)))
    }

    private fun writeEndNamespace(out: ByteBuf, prefix: String, uri: String) {
        out.u16(0x0101)
        out.u16(16)
        out.u32(24)
        out.u32(0)
        out.u32(-1)
        out.u32(indexOf(ref(prefix)))
        out.u32(indexOf(ref(uri)))
    }

    private fun writeStartElement(out: ByteBuf, element: PbXmlElement) {
        val attributes = element.attributes.sortedWith(
            compareBy({ if (it.resourceId == 0) 1 else 0 }, { it.resourceId })
        )
        val idIndex = attributes.indexOfFirst { it.resourceId == ATTR_ID }.coerceAtLeast(0)
        out.u16(0x0102)
        out.u16(16)
        out.u32(36 + 20 * attributes.size)
        out.u32(0)
        out.u32(-1)
        out.u32(indexOf(ref(element.namespaceUri)))
        out.u32(indexOf(ref(element.name)))
        out.u16(20)
        out.u16(20)
        out.u16(attributes.size)
        out.u16(idIndex)
        out.u16(0)
        out.u16(0)
        for (attribute in attributes) {
            val (dataType, data) = typedValue(attribute)
            val raw = if (dataType == ResType.STRING) data else -1
            out.u32(indexOf(ref(attribute.namespaceUri)))
            out.u32(indexOf(ref(attribute.name, attribute.resourceId)))
            out.u32(raw)
            out.u16(8)
            out.u8(0)
            out.u8(dataType)
            out.u32(data)
        }
    }

    private fun writeEndElement(out: ByteBuf, namespaceUri: String, name: String) {
        out.u16(0x0103)
        out.u16(16)
        out.u32(24)
        out.u32(0)
        out.u32(-1)
        out.u32(indexOf(ref(namespaceUri)))
        out.u32(indexOf(ref(name)))
    }

    private fun typedValue(attribute: PbXmlAttribute): Pair<Int, Int> = when (val item = attribute.compiled) {
        null -> Pair(ResType.STRING, indexOf(ref(attribute.value)))
        is PbItem.Str -> Pair(ResType.STRING, indexOf(ref(item.value)))
        is PbItem.StyledStr -> Pair(ResType.STRING, indexOf(ref(item.value)))
        is PbItem.File -> Pair(ResType.STRING, indexOf(ref(item.path)))
        is PbItem.Ref -> Pair(
            if (item.type == 1) ResType.ATTRIBUTE else ResType.REFERENCE,
            table?.idFor(item) ?: item.id
        )
        is PbItem.Id -> Pair(ResType.INT_BOOLEAN, 0)
        is PbItem.Prim -> Pair(item.dataType, item.data)
    }
}
