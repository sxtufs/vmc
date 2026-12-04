package com.vmp.packer

/**
 * Decoder for the two protobuf payloads an Android App Bundle carries instead of
 * the binary forms an APK uses: `resources.pb` (aapt.pb.ResourceTable) and the
 * manifest/resources `*.xml` files (aapt.pb.XmlNode).
 *
 * Only the wire format is implemented - no protobuf runtime - so the decoder
 * compiles in the JVM-only format check and adds no dependency to the APK.
 */

/** Raised when a bundle payload cannot be decoded. */
internal class AabFormatException(message: String) : Exception(message)

/** Bounds-checked reader for the protobuf wire format. */
internal class PbReader(
    private val buf: ByteArray,
    private var pos: Int = 0,
    private val limit: Int = buf.size
) {

    fun atEnd(): Boolean = pos >= limit

    fun varint(): Long {
        var shift = 0
        var result = 0L
        while (true) {
            if (pos >= limit) throw AabFormatException("protobuf field runs past the end")
            val b = buf[pos++].toInt() and 0xFF
            result = result or ((b and 0x7F).toLong() shl shift)
            if (b and 0x80 == 0) return result
            shift += 7
            if (shift > 63) throw AabFormatException("malformed protobuf varint")
        }
    }

    fun fixed32(): Int {
        if (pos + 4 > limit) throw AabFormatException("protobuf field runs past the end")
        val v = (buf[pos].toInt() and 0xFF) or
            ((buf[pos + 1].toInt() and 0xFF) shl 8) or
            ((buf[pos + 2].toInt() and 0xFF) shl 16) or
            ((buf[pos + 3].toInt() and 0xFF) shl 24)
        pos += 4
        return v
    }

    fun bytes(): ByteArray {
        val n = varint().toInt()
        if (n < 0 || pos + n > limit) throw AabFormatException("protobuf field runs past the end")
        val out = buf.copyOfRange(pos, pos + n)
        pos += n
        return out
    }

    fun string(): String = String(bytes(), Charsets.UTF_8)

    fun sub(): PbReader = PbReader(bytes())

    fun skip(wire: Int) {
        when (wire) {
            0 -> varint()
            1 -> require(8)
            2 -> require(varint().toInt())
            3, 4 -> throw AabFormatException("protobuf groups are not supported")
            5 -> require(4)
            else -> throw AabFormatException("unknown protobuf wire type $wire")
        }
    }

    private fun require(n: Int) {
        if (n < 0 || pos + n > limit) throw AabFormatException("protobuf field runs past the end")
        pos += n
    }
}

/** Res_value data types, duplicated so the decoder stays dependency-free. */
internal object ResType {
    const val NULL = 0x00
    const val REFERENCE = 0x01
    const val ATTRIBUTE = 0x02
    const val STRING = 0x03
    const val FLOAT = 0x04
    const val DIMENSION = 0x05
    const val FRACTION = 0x06
    const val INT_DEC = 0x10
    const val INT_HEX = 0x11
    const val INT_BOOLEAN = 0x12
    const val COLOR_ARGB8 = 0x1c
    const val COLOR_RGB8 = 0x1d
    const val COLOR_ARGB4 = 0x1e
    const val COLOR_RGB4 = 0x1f
}

internal sealed class PbItem {
    /** `aapt.pb.Reference`: type 0 is a plain reference, 1 a theme attribute reference. */
    class Ref(val type: Int, val id: Int, val name: String) : PbItem()
    class Str(val value: String) : PbItem()
    class StyledStr(val value: String, val spans: List<Span>) : PbItem() {
        class Span(val tag: String, val first: Int, val last: Int)
    }
    class File(val path: String, val type: Int) : PbItem()
    object Id : PbItem()
    class Prim(val dataType: Int, val data: Int) : PbItem()
}

internal sealed class PbCompound {
    class Style(val parent: PbItem.Ref?, val entries: List<Pair<PbItem.Ref, PbItem>>) : PbCompound()
    class Array(val elements: List<PbItem>) : PbCompound()
    class Plural(val entries: List<Pair<Int, PbItem>>) : PbCompound()
    class Attr(
        val formatFlags: Int,
        val minInt: Int,
        val maxInt: Int,
        val symbols: List<Symbol>
    ) : PbCompound() {
        class Symbol(val name: PbItem.Ref, val value: Int, val dataType: Int)
    }
}

internal sealed class PbValue {
    class Simple(val item: PbItem) : PbValue()
    class Compound(val value: PbCompound) : PbValue()
}

/** A protobuf `aapt.pb.Configuration`, kept as raw scalars until encoded. */
internal class PbConfig(
    val mcc: Int,
    val mnc: Int,
    val locale: String,
    val layoutDirection: Int,
    val screenWidth: Int,
    val screenHeight: Int,
    val screenWidthDp: Int,
    val screenHeightDp: Int,
    val smallestScreenWidthDp: Int,
    val screenLayoutSize: Int,
    val screenLayoutLong: Int,
    val orientation: Int,
    val uiModeType: Int,
    val uiModeNight: Int,
    val density: Int,
    val touchscreen: Int,
    val keysHidden: Int,
    val keyboard: Int,
    val navHidden: Int,
    val navigation: Int,
    val sdkVersion: Int,
    val grammaticalGender: Int
) {
    companion object {
        val EMPTY = PbConfig(
            0, 0, "", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        )
    }
}

internal class PbConfigValue(val config: PbConfig, val value: PbValue)

internal class PbEntry(
    val id: Int,
    val name: String,
    val isPublic: Boolean,
    val values: List<PbConfigValue>
)

internal class PbType(val id: Int, val name: String, val entries: List<PbEntry>)

internal class PbPackage(val id: Int, val name: String, val types: List<PbType>) {

    /** Resource path -> `aapt.pb.FileReference.Type`; 1 means proto-encoded XML. */
    val fileTypes: Map<String, Int> by lazy {
        val out = LinkedHashMap<String, Int>()
        for (type in types) for (entry in type.entries) for (cv in entry.values) {
            val item = (cv.value as? PbValue.Simple)?.item
            if (item is PbItem.File) out[item.path] = item.type
        }
        out
    }

    /** Resolves `[package:]type/name` references that carry no id. */
    fun idFor(ref: PbItem.Ref): Int {
        if (ref.id != 0) return ref.id
        if (ref.name.isEmpty()) return 0
        val withoutPrefix = ref.name.removePrefix("@")
        val pkgName = if (withoutPrefix.contains(':')) withoutPrefix.substringBefore(':') else null
        val rest = withoutPrefix.substringAfter(':')
        val typeName = rest.substringBefore('/', "")
        val entryName = rest.substringAfter('/', "")
        if (typeName.isEmpty() || entryName.isEmpty()) return 0
        if (pkgName != null && pkgName != name) return 0
        val type = types.firstOrNull { it.name == typeName } ?: return 0
        val entry = type.entries.firstOrNull { it.name == entryName } ?: return 0
        return (id shl 24) or (type.id shl 16) or entry.id
    }
}

internal class PbTable(val packages: List<PbPackage>) {

    /** Resource path -> `aapt.pb.FileReference.Type` across every package. */
    val fileTypes: Map<String, Int> by lazy {
        val out = LinkedHashMap<String, Int>()
        for (pkg in packages) out.putAll(pkg.fileTypes)
        out
    }

    fun idFor(ref: PbItem.Ref): Int {
        if (ref.id != 0) return ref.id
        val stripped = ref.name.removePrefix("@")
        val pkgName = if (stripped.contains(':')) stripped.substringBefore(':') else null
        val pkg = packages.firstOrNull { pkgName == null || it.name == pkgName }
        return pkg?.idFor(ref) ?: 0
    }
}

internal class PbXmlNamespace(val prefix: String, val uri: String)

internal class PbXmlAttribute(
    val namespaceUri: String,
    val name: String,
    val value: String,
    val resourceId: Int,
    val compiled: PbItem?
)

internal class PbXmlElement(
    val namespaces: List<PbXmlNamespace>,
    val namespaceUri: String,
    val name: String,
    val attributes: List<PbXmlAttribute>,
    val children: List<PbNode>
)

internal sealed class PbNode {
    class Element(val element: PbXmlElement) : PbNode()
    class Text(val text: String) : PbNode()
}

internal object AabProto {

    fun table(bytes: ByteArray): PbTable {
        val reader = PbReader(bytes)
        val packages = ArrayList<PbPackage>()
        while (!reader.atEnd()) {
            val tag = reader.varint().toInt()
            if (tag ushr 3 == 2 && tag and 7 == 2) packages += pkg(reader.sub())
            else reader.skip(tag and 7)
        }
        return PbTable(packages)
    }

    private fun pkg(r: PbReader): PbPackage {
        var id = 0
        var name = ""
        val types = ArrayList<PbType>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> id = idMessage(r.sub())
                tag ushr 3 == 2 && tag and 7 == 2 -> name = r.string()
                tag ushr 3 == 3 && tag and 7 == 2 -> types += type(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbPackage(id, name, types)
    }

    private fun type(r: PbReader): PbType {
        var id = 0
        var name = ""
        val entries = ArrayList<PbEntry>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> id = idMessage(r.sub())
                tag ushr 3 == 2 && tag and 7 == 2 -> name = r.string()
                tag ushr 3 == 3 && tag and 7 == 2 -> entries += entry(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbType(id, name, entries)
    }

    private fun entry(r: PbReader): PbEntry {
        var id = 0
        var name = ""
        var public = false
        val values = ArrayList<PbConfigValue>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> id = idMessage(r.sub())
                tag ushr 3 == 2 && tag and 7 == 2 -> name = r.string()
                tag ushr 3 == 3 && tag and 7 == 2 -> public = visibilityIsPublic(r.sub())
                tag ushr 3 == 6 && tag and 7 == 2 -> values += configValue(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbEntry(id, name, public, values)
    }

    private fun idMessage(r: PbReader): Int {
        var id = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 1 && tag and 7 == 0) id = r.varint().toInt() else r.skip(tag and 7)
        }
        return id
    }

    private fun visibilityIsPublic(r: PbReader): Boolean {
        var level = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 1 && tag and 7 == 0) level = r.varint().toInt() else r.skip(tag and 7)
        }
        return level == 2
    }

    private fun configValue(r: PbReader): PbConfigValue {
        var config = PbConfig.EMPTY
        var value: PbValue = PbValue.Simple(PbItem.Id)
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> config = config(r.sub())
                tag ushr 3 == 2 && tag and 7 == 2 -> value = value(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbConfigValue(config, value)
    }

    private fun config(r: PbReader): PbConfig {
        var mcc = 0
        var mnc = 0
        var locale = ""
        var layoutDirection = 0
        var screenWidth = 0
        var screenHeight = 0
        var screenWidthDp = 0
        var screenHeightDp = 0
        var smallestWidthDp = 0
        var screenLayoutSize = 0
        var screenLayoutLong = 0
        var orientation = 0
        var uiModeType = 0
        var uiModeNight = 0
        var density = 0
        var touchscreen = 0
        var keysHidden = 0
        var keyboard = 0
        var navHidden = 0
        var navigation = 0
        var sdkVersion = 0
        var gender = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            val field = tag ushr 3
            val wire = tag and 7
            if (wire == 0) {
                val v = r.varint().toInt()
                when (field) {
                    1 -> mcc = v
                    2 -> mnc = v
                    4 -> layoutDirection = v
                    5 -> screenWidth = v
                    6 -> screenHeight = v
                    7 -> screenWidthDp = v
                    8 -> screenHeightDp = v
                    9 -> smallestWidthDp = v
                    10 -> screenLayoutSize = v
                    11 -> screenLayoutLong = v
                    15 -> orientation = v
                    16 -> uiModeType = v
                    17 -> uiModeNight = v
                    18 -> density = v
                    19 -> touchscreen = v
                    20 -> keysHidden = v
                    21 -> keyboard = v
                    22 -> navHidden = v
                    23 -> navigation = v
                    24 -> sdkVersion = v
                    26 -> gender = v
                }
            } else if (wire == 2 && field == 3) {
                locale = r.string()
            } else {
                r.skip(wire)
            }
        }
        return PbConfig(
            mcc, mnc, locale, layoutDirection, screenWidth, screenHeight, screenWidthDp,
            screenHeightDp, smallestWidthDp, screenLayoutSize, screenLayoutLong, orientation,
            uiModeType, uiModeNight, density, touchscreen, keysHidden, keyboard, navHidden,
            navigation, sdkVersion, gender
        )
    }

    private fun value(r: PbReader): PbValue {
        var out: PbValue = PbValue.Simple(PbItem.Id)
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 4 && tag and 7 == 2 -> out = PbValue.Simple(item(r.sub()))
                tag ushr 3 == 5 && tag and 7 == 2 -> out = PbValue.Compound(compound(r.sub()))
                else -> r.skip(tag and 7)
            }
        }
        return out
    }

    private fun item(r: PbReader): PbItem {
        var out: PbItem = PbItem.Id
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            val field = tag ushr 3
            val wire = tag and 7
            when {
                wire == 2 && field == 1 -> out = ref(r.sub())
                wire == 2 && field == 2 -> out = PbItem.Str(stringField(r.sub()))
                wire == 2 && field == 3 -> out = PbItem.Str(stringField(r.sub()))
                wire == 2 && field == 4 -> out = styledString(r.sub())
                wire == 2 && field == 5 -> out = file(r.sub())
                wire == 2 && field == 6 -> {
                    r.sub()
                    out = PbItem.Id
                }
                wire == 2 && field == 7 -> out = primitive(r.sub())
                else -> r.skip(wire)
            }
        }
        return out
    }

    private fun ref(r: PbReader): PbItem.Ref {
        var type = 0
        var id = 0
        var name = ""
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 0 -> type = r.varint().toInt()
                tag ushr 3 == 2 && tag and 7 == 0 -> id = r.varint().toInt()
                tag ushr 3 == 3 && tag and 7 == 2 -> name = r.string()
                else -> r.skip(tag and 7)
            }
        }
        return PbItem.Ref(type, id, name)
    }

    private fun stringField(r: PbReader): String {
        var value = ""
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 1 && tag and 7 == 2) value = r.string() else r.skip(tag and 7)
        }
        return value
    }

    private fun styledString(r: PbReader): PbItem {
        var value = ""
        val spans = ArrayList<PbItem.StyledStr.Span>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> value = r.string()
                tag ushr 3 == 2 && tag and 7 == 2 -> spans += span(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbItem.StyledStr(value, spans)
    }

    private fun span(r: PbReader): PbItem.StyledStr.Span {
        var tag = ""
        var first = 0
        var last = 0
        while (!r.atEnd()) {
            val t = r.varint().toInt()
            val field = t ushr 3
            if (t and 7 == 0) {
                when (field) {
                    2 -> first = r.varint().toInt()
                    3 -> last = r.varint().toInt()
                }
            } else if (field == 1 && t and 7 == 2) {
                tag = r.string()
            } else {
                r.skip(t and 7)
            }
        }
        return PbItem.StyledStr.Span(tag, first, last)
    }

    private fun file(r: PbReader): PbItem.File {
        var path = ""
        var type = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> path = r.string()
                tag ushr 3 == 2 && tag and 7 == 0 -> type = r.varint().toInt()
                else -> r.skip(tag and 7)
            }
        }
        return PbItem.File(path, type)
    }

    /** `aapt.pb.Primitive` -> (Res_value data type, data word). */
    private fun primitive(r: PbReader): PbItem {
        var dataType = ResType.NULL
        var data = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            val field = tag ushr 3
            when (tag and 7) {
                0 -> {
                    val v = r.varint().toInt()
                    when (field) {
                        6 -> { dataType = ResType.INT_DEC; data = v }
                        7 -> { dataType = ResType.INT_HEX; data = v }
                        8 -> {
                            dataType = ResType.INT_BOOLEAN
                            data = if (v != 0) -1 else 0
                        }
                        9 -> { dataType = ResType.COLOR_ARGB8; data = v }
                        10 -> { dataType = ResType.COLOR_RGB8; data = v }
                        11 -> { dataType = ResType.COLOR_ARGB4; data = v }
                        12 -> { dataType = ResType.COLOR_RGB4; data = v }
                        13 -> { dataType = ResType.DIMENSION; data = v }
                        14 -> { dataType = ResType.FRACTION; data = v }
                    }
                }
                5 -> {
                    val bits = r.fixed32()
                    when (field) {
                        3 -> { dataType = ResType.FLOAT; data = bits }
                        4 -> { dataType = ResType.DIMENSION; data = complexFormat(Float.fromBits(bits), 0) }
                        5 -> { dataType = ResType.FRACTION; data = complexFormat(Float.fromBits(bits), 1) }
                    }
                }
                2 -> {
                    r.sub()
                    if (field == 2) {
                        dataType = ResType.NULL
                        data = 1
                    }
                }
                else -> r.skip(tag and 7)
            }
        }
        return PbItem.Prim(dataType, data)
    }

    /**
     * Encodes a pre-`dimension_value` float as a `Res_value` complex word: unit in the low four
     * bits, a 24-bit signed mantissa at bit 8 and a two-bit radix selecting 0, 7, 15 or 23
     * fractional bits. These fields are deprecated in `aapt2` and only appear in old protos,
     * which never carried the unit, so px (0) is assumed for dimensions and %100 (1) for
     * fractions.
     */
    private fun complexFormat(value: Float, unit: Int): Int {
        for (radixIndex in 0 until 4) {
            val shift = RADIX_SHIFTS[radixIndex]
            val mantissa = Math.round(value * (1 shl shift).toFloat())
            if (mantissa in -(1 shl 23) until (1 shl 23) || radixIndex == 3) {
                return (mantissa and 0xFFFFFF) or (radixIndex shl 4) or unit
            }
        }
        return unit
    }

    private val RADIX_SHIFTS = intArrayOf(0, 7, 15, 23)

    private fun compound(r: PbReader): PbCompound {
        var out: PbCompound = PbCompound.Attr(0, 0, 0, emptyList())
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag and 7 != 2) {
                r.skip(tag and 7)
                continue
            }
            when (tag ushr 3) {
                1 -> out = attr(r.sub())
                2 -> out = style(r.sub())
                3 -> r.sub() // styleable: declares attrs, has no table entry of its own
                4 -> out = array(r.sub())
                5 -> out = plural(r.sub())
                else -> r.sub()
            }
        }
        return out
    }

    private fun style(r: PbReader): PbCompound {
        var parent: PbItem.Ref? = null
        val entries = ArrayList<Pair<PbItem.Ref, PbItem>>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> parent = ref(r.sub())
                tag ushr 3 == 3 && tag and 7 == 2 -> {
                    val e = styleEntry(r.sub())
                    if (e != null) entries += e
                }
                else -> r.skip(tag and 7)
            }
        }
        return PbCompound.Style(parent, entries)
    }

    private fun styleEntry(r: PbReader): Pair<PbItem.Ref, PbItem>? {
        var key: PbItem.Ref? = null
        var value: PbItem? = null
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 3 && tag and 7 == 2 -> key = ref(r.sub())
                tag ushr 3 == 4 && tag and 7 == 2 -> value = item(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        val k = key ?: return null
        return k to (value ?: PbItem.Prim(ResType.NULL, 0))
    }

    private fun array(r: PbReader): PbCompound {
        val items = ArrayList<PbItem>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 1 && tag and 7 == 2) items += arrayElement(r.sub())
            else r.skip(tag and 7)
        }
        return PbCompound.Array(items)
    }

    private fun arrayElement(r: PbReader): PbItem {
        var value: PbItem = PbItem.Prim(ResType.NULL, 0)
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 3 && tag and 7 == 2) value = item(r.sub()) else r.skip(tag and 7)
        }
        return value
    }

    private fun plural(r: PbReader): PbCompound {
        val entries = ArrayList<Pair<Int, PbItem>>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            if (tag ushr 3 == 1 && tag and 7 == 2) {
                val e = pluralEntry(r.sub())
                if (e != null) entries += e
            } else {
                r.skip(tag and 7)
            }
        }
        return PbCompound.Plural(entries)
    }

    private fun pluralEntry(r: PbReader): Pair<Int, PbItem>? {
        var arity = 0
        var value: PbItem? = null
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 3 && tag and 7 == 0 -> arity = r.varint().toInt()
                tag ushr 3 == 4 && tag and 7 == 2 -> value = item(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        val v = value ?: return null
        return arity to v
    }

    private fun attr(r: PbReader): PbCompound.Attr {
        var formatFlags = 0
        var minInt = 0
        var maxInt = 0
        val symbols = ArrayList<PbCompound.Attr.Symbol>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 0 -> formatFlags = r.varint().toInt()
                tag ushr 3 == 2 && tag and 7 == 0 -> minInt = r.varint().toInt()
                tag ushr 3 == 3 && tag and 7 == 0 -> maxInt = r.varint().toInt()
                tag ushr 3 == 4 && tag and 7 == 2 -> {
                    val s = attrSymbol(r.sub())
                    if (s != null) symbols += s
                }
                else -> r.skip(tag and 7)
            }
        }
        return PbCompound.Attr(formatFlags, minInt, maxInt, symbols)
    }

    private fun attrSymbol(r: PbReader): PbCompound.Attr.Symbol? {
        var name: PbItem.Ref? = null
        var value = 0
        var dataType = 0
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 3 && tag and 7 == 2 -> name = ref(r.sub())
                tag ushr 3 == 4 && tag and 7 == 0 -> value = r.varint().toInt()
                tag ushr 3 == 5 && tag and 7 == 0 -> dataType = r.varint().toInt()
                else -> r.skip(tag and 7)
            }
        }
        val n = name ?: return null
        return PbCompound.Attr.Symbol(n, value, if (dataType == 0) ResType.INT_DEC else dataType)
    }

    fun xml(bytes: ByteArray): PbNode = node(PbReader(bytes))

    private fun node(r: PbReader): PbNode {
        var out: PbNode = PbNode.Text("")
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> out = PbNode.Element(element(r.sub()))
                tag ushr 3 == 2 && tag and 7 == 2 -> out = PbNode.Text(r.string())
                else -> r.skip(tag and 7)
            }
        }
        return out
    }

    private fun element(r: PbReader): PbXmlElement {
        val namespaces = ArrayList<PbXmlNamespace>()
        var namespaceUri = ""
        var name = ""
        val attributes = ArrayList<PbXmlAttribute>()
        val children = ArrayList<PbNode>()
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> namespaces += namespaceDecl(r.sub())
                tag ushr 3 == 2 && tag and 7 == 2 -> namespaceUri = r.string()
                tag ushr 3 == 3 && tag and 7 == 2 -> name = r.string()
                tag ushr 3 == 4 && tag and 7 == 2 -> attributes += attribute(r.sub())
                tag ushr 3 == 5 && tag and 7 == 2 -> children += node(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbXmlElement(namespaces, namespaceUri, name, attributes, children)
    }

    private fun namespaceDecl(r: PbReader): PbXmlNamespace {
        var prefix = ""
        var uri = ""
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> prefix = r.string()
                tag ushr 3 == 2 && tag and 7 == 2 -> uri = r.string()
                else -> r.skip(tag and 7)
            }
        }
        return PbXmlNamespace(prefix, uri)
    }

    private fun attribute(r: PbReader): PbXmlAttribute {
        var namespaceUri = ""
        var name = ""
        var value = ""
        var resourceId = 0
        var compiled: PbItem? = null
        while (!r.atEnd()) {
            val tag = r.varint().toInt()
            when {
                tag ushr 3 == 1 && tag and 7 == 2 -> namespaceUri = r.string()
                tag ushr 3 == 2 && tag and 7 == 2 -> name = r.string()
                tag ushr 3 == 3 && tag and 7 == 2 -> value = r.string()
                tag ushr 3 == 5 && tag and 7 == 0 -> resourceId = r.varint().toInt()
                tag ushr 3 == 6 && tag and 7 == 2 -> compiled = item(r.sub())
                else -> r.skip(tag and 7)
            }
        }
        return PbXmlAttribute(namespaceUri, name, value, resourceId, compiled)
    }
}
