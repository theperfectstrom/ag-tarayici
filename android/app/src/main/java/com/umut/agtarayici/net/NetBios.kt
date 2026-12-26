package com.umut.agtarayici.net

/**
 * NetBIOS düğüm durumu (NBSTAT) sorgusu. Windows bilgisayarlar, NAS'lar ve bazı yazıcılar
 * UDP 137'ye bilgisayar adı ve MAC adresiyle yanıt verir; Android'de ARP tablosu okunamadığında
 * MAC'i öğrenmenin birkaç yolundan biridir.
 */
object NetBios {
    const val PORT = 137
    private const val NAME_ENTRY_SIZE = 18
    private const val NAME_LENGTH = 15
    private const val GROUP_FLAG = 0x8000
    private const val WORKSTATION_SUFFIX = 0x00
    private const val TYPE_NBSTAT = 0x21

    data class NodeStatus(val name: String?, val group: String?, val mac: String?)

    fun request(id: Int): ByteArray {
        val packet = ByteArray(50)
        packet[0] = (id ushr 8).toByte()
        packet[1] = id.toByte()
        packet[5] = 1 // tek soru
        packet[12] = 0x20
        // "*" ve 15 sıfırdan oluşan ad, her yarım bayt 'A'ya eklenerek kodlanır.
        val raw = ByteArray(16)
        raw[0] = '*'.code.toByte()
        for (i in raw.indices) {
            val value = raw[i].toInt() and 0xFF
            packet[13 + i * 2] = ('A'.code + (value ushr 4)).toByte()
            packet[14 + i * 2] = ('A'.code + (value and 0x0F)).toByte()
        }
        packet[45] = 0
        packet[47] = TYPE_NBSTAT.toByte()
        packet[49] = 1
        return packet
    }

    fun parse(packet: ByteArray, length: Int = packet.size): NodeStatus? {
        if (length < 57) return null
        var offset = 12
        // Yanıttaki sorgu adı genelde düz 32 baytlık etiket; işaretçi de olabilir.
        offset = if ((packet[offset].toInt() and 0xC0) == 0xC0) offset + 2 else skipLabels(packet, offset, length) ?: return null
        if (offset + 10 > length) return null
        val type = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
        if (type != TYPE_NBSTAT) return null
        offset += 10
        if (offset >= length) return null
        val count = packet[offset].toInt() and 0xFF
        offset += 1
        if (offset + count * NAME_ENTRY_SIZE > length) return null
        var name: String? = null
        var group: String? = null
        repeat(count) { index ->
            val entry = offset + index * NAME_ENTRY_SIZE
            val text = String(packet, entry, NAME_LENGTH, Charsets.ISO_8859_1).trim().trimEnd('\u0000')
            val suffix = packet[entry + NAME_LENGTH].toInt() and 0xFF
            val flags = ((packet[entry + 16].toInt() and 0xFF) shl 8) or (packet[entry + 17].toInt() and 0xFF)
            if (suffix == WORKSTATION_SUFFIX && text.isNotEmpty()) {
                if (flags and GROUP_FLAG == 0) {
                    if (name == null) name = text
                } else if (group == null) {
                    group = text
                }
            }
        }
        val macOffset = offset + count * NAME_ENTRY_SIZE
        val mac = if (macOffset + 6 <= length) Mac.format(packet.copyOfRange(macOffset, macOffset + 6)) else null
        return NodeStatus(name, group, mac?.takeUnless { Mac.isEmpty(it) })
    }

    private fun skipLabels(packet: ByteArray, start: Int, length: Int): Int? {
        var offset = start
        while (offset < length) {
            val size = packet[offset].toInt() and 0xFF
            if (size == 0) return offset + 1
            offset += size + 1
        }
        return null
    }
}
