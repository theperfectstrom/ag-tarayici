package com.umut.agtarayici.net

import java.io.ByteArrayOutputStream

/** DNS/mDNS paketlerinin bu uygulamanın kullandığı alt kümesi: sorgu yazma, PTR/A/SRV/TXT okuma. */
object DnsCodec {
    const val TYPE_A = 1
    const val TYPE_PTR = 12
    const val TYPE_TXT = 16
    const val TYPE_SRV = 33
    private const val CLASS_IN = 1
    /** mDNS "unicast yanıt" biti: yanıt 5353 yerine bizim portumuza doğrudan gelsin. */
    private const val CLASS_UNICAST_RESPONSE = 0x8000
    private const val HEADER_SIZE = 12
    private const val MAX_POINTER_JUMPS = 32
    private const val MAX_RECORDS = 256

    sealed interface Record {
        val name: String
    }

    data class ARecord(override val name: String, val address: Int) : Record
    data class PtrRecord(override val name: String, val target: String) : Record
    data class SrvRecord(override val name: String, val target: String, val port: Int) : Record
    data class TxtRecord(override val name: String, val entries: Map<String, String>) : Record

    fun query(id: Int, questions: List<String>, type: Int, unicastResponse: Boolean): ByteArray {
        val out = ByteArrayOutputStream()
        writeShort(out, id)
        writeShort(out, if (unicastResponse) 0 else 0x0100)
        writeShort(out, questions.size)
        writeShort(out, 0)
        writeShort(out, 0)
        writeShort(out, 0)
        val qclass = if (unicastResponse) CLASS_IN or CLASS_UNICAST_RESPONSE else CLASS_IN
        for (question in questions) {
            writeName(out, question)
            writeShort(out, type)
            writeShort(out, qclass)
        }
        return out.toByteArray()
    }

    fun transactionId(packet: ByteArray, length: Int = packet.size): Int? =
        if (length < HEADER_SIZE) null else readShort(packet, 0)

    /** Yanıttaki yanıt, yetki ve ek bölümlerindeki kayıtları döndürür; bozuk paket için boş liste. */
    fun parseRecords(packet: ByteArray, length: Int = packet.size): List<Record> {
        if (length < HEADER_SIZE) return emptyList()
        val data = if (length == packet.size) packet else packet.copyOf(length)
        return try {
            readRecords(data)
        } catch (_: IndexOutOfBoundsException) {
            emptyList()
        } catch (_: IllegalArgumentException) {
            emptyList()
        }
    }

    private fun readRecords(data: ByteArray): List<Record> {
        val questions = readShort(data, 4)
        val total = readShort(data, 6) + readShort(data, 8) + readShort(data, 10)
        var offset = HEADER_SIZE
        repeat(questions) {
            offset = readName(data, offset).second + 4
        }
        val records = ArrayList<Record>()
        repeat(minOf(total, MAX_RECORDS)) {
            val (name, afterName) = readName(data, offset)
            val type = readShort(data, afterName)
            val dataLength = readShort(data, afterName + 8)
            val start = afterName + 10
            require(start + dataLength <= data.size) { "kayıt paket dışına taşıyor" }
            decode(data, name, type, start, dataLength)?.let { records.add(it) }
            offset = start + dataLength
        }
        return records
    }

    private fun decode(data: ByteArray, name: String, type: Int, start: Int, length: Int): Record? = when (type) {
        TYPE_A -> if (length == 4) ARecord(name, readInt(data, start)) else null
        TYPE_PTR -> PtrRecord(name, readName(data, start).first)
        TYPE_SRV -> SrvRecord(name, readName(data, start + 6).first, readShort(data, start + 4))
        TYPE_TXT -> TxtRecord(name, readTxt(data, start, length))
        else -> null
    }

    private fun readTxt(data: ByteArray, start: Int, length: Int): Map<String, String> {
        val entries = LinkedHashMap<String, String>()
        var offset = start
        val end = start + length
        while (offset < end) {
            val size = data[offset].toInt() and 0xFF
            val text = String(data, offset + 1, minOf(size, end - offset - 1), Charsets.UTF_8)
            val separator = text.indexOf('=')
            if (separator > 0) {
                entries[text.substring(0, separator).lowercase()] = text.substring(separator + 1)
            } else if (text.isNotEmpty()) {
                entries[text.lowercase()] = ""
            }
            offset += size + 1
        }
        return entries
    }

    /** Sıkıştırma işaretçilerini izleyerek adı okur; ad ve adın paket içindeki bitişini döndürür. */
    private fun readName(data: ByteArray, start: Int): Pair<String, Int> {
        val labels = ArrayList<String>()
        var offset = start
        var end = -1
        var jumps = 0
        while (true) {
            val size = data[offset].toInt() and 0xFF
            when {
                size == 0 -> {
                    if (end < 0) end = offset + 1
                    return labels.joinToString(".") to end
                }
                size and 0xC0 == 0xC0 -> {
                    require(++jumps <= MAX_POINTER_JUMPS) { "işaretçi döngüsü" }
                    if (end < 0) end = offset + 2
                    offset = ((size and 0x3F) shl 8) or (data[offset + 1].toInt() and 0xFF)
                }
                else -> {
                    require(size <= 63) { "geçersiz etiket" }
                    labels.add(String(data, offset + 1, size, Charsets.UTF_8))
                    offset += size + 1
                }
            }
        }
    }

    private fun writeName(out: ByteArrayOutputStream, name: String) {
        for (label in name.trimEnd('.').split('.')) {
            val bytes = label.toByteArray(Charsets.UTF_8)
            require(bytes.size in 1..63) { "geçersiz DNS etiketi: $label" }
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0)
    }

    private fun writeShort(out: ByteArrayOutputStream, value: Int) {
        out.write(value ushr 8 and 0xFF)
        out.write(value and 0xFF)
    }

    private fun readShort(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    private fun readInt(data: ByteArray, offset: Int): Int =
        (readShort(data, offset) shl 16) or readShort(data, offset + 2)
}
