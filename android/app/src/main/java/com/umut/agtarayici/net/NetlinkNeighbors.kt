package com.umut.agtarayici.net

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructTimeval
import java.io.FileDescriptor
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Çekirdeğin komşu (ARP) tablosunu netlink RTM_GETNEIGH ile okur.
 * Android 11+ SELinux, uygulamaların netlink soketine bind() yapmasını yasaklıyor; `ip neigh` bu yüzden
 * çalışmıyor. Soket bağlanmadan doğrudan yazılınca çekirdek otomatik bağlıyor ve bu yol targetSdk ≤ 31
 * uygulamalarda (untrusted_app_30) açık kalıyor. ipneigh30 kütüphanesi de aynı yöntemi kullanıyor.
 */
object NetlinkNeighbors {
    private const val RTM_GETNEIGH = 30
    private const val RTM_NEWNEIGH = 28
    private const val NLMSG_ERROR = 2
    private const val NLMSG_DONE = 3
    private const val NLM_F_REQUEST = 0x1
    private const val NLM_F_DUMP = 0x300
    private const val NLMSG_HEADER = 16
    private const val NDMSG_SIZE = 12
    private const val NDA_DST = 1
    private const val NDA_LLADDR = 2
    private const val NUD_INCOMPLETE = 0x01
    private const val NUD_FAILED = 0x20
    private const val RECEIVE_BUFFER = 64 * 1024
    private const val MAX_READS = 64
    private const val SEQUENCE = 1
    private const val RECEIVE_TIMEOUT_MS = 2000L
    /** Linux AF_INET; OsConstants birim testlerde (android.jar taslağı) okunamadığı için sabit. */
    private const val AF_INET = 2

    fun read(): Map<Int, String> {
        val socket = Os.socket(OsConstants.AF_NETLINK, OsConstants.SOCK_DGRAM, OsConstants.NETLINK_ROUTE)
        try {
            // Çekirdek "bitti" mesajı göndermezse okuma sonsuza dek beklemesin.
            Os.setsockoptTimeval(socket, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(RECEIVE_TIMEOUT_MS))
            val request = request()
            Os.write(socket, request, 0, request.size)
            return receiveAll(socket)
        } finally {
            Os.close(socket)
        }
    }

    private fun receiveAll(socket: FileDescriptor): Map<Int, String> {
        val result = HashMap<Int, String>()
        val buffer = ByteArray(RECEIVE_BUFFER)
        repeat(MAX_READS) {
            val length = try {
                Os.read(socket, buffer, 0, buffer.size)
            } catch (e: ErrnoException) {
                if (e.errno == OsConstants.EAGAIN) return result
                throw e
            }
            if (length <= 0) return result
            val chunk = parse(buffer, length)
            result.putAll(chunk.entries)
            if (chunk.done) return result
        }
        return result
    }

    fun request(): ByteArray {
        val buffer = ByteBuffer.allocate(NLMSG_HEADER + NDMSG_SIZE).order(ByteOrder.nativeOrder())
        buffer.putInt(NLMSG_HEADER + NDMSG_SIZE)
        buffer.putShort(RTM_GETNEIGH.toShort())
        buffer.putShort((NLM_F_REQUEST or NLM_F_DUMP).toShort())
        buffer.putInt(SEQUENCE)
        buffer.putInt(0)
        buffer.put(AF_INET.toByte())
        return buffer.array()
    }

    data class Chunk(val entries: Map<Int, String>, val done: Boolean)

    /** Bir okumadaki netlink mesajlarını çözer. Çekirdek ayrıntıları (hizalama 4 bayt) burada. */
    fun parse(data: ByteArray, length: Int): Chunk {
        val buffer = ByteBuffer.wrap(data, 0, length).order(ByteOrder.nativeOrder())
        val entries = HashMap<Int, String>()
        var offset = 0
        while (offset + NLMSG_HEADER <= length) {
            val messageLength = buffer.getInt(offset)
            val type = buffer.getShort(offset + 4).toInt() and 0xFFFF
            if (messageLength < NLMSG_HEADER || offset + messageLength > length) break
            when (type) {
                NLMSG_DONE -> return Chunk(entries, done = true)
                NLMSG_ERROR -> throw NetlinkError(-buffer.getInt(offset + NLMSG_HEADER))
                RTM_NEWNEIGH -> parseNeighbor(buffer, offset + NLMSG_HEADER, offset + messageLength)?.let { entries[it.first] = it.second }
            }
            offset += align(messageLength)
        }
        return Chunk(entries, done = false)
    }

    private fun parseNeighbor(buffer: ByteBuffer, start: Int, end: Int): Pair<Int, String>? {
        if (start + NDMSG_SIZE > end) return null
        if (buffer.get(start).toInt() != AF_INET) return null
        val state = buffer.getShort(start + 8).toInt() and 0xFFFF
        if (state and (NUD_INCOMPLETE or NUD_FAILED) != 0) return null
        var ip: Int? = null
        var mac: String? = null
        var offset = start + NDMSG_SIZE
        while (offset + 4 <= end) {
            val attributeLength = buffer.getShort(offset).toInt() and 0xFFFF
            val attributeType = buffer.getShort(offset + 2).toInt() and 0xFFFF
            if (attributeLength < 4 || offset + attributeLength > end) break
            val payload = offset + 4
            when {
                attributeType == NDA_DST && attributeLength == 8 -> ip = bigEndianInt(buffer, payload)
                attributeType == NDA_LLADDR && attributeLength == 10 -> mac = Mac.normalize(Mac.format(ByteArray(6) { buffer.get(payload + it) }))
            }
            offset += align(attributeLength)
        }
        val address = ip ?: return null
        val hardware = mac ?: return null
        return address to hardware
    }

    /** IPv4 adresi ağ bayt sırasında (big-endian) gelir; başlıklar ise yerel sırada. */
    private fun bigEndianInt(buffer: ByteBuffer, offset: Int): Int =
        (0 until 4).fold(0) { value, index -> (value shl 8) or (buffer.get(offset + index).toInt() and 0xFF) }

    /** Çekirdeğin döndürdüğü hata (ör. EACCES: SELinux bu yolu da kapatmış). */
    class NetlinkError(val errno: Int) : java.io.IOException("netlink hatası $errno")

    private fun align(length: Int) = (length + 3) and 3.inv()
}
