package com.umut.agtarayici.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * Ev modemleri DHCP ile adres verdikleri cihazların adlarını kendi DNS'lerinde tutar.
 * Ters sorgu doğrudan modeme gönderilir; telefonun internet DNS'i (ör. 8.8.8.8) bu adları bilmez.
 */
object ReverseDns {
    private const val PORT = 53

    fun lookup(server: Int, addresses: List<Int>, timeoutMs: Int): Map<Int, String> {
        if (addresses.isEmpty()) return emptyMap()
        val pending = HashMap<Int, Int>()
        val result = HashMap<Int, String>()
        DatagramSocket().use { socket ->
            val target = InetAddress.getByName(Ipv4.format(server))
            addresses.forEachIndexed { index, address ->
                val id = index + 1
                pending[id] = address
                val packet = DnsCodec.query(id, listOf(Ipv4.reverseName(address)), DnsCodec.TYPE_PTR, unicastResponse = false)
                socket.send(DatagramPacket(packet, packet.size, target, PORT))
            }
            val deadline = System.currentTimeMillis() + timeoutMs
            val buffer = ByteArray(1500)
            while (pending.isNotEmpty()) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0) break
                socket.soTimeout = remaining.toInt()
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    break
                }
                val id = DnsCodec.transactionId(packet.data, packet.length) ?: continue
                val address = pending.remove(id) ?: continue
                val name = DnsCodec.parseRecords(packet.data, packet.length)
                    .filterIsInstance<DnsCodec.PtrRecord>()
                    .firstOrNull()
                    ?.target
                    ?.removeSuffix(".")
                if (!name.isNullOrBlank()) result[address] = name
            }
        }
        return result
    }
}
