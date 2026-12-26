package com.umut.agtarayici.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/** Tüm adreslere NBSTAT gönderir ve [listenMs] boyunca gelen yanıtları toplar. */
object NetBiosSweep {
    private const val SEND_PAUSE_EVERY = 32
    private const val SEND_PAUSE_MS = 5L

    fun run(hosts: List<Int>, listenMs: Int): Map<Int, NetBios.NodeStatus> {
        val result = HashMap<Int, NetBios.NodeStatus>()
        DatagramSocket().use { socket ->
            hosts.forEachIndexed { index, address ->
                val packet = NetBios.request(index and 0xFFFF)
                socket.send(DatagramPacket(packet, packet.size, InetAddress.getByName(Ipv4.format(address)), NetBios.PORT))
                // Bazı Wi-Fi sürücüleri ani paket patlamasında çoğunu düşürüyor.
                if (index % SEND_PAUSE_EVERY == SEND_PAUSE_EVERY - 1) Thread.sleep(SEND_PAUSE_MS)
            }
            val deadline = System.currentTimeMillis() + listenMs
            val buffer = ByteArray(1500)
            while (true) {
                val remaining = deadline - System.currentTimeMillis()
                if (remaining <= 0) break
                socket.soTimeout = remaining.toInt()
                val packet = DatagramPacket(buffer, buffer.size)
                try {
                    socket.receive(packet)
                } catch (_: SocketTimeoutException) {
                    break
                }
                val source = Ipv4.parse(packet.address.hostAddress ?: continue) ?: continue
                NetBios.parse(packet.data, packet.length)?.let { result[source] = it }
            }
        }
        return result
    }
}
