package com.umut.agtarayici.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException

/**
 * mDNS (Bonjour) keşfi. Sorgular 5353 dışındaki bir porttan gönderilir; cihazlar bu durumda
 * yanıtı doğrudan bize (tek yayın) yollar, sistemin mDNS hizmetiyle port çakışması olmaz.
 */
object Mdns {
    private const val ADDRESS = "224.0.0.251"
    private const val PORT = 5353
    private const val SERVICE_ENUMERATION = "_services._dns-sd._udp.local"
    private const val QUESTIONS_PER_PACKET = 8
    private const val LOCAL_SUFFIX = ".local"

    /** Ev ağlarında en sık görülen hizmetler; cihaz türünü tahmin etmeye yarar. */
    val COMMON_SERVICES = listOf(
        "_http._tcp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp", "_ipp._tcp", "_ipps._tcp",
        "_printer._tcp", "_pdl-datastream._tcp", "_scanner._tcp", "_uscan._tcp", "_smb._tcp",
        "_afpovertcp._tcp", "_workstation._tcp", "_device-info._tcp", "_companion-link._tcp",
        "_hap._tcp", "_homekit._tcp", "_spotify-connect._tcp", "_esphomelib._tcp", "_arduino._tcp",
        "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_sleep-proxy._udp", "_ssh._tcp", "_sftp-ssh._tcp",
        "_rfb._tcp", "_miio._udp", "_hue._tcp", "_matter._tcp", "_matterc._udp", "_adb-tls-connect._tcp",
        "_mqtt._tcp", "_home-assistant._tcp", "_sonos._tcp", "_daap._tcp", "_dlna._tcp", "_nvstream._tcp",
        "_xbox._tcp", "_psn._tcp", "_apple-mobdev2._tcp", "_rdlink._tcp", "_touch-able._tcp", "_viziocast._tcp",
    )

    class HostInfo {
        val hostnames = LinkedHashSet<String>()
        val services = LinkedHashSet<String>()
        val instances = LinkedHashSet<String>()
        val txt = LinkedHashMap<String, String>()
    }

    fun discover(hosts: Collection<Int>, listenMs: Int): Map<Int, HostInfo> {
        val result = HashMap<Int, HostInfo>()
        val queriedTypes = HashSet<String>()
        DatagramSocket().use { socket ->
            val target = InetAddress.getByName(ADDRESS)
            fun send(questions: List<String>, type: Int) {
                for (chunk in questions.chunked(QUESTIONS_PER_PACKET)) {
                    val packet = DnsCodec.query(0, chunk, type, unicastResponse = true)
                    socket.send(DatagramPacket(packet, packet.size, target, PORT))
                }
            }
            val serviceNames = COMMON_SERVICES.map { it + LOCAL_SUFFIX }
            queriedTypes.addAll(serviceNames)
            send(listOf(SERVICE_ENUMERATION) + serviceNames, DnsCodec.TYPE_PTR)
            send(hosts.map { Ipv4.reverseName(it) }, DnsCodec.TYPE_PTR)

            val deadline = System.currentTimeMillis() + listenMs
            val buffer = ByteArray(9000)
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
                val records = DnsCodec.parseRecords(packet.data, packet.length)
                val info = result.getOrPut(source) { HostInfo() }
                val newTypes = absorb(info, records)
                    .filter { queriedTypes.add(it) }
                if (newTypes.isNotEmpty()) send(newTypes, DnsCodec.TYPE_PTR)
            }
        }
        return result.filterValues { it.hostnames.isNotEmpty() || it.services.isNotEmpty() }
    }

    /**
     * Yanıttaki kayıtları gönderen cihaza yazar (cihazlar yalnızca kendileri adına yanıt verir).
     * Hizmet listesinde yeni görülen türleri döndürür; onlar ayrıca sorgulanır.
     */
    fun absorb(info: HostInfo, records: List<DnsCodec.Record>): List<String> {
        val newTypes = ArrayList<String>()
        for (record in records) {
            when (record) {
                is DnsCodec.ARecord -> hostLabel(record.name)?.let { info.hostnames.add(it) }
                is DnsCodec.SrvRecord -> hostLabel(record.target)?.let { info.hostnames.add(it) }
                is DnsCodec.TxtRecord -> record.entries.forEach { (key, value) -> info.txt.putIfAbsent(key, value) }
                is DnsCodec.PtrRecord -> absorbPointer(info, record, newTypes)
            }
        }
        return newTypes
    }

    private fun absorbPointer(info: HostInfo, record: DnsCodec.PtrRecord, newTypes: MutableList<String>) {
        when {
            record.name.endsWith(".in-addr.arpa", ignoreCase = true) -> hostLabel(record.target)?.let { info.hostnames.add(it) }
            record.name.equals(SERVICE_ENUMERATION, ignoreCase = true) -> newTypes.add(record.target)
            record.name.startsWith("_") -> {
                val type = record.name.removeSuffix(LOCAL_SUFFIX)
                info.services.add(type)
                val instance = record.target.removeSuffix(LOCAL_SUFFIX).removeSuffix(".$type")
                if (instance.isNotBlank() && instance != record.target) info.instances.add(instance)
            }
        }
    }

    private fun hostLabel(name: String): String? =
        name.removeSuffix(".").removeSuffix(LOCAL_SUFFIX).takeIf { it.isNotBlank() && !it.startsWith("_") }
}
