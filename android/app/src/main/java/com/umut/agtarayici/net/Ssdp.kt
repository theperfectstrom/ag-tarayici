package com.umut.agtarayici.net

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.SocketTimeoutException
import java.net.URI

/** UPnP/SSDP keşfi: TV'ler, modemler, medya sunucuları ve akıllı ev cihazları kendini tanıtır. */
object Ssdp {
    private const val ADDRESS = "239.255.255.250"
    private const val PORT = 1900
    private const val DESCRIPTION_TIMEOUT_MS = 2000

    data class Announcement(val address: Int, val location: String?, val server: String?, val searchTarget: String?)

    data class Description(
        val friendlyName: String?,
        val manufacturer: String?,
        val modelName: String?,
        val modelDescription: String?,
        val deviceType: String?,
    )

    fun searchMessage(waitSeconds: Int): ByteArray = (
        "M-SEARCH * HTTP/1.1\r\n" +
            "HOST: $ADDRESS:$PORT\r\n" +
            "MAN: \"ssdp:discover\"\r\n" +
            "MX: $waitSeconds\r\n" +
            "ST: ssdp:all\r\n\r\n"
        ).toByteArray(Charsets.US_ASCII)

    fun parseResponse(address: Int, text: String): Announcement? {
        val lines = text.lines()
        val first = lines.firstOrNull() ?: return null
        if (!first.startsWith("HTTP/1.1 200") && !first.startsWith("NOTIFY")) return null
        val headers = MiniHttp.parseHeaders(lines.drop(1))
        return Announcement(address, headers["location"], headers["server"], headers["st"] ?: headers["nt"])
    }

    fun parseDescription(xml: String): Description = Description(
        friendlyName = Xml.tag(xml, "friendlyName"),
        manufacturer = Xml.tag(xml, "manufacturer"),
        modelName = Xml.tag(xml, "modelName"),
        modelDescription = Xml.tag(xml, "modelDescription"),
        deviceType = Xml.tag(xml, "deviceType"),
    )

    /** Yanıtları [listenMs] boyunca toplar; aynı cihazdan gelen tekrarlar birleştirilir. */
    fun discover(listenMs: Int): List<Announcement> {
        val found = LinkedHashMap<Int, Announcement>()
        DatagramSocket().use { socket ->
            val message = searchMessage(waitSeconds = 2)
            val target = InetAddress.getByName(ADDRESS)
            repeat(2) {
                socket.send(DatagramPacket(message, message.size, target, PORT))
            }
            val deadline = System.currentTimeMillis() + listenMs
            val buffer = ByteArray(2048)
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
                val address = Ipv4.parse(packet.address.hostAddress ?: continue) ?: continue
                val announcement = parseResponse(address, String(packet.data, 0, packet.length, Charsets.UTF_8)) ?: continue
                val previous = found[address]
                if (previous == null || (previous.location == null && announcement.location != null)) {
                    found[address] = announcement
                }
            }
        }
        return found.values.toList()
    }

    /** Açıklama XML'i yalnızca duyuruyu gönderen cihazdan alınır; başka adrese yönlendirme izlenmez. */
    fun fetchDescription(announcement: Announcement): Description? {
        val location = announcement.location ?: return null
        val uri = runCatching { URI(location) }.getOrNull() ?: return null
        if (uri.scheme != "http" || Ipv4.parse(uri.host ?: return null) != announcement.address) return null
        val port = if (uri.port > 0) uri.port else 80
        val path = uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/"
        val response = MiniHttp.get(uri.host, port, path, DESCRIPTION_TIMEOUT_MS) ?: return null
        if (response.status != 200) return null
        return parseDescription(response.body)
    }
}
