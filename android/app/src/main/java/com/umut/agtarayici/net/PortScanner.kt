package com.umut.agtarayici.net

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.atomic.AtomicInteger

/** Seçilen cihazda yaygın TCP portlarını tarar; açık portlarda kısa bir tanıtım (banner) okur. */
object PortScanner {
    private const val CONNECT_TIMEOUT_MS = 700
    private const val BANNER_TIMEOUT_MS = 1200
    private const val PARALLEL_CONNECTIONS = 24
    private const val MAX_BANNER_LENGTH = 120

    data class OpenPort(val port: Int, val service: String, val banner: String?)

    val COMMON_PORTS: Map<Int, String> = linkedMapOf(
        21 to "FTP", 22 to "SSH", 23 to "Telnet", 25 to "SMTP", 53 to "DNS", 80 to "HTTP", 81 to "HTTP",
        110 to "POP3", 111 to "RPC", 135 to "Windows RPC", 139 to "NetBIOS", 143 to "IMAP", 443 to "HTTPS",
        445 to "Windows paylaşımı (SMB)", 515 to "Yazıcı (LPD)", 548 to "Apple paylaşımı (AFP)", 554 to "Kamera yayını (RTSP)",
        631 to "Yazıcı (IPP)", 1400 to "Sonos", 1883 to "MQTT", 2049 to "NFS", 3000 to "Web uygulaması", 3306 to "MySQL",
        3389 to "Uzak masaüstü (RDP)", 5000 to "UPnP / Web", 5001 to "Web (HTTPS)", 5432 to "PostgreSQL",
        5555 to "Android ADB", 5900 to "VNC", 6053 to "ESPHome", 6466 to "Android TV kumanda", 6467 to "Android TV eşleme",
        7000 to "AirPlay", 8000 to "Web", 8008 to "Chromecast", 8009 to "Chromecast", 8080 to "Web (alternatif)",
        8081 to "Web", 8123 to "Home Assistant", 8443 to "Web (HTTPS)", 8554 to "RTSP", 8883 to "MQTT (TLS)",
        8888 to "Web", 9000 to "Web", 9100 to "Yazıcı (RAW)", 32400 to "Plex", 37777 to "Dahua kamera",
        49152 to "UPnP", 55443 to "Yeelight", 62078 to "iPhone eşitleme",
    )

    private val HTTP_PORTS = setOf(80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8123, 8888, 9000, 49152, 32400)
    private val TEXT_BANNER_PORTS = setOf(21, 22, 23, 25, 110, 143)

    suspend fun scan(address: Int, onProgress: (Float) -> Unit): List<OpenPort> = coroutineScope {
        val host = Ipv4.format(address)
        val limit = Semaphore(PARALLEL_CONNECTIONS)
        val done = AtomicInteger(0)
        val total = COMMON_PORTS.size.toFloat()
        val checks = COMMON_PORTS.map { (port, service) ->
            async(Dispatchers.IO) {
                val open = limit.withPermit { isOpen(host, port) }
                onProgress(done.incrementAndGet() / total)
                if (open) OpenPort(port, service, banner(host, port)) else null
            }
        }
        checks.awaitAll().filterNotNull()
    }

    private fun isOpen(host: String, port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS) }
        true
    } catch (_: IOException) {
        false
    }

    private suspend fun banner(host: String, port: Int): String? = withContext(Dispatchers.IO) {
        when (port) {
            in HTTP_PORTS -> httpBanner(host, port)
            in TEXT_BANNER_PORTS -> textBanner(host, port)
            else -> null
        }
    }

    private fun httpBanner(host: String, port: Int): String? {
        val response = MiniHttp.get(host, port, "/", BANNER_TIMEOUT_MS) ?: return null
        val parts = listOfNotNull(
            "HTTP ${response.status}",
            response.headers["server"]?.let { "Sunucu: $it" },
            response.title?.let { "Başlık: $it" },
        )
        return parts.joinToString(" · ").take(MAX_BANNER_LENGTH)
    }

    private fun textBanner(host: String, port: Int): String? = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            socket.soTimeout = BANNER_TIMEOUT_MS
            socket.getInputStream().bufferedReader(Charsets.ISO_8859_1).readLine()?.trim()?.take(MAX_BANNER_LENGTH)
        }
    } catch (_: SocketTimeoutException) {
        null
    } catch (_: IOException) {
        null
    }
}
