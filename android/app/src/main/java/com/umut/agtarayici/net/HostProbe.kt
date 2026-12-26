package com.umut.agtarayici.net

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import java.io.IOException
import java.net.ConnectException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Bir adreste cihaz olup olmadığını anlar. Root olmadan ARP gönderilemediği için ICMP ping
 * ve birkaç yaygın TCP portu denenir; port "reddedildi" yanıtı da cihazın orada olduğunu gösterir.
 */
object HostProbe {
    private const val PING_TIMEOUT_MS = 600
    private const val TCP_TIMEOUT_MS = 450
    /** Web, SSH, Windows paylaşımı, iPhone eşitleme, RTSP kamera, Chromecast ve MQTT. */
    private val PROBE_PORTS = listOf(80, 443, 22, 445, 139, 62078, 8080, 554, 8008, 1883, 7000, 5353)

    suspend fun isAlive(address: Int): Boolean = coroutineScope {
        val host = Ipv4.format(address)
        val attempts = listOf(async { ping(host) }) + PROBE_PORTS.map { port -> async { tcpAnswers(host, port) } }
        attempts.awaitAll().any { it }
    }

    private fun ping(host: String): Boolean = try {
        InetAddress.getByName(host).isReachable(PING_TIMEOUT_MS)
    } catch (_: IOException) {
        false
    }

    private fun tcpAnswers(host: String, port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(host, port), TCP_TIMEOUT_MS) }
        true
    } catch (e: ConnectException) {
        // "Connection refused": cihaz var, yalnızca bu port kapalı. Ulaşılamayan konakta hata metni farklıdır.
        e.message?.contains("refused", ignoreCase = true) == true
    } catch (_: IOException) {
        false
    }
}
