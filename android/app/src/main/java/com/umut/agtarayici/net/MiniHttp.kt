package com.umut.agtarayici.net

import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.Socket

/**
 * Yerel ağ cihazlarına düz HTTP GET. HttpURLConnection yerine soket kullanılır: Android'in
 * açık metin (cleartext) yasağı yalnızca yerel cihazlar için delinmek zorunda kalmasın.
 */
object MiniHttp {
    private const val MAX_RESPONSE_BYTES = 64 * 1024
    private val TITLE = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

    data class Response(val status: Int, val headers: Map<String, String>, val body: String) {
        val title: String? get() = TITLE.find(body)?.groupValues?.get(1)?.let { Xml.clean(it) }?.takeIf { it.isNotEmpty() }
    }

    fun get(host: String, port: Int, path: String, timeoutMs: Int): Response? = try {
        Socket().use { socket ->
            socket.connect(InetSocketAddress(host, port), timeoutMs)
            socket.soTimeout = timeoutMs
            val request = "GET $path HTTP/1.0\r\nHost: $host:$port\r\nUser-Agent: AgTarayici/1.0\r\nConnection: close\r\n\r\n"
            socket.getOutputStream().write(request.toByteArray(Charsets.US_ASCII))
            val bytes = readLimited(socket)
            parse(String(bytes, Charsets.UTF_8))
        }
    } catch (_: java.io.IOException) {
        null
    }

    fun parse(raw: String): Response? {
        val headerEnd = raw.indexOf("\r\n\r\n").takeIf { it >= 0 } ?: raw.indexOf("\n\n").takeIf { it >= 0 } ?: raw.length
        val lines = raw.substring(0, headerEnd).lines()
        val statusParts = lines.firstOrNull()?.split(' ') ?: return null
        if (statusParts.size < 2 || !statusParts[0].startsWith("HTTP/")) return null
        val status = statusParts[1].toIntOrNull() ?: return null
        val headers = parseHeaders(lines.drop(1))
        val body = if (headerEnd < raw.length) raw.substring(headerEnd).trimStart() else ""
        return Response(status, headers, body)
    }

    /** "Ad: değer" satırları; adlar küçük harfe çevrilir. SSDP yanıtları da bu biçimde. */
    fun parseHeaders(lines: List<String>): Map<String, String> {
        val headers = LinkedHashMap<String, String>()
        for (line in lines) {
            val separator = line.indexOf(':')
            if (separator <= 0) continue
            headers[line.substring(0, separator).trim().lowercase()] = line.substring(separator + 1).trim()
        }
        return headers
    }

    private fun readLimited(socket: Socket): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        val input = socket.getInputStream()
        try {
            while (out.size() < MAX_RESPONSE_BYTES) {
                val read = input.read(buffer)
                if (read < 0) break
                out.write(buffer, 0, minOf(read, MAX_RESPONSE_BYTES - out.size()))
            }
        } catch (_: java.net.SocketTimeoutException) {
            // Bağlantıyı kapatmayan cihazlar: o ana kadar gelen yeterli.
        }
        return out.toByteArray()
    }
}

/** XML/HTML'den basit etiket ayıklama; tam ayrıştırıcıya gerek yok. */
object Xml {
    private val WHITESPACE = Regex("\\s+")

    fun tag(xml: String, name: String): String? {
        val match = Regex("<(?:\\w+:)?$name[^>]*>(.*?)</(?:\\w+:)?$name>", setOf(RegexOption.DOT_MATCHES_ALL, RegexOption.IGNORE_CASE)).find(xml)
        return match?.groupValues?.get(1)?.let { clean(it) }?.takeIf { it.isNotEmpty() }
    }

    fun clean(text: String): String = text
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace(WHITESPACE, " ")
        .trim()
}
