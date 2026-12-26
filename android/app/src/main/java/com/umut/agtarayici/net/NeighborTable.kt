package com.umut.agtarayici.net

import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Çekirdeğin ARP/komşu tablosu: IP -> MAC. Android 10+ uygulamalara bunu çoğunlukla kapatır;
 * okunabildiği cihazlarda en güvenilir MAC kaynağıdır, okunamazsa boş döner.
 */
object NeighborTable {
    private const val ARP_FILE = "/proc/net/arp"
    private const val IP_COMMAND_TIMEOUT_SECONDS = 3L
    private const val ARP_FLAG_COMPLETE = 0x2
    private val FAILED_STATES = setOf("FAILED", "INCOMPLETE")

    /** Okuma sonucu ve hangi yöntemin işe yaradığı (tanı ekranında gösterilir). */
    data class Snapshot(val entries: Map<Int, String>, val source: String)

    fun read(): Snapshot {
        val fromFile = runCatching { parseProcArp(File(ARP_FILE).readText()) }.getOrDefault(emptyMap())
        if (fromFile.isNotEmpty()) return Snapshot(fromFile, "ARP tablosu")
        val fromCommand = runCatching { parseIpNeigh(runIpNeigh()) }.getOrDefault(emptyMap())
        if (fromCommand.isNotEmpty()) return Snapshot(fromCommand, "ip neigh")
        // Bu cihazlarda engel beklenen durum; hata nedeni kaynak metninde kullanıcıya gösterilir.
        val fromNetlink = runCatching { NetlinkNeighbors.read() }
        fromNetlink.getOrNull()?.takeIf { it.isNotEmpty() }?.let { return Snapshot(it, "netlink") }
        val reason = fromNetlink.exceptionOrNull()?.message?.let { " ($it)" }.orEmpty()
        return Snapshot(emptyMap(), "erişim yok$reason")
    }

    fun parseProcArp(text: String): Map<Int, String> {
        val result = HashMap<Int, String>()
        for (line in text.lineSequence().drop(1)) {
            val columns = line.trim().split(Regex("\\s+"))
            if (columns.size < 4) continue
            val ip = Ipv4.parse(columns[0]) ?: continue
            val flags = columns[2].removePrefix("0x").toIntOrNull(16) ?: continue
            val mac = Mac.normalize(columns[3]) ?: continue
            if (flags and ARP_FLAG_COMPLETE != 0) result[ip] = mac
        }
        return result
    }

    /** "192.168.1.1 dev wlan0 lladdr c0:b1:01:0b:66:93 REACHABLE" satırları. */
    fun parseIpNeigh(text: String): Map<Int, String> {
        val result = HashMap<Int, String>()
        for (line in text.lineSequence()) {
            val columns = line.trim().split(Regex("\\s+"))
            val ip = columns.firstOrNull()?.let { Ipv4.parse(it) } ?: continue
            val lladdr = columns.indexOf("lladdr")
            if (lladdr < 0 || lladdr + 1 >= columns.size) continue
            if (columns.last() in FAILED_STATES) continue
            val mac = Mac.normalize(columns[lladdr + 1]) ?: continue
            result[ip] = mac
        }
        return result
    }

    private fun runIpNeigh(): String {
        val process = ProcessBuilder("ip", "-4", "neigh", "show").redirectErrorStream(true).start()
        try {
            if (!process.waitFor(IP_COMMAND_TIMEOUT_SECONDS, TimeUnit.SECONDS)) return ""
            return process.inputStream.bufferedReader().readText()
        } finally {
            process.destroy()
        }
    }
}
