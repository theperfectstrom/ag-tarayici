package com.umut.agtarayici.net

/** IPv4 adreslerini Int olarak tutar; tarama aralığını hesaplar. */
object Ipv4 {
    /** /22'den geniş ağlarda yalnızca kendi /24'ümüz taranır; binlerce adresi denemek dakikalar sürer. */
    const val WIDEST_SCANNED_PREFIX = 22
    private const val FALLBACK_PREFIX = 24

    fun parse(text: String): Int? {
        val parts = text.trim().split('.')
        if (parts.size != 4) return null
        var value = 0
        for (part in parts) {
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255 || part.isEmpty() || (part.length > 1 && part[0] == '0')) return null
            value = (value shl 8) or octet
        }
        return value
    }

    fun format(value: Int): String =
        "${value ushr 24 and 0xFF}.${value ushr 16 and 0xFF}.${value ushr 8 and 0xFF}.${value and 0xFF}"

    fun mask(prefix: Int): Int = if (prefix == 0) 0 else -1 shl (32 - prefix)

    /** Taranacak prefix: çok geniş ağlar /24'e indirilir. */
    fun scanPrefix(prefix: Int): Int =
        if (prefix < WIDEST_SCANNED_PREFIX) FALLBACK_PREFIX else prefix

    /** Ağ ve yayın adresi hariç, kendi adresimiz dahil tüm konak adresleri. */
    fun hosts(address: Int, prefix: Int): List<Int> {
        val effective = scanPrefix(prefix)
        if (effective >= 31) return listOf(address)
        val network = address and mask(effective)
        val count = 1 shl (32 - effective)
        return (1 until count - 1).map { network + it }
    }

    fun subnetText(address: Int, prefix: Int): String {
        val effective = scanPrefix(prefix)
        return "${format(address and mask(effective))}/$effective"
    }

    fun sameSubnet(a: Int, b: Int, prefix: Int): Boolean = (a and mask(prefix)) == (b and mask(prefix))

    /** Ters DNS sorgusu adı: 192.168.1.42 -> 42.1.168.192.in-addr.arpa */
    fun reverseName(value: Int): String =
        "${value and 0xFF}.${value ushr 8 and 0xFF}.${value ushr 16 and 0xFF}.${value ushr 24 and 0xFF}.in-addr.arpa"

    /** IP'leri sayısal sıraya koymak için (Int işaretli olduğundan doğrudan karşılaştırılamaz). */
    fun sortKey(value: Int): Long = value.toLong() and 0xFFFFFFFFL
}
