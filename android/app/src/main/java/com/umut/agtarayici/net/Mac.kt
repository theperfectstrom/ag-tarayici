package com.umut.agtarayici.net

/** MAC adresi biçimlendirme ve sınıflandırma. */
object Mac {
    private val PATTERN = Regex("^([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}$")
    /** İlk baytın 2. biti: yerel yönetilen adres. Telefonlar gizlilik için rastgele MAC'i böyle işaretler. */
    private const val LOCALLY_ADMINISTERED_BIT = 0x02

    fun format(bytes: ByteArray): String = bytes.joinToString(":") { "%02X".format(it.toInt() and 0xFF) }

    fun normalize(text: String): String? {
        val trimmed = text.trim()
        if (!PATTERN.matches(trimmed)) return null
        return trimmed.replace('-', ':').uppercase().takeUnless { isEmpty(it) }
    }

    /** Modemler adını bilmediği cihazı "unknown2418c615b7ef" gibi MAC'li bir adla kaydediyor. */
    private val ROUTER_PLACEHOLDER = Regex("^unknown([0-9a-fA-F]{12})$")

    fun fromRouterPlaceholder(hostname: String): String? {
        val hex = ROUTER_PLACEHOLDER.find(hostname.substringBefore('.'))?.groupValues?.get(1) ?: return null
        return normalize(hex.chunked(2).joinToString(":"))
    }

    fun isRouterPlaceholder(hostname: String): Boolean = fromRouterPlaceholder(hostname) != null

    fun isEmpty(mac: String): Boolean = mac.all { it == '0' || it == ':' }

    fun isRandomized(mac: String): Boolean {
        val firstOctet = mac.substring(0, 2).toIntOrNull(16) ?: return false
        return firstOctet and LOCALLY_ADMINISTERED_BIT != 0
    }

    /** OUI araması için ilk üç bayt, ayraçsız: "C0B101". */
    fun ouiPrefix(mac: String): String = mac.replace(":", "").take(6).uppercase()
}
