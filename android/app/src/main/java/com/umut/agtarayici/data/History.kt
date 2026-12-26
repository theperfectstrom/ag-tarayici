package com.umut.agtarayici.data

import com.umut.agtarayici.domain.Device
import com.umut.agtarayici.domain.DeviceType
import com.umut.agtarayici.net.Ipv4

/**
 * Daha önce görülmüş bir cihaz. [aliases] cihazı tanıtan tüm kimlikleri (MAC, ağ adları) tutar;
 * bir taramada yalnızca bazıları yanıt verse de cihaz eşleşir. [label] kullanıcının verdiği addır.
 */
data class KnownDevice(
    val key: String,
    val aliases: Set<String>,
    val mac: String?,
    val ip: Int,
    val name: String,
    val vendor: String?,
    val type: DeviceType,
    val firstSeen: Long,
    val lastSeen: Long,
    val label: String? = null,
)

data class MergeResult(
    val known: List<KnownDevice>,
    /** Taranan cihaz IP'si -> geçmişteki anahtarı. */
    val keyByIp: Map<Int, String>,
    /** Bu taramada ilk kez görülenler. Geçmiş boşsa (ilk tarama) hiçbir cihaz "yeni" sayılmaz. */
    val newKeys: Set<String>,
    /** Geçmişte olup bu taramada görünmeyenler. */
    val offline: List<KnownDevice>,
)

object History {
    private const val SELF_ID = "self"

    /** Kalıcı kimlikler; IP yalnızca başka kimlik yoksa kullanılır (DHCP adresi değiştirebilir). */
    fun identifiers(device: Device): List<String> {
        val facts = device.facts
        if (facts.isSelf) return listOf(SELF_ID)
        val ids = ArrayList<String>()
        facts.mac?.let { ids.add("mac:$it") }
        facts.netbiosName?.let { ids.add("nb:${it.lowercase()}") }
        facts.mdnsHostnames.forEach { ids.add("host:${it.lowercase()}") }
        facts.reverseDns?.substringBefore('.')?.takeIf { it.isNotEmpty() }?.let { ids.add("host:${it.lowercase()}") }
        facts.upnp?.friendlyName?.let { ids.add("upnp:${it.lowercase()}") }
        if (ids.isEmpty()) ids.add(ipId(device.ip))
        return ids.distinct()
    }

    private fun ipId(ip: Int) = "ip:${Ipv4.format(ip)}"

    fun merge(known: List<KnownDevice>, scanned: List<Device>, now: Long): MergeResult {
        val byKey = LinkedHashMap<String, KnownDevice>()
        known.forEach { byKey[it.key] = it }
        val firstScan = known.isEmpty()
        val newKeys = HashSet<String>()
        val keyByIp = HashMap<Int, String>()
        val claimed = HashSet<String>()
        for (device in scanned) {
            val ids = identifiers(device)
            // Bir kayıt bir taramada tek cihaza verilir; aynı adı paylaşan iki cihaz birleşmesin.
            val previous = byKey.values.firstOrNull { candidate -> candidate.key !in claimed && ids.any { it in candidate.aliases } }
            val key = previous?.key ?: uniqueKey(ids.first(), device.ip, byKey.keys + claimed)
            claimed.add(key)
            if (previous == null && !firstScan) newKeys.add(key)
            keyByIp[device.ip] = key
            byKey[key] = KnownDevice(
                key = key,
                aliases = previous?.aliases.orEmpty() + ids,
                mac = device.facts.mac ?: previous?.mac,
                ip = device.ip,
                name = device.name,
                vendor = device.facts.vendor ?: previous?.vendor,
                type = device.type,
                firstSeen = previous?.firstSeen ?: now,
                lastSeen = now,
                label = previous?.label,
            )
        }
        val seen = keyByIp.values.toSet()
        val offline = byKey.values.filter { it.key !in seen }.sortedByDescending { it.lastSeen }
        return MergeResult(byKey.values.sortedBy { Ipv4.sortKey(it.ip) }, keyByIp, newKeys, offline)
    }

    private fun uniqueKey(candidate: String, ip: Int, taken: Set<String>): String =
        if (candidate !in taken) candidate else "$candidate@${Ipv4.format(ip)}"

    fun withLabel(known: List<KnownDevice>, key: String, label: String?): List<KnownDevice> =
        known.map { if (it.key == key) it.copy(label = label?.trim()?.takeIf { text -> text.isNotEmpty() }) else it }
}
