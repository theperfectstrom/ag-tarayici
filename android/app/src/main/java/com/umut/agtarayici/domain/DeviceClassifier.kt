package com.umut.agtarayici.domain

import com.umut.agtarayici.net.Ipv4
import com.umut.agtarayici.net.Mac

/**
 * Toplanan ipuçlarından cihaz türü ve görünen ad üretir. Kurallar en güçlü kanıttan
 * zayıfa doğru sıralıdır; ilk eşleşen kazanır ve gerekçesi kullanıcıya gösterilir.
 */
object DeviceClassifier {
    private const val SHORT_WORD_LENGTH = 3

    private data class Rule(val type: DeviceType, val reason: String, val matches: (Clues) -> Boolean)

    /** Kurallar için küçük harfe çevrilmiş, tek yerde toplanmış ipuçları. */
    private class Clues(val facts: DeviceFacts) {
        val vendor = facts.vendor.orEmpty().lowercase()
        val services = facts.mdnsServices.map { it.lowercase() }.toSet()
        val names = (
            facts.mdnsHostnames + facts.mdnsInstances + listOfNotNull(
                facts.netbiosName, facts.reverseDns, facts.upnp?.friendlyName, facts.upnp?.modelName,
                facts.upnp?.modelDescription, facts.mdnsTxt["md"], facts.mdnsTxt["model"], facts.mdnsTxt["fn"],
                facts.mdnsTxt["ty"], facts.upnp?.server,
            )
            ).joinToString(" ").lowercase()
        val upnpType = facts.upnp?.deviceType.orEmpty().lowercase()
        val ports = facts.openPorts.orEmpty()

        fun vendorIs(vararg words: String) = words.any { vendor.contains(it) }
        /** Kısa sözcükler ("tv", "nas") yalnızca tam sözcük olarak eşleşir; "gtv-box" gibi rastlantılar sayılmaz. */
        fun nameHas(vararg words: String) = words.any { word ->
            if (word.length <= SHORT_WORD_LENGTH && word.all { it.isLetterOrDigit() }) {
                Regex("(^|[^a-z0-9])$word([^a-z0-9]|$)").containsMatchIn(names)
            } else {
                names.contains(word)
            }
        }
        fun service(vararg types: String) = types.any { it in services }
        fun port(vararg numbers: Int) = numbers.any { it in ports }
    }

    private val RULES = listOf(
        Rule(DeviceType.SELF, "Taramayı yapan cihaz") { it.facts.isSelf },
        Rule(DeviceType.ROUTER, "Ağ geçidi adresi") { it.facts.isGateway },
        Rule(DeviceType.ROUTER, "Ağ cihazı üreticisi veya erişim noktası adı") {
            it.vendorIs("routerboard", "mikrotik", "ubiquiti", "ruckus", "aruba", "cambium", "zyxel", "netgear") ||
                it.nameHas("ap", "wap", "repeater", "extender", "mesh", "access point", "mikrotik", "unifi") ||
                it.upnpType.contains("internetgatewaydevice") || it.upnpType.contains("wlanaccesspoint")
        },
        Rule(DeviceType.PRINTER, "Yazıcı hizmeti duyuruyor") {
            it.service("_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp") || it.port(9100, 631, 515) ||
                it.upnpType.contains("printer")
        },
        Rule(DeviceType.CAMERA, "Kamera üreticisi veya yayın portu") {
            it.vendorIs("hikvision", "dahua", "ezviz", "reolink", "foscam", "imou", "axis comm", "uniview") ||
                it.port(554, 8554, 37777) || it.nameHas("camera", "kamera", "ipcam", "esp32-cam", "esp32cam") ||
                // ESP32-CAM örnek kamera sunucusu görüntü akışını 81'de verir.
                (it.vendorIs("espressif") && it.port(81))
        },
        Rule(DeviceType.TV, "Yayın (cast) / TV hizmeti duyuruyor") {
            it.service("_googlecast._tcp", "_androidtvremote2._tcp", "_amzn-wplay._tcp", "_viziocast._tcp", "_nvstream._tcp") ||
                it.port(8008, 8009, 6466, 6467) || it.upnpType.contains("mediarenderer") ||
                it.nameHas("tv", "chromecast", "bravia", "fire tv", "roku", "apple tv", "appletv", "shield")
        },
        Rule(DeviceType.CONSOLE, "Oyun konsolu üreticisi") {
            it.vendorIs("sony interactive", "nintendo") || it.service("_xbox._tcp", "_psn._tcp") ||
                it.nameHas("playstation", "xbox", "nintendo")
        },
        Rule(DeviceType.SPEAKER, "Ses yayını hizmeti") {
            it.vendorIs("sonos", "bose", "harman", "bang & olufsen") || it.service("_sonos._tcp") || it.port(1400) ||
                (it.service("_raop._tcp", "_spotify-connect._tcp") && !it.service("_airplay._tcp"))
        },
        Rule(DeviceType.NAS, "Ağ depolama üreticisi") {
            it.vendorIs("synology", "qnap", "western digital", "buffalo") || it.nameHas("nas", "diskstation")
        },
        Rule(DeviceType.IOT, "Mikrodenetleyici / akıllı ev imzası") {
            it.vendorIs("espressif", "tuya", "shelly", "sonoff", "itead", "yeelink", "philips lighting", "signify", "lifx", "broadlink", "tasmota") ||
                it.service("_esphomelib._tcp", "_arduino._tcp", "_miio._udp", "_hue._tcp", "_hap._tcp", "_matter._tcp", "_mqtt._tcp") ||
                it.port(6053, 55443, 1883) ||
                it.nameHas("esp32", "esp8266", "esp-", "yeelink", "yeelight", "tasmota", "shelly", "tuya", "rockrobo", "roborock", "dreame", "vacuum", "chuangmi", "lumi-")
        },
        Rule(DeviceType.PHONE, "Telefon / tablet adı veya hizmeti") {
            it.port(62078) || it.service("_apple-mobdev2._tcp", "_adb-tls-connect._tcp", "_companion-link._tcp") ||
                it.nameHas("iphone", "ipad", "android", "galaxy", "redmi", "xiaomi", "poco", "pixel", "oneplus", "huawei", "oppo", "realme", "vivo", "phone", "tablet")
        },
        Rule(DeviceType.COMPUTER, "Bilgisayar hizmeti veya adı") {
            it.facts.netbiosName != null || it.service("_workstation._tcp", "_smb._tcp", "_afpovertcp._tcp", "_rfb._tcp", "_ssh._tcp") ||
                it.port(3389, 445, 135, 5900) ||
                it.nameHas("desktop-", "laptop", "macbook", "imac", "-pc", "pc-", "windows", "ubuntu", "raspberry")
        },
        Rule(DeviceType.PHONE, "Rastgele MAC: telefonlar gizlilik için kullanır") { it.facts.randomizedMac },
        Rule(DeviceType.COMPUTER, "Bilgisayar kablosuz kartı üreticisi") {
            it.vendorIs("intel", "liteon", "azurewave", "hon hai", "realtek", "dell", "lenovo", "hewlett", "asustek", "micro-star", "gigabyte")
        },
        Rule(DeviceType.PHONE, "Telefon üreticisi") {
            it.vendorIs("apple", "samsung", "xiaomi", "huawei", "oppo", "vivo", "oneplus", "motorola", "google", "realme", "honor")
        },
    )

    fun classify(facts: DeviceFacts): Device {
        val clues = Clues(facts)
        val rule = RULES.firstOrNull { it.matches(clues) }
        val type = rule?.type ?: DeviceType.UNKNOWN
        val reason = rule?.reason ?: "Yeterli ipucu yok"
        return Device(facts, bestName(facts), type, reason)
    }

    /** En açıklayıcı ad: kullanıcı dostu adlar önce, adres en son. */
    fun bestName(facts: DeviceFacts): String {
        if (facts.isSelf) return facts.selfModel?.let { "Bu telefon ($it)" } ?: "Bu telefon"
        val candidates = listOfNotNull(
            facts.mdnsTxt["fn"],
            facts.upnp?.friendlyName,
            facts.mdnsInstances.firstOrNull(),
            facts.netbiosName,
            facts.mdnsHostnames.firstOrNull(),
            facts.reverseDns?.substringBefore('.')?.takeUnless { Mac.isRouterPlaceholder(it) },
            facts.upnp?.modelName,
            facts.mdnsTxt["md"] ?: facts.mdnsTxt["model"],
        )
        val name = candidates.map { it.trim() }.firstOrNull { it.isNotEmpty() && Ipv4.parse(it) == null }
        if (name != null) return name
        if (facts.isGateway) return "Modem"
        return facts.vendor ?: Ipv4.format(facts.ip)
    }
}
