package com.umut.agtarayici.domain

enum class DeviceType(val label: String) {
    SELF("Bu telefon"),
    ROUTER("Modem / Router"),
    PHONE("Telefon / Tablet"),
    COMPUTER("Bilgisayar"),
    TV("TV / Medya oynatıcı"),
    SPEAKER("Hoparlör"),
    PRINTER("Yazıcı"),
    CAMERA("Kamera"),
    IOT("Akıllı ev / IoT"),
    NAS("Ağ depolama (NAS)"),
    CONSOLE("Oyun konsolu"),
    UNKNOWN("Bilinmeyen cihaz"),
}

/** UPnP açıklamasından gelen bilgiler. */
data class UpnpInfo(
    val friendlyName: String?,
    val manufacturer: String?,
    val modelName: String?,
    val modelDescription: String?,
    val deviceType: String?,
    val server: String?,
)

/** Bir taramada cihaz hakkında toplanan ham bilgiler. */
data class DeviceFacts(
    val ip: Int,
    val mac: String? = null,
    val macSource: String? = null,
    val randomizedMac: Boolean = false,
    val vendor: String? = null,
    val netbiosName: String? = null,
    val netbiosGroup: String? = null,
    val mdnsHostnames: List<String> = emptyList(),
    val mdnsServices: List<String> = emptyList(),
    val mdnsInstances: List<String> = emptyList(),
    val mdnsTxt: Map<String, String> = emptyMap(),
    val reverseDns: String? = null,
    val upnp: UpnpInfo? = null,
    val isSelf: Boolean = false,
    val isGateway: Boolean = false,
    val selfModel: String? = null,
    /** Port taraması yapıldıysa açık portlar; yapılmadıysa null. */
    val openPorts: Set<Int>? = null,
)

data class Device(
    val facts: DeviceFacts,
    val name: String,
    val type: DeviceType,
    val typeReason: String,
) {
    val ip: Int get() = facts.ip
}
