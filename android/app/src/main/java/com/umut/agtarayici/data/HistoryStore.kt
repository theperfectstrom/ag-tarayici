package com.umut.agtarayici.data

import android.content.Context
import com.umut.agtarayici.domain.DeviceType
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.io.File
import java.io.IOException

/** Her ağın (alt ağ adresine göre) cihaz geçmişini uygulama klasöründe JSON olarak saklar. */
class HistoryStore(context: Context) {
    private val directory = File(context.filesDir, "gecmis").apply { mkdirs() }

    /** Dosya bozuksa IOException; çağıran yeni geçmişle devam edip kullanıcıyı uyarır. */
    fun load(networkId: String): List<KnownDevice> {
        val file = fileFor(networkId)
        if (!file.exists()) return emptyList()
        try {
            val array = JSONArray(file.readText())
            return (0 until array.length()).map { decode(array.getJSONObject(it)) }
        } catch (e: JSONException) {
            throw IOException("Geçmiş dosyası okunamadı (${e.message})", e)
        }
    }

    fun save(networkId: String, devices: List<KnownDevice>) {
        val array = JSONArray()
        devices.forEach { array.put(encode(it)) }
        val file = fileFor(networkId)
        val temporary = File(file.path + ".tmp")
        temporary.writeText(array.toString())
        // Yarım yazılmış dosya geçmişi bozmasın diye önce geçici dosyaya yazılıp taşınır.
        if (!temporary.renameTo(file)) {
            file.delete()
            if (!temporary.renameTo(file)) throw IOException("Geçmiş dosyası kaydedilemedi")
        }
    }

    private fun fileFor(networkId: String) = File(directory, networkId.replace(Regex("[^0-9A-Za-z]"), "_") + ".json")

    private fun encode(device: KnownDevice) = JSONObject()
        .put("key", device.key)
        .put("aliases", JSONArray(device.aliases.toList()))
        .put("mac", device.mac)
        .put("ip", device.ip)
        .put("name", device.name)
        .put("vendor", device.vendor)
        .put("type", device.type.name)
        .put("firstSeen", device.firstSeen)
        .put("lastSeen", device.lastSeen)
        .put("label", device.label)

    private fun decode(json: JSONObject) = KnownDevice(
        key = json.getString("key"),
        aliases = json.optJSONArray("aliases")?.let { array -> (0 until array.length()).map { array.getString(it) }.toSet() }
            ?: setOf(json.getString("key")),
        mac = json.optStringOrNull("mac"),
        ip = json.getInt("ip"),
        name = json.getString("name"),
        vendor = json.optStringOrNull("vendor"),
        type = runCatching { DeviceType.valueOf(json.getString("type")) }.getOrDefault(DeviceType.UNKNOWN),
        firstSeen = json.getLong("firstSeen"),
        lastSeen = json.getLong("lastSeen"),
        label = json.optStringOrNull("label"),
    )

    private fun JSONObject.optStringOrNull(name: String): String? =
        if (isNull(name)) null else optString(name).takeIf { it.isNotEmpty() }
}
