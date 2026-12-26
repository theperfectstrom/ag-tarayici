package com.umut.agtarayici.data

import android.content.Context
import com.umut.agtarayici.net.Mac

/**
 * MAC adresinin önekinden üretici adı (IEEE MA-L/MA-M/MA-S listeleri, araclar/oui_derle.py ile üretilir).
 * Küçük bloklar (7 ve 9 hane) büyük bloğun içinden ayrıldığı için önce en uzun önek aranır.
 */
class OuiDb(private val vendors: Map<String, String>) {
    /** Rastgele (gizlilik) MAC'lerin üreticisi yoktur; yanlış üretici göstermemek için null döner. */
    fun vendorOf(mac: String): String? {
        if (Mac.isRandomized(mac)) return null
        val hex = mac.replace(":", "").uppercase()
        return PREFIX_LENGTHS.firstNotNullOfOrNull { length -> vendors[hex.take(length)] }
    }

    val size: Int get() = vendors.size

    companion object {
        private const val ASSET = "oui.tsv"
        private const val EXPECTED_ENTRIES = 60_000
        private val PREFIX_LENGTHS = listOf(9, 7, 6)

        fun parse(lines: Sequence<String>): OuiDb {
            val vendors = HashMap<String, String>(EXPECTED_ENTRIES)
            for (line in lines) {
                val separator = line.indexOf('\t')
                if (separator !in PREFIX_LENGTHS) continue
                vendors[line.substring(0, separator)] = line.substring(separator + 1).trim()
            }
            return OuiDb(vendors)
        }

        fun load(context: Context): OuiDb =
            context.assets.open(ASSET).bufferedReader(Charsets.UTF_8).useLines { parse(it) }
    }
}
