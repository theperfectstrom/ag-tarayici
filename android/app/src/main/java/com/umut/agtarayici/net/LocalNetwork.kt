package com.umut.agtarayici.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import java.net.Inet4Address

/** Telefonun bağlı olduğu yerel ağ (Wi-Fi veya Ethernet). */
data class LocalNetwork(
    val network: Network,
    val address: Int,
    val prefix: Int,
    val gateway: Int?,
    val interfaceName: String?,
) {
    val subnetText: String get() = Ipv4.subnetText(address, prefix)

    companion object {
        /** VPN açık olsa bile asıl yerel ağı bulur; mobil veri tek başınaysa null döner. */
        fun current(context: Context): LocalNetwork? {
            val manager = context.getSystemService(ConnectivityManager::class.java) ?: return null
            @Suppress("DEPRECATION")
            val candidates = manager.allNetworks.toList()
            for (network in candidates) {
                val capabilities = manager.getNetworkCapabilities(network) ?: continue
                val local = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
                if (!local || capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                val properties = manager.getLinkProperties(network) ?: continue
                val link = properties.linkAddresses.firstOrNull { it.address is Inet4Address } ?: continue
                val address = Ipv4.parse(link.address.hostAddress ?: continue) ?: continue
                val gateway = properties.routes
                    .firstOrNull { it.isDefaultRoute && it.gateway is Inet4Address }
                    ?.gateway
                    ?.hostAddress
                    ?.let { Ipv4.parse(it) }
                return LocalNetwork(network, address, link.prefixLength, gateway, properties.interfaceName)
            }
            return null
        }
    }
}
