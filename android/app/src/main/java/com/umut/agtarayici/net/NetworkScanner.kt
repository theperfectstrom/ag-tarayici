package com.umut.agtarayici.net

import com.umut.agtarayici.data.OuiDb
import com.umut.agtarayici.domain.Device
import com.umut.agtarayici.domain.DeviceClassifier
import com.umut.agtarayici.domain.DeviceFacts
import com.umut.agtarayici.domain.UpnpInfo
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import java.util.concurrent.atomic.AtomicInteger

/**
 * Ağ taraması: yoklama (ping + TCP), NetBIOS, SSDP, komşu tablosu, mDNS ve modem üzerinden
 * ters DNS birlikte kullanılır. Root olmadan tek bir yöntem her cihazı bulamaz; birleşimleri bulur.
 */
class NetworkScanner(private val oui: OuiDb) {
    data class Progress(val phase: String, val fraction: Float)

    data class Result(val devices: List<Device>, val neighborAccess: String, val durationMs: Long)

    @OptIn(ExperimentalCoroutinesApi::class)
    private val probeDispatcher: CoroutineDispatcher = Dispatchers.IO.limitedParallelism(PROBE_THREADS)

    suspend fun scan(network: LocalNetwork, selfModel: String, onProgress: (Progress) -> Unit): Result = coroutineScope {
        val started = System.currentTimeMillis()
        val hosts = Ipv4.hosts(network.address, network.prefix)
        onProgress(Progress("Cihazlar aranıyor", 0f))

        val netbios = async(Dispatchers.IO) { NetBiosSweep.run(hosts, NETBIOS_LISTEN_MS) }
        val ssdp = async(Dispatchers.IO) { Ssdp.discover(SSDP_LISTEN_MS) }
        val alive = probeAll(hosts, onProgress)

        onProgress(Progress("Adlar ve hizmetler soruluyor", SWEEP_SHARE))
        val neighbors = NeighborTable.read()
        val netbiosAnswers = netbios.await()
        val announcements = ssdp.await().filter { Ipv4.sameSubnet(it.address, network.address, network.prefix) }
        val present = buildSet {
            addAll(alive)
            addAll(neighbors.entries.keys.filter { Ipv4.sameSubnet(it, network.address, network.prefix) })
            addAll(netbiosAnswers.keys)
            addAll(announcements.map { it.address })
            add(network.address)
            network.gateway?.let { add(it) }
        }.sortedBy { Ipv4.sortKey(it) }

        val mdns = async(Dispatchers.IO) { Mdns.discover(present, MDNS_LISTEN_MS) }
        val reverse = async(Dispatchers.IO) {
            network.gateway?.let { ReverseDns.lookup(it, present, REVERSE_DNS_TIMEOUT_MS) }.orEmpty()
        }
        val descriptions = announcements.map { announcement ->
            async(Dispatchers.IO) { announcement.address to Ssdp.fetchDescription(announcement) }
        }
        val upnp = descriptions.awaitAll().toMap()
        val mdnsInfo = mdns.await()
        val reverseNames = reverse.await()
        onProgress(Progress("Sonuçlar birleştiriliyor", 0.98f))

        val serverByIp = announcements.associate { it.address to it.server }
        val devices = present.map { ip ->
            val node = netbiosAnswers[ip]
            val routerMac = reverseNames[ip]?.let { Mac.fromRouterPlaceholder(it) }
            val (mac, macSource) = when {
                neighbors.entries[ip] != null -> neighbors.entries[ip] to neighbors.source
                node?.mac != null -> node.mac to "NetBIOS"
                routerMac != null -> routerMac to "Modem DNS adı"
                else -> null to null
            }
            val info = mdnsInfo[ip]
            val description = upnp[ip]
            val facts = DeviceFacts(
                ip = ip,
                mac = mac,
                macSource = macSource,
                randomizedMac = mac?.let { Mac.isRandomized(it) } ?: false,
                vendor = mac?.let { oui.vendorOf(it) },
                netbiosName = node?.name,
                netbiosGroup = node?.group,
                mdnsHostnames = info?.hostnames?.toList().orEmpty(),
                mdnsServices = info?.services?.toList().orEmpty(),
                mdnsInstances = info?.instances?.toList().orEmpty(),
                mdnsTxt = info?.txt.orEmpty(),
                reverseDns = reverseNames[ip],
                upnp = if (description != null || serverByIp[ip] != null) {
                    UpnpInfo(
                        description?.friendlyName, description?.manufacturer, description?.modelName,
                        description?.modelDescription, description?.deviceType, serverByIp[ip],
                    )
                } else {
                    null
                },
                isSelf = ip == network.address,
                isGateway = ip == network.gateway,
                selfModel = selfModel,
            )
            DeviceClassifier.classify(facts)
        }
        Result(devices, neighbors.source, System.currentTimeMillis() - started)
    }

    private suspend fun probeAll(hosts: List<Int>, onProgress: (Progress) -> Unit): List<Int> = coroutineScope {
        val limit = Semaphore(PARALLEL_HOSTS)
        val done = AtomicInteger(0)
        val total = hosts.size.toFloat()
        hosts.map { ip ->
            async(probeDispatcher) {
                val alive = limit.withPermit { HostProbe.isAlive(ip) }
                onProgress(Progress("Cihazlar aranıyor", SWEEP_SHARE * done.incrementAndGet() / total))
                if (alive) ip else null
            }
        }.awaitAll().filterNotNull()
    }

    private companion object {
        /** Her konakta 13 eşzamanlı deneme var; 32 konak ~400 soket eder, telefonlar rahat kaldırıyor. */
        const val PARALLEL_HOSTS = 32
        const val PROBE_THREADS = 448
        const val SWEEP_SHARE = 0.8f
        const val NETBIOS_LISTEN_MS = 3000
        const val SSDP_LISTEN_MS = 3500
        const val MDNS_LISTEN_MS = 3500
        const val REVERSE_DNS_TIMEOUT_MS = 2000
    }
}
