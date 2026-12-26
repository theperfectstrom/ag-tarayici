package com.umut.agtarayici.ui

import android.app.Application
import android.net.ConnectivityManager
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.umut.agtarayici.data.History
import com.umut.agtarayici.data.HistoryStore
import com.umut.agtarayici.data.KnownDevice
import com.umut.agtarayici.data.OuiDb
import com.umut.agtarayici.domain.Device
import com.umut.agtarayici.domain.DeviceClassifier
import com.umut.agtarayici.net.Ipv4
import com.umut.agtarayici.net.LocalNetwork
import com.umut.agtarayici.net.NetworkScanner
import com.umut.agtarayici.net.PortScanner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.IOException

data class DeviceRow(
    val device: Device,
    val key: String,
    val label: String?,
    val isNew: Boolean,
    val firstSeen: Long,
) {
    val title: String get() = label ?: device.name
}

sealed interface PortScanState {
    data class Running(val progress: Float) : PortScanState
    data class Done(val ports: List<PortScanner.OpenPort>) : PortScanState
    data class Failed(val message: String) : PortScanState
}

data class UiState(
    val networkText: String? = null,
    val scanning: Boolean = false,
    val phase: String = "",
    val progress: Float = 0f,
    val rows: List<DeviceRow> = emptyList(),
    val offline: List<KnownDevice> = emptyList(),
    val newCount: Int = 0,
    val lastScanAt: Long? = null,
    val durationMs: Long = 0,
    val macSource: String? = null,
    val portScans: Map<Int, PortScanState> = emptyMap(),
    val error: String? = null,
)

class ScanViewModel(application: Application) : AndroidViewModel(application) {
    private val state = MutableStateFlow(UiState())
    val ui: StateFlow<UiState> = state.asStateFlow()

    private val store = HistoryStore(application)
    private val selfModel = "${Build.MANUFACTURER} ${Build.MODEL}".trim()
    private var scanner: NetworkScanner? = null
    private var networkId: String? = null
    private var known: List<KnownDevice> = emptyList()
    private var scanJob: Job? = null

    init {
        scan()
    }

    fun scan() {
        if (scanJob?.isActive == true) return
        scanJob = viewModelScope.launch {
            val network = LocalNetwork.current(getApplication())
            if (network == null) {
                state.update { it.copy(error = "Wi-Fi'ye bağlı değil. Taramak için yerel bir ağa bağlanın.", networkText = null) }
                return@launch
            }
            state.update {
                it.copy(scanning = true, progress = 0f, phase = "Hazırlanıyor", error = null, networkText = networkText(network))
            }
            try {
                runScan(network)
            } catch (e: IOException) {
                state.update { it.copy(error = "Tarama tamamlanamadı: ${e.message ?: "ağ hatası"}") }
            } catch (e: SecurityException) {
                state.update { it.copy(error = "Ağ erişim izni yok: ${e.message.orEmpty()}") }
            } finally {
                state.update { it.copy(scanning = false) }
            }
        }
    }

    private suspend fun runScan(network: LocalNetwork) {
        val connectivity = getApplication<Application>().getSystemService(ConnectivityManager::class.java)
        // VPN açıkken bile yerel ağ trafiği doğrudan Wi-Fi'den gitsin.
        connectivity.bindProcessToNetwork(network.network)
        try {
            val scanner = this.scanner ?: withContext(Dispatchers.IO) { NetworkScanner(OuiDb.load(getApplication())) }
            this.scanner = scanner
            val id = network.subnetText
            if (id != networkId) {
                known = loadHistory(id)
                networkId = id
            }
            val result = scanner.scan(network, selfModel) { progress ->
                state.update { it.copy(phase = progress.phase, progress = progress.fraction) }
            }
            val now = System.currentTimeMillis()
            val merge = History.merge(known, result.devices, now)
            known = merge.known
            withContext(Dispatchers.IO) { store.save(id, merge.known) }
            val rows = result.devices.map { device -> rowFor(device, merge.keyByIp.getValue(device.ip), merge.newKeys) }
            state.update {
                it.copy(
                    rows = rows,
                    offline = merge.offline,
                    newCount = merge.newKeys.size,
                    lastScanAt = now,
                    durationMs = result.durationMs,
                    macSource = macSummary(result),
                    portScans = emptyMap(),
                )
            }
        } finally {
            connectivity.bindProcessToNetwork(null)
        }
    }

    private suspend fun loadHistory(id: String): List<KnownDevice> = try {
        withContext(Dispatchers.IO) { store.load(id) }
    } catch (e: IOException) {
        state.update { it.copy(error = "${e.message}. Geçmiş bu taramayla yeniden başlatılıyor.") }
        emptyList()
    }

    private fun rowFor(device: Device, key: String, newKeys: Set<String>): DeviceRow {
        val record = known.firstOrNull { it.key == key }
        return DeviceRow(device, key, record?.label, key in newKeys, record?.firstSeen ?: System.currentTimeMillis())
    }

    /** Kaç cihazın MAC'i bulundu ve ARP tablosu okunabildi mi: kullanıcı kısıtı ve etkisini görsün. */
    private fun macSummary(result: NetworkScanner.Result): String {
        val known = result.devices.count { it.facts.mac != null }
        return "$known/${result.devices.size} cihaz (ARP: ${result.neighborAccess})"
    }

    fun scanPorts(ip: Int) {
        if (state.value.portScans[ip] is PortScanState.Running) return
        viewModelScope.launch {
            state.update { it.copy(portScans = it.portScans + (ip to PortScanState.Running(0f))) }
            val result = try {
                val ports = PortScanner.scan(ip) { fraction ->
                    state.update { it.copy(portScans = it.portScans + (ip to PortScanState.Running(fraction))) }
                }
                PortScanState.Done(ports.sortedBy { it.port })
            } catch (e: IOException) {
                PortScanState.Failed("Port taraması başarısız: ${e.message ?: "ağ hatası"}")
            }
            state.update { current ->
                val rows = if (result is PortScanState.Done) withOpenPorts(current.rows, ip, result.ports) else current.rows
                current.copy(portScans = current.portScans + (ip to result), rows = rows)
            }
        }
    }

    /** Açık portlar türü netleştirebilir (ör. 554 -> kamera); cihaz yeniden sınıflandırılır. */
    private fun withOpenPorts(rows: List<DeviceRow>, ip: Int, ports: List<PortScanner.OpenPort>): List<DeviceRow> =
        rows.map { row ->
            if (row.device.ip != ip) {
                row
            } else {
                val facts = row.device.facts.copy(openPorts = ports.map { it.port }.toSet())
                row.copy(device = DeviceClassifier.classify(facts))
            }
        }

    fun setLabel(key: String, label: String) {
        val id = networkId ?: return
        known = History.withLabel(known, key, label)
        val saved = known.firstOrNull { it.key == key }?.label
        state.update { current ->
            current.copy(rows = current.rows.map { if (it.key == key) it.copy(label = saved) else it })
        }
        viewModelScope.launch {
            try {
                withContext(Dispatchers.IO) { store.save(id, known) }
            } catch (e: IOException) {
                state.update { it.copy(error = "Ad kaydedilemedi: ${e.message.orEmpty()}") }
            }
        }
    }

    fun dismissError() {
        state.update { it.copy(error = null) }
    }

    private fun networkText(network: LocalNetwork): String {
        val gateway = network.gateway?.let { " · Modem ${Ipv4.format(it)}" }.orEmpty()
        return "${network.subnetText}$gateway · Bu cihaz ${Ipv4.format(network.address)}"
    }
}
