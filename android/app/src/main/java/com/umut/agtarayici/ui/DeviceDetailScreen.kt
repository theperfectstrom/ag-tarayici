package com.umut.agtarayici.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.umut.agtarayici.domain.ServiceNames
import com.umut.agtarayici.net.Ipv4
import com.umut.agtarayici.net.PortScanner

private val WEB_PORTS = setOf(80, 81, 3000, 5000, 8000, 8080, 8081, 8123, 8888, 9000)

@Composable
fun DeviceDetailScreen(
    row: DeviceRow,
    portScan: PortScanState?,
    onBack: () -> Unit,
    onScanPorts: () -> Unit,
    onSaveLabel: (String) -> Unit,
) {
    val device = row.device
    val facts = device.facts
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Geri") }
            Icon(device.type.icon(), contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(34.dp))
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(row.title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                Text(device.type.label, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            if (row.isNew) NewBadge()
        }

        LabelEditor(row.label, onSaveLabel)

        Section("Ağ") {
            Info("IP adresi", Ipv4.format(device.ip))
            Info("MAC adresi", facts.mac?.let { mac -> if (facts.randomizedMac) "$mac (rastgele, gizlilik)" else mac } ?: macUnknownText(facts.isSelf))
            facts.macSource?.let { Info("MAC kaynağı", it) }
            Info("Üretici", facts.vendor ?: if (facts.randomizedMac) "Rastgele MAC: üretici gizli" else "Bilinmiyor")
            Info("Tür tahmini", "${device.type.label} — ${device.typeReason}")
            if (facts.isGateway) Info("Rol", "Ağ geçidi (modem / router)")
        }

        val hasNames = facts.netbiosName != null || facts.mdnsHostnames.isNotEmpty() || facts.reverseDns != null || facts.mdnsInstances.isNotEmpty()
        if (hasNames) {
            Section("Adlar") {
                facts.netbiosName?.let { Info("NetBIOS adı", it + (facts.netbiosGroup?.let { group -> " (çalışma grubu $group)" } ?: "")) }
                if (facts.mdnsHostnames.isNotEmpty()) Info("mDNS adı", facts.mdnsHostnames.joinToString(", ") { "$it.local" })
                if (facts.mdnsInstances.isNotEmpty()) Info("Yayınlanan ad", facts.mdnsInstances.joinToString(", "))
                facts.reverseDns?.let { Info("Modem DNS adı", it) }
            }
        }

        if (facts.mdnsServices.isNotEmpty() || facts.mdnsTxt.isNotEmpty()) {
            Section("Duyurulan hizmetler (mDNS)") {
                facts.mdnsServices.forEach { Info(ServiceNames.label(it), it) }
                val model = facts.mdnsTxt["md"] ?: facts.mdnsTxt["model"] ?: facts.mdnsTxt["ty"]
                model?.let { Info("Model", it) }
                facts.mdnsTxt["fn"]?.let { Info("Cihaz adı", it) }
            }
        }

        facts.upnp?.let { upnp ->
            Section("UPnP") {
                upnp.friendlyName?.let { Info("Ad", it) }
                upnp.manufacturer?.let { Info("Üretici", it) }
                upnp.modelName?.let { Info("Model", it) }
                upnp.modelDescription?.let { Info("Açıklama", it) }
                upnp.deviceType?.let { Info("Cihaz türü", it.substringAfter("device:").substringBefore(':')) }
                upnp.server?.let { Info("Sunucu", it) }
            }
        }

        Section("Geçmiş") {
            Info("İlk görülme", formatTime(row.firstSeen))
        }

        PortSection(device.ip, portScan, onScanPorts)
    }
}

private fun macUnknownText(isSelf: Boolean) =
    if (isSelf) "Android kendi MAC'ini uygulamalara göstermiyor" else "Okunamadı (Android ARP tablosunu kapatıyor)"

@Composable
private fun LabelEditor(current: String?, onSave: (String) -> Unit) {
    var text by remember(current) { mutableStateOf(current.orEmpty()) }
    Row(verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(
            value = text,
            onValueChange = { text = it.take(MAX_LABEL_LENGTH) },
            label = { Text("Kendi verdiğin ad") },
            singleLine = true,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(8.dp))
        TextButton(onClick = { onSave(text) }, enabled = text.trim() != current.orEmpty()) { Text("Kaydet") }
    }
}

private const val MAX_LABEL_LENGTH = 40

@Composable
private fun PortSection(ip: Int, state: PortScanState?, onScan: () -> Unit) {
    val uri = LocalUriHandler.current
    Section("Açık portlar") {
        when (state) {
            null -> {
                Text("${PortScanner.COMMON_PORTS.size} yaygın port denenir; birkaç saniye sürer.", color = MaterialTheme.colorScheme.onSurfaceVariant)
                Button(onClick = onScan) { Text("Portları tara") }
            }
            is PortScanState.Running -> {
                Text("Taranıyor…")
                LinearProgressIndicator(progress = { state.progress }, modifier = Modifier.fillMaxWidth())
            }
            is PortScanState.Failed -> {
                Text(state.message, color = MaterialTheme.colorScheme.error)
                Button(onClick = onScan) { Text("Tekrar dene") }
            }
            is PortScanState.Done -> {
                if (state.ports.isEmpty()) Text("Yaygın portların hiçbiri açık değil (cihaz güvenlik duvarı kullanıyor olabilir).")
                state.ports.forEachIndexed { index, port ->
                    if (index > 0) HorizontalDivider()
                    val web = port.port in WEB_PORTS
                    Column(
                        Modifier.fillMaxWidth()
                            .clickable(enabled = web) { uri.openUri("http://${Ipv4.format(ip)}:${port.port}/") }
                            .padding(vertical = 6.dp),
                    ) {
                        Text("${port.port} · ${port.service}" + if (web) "  (aç)" else "", fontWeight = FontWeight.Medium)
                        port.banner?.let { Text(it, style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace, color = MaterialTheme.colorScheme.onSurfaceVariant) }
                    }
                }
                TextButton(onClick = onScan) { Text("Yeniden tara") }
            }
        }
    }
}

@Composable
private fun Section(title: String, content: @Composable () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
            content()
        }
    }
}

@Composable
private fun Info(label: String, value: String) {
    Row {
        Text(label, modifier = Modifier.weight(0.38f), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        Text(value, modifier = Modifier.weight(0.62f), style = MaterialTheme.typography.bodyMedium)
    }
}
