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
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.Radar
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.umut.agtarayici.data.KnownDevice
import com.umut.agtarayici.net.Ipv4

@Composable
fun DeviceListScreen(
    state: UiState,
    listState: LazyListState,
    onScan: () -> Unit,
    onOpen: (DeviceRow) -> Unit,
    onDismissError: () -> Unit,
) {
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        state = listState,
        contentPadding = androidx.compose.foundation.layout.PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item { Header(state, onScan) }
        state.error?.let { message ->
            item { ErrorCard(message, onDismissError) }
        }
        if (state.newCount > 0) {
            item { NewDevicesBanner(state.newCount) }
        }
        items(state.rows, key = { it.key }) { row -> DeviceCard(row, onOpen) }
        if (state.offline.isNotEmpty()) {
            item {
                Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Outlined.History, contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.width(8.dp))
                    Text("Şu an görünmeyen (${state.offline.size})", style = MaterialTheme.typography.titleSmall)
                }
            }
            items(state.offline, key = { "offline-" + it.key }) { OfflineRow(it) }
        }
    }
}

@Composable
private fun Header(state: UiState, onScan: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Ağ Tarayıcı", style = MaterialTheme.typography.headlineMedium, fontWeight = FontWeight.SemiBold)
        state.networkText?.let { Text(it, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant) }
        state.lastScanAt?.let { at ->
            val seconds = state.durationMs / 1000
            Text(
                "${state.rows.size} cihaz · son tarama ${formatClock(at)} ($seconds sn) · MAC: ${state.macSource ?: "-"}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (state.scanning) {
            Text(state.phase, style = MaterialTheme.typography.bodyMedium)
            LinearProgressIndicator(progress = { state.progress }, modifier = Modifier.fillMaxWidth())
        } else {
            Button(onClick = onScan, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Outlined.Radar, contentDescription = null)
                Spacer(Modifier.width(8.dp))
                Text(if (state.lastScanAt == null) "Ağı tara" else "Yeniden tara")
            }
        }
    }
}

@Composable
private fun ErrorCard(message: String, onDismiss: () -> Unit) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Column(Modifier.padding(14.dp)) {
            Text(message, color = MaterialTheme.colorScheme.onErrorContainer)
            TextButton(onClick = onDismiss) { Text("Tamam") }
        }
    }
}

@Composable
private fun NewDevicesBanner(count: Int) {
    Card(colors = CardDefaults.cardColors(containerColor = Color(0xFF173A2A))) {
        Text(
            "Ağda $count yeni cihaz görüldü. Tanımıyorsanız ayrıntısına bakın.",
            modifier = Modifier.padding(14.dp),
            color = NewBadgeColor,
        )
    }
}

@Composable
private fun DeviceCard(row: DeviceRow, onOpen: (DeviceRow) -> Unit) {
    val device = row.device
    Card(
        modifier = Modifier.fillMaxWidth().clickable { onOpen(row) },
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(device.type.icon(), contentDescription = device.type.label, modifier = Modifier.size(30.dp), tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(14.dp))
            Column(Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(row.title, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.weight(1f, fill = false))
                    if (row.isNew) {
                        Spacer(Modifier.width(8.dp))
                        NewBadge()
                    }
                }
                val details = listOfNotNull(device.type.label, device.facts.vendor ?: randomMacHint(row)).joinToString(" · ")
                Text(details, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.width(8.dp))
            Text(Ipv4.format(device.ip), style = MaterialTheme.typography.bodyMedium)
        }
    }
}

private fun randomMacHint(row: DeviceRow): String? = if (row.device.facts.randomizedMac) "Gizli (rastgele) MAC" else null

@Composable
fun NewBadge() {
    Surface(color = NewBadgeColor, shape = RoundedCornerShape(6.dp)) {
        Text("YENİ", modifier = Modifier.padding(horizontal = 6.dp, vertical = 1.dp), style = MaterialTheme.typography.labelSmall, color = Color(0xFF00391C))
    }
}

@Composable
private fun OfflineRow(device: KnownDevice) {
    Row(Modifier.fillMaxWidth().padding(horizontal = 6.dp, vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(device.type.icon(), contentDescription = null, tint = MaterialTheme.colorScheme.onSurfaceVariant, modifier = Modifier.size(22.dp))
        Spacer(Modifier.width(12.dp))
        Column(Modifier.weight(1f)) {
            Text(device.label ?: device.name, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text("Son görülme ${formatTime(device.lastSeen)} · ${Ipv4.format(device.ip)}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
