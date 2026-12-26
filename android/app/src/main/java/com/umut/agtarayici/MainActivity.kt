package com.umut.agtarayici

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.umut.agtarayici.ui.AppTheme
import com.umut.agtarayici.ui.DeviceDetailScreen
import com.umut.agtarayici.ui.DeviceListScreen
import com.umut.agtarayici.ui.ScanViewModel

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AppTheme {
                Surface(color = MaterialTheme.colorScheme.background, modifier = Modifier.fillMaxSize().safeDrawingPadding()) {
                    val vm: ScanViewModel = viewModel()
                    val state by vm.ui.collectAsStateWithLifecycle()
                    var selectedKey by rememberSaveable { mutableStateOf<String?>(null) }
                    // Liste ayrıntıya geçerken ekrandan kalkıyor; kaydırma konumu burada tutulur ki dönüşte korunsun.
                    val listState = rememberLazyListState()
                    val selected = state.rows.firstOrNull { it.key == selectedKey }
                    if (selected == null) {
                        DeviceListScreen(state, listState, onScan = vm::scan, onOpen = { selectedKey = it.key }, onDismissError = vm::dismissError)
                    } else {
                        BackHandler { selectedKey = null }
                        DeviceDetailScreen(
                            row = selected,
                            portScan = state.portScans[selected.device.ip],
                            onBack = { selectedKey = null },
                            onScanPorts = { vm.scanPorts(selected.device.ip) },
                            onSaveLabel = { vm.setLabel(selected.key, it) },
                        )
                    }
                }
            }
        }
    }
}
