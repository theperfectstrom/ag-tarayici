package com.umut.agtarayici.ui

import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Computer
import androidx.compose.material.icons.outlined.DevicesOther
import androidx.compose.material.icons.outlined.Memory
import androidx.compose.material.icons.outlined.PhoneAndroid
import androidx.compose.material.icons.outlined.Print
import androidx.compose.material.icons.outlined.Router
import androidx.compose.material.icons.outlined.Smartphone
import androidx.compose.material.icons.outlined.Speaker
import androidx.compose.material.icons.outlined.SportsEsports
import androidx.compose.material.icons.outlined.Storage
import androidx.compose.material.icons.outlined.Tv
import androidx.compose.material.icons.outlined.Videocam
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import com.umut.agtarayici.domain.DeviceType
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

val NewBadgeColor = Color(0xFF7CFFB2)

private val AppColors = darkColorScheme(
    primary = Color(0xFF4FC3F7),
    onPrimary = Color(0xFF00283A),
    secondary = Color(0xFF7CFFB2),
    background = Color(0xFF0F1419),
    onBackground = Color(0xFFE1E6EB),
    surface = Color(0xFF0F1419),
    onSurface = Color(0xFFE1E6EB),
    surfaceVariant = Color(0xFF1B232B),
    onSurfaceVariant = Color(0xFFA9B4BE),
    surfaceContainer = Color(0xFF172028),
    error = Color(0xFFFFB4AB),
)

@Composable
fun AppTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = AppColors, content = content)
}

fun DeviceType.icon(): ImageVector = when (this) {
    DeviceType.SELF -> Icons.Outlined.Smartphone
    DeviceType.ROUTER -> Icons.Outlined.Router
    DeviceType.PHONE -> Icons.Outlined.PhoneAndroid
    DeviceType.COMPUTER -> Icons.Outlined.Computer
    DeviceType.TV -> Icons.Outlined.Tv
    DeviceType.SPEAKER -> Icons.Outlined.Speaker
    DeviceType.PRINTER -> Icons.Outlined.Print
    DeviceType.CAMERA -> Icons.Outlined.Videocam
    DeviceType.IOT -> Icons.Outlined.Memory
    DeviceType.NAS -> Icons.Outlined.Storage
    DeviceType.CONSOLE -> Icons.Outlined.SportsEsports
    DeviceType.UNKNOWN -> Icons.Outlined.DevicesOther
}

fun formatTime(millis: Long): String = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.forLanguageTag("tr")).format(Date(millis))

fun formatClock(millis: Long): String = SimpleDateFormat("HH:mm", Locale.forLanguageTag("tr")).format(Date(millis))
