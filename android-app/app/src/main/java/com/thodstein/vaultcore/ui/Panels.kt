package com.thodstein.vaultcore.ui

import android.Manifest
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.media3.common.MediaItem
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.DefaultDataSource
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import androidx.media3.ui.PlayerView
import com.thodstein.vaultcore.autofill.CredentialSupport
import com.thodstein.vaultcore.autofill.VaultAccessibilityService
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.media.EncryptedVcmDataSource
import com.thodstein.vaultcore.ocr.OcrAnalyzer
import com.thodstein.vaultcore.ocr.OcrEngine
import com.thodstein.vaultcore.security.BiometricUnlock
import com.thodstein.vaultcore.sync.SyncMode
import com.thodstein.vaultcore.sync.SyncPolicy
import com.thodstein.vaultcore.sync.TransportReachability
import com.thodstein.vaultcore.sync.TransportResult
import com.thodstein.vaultcore.sync.TrustedPeer
import com.thodstein.vaultcore.ui.theme.ThemeMode
import com.thodstein.vaultcore.update.Updater
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import uniffi.core_rust.FfiMediaMeta
import uniffi.core_rust.FfiOcrCandidate
import java.io.File

// ===================== Медиа-сейф =====================

@Composable
fun MediaPanel(
    vm: VaultViewModel,
    context: Context,
    activity: FragmentActivity,
) {
    val items by vm.mediaItems.collectAsState()
    var statsJson by remember { mutableStateOf("{}") }
    var playerId by remember { mutableStateOf<String?>(null) }
    var previews by remember { mutableStateOf<Map<String, ByteArray>>(emptyMap()) }
    val scope = rememberCoroutineScope()
    val session = vm.session

    val pickImage =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { vm.importMediaUri(it, "photo") }
        }
    val pickVideo =
        rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
            uri?.let { vm.importMediaUri(it, "video") }
        }

    LaunchedEffect(Unit) {
        vm.refreshMedia()
        statsJson = VaultRepository.mediaStorageStats(context)
    }
    LaunchedEffect(items) {
        val map = mutableMapOf<String, ByteArray>()
        for (m in items.take(24)) {
            VaultRepository.mediaGetPreview(context, m.id).onSuccess { map[m.id] = it }
        }
        previews = map
        statsJson = VaultRepository.mediaStorageStats(context)
    }
    DisposableEffect(Unit) {
        onDispose { session.resume("video") }
    }

    val stats = remember(statsJson) { runCatching { JSONObject(statsJson) }.getOrNull() }

    fun mb(v: Long): String = String.format("%.2f МБ", v / 1024.0 / 1024.0)

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Медиа-сейф", fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(
            "XChaCha20-Poly1305 · чанки 1 МиБ · до 4 ГиБ · .vcm / .vct",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Storage Dashboard", fontWeight = FontWeight.SemiBold)
                Row(horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text("Файлов: ${stats?.optInt("media_files", 0) ?: 0}", style = MaterialTheme.typography.bodySmall)
                        Text("Фото: ${mb(stats?.optLong("photo_bytes", 0) ?: 0)}", style = MaterialTheme.typography.bodySmall)
                        Text("Видео: ${mb(stats?.optLong("video_bytes", 0) ?: 0)}", style = MaterialTheme.typography.bodySmall)
                    }
                    Column(Modifier.weight(1f)) {
                        Text("Превью: ${stats?.optInt("preview_files", 0) ?: 0}", style = MaterialTheme.typography.bodySmall)
                        Text("Кэш превью: ${stats?.optLong("preview_bytes", 0) ?: 0} Б", style = MaterialTheme.typography.bodySmall)
                        val avail = stats?.optLong("disk_available_bytes", 0) ?: 0
                        Text("Свободно: ${"%.1f".format(avail / 1024.0 / 1024.0 / 1024.0)} ГБ", style = MaterialTheme.typography.bodySmall)
                    }
                }
                val total = (stats?.optLong("total_media_bytes", 0) ?: 0).toFloat()
                val avail = (stats?.optLong("disk_available_bytes", 1) ?: 1).toFloat()
                LinearProgressIndicator(
                    progress = { (total / (total + avail).coerceAtLeast(1f)).coerceIn(0f, 1f) },
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { pickImage.launch(arrayOf("image/*")) }) { Text("Импорт фото") }
            Button(onClick = { pickVideo.launch(arrayOf("video/*")) }) { Text("Импорт видео") }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                scope.launch {
                    VaultRepository.mediaClearPreviews(context).onSuccess {
                        vm.notify("Очищено превью: $it")
                        vm.refreshMedia()
                        statsJson =
                            VaultRepository.mediaStorageStats(context)
                    }
                }
            }) { Text("Очистить кэш превью") }
            OutlinedButton(onClick = {
                scope.launch {
                    vm.refreshMedia()
                    statsJson = VaultRepository.mediaStorageStats(context)
                }
            }) { Text("Обновить") }
        }

        playerId?.let { id ->
            Text(
                "Потоковое воспроизведение (EncryptedVcmDataSource → Media3, без записи на диск)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
            )
            VcmPlayer(mediaId = id, context = context)
            TextButton(onClick = {
                playerId = null
                session.resume("video")
            }) { Text("Остановить видео") }
        }

        Text("Галерея (${items.size})", fontWeight = FontWeight.SemiBold)
        if (items.isEmpty()) {
            Text(
                "Медиа-сейф пуст. Импортируйте фото или видео — они будут зашифрованы в .vcm.",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        items.forEach { m ->
            MediaCard(
                m = m,
                preview = previews[m.id],
                onPlay = {
                    playerId = m.id
                    session.pause("video")
                    vm.notify("Просмотр видео: автоблокировка на паузе")
                },
                onDelete = { vm.deleteMedia(m.id) },
            )
        }
    }
}

@Composable
private fun MediaCard(
    m: FfiMediaMeta,
    preview: ByteArray?,
    onPlay: () -> Unit,
    onDelete: () -> Unit,
) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Row(
            Modifier.fillMaxWidth().padding(10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            val bmp = remember(preview) { preview?.let { runCatching { BitmapFactory.decodeByteArray(it, 0, it.size) }.getOrNull() } }
            if (bmp != null) {
                Image(bitmap = bmp.asImageBitmap(), contentDescription = null, modifier = Modifier.size(56.dp))
            } else {
                Box(
                    Modifier.size(56.dp).background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(if (m.kind == "video") "▶" else "▣", color = MaterialTheme.colorScheme.primary, fontSize = 22.sp)
                }
            }
            Column(Modifier.weight(1f)) {
                Text(m.id.take(8) + "…", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                Text(
                    "${if (m.kind == "video") "Видео" else "Фото"} · ${"%.2f".format(
                        m.originalSize.toDouble() / 1024.0 / 1024.0,
                    )} МБ · чанков: ${m.chunkCount}",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (m.kind == "video") TextButton(onClick = onPlay) { Text("Смотреть") }
            TextButton(onClick = onDelete) { Text("Удалить", color = MaterialTheme.colorScheme.error) }
        }
    }
}

@OptIn(UnstableApi::class)
@Composable
private fun VcmPlayer(
    mediaId: String,
    context: Context,
) {
    val exo =
        remember(mediaId) {
            val dataSourceFactory = DefaultDataSource.Factory(context, EncryptedVcmDataSource.Factory(context))
            ExoPlayer
                .Builder(context)
                .setMediaSourceFactory(DefaultMediaSourceFactory(dataSourceFactory))
                .build()
                .apply {
                    setMediaItem(MediaItem.fromUri("vcm://$mediaId"))
                    prepare()
                    playWhenReady = true
                }
        }
    DisposableEffect(mediaId) {
        onDispose { exo.release() }
    }
    AndroidView(
        factory = { ctx -> PlayerView(ctx).apply { player = exo } },
        modifier = Modifier.fillMaxWidth().height(240.dp),
    )
}

// ===================== Синхронизация и устройства =====================

@Composable
fun SyncPanel(
    vm: VaultViewModel,
    context: Context,
) {
    val scope = rememberCoroutineScope()
    val file = remember { File(context.filesDir, "trusted_peers.json") }
    var policy by remember { mutableStateOf(SyncPolicy()) }
    var reach by remember { mutableStateOf(TransportReachability(wifi = true, bluetooth = true)) }
    var decisions by remember { mutableStateOf<List<Pair<String, String>>>(emptyList()) }
    var loaded by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (file.exists()) {
            runCatching { SyncPolicy.fromJson(file.readText()) }.onSuccess { policy = it }
        }
        loaded = true
    }

    if (!loaded) return
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Устройства и синхронизация", fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(
            "Zero-Knowledge: передаются только зашифрованные .kdbx/.vcm/.vct + mTLS. Smart Transport Fallback: Wi-Fi → Bluetooth RFCOMM → Мобильная сеть (VPN/WebDAV/P2P).",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            AssistChip(onClick = { policy = policy.copy(mode = SyncMode.ALL) }, label = {
                Text(
                    if (policy.mode ==
                        SyncMode.ALL
                    ) {
                        "● На все устройства"
                    } else {
                        "○ На все устройства"
                    },
                )
            })
            AssistChip(onClick = { policy = policy.copy(mode = SyncMode.SELECTED) }, label = {
                Text(
                    if (policy.mode ==
                        SyncMode.SELECTED
                    ) {
                        "● По выбору"
                    } else {
                        "○ По выбору"
                    },
                )
            })
        }
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Мобильный трафик", fontWeight = FontWeight.SemiBold)
                ToggleRow("Пароли (KDBX) по мобильной сети", policy.policy.allowKdbxOverCellular) {
                    policy = policy.copy(policy = policy.policy.copy(allowKdbxOverCellular = it))
                }
                ToggleRow("Медиа-сейф по мобильной сети (по умолчанию ВЫКЛ)", policy.policy.allowMediaOverCellular) {
                    policy = policy.copy(policy = policy.policy.copy(allowMediaOverCellular = it))
                }
                ToggleRow("Медиа-сейф по Bluetooth (по умолчанию ВЫКЛ)", policy.policy.allowMediaOverBluetooth) {
                    policy = policy.copy(policy = policy.policy.copy(allowMediaOverBluetooth = it))
                }
            }
        }

        Text("Доверенные устройства (${policy.peers.size})", fontWeight = FontWeight.SemiBold)
        policy.peers.forEachIndexed { idx, peer ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
                Column(Modifier.fillMaxWidth().padding(10.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = if (policy.mode == SyncMode.ALL) peer.enabled else peer.selected,
                            onCheckedChange = { checked ->
                                policy =
                                    if (policy.mode == SyncMode.ALL) {
                                        policy.copy(peers = policy.peers.toMutableList().also { it[idx] = peer.copy(enabled = checked) })
                                    } else {
                                        SyncPolicy(
                                            policy.mode,
                                            policy.policy,
                                            policy.peers.toMutableList().also {
                                                it[idx] =
                                                    peer.copy(selected = checked)
                                            },
                                            policy.webdavProfiles,
                                        )
                                    }
                            },
                        )
                        Column(Modifier.weight(1f)) {
                            Text(peer.deviceName, fontWeight = FontWeight.SemiBold)
                            Text(
                                "LAN: ${peer.transports.lanHosts.joinToString(
                                    ",",
                                ).ifBlank {
                                    "—"
                                }}:${peer.transports.lanPort} · BT: ${peer.transports.btMac ?: "—"} · VPN: ${peer.transports.vpnHost ?: "—"}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                    ToggleRow("Синхронизировать Медиа-сейф с этим устройством", peer.syncMedia) { checked ->
                        policy = policy.copy(peers = policy.peers.toMutableList().also { it[idx] = peer.copy(syncMedia = checked) })
                    }
                    Text(
                        "Базы: ${peer.syncVaults.joinToString(
                            ", ",
                        ).ifBlank { "все" }} · последняя синхронизация: ${peer.lastSyncUtc ?: "—"}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                policy =
                    policy.copy(
                        peers =
                            (
                                policy.peers +
                                    TrustedPeer(
                                        deviceId = "pc-${policy.peers.size + 1}",
                                        deviceName = "Ноутбук (пример)",
                                        platform = "windows",
                                        certSha256 = "00".repeat(32),
                                        transports =
                                            com.thodstein.vaultcore.sync.PeerTransports(
                                                lanHosts = listOf("192.168.1.45"),
                                                btMac = "AA:BB:CC:DD:EE:FF",
                                                vpnHost = "10.8.0.2",
                                            ),
                                        syncVaults = listOf("vault.kdbx"),
                                        syncMedia = true,
                                    )
                            ).toMutableList(),
                    )
            }) { Text("+ Устройство") }
            Button(onClick = {
                runCatching { file.writeText(policy.toJson()) }.onSuccess { vm.notify("trusted_peers.json сохранён") }
            }) { Text("Сохранить реестр") }
        }

        Text("Smart Transport Fallback", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            ToggleChip("Wi-Fi", reach.wifi) { reach = reach.copy(wifi = it) }
            ToggleChip("BT", reach.bluetooth) { reach = reach.copy(bluetooth = it) }
            ToggleChip("VPN", reach.vpn) { reach = reach.copy(vpn = it) }
            ToggleChip("WebDAV", reach.webdav) { reach = reach.copy(webdav = it) }
            ToggleChip("iroh", reach.iroh) { reach = reach.copy(iroh = it) }
        }
        Button(onClick = {
            val result = mutableListOf<Pair<String, String>>()
            for (p in policy.effectivePeers()) {
                val kdbx =
                    when (val r = policy.selectTransport(p, null, false, reach)) {
                        is TransportResult.Chosen -> r.transport.wire
                        is TransportResult.Denied -> "нет (${r.reason})"
                    }
                val media =
                    if (p.syncMedia) {
                        when (val r = policy.selectTransport(p, null, true, reach)) {
                            is TransportResult.Chosen -> r.transport.wire
                            is TransportResult.Denied -> "недоступно (${r.reason})"
                        }
                    } else {
                        "выключено"
                    }
                result.add(p.deviceName to "KDBX → $kdbx; медиа → $media")
            }
            decisions = result
        }) { Text("Рассчитать план синхронизации") }
        decisions.forEach { (name, decision) ->
            Text("• $name: $decision", style = MaterialTheme.typography.bodySmall)
        }
        Text(
            "Реализованные каналы: Wi-Fi/VPN mTLS c pinning cert_sha256 (SyncHttpClient /status /pull /push 409→merge), Bluetooth RFCOMM SPP с VCBT-фреймингом и E2E-шифрованием в core-rust, WebDAV-профили. " +
                "Резерв: USB adb reverse, Syncthing FileWatcher, холодный бэкап на OTG.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            "Сейчас открыто: ${policy.effectivePeers().size} целей (режим ${policy.mode.wire}); Bluetooth разрешения: ${if (ContextCompat.checkSelfPermission(
                    context,
                    Manifest.permission.BLUETOOTH_CONNECT,
                ) == PackageManager.PERMISSION_GRANTED
            ) {
                "есть"
            } else {
                "нет — включите в чек-листе настроек"
            }}",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary,
        )
        scope.hashCode()
    }
}

@Composable
private fun ToggleRow(
    label: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(label, modifier = Modifier.weight(1f), style = MaterialTheme.typography.bodySmall)
        Switch(checked = checked, onCheckedChange = onChange)
    }
}

@Composable
private fun ToggleChip(
    label: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
) {
    AssistChip(onClick = { onChange(!checked) }, label = { Text((if (checked) "● " else "○ ") + label) })
}

// ===================== OCR (текст + камера) =====================

@Composable
fun OcrPanel(
    vm: VaultViewModel,
    activity: FragmentActivity,
    pendingText: String?,
) {
    val context = activity.applicationContext
    var text by remember { mutableStateOf("") }
    var candidates by remember { mutableStateOf<List<FfiOcrCandidate>>(emptyList()) }
    var showCamera by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val engine = remember { OcrEngine(context) }

    LaunchedEffect(pendingText) {
        if (pendingText != null) {
            text = pendingText
            candidates = VaultRepository.parseOcr(pendingText)
            vm.consumePendingOcrText()
        }
    }

    val camPermission =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (granted) showCamera = true else vm.notify("Без разрешения камеры онлайн-OCR недоступен")
        }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Офлайн-OCR → поля KDBX_SCHEMA", fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(
            "Карты (Луна), паспорт РФ/MRZ (ICAO 9303), СНИЛС/ИНН (контрольные суммы), ВУ, реквизиты, Wi-Fi наклейки, логины/URL/пароли, 2FA recovery-коды. 0 байт в интернет.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { camPermission.launch(Manifest.permission.CAMERA) }) { Text("Камера «онлайн» (PP-OCRv4)") }
            OutlinedButton(onClick = {
                scope.launch {
                    val list = VaultRepository.parseOcr(text)
                    candidates = list
                    status = if (list.isEmpty()) "Реквизиты не найдены — проверьте текст" else "Найдено кандидатов: ${list.size}"
                }
            }, enabled = text.isNotBlank()) { Text("Разобрать текст") }
        }
        if (!vm.cameraOcrAvailable) {
            Text(
                "Модели PP-OCRv4 не найдены в assets/ocr этого APK (переменная сборки). QR/штрихкоды работают всегда; запустите scripts/fetch-ocr-models.ps1 для вшивания моделей (~12–15 МБ).",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.tertiary,
            )
        }
        if (status.isNotEmpty()) Text(status, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
        OutlinedTextField(
            value = text,
            onValueChange = { text = it },
            label = { Text("Текст с изображения / буфера") },
            modifier = Modifier.fillMaxWidth().height(150.dp),
        )
        candidates.forEach { c ->
            Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
                Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(c.title, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                        Text(
                            c.confidence,
                            style = MaterialTheme.typography.labelSmall,
                            color =
                                if (c.confidence ==
                                    "validated"
                                ) {
                                    MaterialTheme.colorScheme.primary
                                } else {
                                    MaterialTheme.colorScheme.tertiary
                                },
                        )
                    }
                    Text(
                        "${c.docType} → ${c.entryType}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    c.fields.forEach { (k, v) ->
                        Text("$k: $v", style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace)
                    }
                    if (c.warnings.isNotEmpty()) {
                        Text(
                            c.warnings.joinToString("; "),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    }
                    Button(onClick = {
                        val f = c.fields
                        vm.createEntry(
                            title = c.title,
                            username = f["UserName"] ?: "",
                            password = f["Password"] ?: "",
                            url = f["URL"] ?: "",
                            notes = f["Notes"] ?: f.entries.joinToString("\n") { "${it.key}: ${it.value}" },
                            entryType = c.entryType,
                            groupPath = listOf("OCR"),
                        )
                    }) { Text("Создать запись") }
                }
            }
        }
    }

    if (showCamera) {
        CameraOcrDialog(
            context = context,
            engine = engine,
            onDismiss = { showCamera = false },
            onRecognized = { recognized ->
                text = recognized
                showCamera = false
                scope.launch { candidates = VaultRepository.parseOcr(recognized) }
            },
        )
    }
}

@Composable
private fun CameraOcrDialog(
    context: Context,
    engine: OcrEngine,
    onDismiss: () -> Unit,
    onRecognized: (String) -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var lastText by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Камера OCR (офлайн)") },
        text = {
            Column {
                AndroidView(
                    modifier = Modifier.fillMaxWidth().height(320.dp),
                    factory = { ctx ->
                        val previewView = PreviewView(ctx)
                        val future = ProcessCameraProvider.getInstance(ctx)
                        future.addListener({
                            runCatching {
                                val provider = future.get()
                                val preview = Preview.Builder().build().also { it.setSurfaceProvider(previewView.surfaceProvider) }
                                val analysis =
                                    ImageAnalysis
                                        .Builder()
                                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                        .build()
                                        .also {
                                            it.setAnalyzer(
                                                ContextCompat.getMainExecutor(ctx),
                                                OcrAnalyzer(engine) { recognized, _ -> lastText = recognized },
                                            )
                                        }
                                provider.unbindAll()
                                provider.bindToLifecycle(lifecycleOwner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                            }
                        }, ContextCompat.getMainExecutor(ctx))
                        previewView
                    },
                )
                Spacer(Modifier.height(8.dp))
                Text(
                    lastText.ifBlank {
                        "Наведите камеру на документ, карту или наклейку Wi-Fi…"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    maxLines = 4,
                )
            }
        },
        confirmButton = {
            Button(
                onClick = { if (lastText.isNotBlank()) onRecognized(lastText) },
                enabled = lastText.isNotBlank(),
            ) { Text("Использовать текст") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Закрыть") } },
    )
}

// ===================== Настройки, Onboarding Checklist, обновления =====================

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsPanel(
    vm: VaultViewModel,
    activity: FragmentActivity,
    context: Context,
) {
    val scope = rememberCoroutineScope()
    var masterPassword by remember { mutableStateOf("") }
    var biometricEnrolled by remember { mutableStateOf(BiometricUnlock.isEnrolled(context)) }
    var updateStatus by remember { mutableStateOf("") }
    var updateInfo by remember { mutableStateOf<Updater.UpdateInfo?>(null) }
    var busyUpdate by remember { mutableStateOf(false) }
    val bluetoothPerms =
        rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { result ->
            vm.notify(if (result.values.all { it }) "Bluetooth-разрешения выданы" else "Bluetooth-разрешения не выданы")
        }

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Настройки", fontSize = 20.sp, fontWeight = FontWeight.Bold)

        Text("Темы", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ThemeMode.entries.forEach { mode ->
                AssistChip(
                    onClick = { vm.setTheme(mode) },
                    label = {
                        Text(
                            (if (vm.themeMode == mode) "● " else "○ ") +
                                when (mode) {
                                    ThemeMode.LIGHT -> "Светлая"
                                    ThemeMode.DARK -> "Тёмная"
                                    ThemeMode.AMOLED -> "AMOLED"
                                },
                        )
                    },
                )
            }
        }

        Text("Автоблокировка при бездействии: ${vm.autoLockSeconds} с", fontWeight = FontWeight.SemiBold)
        Slider(
            value = vm.autoLockSeconds.toFloat(),
            onValueChange = { vm.setAutoLock(it.toInt()) },
            valueRange = 15f..600f,
            steps = 10,
        )
        Text(
            "Умная пауза: таймер останавливается при просмотре видео, импорте/шифровании медиа и синхронизации; при сворачивании, выключении экрана и Flip-to-Lock блокировка мгновенная и безусловная.",
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )

        Text("Биометрия (BiometricPrompt + AndroidKeyStore CryptoObject)", fontWeight = FontWeight.SemiBold)
        if (!biometricEnrolled) {
            OutlinedTextField(
                value = masterPassword,
                onValueChange = { masterPassword = it },
                label = { Text("Мастер-пароль для включения быстрой разблокировки") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions =
                    androidx.compose.foundation.text
                        .KeyboardOptions(keyboardType = KeyboardType.Password),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Button(enabled = masterPassword.isNotEmpty(), onClick = {
                BiometricUnlock.enroll(activity, VaultRepository.vaultPath ?: "", masterPassword) { res ->
                    res
                        .onSuccess {
                            biometricEnrolled = true
                            masterPassword = ""
                            vm.notify("Биометрическая разблокировка включена")
                        }.onFailure { vm.lastError = it.message }
                }
            }) { Text("Включить биометрическую разблокировку") }
        } else {
            OutlinedButton(onClick = {
                BiometricUnlock.disable(context)
                biometricEnrolled = false
                vm.notify("Биометрическая разблокировка отключена")
            }) { Text("Отключить биометрическую разблокировку") }
        }

        Text("Мастер первичной настройки прав (Android / Huawei EMUI)", fontWeight = FontWeight.SemiBold)
        OnboardingChecklist(vm, context, onRequestBluetooth = {
            bluetoothPerms.launch(arrayOf(Manifest.permission.BLUETOOTH_CONNECT, Manifest.permission.BLUETOOTH_SCAN))
        })

        Text("Автообновление (GitHub Releases latest.json)", fontWeight = FontWeight.SemiBold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(enabled = !busyUpdate, onClick = {
                busyUpdate = true
                updateStatus = "Проверка обновлений…"
                scope.launch {
                    val res = withContext(Dispatchers.IO) { Updater.check() }
                    busyUpdate = false
                    res
                        .onSuccess { info ->
                            updateInfo = info
                            updateStatus =
                                if (info ==
                                    null
                                ) {
                                    "У вас последняя версия (${Updater.currentVersion()})"
                                } else {
                                    "Доступна версия ${info.version} (${info.sha256.take(12)}…)"
                                }
                        }.onFailure { updateStatus = "Ошибка проверки: ${it.message}" }
                }
            }) { Text("Проверить обновления") }
            if (updateInfo != null) {
                Button(enabled = !busyUpdate, onClick = {
                    val info = updateInfo ?: return@Button
                    busyUpdate = true
                    scope.launch {
                        val res =
                            withContext(Dispatchers.IO) {
                                runCatching {
                                    Updater.backupVault(context)
                                    val apk = Updater.downloadAndVerify(context, info) { p -> updateStatus = "Загрузка $p%" }.getOrThrow()
                                    Updater.installApk(context, apk)
                                }
                            }
                        busyUpdate = false
                        updateStatus =
                            res.fold(
                                { "APK проверен по SHA-256, бэкап vault.kdbx создан. Установка запущена." },
                                { "Ошибка: ${it.message}" },
                            )
                    }
                }) { Text("Скачать и установить") }
            }
        }
        if (updateStatus.isNotEmpty()) {
            Text(
                updateStatus,
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
            )
        }

        Text("Защита", fontWeight = FontWeight.SemiBold)
        Text(
            "• FLAG_SECURE включён\n• EXTRA_IS_SENSITIVE для буфера обмена + автоочистка 20 с\n• TYPE_TEXT_FLAG_NO_SUGGESTIONS (парольные поля)\n• Медиа-сейф: .nomedia, private filesDir, Duress-изоляция каталогов\n• Бэкапы vault.kdbx перед обновлением/синхронизацией (ротация 5)",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Button(onClick = { vm.lock() }) { Text("Заблокировать сейчас") }
    }
}

@Composable
private fun OnboardingChecklist(
    vm: VaultViewModel,
    context: Context,
    onRequestBluetooth: () -> Unit,
) {
    val pkg = context.packageName
    val autoLocked = remember { mutableStateOf(false) }
    val autofillEnabled =
        remember {
            Settings.Secure
                .getString(context.contentResolver, "autofill_service")
                ?.startsWith(pkg.replace(".debug", "")) == true ||
                Settings.Secure.getString(context.contentResolver, "autofill_service")?.contains(pkg) == true
        }
    val accessibilityEnabled =
        VaultAccessibilityService.isEnabled() ||
            (Settings.Secure.getString(context.contentResolver, Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES)?.contains(pkg) == true)
    val overlayEnabled = Settings.canDrawOverlays(context)
    val batteryExempt =
        remember {
            val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
            pm.isIgnoringBatteryOptimizations(pkg)
        }
    val installEnabled = context.packageManager.canRequestPackageInstalls()
    val btEnabled =
        ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED
    val credentialApi = CredentialSupport.isAvailable()

    fun openSettings(
        intent: Intent,
        fallback: Intent = Intent(Settings.ACTION_SETTINGS),
    ) {
        runCatching { context.startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
            .onFailure { runCatching { context.startActivity(fallback.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } }
    }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        OnboardingRow("1. Автозаполнение (AutofillService)", autofillEnabled, "Открыть настройки автозаполнения") {
            openSettings(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$pkg")))
        }
        OnboardingRow("2. Специальные возможности (резервный эшелон)", accessibilityEnabled, "Открыть Accessibility") {
            openSettings(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS))
        }
        OnboardingRow("3. Draw-Over (поверх других приложений)", overlayEnabled, "Разрешить поверх окон") {
            openSettings(Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION, Uri.parse("package:$pkg")))
        }
        OnboardingRow("4. Батарея: без оптимизации + ручной запуск EMUI", batteryExempt, "Исключить из оптимизации") {
            openSettings(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$pkg")))
        }
        OutlinedButton(onClick = {
            // Huawei EMUI / HarmonyOS: Ручное управление запуском (App Launch).
            val emui =
                Intent().setClassName(
                    "com.huawei.systemmanager",
                    "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity",
                )
            val fallback = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg"))
            openSettings(emui, fallback)
        }, modifier = Modifier.fillMaxWidth()) { Text("EMUI: Ручное управление запуском (App Launch)") }
        OnboardingRow("5. Установка неизвестных APK (обновления)", installEnabled, "Разрешить установку обновлений") {
            openSettings(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:$pkg")))
        }
        OnboardingRow("6. Bluetooth-разрешения (RFCOMM-синхронизация)", btEnabled, "Запросить BLUETOOTH_CONNECT/SCAN") {
            onRequestBluetooth()
        }
        Text(
            if (credentialApi) {
                "7. Credential Manager API: доступен (Android 14+) — Passkeys KPEX_PASSKEY_* активны"
            } else {
                "7. Credential Manager API недоступен на устройстве — используется AutofillService (безопасно для EMUI/HarmonyOS)"
            },
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary,
        )
        if (autoLocked.value) {
            Text(
                "Перепроверьте статусы после возвращения из настроек.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
    vm.hashCode()
}

@Composable
private fun OnboardingRow(
    title: String,
    granted: Boolean,
    actionLabel: String,
    onAction: () -> Unit,
) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
        Column(Modifier.fillMaxWidth().padding(10.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(if (granted) "✅" else "⏳", modifier = Modifier.padding(end = 8.dp))
                Text(title, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Text(
                    if (granted) "готово" else "требуется",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (granted) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.tertiary,
                )
            }
            if (!granted) {
                TextButton(onClick = onAction, contentPadding = PaddingValues(horizontal = 4.dp)) { Text(actionLabel) }
            }
        }
    }
}
