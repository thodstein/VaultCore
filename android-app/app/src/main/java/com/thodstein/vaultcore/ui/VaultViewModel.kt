package com.thodstein.vaultcore.ui

import android.app.Application
import android.content.Context
import android.net.Uri
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.ocr.OcrEngine
import com.thodstein.vaultcore.security.VaultSession
import com.thodstein.vaultcore.ui.theme.ThemeMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.core_rust.FfiEntry
import uniffi.core_rust.FfiMediaMeta
import uniffi.core_rust.FfiVaultInfo
import java.io.File

class VaultViewModel(
    application: Application,
) : AndroidViewModel(application) {
    val session = VaultSession { VaultRepository.lock() }
    val entries: StateFlow<List<FfiEntry>> = VaultRepository.entries
    val groups = VaultRepository.groups
    val isOpen = VaultRepository.isOpen

    private val prefs = application.getSharedPreferences("vaultcore_ui", Context.MODE_PRIVATE)

    var themeMode by mutableStateOf(
        runCatching { ThemeMode.valueOf(prefs.getString("theme", ThemeMode.DARK.name) ?: "DARK") }.getOrDefault(ThemeMode.DARK),
    )
        private set

    var autoLockSeconds by mutableStateOf(prefs.getInt("autolock_seconds", 120))
        private set

    var faviconsEnabled by mutableStateOf(prefs.getBoolean("favicons", true))
        private set

    fun updateFaviconsEnabled(value: Boolean) {
        faviconsEnabled = value
        prefs.edit().putBoolean("favicons", value).apply()
    }

    var lastError by mutableStateOf<String?>(null)
    var lastNotice by mutableStateOf<String?>(null)
    private var failedUnlockAttempts = 0
    private var unlockLockedUntilMs = 0L

    private val _pendingOcrText = MutableStateFlow<String?>(null)
    val pendingOcrText: StateFlow<String?> = _pendingOcrText

    private val _mediaItems = MutableStateFlow<List<FfiMediaMeta>>(emptyList())
    val mediaItems: StateFlow<List<FfiMediaMeta>> = _mediaItems

    private val _pendingMediaUris = MutableStateFlow<List<String>>(emptyList())
    val pendingMediaUris: StateFlow<List<String>> = _pendingMediaUris

    val cameraOcrAvailable: Boolean by lazy { OcrEngine(application).isAvailable() }

    init {
        VaultRepository.init(application)
        session.autoLockSeconds = autoLockSeconds
        session.start(viewModelScope)
    }

    fun setTheme(mode: ThemeMode) {
        themeMode = mode
        prefs.edit().putString("theme", mode.name).apply()
    }

    fun setAutoLock(seconds: Int) {
        autoLockSeconds = seconds.coerceIn(15, 900)
        session.autoLockSeconds = autoLockSeconds
        prefs.edit().putInt("autolock_seconds", autoLockSeconds).apply()
    }

    fun notify(message: String) {
        lastNotice = message
    }

    fun clearError() {
        lastError = null
    }

    fun unlock(
        path: String,
        password: String,
        onDone: (Boolean) -> Unit = {},
    ) {
        val now = System.currentTimeMillis()
        if (now < unlockLockedUntilMs) {
            val wait = ((unlockLockedUntilMs - now) / 1000L) + 1
            lastError = "Слишком много неверных попыток входа. Подождите $wait с"
            onDone(false)
            return
        }
        viewModelScope.launch {
            VaultRepository.open(path, password).fold(
                onSuccess = {
                    failedUnlockAttempts = 0
                    unlockLockedUntilMs = 0L
                    VaultRepository.rememberVaultPath(getApplication(), path)
                    session.unlock()
                    lastError = null
                    onDone(true)
                },
                onFailure = {
                    failedUnlockAttempts++
                    if (failedUnlockAttempts >= 5) {
                        val waitMs = minOf(300_000L, 15_000L * (1L shl (failedUnlockAttempts - 5).coerceAtMost(4)))
                        unlockLockedUntilMs = System.currentTimeMillis() + waitMs
                        lastError = "Слишком много неверных попыток. Вход заблокирован на ${waitMs / 1000} с"
                    } else {
                        lastError = it.message ?: "Не удалось открыть хранилище"
                    }
                    onDone(false)
                },
            )
        }
    }

    fun createVault(
        path: String,
        password: String,
        onDone: (Boolean) -> Unit = {},
    ) {
        viewModelScope.launch {
            VaultRepository.create(path, password).fold(
                onSuccess = {
                    VaultRepository.rememberVaultPath(getApplication(), path)
                    session.unlock()
                    lastError = null
                    onDone(true)
                },
                onFailure = {
                    lastError = it.message ?: "Не удалось создать хранилище"
                    onDone(false)
                },
            )
        }
    }

    fun lock() {
        if (session.locked.value) return
        session.lockNow()
    }

    fun refreshEntries() {
        viewModelScope.launch { VaultRepository.refresh() }
    }

    fun createEntry(
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        entryType: String,
        groupPath: List<String>,
        onDone: () -> Unit = {},
    ) {
        viewModelScope.launch {
            VaultRepository.createEntry(title, username, password, url, notes, entryType, groupPath).fold(
                onSuccess = {
                    notify("Запись создана")
                    onDone()
                },
                onFailure = { lastError = it.message },
            )
        }
    }

    fun createFromTemplate(
        fields: Map<String, String>,
        entryType: String,
        tags: List<String> = listOf("шаблон"),
    ) {
        viewModelScope.launch {
            val merged = LinkedHashMap(fields)
            VaultRepository.createEntryWithFields(merged, entryType, listOf("Шаблоны")).fold(
                onSuccess = {
                    notify("Запись создана из шаблона (${tags.joinToString(", ")})")
                },
                onFailure = { lastError = it.message },
            )
        }
    }

    fun createEntryWithOtp(
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        otp: String,
    ) {
        viewModelScope.launch {
            val fields = mutableMapOf<String, String>()
            fields["Title"] = title
            if (username.isNotEmpty()) fields["UserName"] = username
            if (password.isNotEmpty()) fields["Password"] = password
            if (url.isNotEmpty()) fields["URL"] = url
            if (notes.isNotEmpty()) fields["Notes"] = notes
            if (otp.isNotBlank()) fields["otp"] = otp
            VaultRepository.createEntryWithFields(fields, "login", emptyList()).fold(
                onSuccess = { notify("Запись создана") },
                onFailure = { lastError = it.message },
            )
        }
    }

    fun updateEntry(
        entry: FfiEntry,
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        otp: String = entry.otp,
        onDone: () -> Unit = {},
    ) {
        viewModelScope.launch {
            val fields =
                mapOf(
                    "Title" to title,
                    "UserName" to username,
                    "Password" to password,
                    "URL" to url,
                    "Notes" to notes,
                    "otp" to otp,
                )
            VaultRepository.updateEntryWithFields(entry.uuid, fields, entry.entryType.ifBlank { "login" }).fold(
                onSuccess = {
                    notify("Запись обновлена")
                    onDone()
                },
                onFailure = { lastError = it.message },
            )
        }
    }

    fun deleteEntry(uuid: String) {
        viewModelScope.launch {
            VaultRepository.deleteEntry(uuid).onFailure { lastError = it.message }
        }
    }

    fun setPendingOcrText(text: String) {
        _pendingOcrText.value = text
    }

    fun consumePendingOcrText() {
        _pendingOcrText.value = null
    }

    fun setPendingMediaUris(uris: List<String>) {
        _pendingMediaUris.value = uris
    }

    /**
     * Импорт фото/видео из content:// в Медиа-сейф (Zero-Trace):
     * фото перекодируется в WebP без EXIF/GPS (в RAM), видео шифруется потоково в `.vcm`.
     * При deleteOriginal=true оригинал удаляется из галереи после успешного шифрования.
     */
    fun importMediaUri(
        uri: Uri,
        kind: String,
        deleteOriginal: Boolean = false,
        onDone: (Boolean) -> Unit = {},
    ) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            session.pause("media_import")
            try {
                val result =
                    withContext(Dispatchers.IO) {
                        runCatching {
                            val res =
                                com.thodstein.vaultcore.media.MediaImporter
                                    .importUri(app, uri, kind)
                            var deleted = false
                            if (deleteOriginal) {
                                deleted =
                                    com.thodstein.vaultcore.media.MediaImporter
                                        .deleteOriginalDirect(app, uri)
                            }
                            res to deleted
                        }
                    }
                result.fold(
                    onSuccess = { (res, deleted) ->
                        val meta = res.meta
                        val cleanNote = if (kind == "photo") ", EXIF/GPS очищены (WebP)" else ""
                        val delNote =
                            when {
                                !deleteOriginal -> ""
                                deleted -> ", оригинал удалён из галереи"
                                else -> ", оригинал не удалён (нужно подтверждение MediaStore)"
                            }
                        notify("Зашифровано в Медиа-сейф: ${meta.originalSize} байт$cleanNote$delNote")
                        refreshMedia()
                        onDone(true)
                    },
                    onFailure = {
                        lastError = "Импорт в Медиа-сейф: ${it.message}"
                        onDone(false)
                    },
                )
            } finally {
                session.resume("media_import")
            }
        }
    }

    fun refreshMedia() {
        val app = getApplication<Application>()
        viewModelScope.launch {
            VaultRepository
                .mediaList(app)
                .onSuccess { _mediaItems.value = it }
                .onFailure { lastError = it.message }
        }
    }

    fun deleteMedia(id: String) {
        val app = getApplication<Application>()
        viewModelScope.launch {
            VaultRepository
                .mediaRemove(app, id)
                .onSuccess {
                    notify("Медиа-блоб удалён")
                    refreshMedia()
                }.onFailure { lastError = it.message }
        }
    }

    fun consumePendingMediaUris() {
        val uris = _pendingMediaUris.value
        if (uris.isEmpty()) return
        _pendingMediaUris.value = emptyList()
        val app = getApplication<Application>()
        for (u in uris) {
            val uri = Uri.parse(u)
            val kind = if (app.contentResolver.getType(uri)?.startsWith("video") == true) "video" else "photo"
            importMediaUri(uri, kind)
        }
    }

    fun importExternalMedia(
        path: String,
        kind: String,
    ) {
        val file = File(path)
        if (file.exists()) importMediaUri(Uri.fromFile(file), kind)
    }

    fun openLocalVaultInfo(): FfiVaultInfo? = VaultRepository.lastInfo

    @Suppress("unused")
    private fun unusedSnackbarRef(s: SnackbarHostState) = s
}
