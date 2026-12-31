package com.thodstein.vaultcore.data

import android.content.Context
import android.content.SharedPreferences
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.withContext
import uniffi.core_rust.FfiAttachmentInfo
import uniffi.core_rust.FfiEntry
import uniffi.core_rust.FfiGroup
import uniffi.core_rust.FfiMediaLabels
import uniffi.core_rust.FfiMediaMeta
import uniffi.core_rust.FfiMediaWriter
import uniffi.core_rust.FfiMergeStats
import uniffi.core_rust.FfiVaultInfo
import uniffi.core_rust.VaultCoreEngine
import uniffi.core_rust.entryTemplatesJson
import uniffi.core_rust.mediaClearPreviews
import uniffi.core_rust.mediaEncryptBytes
import uniffi.core_rust.mediaEncryptFile
import uniffi.core_rust.mediaGetLabels
import uniffi.core_rust.mediaGetPreview
import uniffi.core_rust.mediaList
import uniffi.core_rust.mediaPutPreview
import uniffi.core_rust.mediaReadRange
import uniffi.core_rust.mediaRemove
import uniffi.core_rust.mediaSetLabels
import uniffi.core_rust.mediaStorageStatsJson
import uniffi.core_rust.shamirSplit2Of3
import uniffi.core_rust.shareOnceCreate
import uniffi.core_rust.shareOnceOpen
import uniffi.core_rust.totpCode
import uniffi.core_rust.yubikeyCompositeComponent as rustYubikeyComposite
import uniffi.core_rust.yubikeyDecryptOtp as rustYubikeyDecrypt
import uniffi.core_rust.yubikeyHmacApdu as rustYubikeyHmacApdu
import uniffi.core_rust.yubikeyParseHmacResponse as rustYubikeyParseHmac
import uniffi.core_rust.yubikeyParseOtp as rustYubikeyParse
import uniffi.core_rust.yubikeySelectApdu as rustYubikeySelectApdu
import java.io.File
import java.security.SecureRandom
import uniffi.core_rust.mediaWriterStart as rustMediaWriterStart
import uniffi.core_rust.shamirCombine as rustShamirCombine

/**
 * Репозиторий данных VaultCore для Android.
 * Всё шифрование/CRUD/слияние/OCR-парсинг/Медиа-сейф выполняет Rust-ядро через UniFFI.
 */
object VaultRepository {
    private val engine = VaultCoreEngine()

    private val _isOpen = MutableStateFlow(false)
    val isOpen: StateFlow<Boolean> = _isOpen

    private val _entries = MutableStateFlow<List<FfiEntry>>(emptyList())
    val entries: StateFlow<List<FfiEntry>> = _entries

    private val _groups = MutableStateFlow<List<FfiGroup>>(emptyList())
    val groups: StateFlow<List<FfiGroup>> = _groups

    @Volatile
    var vaultPath: String? = null
        private set

    @Volatile
    var lastInfo: FfiVaultInfo? = null
        private set

    private var prefs: SharedPreferences? = null

    fun init(context: Context) {
        if (prefs == null) {
            prefs = context.applicationContext.getSharedPreferences("vaultcore", Context.MODE_PRIVATE)
        }
    }

    fun defaultVaultPath(context: Context): String = File(context.filesDir, "vault.kdbx").absolutePath

    suspend fun open(
        path: String,
        password: String,
        keyfilePath: String? = null,
    ): Result<FfiVaultInfo> =
        withContext(Dispatchers.IO) {
            runCatching {
                engine.openVault(path, password, keyfilePath)
                vaultPath = path
                lastInfo = engine.vaultInfo()
                refreshInternal()
                _isOpen.value = true
                lastInfo!!
            }
        }

    suspend fun create(
        path: String,
        password: String,
        keyfilePath: String? = null,
    ): Result<FfiVaultInfo> =
        withContext(Dispatchers.IO) {
            runCatching {
                engine.createVault(path, password, keyfilePath)
                engine.openVault(path, password, keyfilePath)
                vaultPath = path
                lastInfo = engine.vaultInfo()
                _isOpen.value = true
                _entries.value = emptyList()
                _groups.value = emptyList()
                engine.vaultInfo()
            }
        }

    fun lock() {
        runCatching { engine.closeVault() }
        _isOpen.value = false
        _entries.value = emptyList()
        _groups.value = emptyList()
        lastInfo = null
    }

    private fun refreshInternal() {
        _entries.value = engine.listEntries()
        _groups.value = engine.listGroups()
        lastInfo = engine.vaultInfo()
    }

    suspend fun refresh(): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { refreshInternal() }
        }

    suspend fun search(query: String): List<FfiEntry> =
        withContext(Dispatchers.IO) {
            runCatching { engine.search(query) }.getOrDefault(emptyList())
        }

    suspend fun createEntry(
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        entryType: String = "login",
        groupPath: List<String> = emptyList(),
    ): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val uuid = engine.createEntry(title, username, password, url, notes, entryType, groupPath)
                runCatching { engine.save() }
                refreshInternal()
                uuid
            }
        }

    /** Создать запись с произвольными полями схемы KDBX (Passkeys, карты, документы). */
    suspend fun createEntryWithFields(
        fields: Map<String, String>,
        entryType: String?,
        groupPath: List<String> = emptyList(),
    ): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val uuid = engine.createEntryWithFields(fields, entryType, groupPath)
                refreshInternal()
                uuid
            }
        }

    suspend fun updateEntry(
        uuid: String,
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        entryType: String = "login",
    ): Result<Boolean> =
        withContext(Dispatchers.IO) {
            runCatching {
                val changed = engine.updateEntry(uuid, title, username, password, url, notes, entryType)
                runCatching { engine.save() }
                refreshInternal()
                changed
            }
        }

    /** Обновить запись произвольными полями (OTP, карты, документы), сохраняя остальные поля. */
    suspend fun updateEntryWithFields(
        uuid: String,
        fields: Map<String, String>,
        entryType: String?,
    ): Result<Boolean> =
        withContext(Dispatchers.IO) {
            runCatching {
                val changed = engine.updateEntryWithFields(uuid, fields, entryType)
                refreshInternal()
                changed
            }
        }

    suspend fun listAttachments(uuid: String): Result<List<FfiAttachmentInfo>> =
        withContext(Dispatchers.IO) {
            runCatching { engine.listAttachments(uuid) }
        }

    suspend fun addAttachment(
        uuid: String,
        name: String,
        data: ByteArray,
    ): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                engine.addAttachment(uuid, name, data)
                runCatching { engine.save() }
                refreshInternal()
            }
        }

    suspend fun getAttachment(
        uuid: String,
        name: String,
    ): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            runCatching { engine.getAttachment(uuid, name) }
        }

    suspend fun removeAttachment(
        uuid: String,
        name: String,
    ): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                engine.removeAttachment(uuid, name)
                runCatching { engine.save() }
                refreshInternal()
            }
        }

    suspend fun deleteEntry(uuid: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                engine.deleteEntry(uuid)
                refreshInternal()
            }
        }

    suspend fun save(): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { engine.save() }
        }

    /** Профиль Медиа-сейфа: при открытой ложной (Duress) базе реальный каталог скрыт. */
    fun mediaProfile(): String = if (lastInfo?.isDecoy == true) "decoy" else "real"

    fun mediaDir(): File {
        val profile = mediaProfile()
        val dirName = if (profile == "real") "media-vault" else "media-decoy-$profile"
        return File(vaultDir(), dirName)
    }

    fun isDecoy(): Boolean = lastInfo?.isDecoy == true

    /** Слить KDBX из байтов (pull/409 → merge), сохранить атомарно и обновить UI. */
    suspend fun mergeBytes(other: ByteArray): Result<FfiMergeStats> =
        withContext(Dispatchers.IO) {
            runCatching {
                val stats = engine.mergeBytes(other)
                refreshInternal()
                stats
            }
        }

    /** Текущая база в виде KDBX-байтов для push. */
    suspend fun exportBytes(): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            runCatching { engine.exportBytes() }
        }

    suspend fun createDecoyVault(decoyPassword: String): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching { engine.createDecoyVault(decoyPassword) }
        }

    suspend fun removeDecoyVault(): Result<Boolean> =
        withContext(Dispatchers.IO) {
            runCatching { engine.removeDecoyVault() }
        }

    suspend fun mergeFromFile(
        path: String,
        password: String,
    ): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val stats = engine.mergeFromFile(path, password)
                runCatching { engine.save() }
                refreshInternal()
                "добавлено: ${stats.entriesAdded}, обновлено: ${stats.entriesUpdated}, конфликтов сохранено в истории: ${stats.conflictsPreserved}, зомби удалено: ${stats.entriesRemovedZombie}"
            }
        }

    suspend fun generatePassword(
        length: Int = 20,
        symbols: Boolean = true,
        digits: Boolean = true,
    ): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching { engine.generatePassword(length.toUInt(), symbols, digits) }
        }

    suspend fun generatePassphrase(
        words: Int = 6,
        russian: Boolean = true,
    ): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching { engine.generatePassphrase(words.toUInt(), russian) }
        }

    suspend fun totp(
        uri: String,
        unixTime: Long = System.currentTimeMillis() / 1000,
    ): Result<Pair<String, Long>> =
        withContext(Dispatchers.IO) {
            runCatching {
                val code = totpCode(uri, unixTime.toULong())
                // Период по умолчанию 30 с; для Steam — 30 с; HOTP без периода.
                val period =
                    Regex("[?&]period=(\\d+)")
                        .find(uri)
                        ?.groupValues
                        ?.get(1)
                        ?.toLongOrNull() ?: 30L
                val remaining = period - (unixTime % period)
                code to remaining
            }
        }

    suspend fun parseOcr(text: String): List<uniffi.core_rust.FfiOcrCandidate> =
        withContext(Dispatchers.IO) {
            runCatching { engine.parseOcr(text) }.getOrDefault(emptyList())
        }

    suspend fun auditJson(): String =
        withContext(Dispatchers.IO) {
            runCatching { engine.auditJson() }.getOrElse { "{}" }
        }

    // ===================== Медиа-сейф (UniFFI → core-rust::media_vault) =====================

    fun vaultDir(): String {
        val p = vaultPath ?: return "/"
        return File(p).parentFile?.absolutePath ?: "/"
    }

    /** Ключ Медиа-сейфа: поле `VaultCore.MediaVault.MasterKey` из служебной записи или локальный fallback. */
    fun mediaMasterKeyHex(context: Context): String {
        val fromEntry =
            _entries.value
                .firstOrNull { it.entryType == "media_vault_config" }
                ?.fields
                ?.get("VaultCore.MediaVault.MasterKey")
                ?.takeIf { it.length == 64 }
        if (fromEntry != null) return fromEntry
        init(context)
        val p = prefs!!
        val keyName = "media_key_" + (vaultPath ?: "default").hashCode().toString(16)
        p.getString(keyName, null)?.let { if (it.length == 64) return it }
        val bytes = ByteArray(32)
        SecureRandom().nextBytes(bytes)
        val hex = bytes.joinToString("") { "%02x".format(it) }
        p.edit().putString(keyName, hex).apply()
        return hex
    }

    suspend fun mediaList(context: Context): Result<List<FfiMediaMeta>> =
        withContext(Dispatchers.IO) {
            runCatching { mediaList(vaultDir(), mediaMasterKeyHex(context), mediaProfile()) }
        }

    suspend fun mediaReadRange(
        context: Context,
        id: String,
        offset: Long,
        len: Int,
    ): ByteArray =
        withContext(Dispatchers.IO) {
            mediaReadRange(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, offset.toULong(), len.toUInt())
        }

    suspend fun mediaEncryptFile(
        context: Context,
        id: String,
        kind: String,
        sourcePath: String,
    ): Result<FfiMediaMeta> =
        withContext(Dispatchers.IO) {
            runCatching {
                mediaEncryptFile(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, kind, sourcePath)
            }
        }

    suspend fun mediaEncryptBytes(
        context: Context,
        id: String,
        kind: String,
        data: ByteArray,
    ): Result<FfiMediaMeta> =
        withContext(Dispatchers.IO) {
            runCatching {
                mediaEncryptBytes(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, kind, data)
            }
        }

    suspend fun mediaPutPreview(
        context: Context,
        id: String,
        webp: ByteArray,
    ): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { mediaPutPreview(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, webp) }
        }

    suspend fun mediaGetPreview(
        context: Context,
        id: String,
    ): Result<ByteArray> =
        withContext(Dispatchers.IO) {
            runCatching { mediaGetPreview(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id) }
        }

    suspend fun mediaSetLabels(
        context: Context,
        id: String,
        album: String,
        tags: List<String>,
    ): Result<FfiMediaLabels> =
        withContext(Dispatchers.IO) {
            runCatching {
                mediaSetLabels(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, album, tags)
            }
        }

    suspend fun mediaGetLabels(
        context: Context,
        id: String,
    ): Result<FfiMediaLabels> =
        withContext(Dispatchers.IO) {
            runCatching { mediaGetLabels(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id) }
        }

    /** Схема Шамира 2-из-3: 3 текстовые доли для QR-восстановления. */
    fun shamirSplit(secret: String): Result<List<String>> = runCatching { shamirSplit2Of3(secret) }

    fun shamirCombine(shares: List<String>): Result<String> = runCatching { rustShamirCombine(shares) }

    /** Multi-Vault: список сохранённых путей баз для быстрого переключения. */
    fun savedVaultPaths(context: Context): List<String> {
        init(context)
        return prefs?.getStringSet("vault_paths", emptySet())?.toList()?.sorted() ?: emptyList()
    }

    fun rememberVaultPath(
        context: Context,
        path: String,
    ) {
        val clean = path.trim()
        if (clean.isEmpty()) return
        init(context)
        val set = (prefs?.getStringSet("vault_paths", emptySet()) ?: emptySet()).toMutableSet()
        set.add(clean)
        while (set.size > 20) set.remove(set.first())
        prefs?.edit()?.putStringSet("vault_paths", set)?.apply()
    }

    fun forgetVaultPath(
        context: Context,
        path: String,
    ) {
        init(context)
        val set = (prefs?.getStringSet("vault_paths", emptySet()) ?: emptySet()).toMutableSet()
        set.remove(path)
        prefs?.edit()?.putStringSet("vault_paths", set)?.apply()
    }

    fun templatesJson(): Result<String> = runCatching { entryTemplatesJson() }

    fun shareOnceCreateToken(
        secret: String,
        ttlSeconds: Long,
        nowUnix: Long,
    ): Result<String> = runCatching { shareOnceCreate(secret, ttlSeconds.toULong(), nowUnix.toULong()) }

    fun shareOnceOpenToken(
        context: Context,
        token: String,
        nowUnix: Long,
    ): Result<String> = runCatching { shareOnceOpen(vaultDir(), token, nowUnix.toULong()) }

    fun yubikeyParse(otp: String): Result<String> = runCatching { rustYubikeyParse(otp) }

    fun yubikeyDecrypt(
        otp: String,
        aesKeyHex: String,
    ): Result<String> = runCatching { rustYubikeyDecrypt(otp, aesKeyHex) }

    fun yubikeySelectApdu(): ByteArray = rustYubikeySelectApdu()

    fun yubikeyHmacApdu(challenge: ByteArray, slot: Int): Result<ByteArray> =
        runCatching { rustYubikeyHmacApdu(challenge, slot.toUByte()) }

    fun yubikeyParseHmacResponse(response: ByteArray): Result<ByteArray> =
        runCatching { rustYubikeyParseHmac(response) }

    fun yubikeyCompositeComponent(hmacResponse: ByteArray): Result<String> =
        runCatching { rustYubikeyComposite(hmacResponse) }
    suspend fun mediaStorageStats(context: Context): String =
        withContext(Dispatchers.IO) {
            runCatching { mediaStorageStatsJson(vaultDir(), mediaMasterKeyHex(context), mediaProfile()) }
                .getOrElse { "{}" }
        }

    suspend fun mediaClearPreviews(context: Context): Result<Int> =
        withContext(Dispatchers.IO) {
            runCatching { mediaClearPreviews(vaultDir(), mediaMasterKeyHex(context), mediaProfile()).toInt() }
        }

    suspend fun mediaRemove(
        context: Context,
        id: String,
    ): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching { mediaRemove(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id) }
        }

    /** Потоковый писатель `.vcm` (защищённая камера/видео без записи в DCIM). */
    fun mediaWriterStart(
        context: Context,
        id: String,
        kind: String,
    ): FfiMediaWriter = rustMediaWriterStart(vaultDir(), mediaMasterKeyHex(context), mediaProfile(), id, kind)
}
