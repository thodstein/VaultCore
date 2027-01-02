package com.thodstein.vaultcore.sync

import android.Manifest
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.core.content.ContextCompat
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.thodstein.vaultcore.data.VaultRepository
import java.io.File
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Фоновая синхронизация Android через WorkManager (без GMS).
 * Мастер-пароль хранится только в зашифрованном виде: AES-256-GCM ключом AndroidKeyStore
 * (аппаратно-защищённый keystore), расшифровывается только на время работы Worker.
 * Включается явным opt-in в настройках.
 */
object BackgroundSync {
    const val WORK_NAME = "vaultcore_background_sync"
    private const val PREFS = "vaultcore_bg_sync"
    private const val KEY_ALIAS = "vaultcore.bg_sync.key"
    private const val KEY_PATH = "vault_path"
    private const val KEY_BLOB = "secret_blob"
    private const val KEY_ENABLED = "enabled"
    private const val KEY_STATUS = "last_status"

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean = prefs(context).getBoolean(KEY_ENABLED, false)

    fun lastStatus(context: Context): String = prefs(context).getString(KEY_STATUS, "") ?: ""

    fun setLastStatus(
        context: Context,
        status: String,
    ) {
        prefs(context).edit().putString(KEY_STATUS, status).apply()
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.let { return it.secretKey }
        val gen =
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        gen.init(
            KeyGenParameterSpec
                .Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build(),
        )
        return gen.generateKey()
    }

    private fun loadKey(): SecretKey? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return (ks.getEntry(KEY_ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun encrypt(plain: ByteArray): String {
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val ct = cipher.doFinal(plain)
        val blob = ByteArray(iv.size + ct.size)
        System.arraycopy(iv, 0, blob, 0, iv.size)
        System.arraycopy(ct, 0, blob, iv.size, ct.size)
        return Base64.encodeToString(blob, Base64.NO_WRAP)
    }

    private fun decrypt(blobB64: String): ByteArray? {
        val key = loadKey() ?: return null
        val blob = runCatching { Base64.decode(blobB64, Base64.NO_WRAP) }.getOrNull() ?: return null
        if (blob.size < 12 + 16) return null
        val iv = blob.copyOfRange(0, 12)
        val ct = blob.copyOfRange(12, blob.size)
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            cipher.doFinal(ct)
        }.getOrNull()
    }

    fun intervalMinutes(context: Context): Int = prefs(context).getInt("interval_min", 15).coerceIn(15, 720)

    private fun schedule(
        context: Context,
        minutes: Int,
    ) {
        val constraints = Constraints.Builder().setRequiredNetworkType(NetworkType.CONNECTED).build()
        val request =
            PeriodicWorkRequestBuilder<BackgroundSyncWorker>(minutes.toLong(), TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
        WorkManager.getInstance(context).enqueueUniquePeriodicWork(
            WORK_NAME,
            ExistingPeriodicWorkPolicy.UPDATE,
            request,
        )
    }

    /** Изменить интервал автоматического mesh-обмена по расписанию (15..720 минут). */
    fun setInterval(
        context: Context,
        minutes: Int,
    ) {
        val clean = minutes.coerceIn(15, 720)
        prefs(context).edit().putInt("interval_min", clean).apply()
        if (isEnabled(context)) {
            schedule(context, clean)
            setLastStatus(context, "Интервал mesh-синхронизации: каждые $clean мин")
        }
    }

    fun enable(
        context: Context,
        vaultPath: String,
        masterPassword: String,
    ) {
        val blob = encrypt(masterPassword.toByteArray(Charsets.UTF_8))
        val interval = intervalMinutes(context)
        prefs(context)
            .edit()
            .putBoolean(KEY_ENABLED, true)
            .putString(KEY_PATH, vaultPath)
            .putString(KEY_BLOB, blob)
            .putString(KEY_STATUS, "Фоновая mesh-синхронизация включена (каждые $interval мин при сети)")
            .apply()
        schedule(context, interval)
    }

    fun disable(context: Context) {
        WorkManager.getInstance(context).cancelUniqueWork(WORK_NAME)
        prefs(context)
            .edit()
            .clear()
            .putString(KEY_STATUS, "Фоновая синхронизация выключена")
            .apply()
        runCatching {
            val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        }
    }

    fun loadCredentials(context: Context): Pair<String, String>? {
        val p = prefs(context)
        if (!p.getBoolean(KEY_ENABLED, false)) return null
        val path = p.getString(KEY_PATH, null) ?: return null
        val blob = p.getString(KEY_BLOB, null) ?: return null
        val plain = decrypt(blob) ?: return null
        return path to String(plain, Charsets.UTF_8)
    }
}

class BackgroundSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {
    override suspend fun doWork(): Result {
        val context = applicationContext
        if (!BackgroundSync.isEnabled(context)) return Result.success()
        val (vaultPath, password) =
            BackgroundSync.loadCredentials(context)
                ?: return Result.success().also { BackgroundSync.setLastStatus(context, "Нет сохранённого ключа фоновой синхронизации") }
        val policyFile = File(context.filesDir, "trusted_peers.json")
        val policy =
            if (policyFile.isFile) {
                runCatching { SyncPolicy.fromJson(policyFile.readText()) }.getOrDefault(SyncPolicy())
            } else {
                SyncPolicy()
            }
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
        val wifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
        val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        val cellular = caps?.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) == true
        val btManager = context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val btPerm =
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) ==
                PackageManager.PERMISSION_GRANTED
        val bluetooth = btPerm && btManager?.adapter?.isEnabled == true
        val online = caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        val allowMobile = policy.policy.allowKdbxOverCellular
        val reach =
            TransportReachability(
                wifi = wifi,
                bluetooth = bluetooth,
                vpn = vpn && allowMobile,
                webdav = online && (!cellular || allowMobile),
                // P2P QUIC (iroh) — мобильный/интернет-канал; доступен при сети и разрешённом
                // KDBX-трафике по мобильной сети (медиа дополнительно режет allowMediaOverCellular).
                iroh = online && (!cellular || allowMobile),
            )
        val alreadyOpen = VaultRepository.isOpen.value
        var status: String
        try {
            if (!alreadyOpen) {
                VaultRepository.open(vaultPath, password).getOrThrow()
            }
            // В фоне тяжёлые видео по Bluetooth не передаём без подтверждения пользователя.
            val report = SyncEngine.syncAll(context, policy, reach, File(vaultPath).name, allowHeavyVideoOverBluetooth = false)
            policyFile.writeText(policy.toJson())
            val okCount = report.outcomes.count { it.ok }
            status =
                "Фон/синк ${java.text.SimpleDateFormat("dd.MM HH:mm", java.util.Locale.getDefault()).format(java.util.Date())}: " +
                "целей ${report.outcomes.size}, успешно $okCount, merged ${report.mergedEntries}, медиа ↓${report.mediaDownloaded} ↑${report.mediaUploaded}"
        } catch (e: Exception) {
            status = "Ошибка фоновой синхронизации: ${e.message ?: e.javaClass.simpleName}"
        } finally {
            if (!alreadyOpen) {
                runCatching { VaultRepository.lock() }
            }
        }
        BackgroundSync.setLastStatus(context, status)
        return Result.success()
    }
}
