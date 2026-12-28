package com.thodstein.vaultcore.update

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.widget.Toast
import androidx.core.content.FileProvider
import com.thodstein.vaultcore.BuildConfig
import com.thodstein.vaultcore.data.VaultRepository
import org.json.JSONObject
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Автообновление без потери данных через публичный GitHub Releases:
 * `latest.json` → `platforms["android-universal"]`, проверка SHA-256, бэкап `vault.kdbx`,
 * установка через `REQUEST_INSTALL_PACKAGES` + FileProvider.
 */
object Updater {
    const val LATEST_JSON_URL = "https://github.com/thodstein/VaultCore/releases/latest/download/latest.json"

    data class UpdateInfo(
        val version: String,
        val url: String,
        val sha256: String,
        val sizeBytes: Long,
    )

    fun currentVersion(): String = BuildConfig.VERSION_NAME

    /** Сравнение semver (1.0.0-rc.1 < 1.0.0). Возвращает >0, если a новее b. */
    fun compareVersions(
        a: String,
        b: String,
    ): Int {
        val aParts = a.removePrefix("v").split("-", limit = 2)
        val bParts = b.removePrefix("v").split("-", limit = 2)
        val an = aParts[0].split('.').map { it.toIntOrNull() ?: 0 }
        val bn = bParts[0].split('.').map { it.toIntOrNull() ?: 0 }
        for (i in 0 until maxOf(an.size, bn.size)) {
            val d = an.getOrElse(i) { 0 } - bn.getOrElse(i) { 0 }
            if (d != 0) return d
        }
        val aPre = aParts.getOrNull(1)
        val bPre = bParts.getOrNull(1)
        return when {
            aPre == null && bPre == null -> 0
            aPre == null -> 1
            bPre == null -> -1
            else -> aPre.compareTo(bPre)
        }
    }

    /** Проверить latest.json; возвращает null, если обновлений нет. */
    fun check(currentVersion: String = currentVersion()): Result<UpdateInfo?> =
        runCatching {
            val conn =
                (URL(LATEST_JSON_URL).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 8000
                    readTimeout = 8000
                    setRequestProperty("Accept", "application/json")
                }
            val text = conn.inputStream.bufferedReader().use { it.readText() }
            val root = JSONObject(text)
            val remoteVersion = root.getString("version")
            if (compareVersions(remoteVersion, currentVersion) <= 0) return@runCatching null
            val platform =
                root.getJSONObject("platforms").optJSONObject("android-universal")
                    ?: return@runCatching null
            UpdateInfo(
                version = remoteVersion,
                url = platform.getString("url"),
                sha256 = platform.getString("sha256"),
                sizeBytes = platform.optLong("size_bytes", 0),
            )
        }

    /** Бэкап vault.kdbx перед установкой обновления (ротация: последние 5 копий). */
    fun backupVault(context: Context): File? {
        val vaultPath = VaultRepository.vaultPath ?: return null
        val src = File(vaultPath)
        if (!src.exists()) return null
        val dir = File(context.filesDir, "backups").apply { mkdirs() }
        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val dst = File(dir, "vault_$stamp.kdbx")
        src.copyTo(dst, overwrite = true)
        dir
            .listFiles { f -> f.name.startsWith("vault_") && f.name.endsWith(".kdbx") }
            ?.sortedBy { it.lastModified() }
            ?.dropLast(5)
            ?.forEach { it.delete() }
        return dst
    }

    /** Скачать APK в приватный кэш и проверить SHA-256. */
    fun downloadAndVerify(
        context: Context,
        info: UpdateInfo,
        onProgress: (Int) -> Unit = {},
    ): Result<File> =
        runCatching {
            val dir = File(context.cacheDir, "updates").apply { mkdirs() }
            val out = File(dir, "VaultCore-${info.version}.apk")
            val conn =
                (URL(info.url).openConnection() as HttpURLConnection).apply {
                    connectTimeout = 15000
                    readTimeout = 60000
                    instanceFollowRedirects = true
                }
            val total = conn.contentLengthLong.takeIf { it > 0 } ?: info.sizeBytes
            val digest = MessageDigest.getInstance("SHA-256")
            var downloaded = 0L
            conn.inputStream.use { input ->
                out.outputStream().use { output ->
                    val buf = ByteArray(64 * 1024)
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        output.write(buf, 0, n)
                        digest.update(buf, 0, n)
                        downloaded += n
                        if (total > 0) onProgress(((downloaded * 100) / total).toInt())
                    }
                }
            }
            val sha = digest.digest().joinToString("") { "%02x".format(it) }
            if (!sha.equals(info.sha256.trim(), ignoreCase = true)) {
                out.delete()
                throw SecurityException("SHA-256 APK не совпадает: ожидался ${info.sha256}, получен $sha")
            }
            out
        }

    /** Запустить установку APK через FileProvider (нужно разрешение REQUEST_INSTALL_PACKAGES). */
    fun installApk(
        context: Context,
        apk: File,
    ): Result<Unit> =
        runCatching {
            if (!context.packageManager.canRequestPackageInstalls()) {
                val settings =
                    Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:${context.packageName}"),
                    ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(settings)
                throw IllegalStateException("Разрешите установку неизвестных приложений для VaultCore и повторите")
            }
            val uri = FileProvider.getUriForFile(context, "${context.packageName}.provider", apk)
            val intent =
                Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(uri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
                }
            context.startActivity(intent)
        }

    /** Полный сценарий: проверка → бэкап → скачивание → SHA-256 → установка. */
    suspend fun updateNow(
        context: Context,
        info: UpdateInfo,
        onProgress: (String) -> Unit = {},
    ): Result<File> {
        onProgress("Бэкап vault.kdbx…")
        backupVault(context)
        onProgress("Скачивание ${info.version}…")
        val apk = downloadAndVerify(context, info) { onProgress("Загрузка $it%") }.getOrThrow()
        onProgress("Установка…")
        installApk(context, apk)
        return Result.success(apk)
    }
}

/** Приём результата установки APK (системный PackageInstaller → наш receiver). */
class UpdateInstallReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        val status = intent.getIntExtra("android.content.pm.extra.STATUS", -1)
        val message = if (status == 0) "VaultCore обновлён" else "Установка обновления не завершена (код $status)"
        Toast.makeText(context, message, Toast.LENGTH_LONG).show()
    }
}
