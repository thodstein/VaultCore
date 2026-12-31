package com.thodstein.vaultcore.autofill

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import org.json.JSONObject
import java.security.MessageDigest

/**
 * App Association Manager (v1.2+): привязка пакета Android-приложения к записи VaultCore
 * для приоритетного автозаполнения. Вместе с UUID хранится SHA-256 сертификата подписи
 * приложения (защита от переупаковки с тем же packageName, паттерн KeePassDX/Proton Pass).
 */
object AppAssociations {
    private const val PREFS = "vaultcore_app_assoc"

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun all(context: Context): Map<String, String> {
        val raw = prefs(context).getString("map", "{}") ?: "{}"
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return emptyMap()
        val out = LinkedHashMap<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            val v = obj.optString(k)
            if (k.isNotBlank() && v.isNotBlank()) out[k] = v
        }
        return out
    }

    fun signingCertSha256(
        context: Context,
        packageName: String,
    ): String {
        return runCatching {
            val pm = context.packageManager
            val info =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
                }
            val signature =
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    info.signingInfo?.apkContentsSigners?.firstOrNull()
                } else {
                    @Suppress("DEPRECATION")
                    info.signatures?.firstOrNull()
                } ?: return ""
            MessageDigest
                .getInstance("SHA-256")
                .digest(signature.toByteArray())
                .joinToString("") { "%02x".format(it) }
        }.getOrDefault("")
    }

    fun forPackage(
        context: Context,
        packageName: String?,
    ): String? {
        if (packageName.isNullOrBlank()) return null
        val stored = all(context)[packageName] ?: return null
        val parts = stored.split('|', limit = 2)
        val uuid = parts[0]
        if (uuid.isBlank()) return null
        val storedCert = parts.getOrNull(1).orEmpty()
        // Для записей без сохранённого отпечатка (старый формат) допускаем,
        // но новый set() всегда пишет отпечаток и проверяет его.
        if (storedCert.isNotBlank()) {
            val actual = signingCertSha256(context, packageName)
            if (actual.isBlank() || !actual.equals(storedCert, ignoreCase = true)) return null
        }
        return uuid
    }

    fun set(
        context: Context,
        packageName: String,
        entryUuid: String,
    ) {
        if (packageName.isBlank() || entryUuid.isBlank()) return
        val cert = signingCertSha256(context, packageName)
        val map = all(context).toMutableMap()
        map[packageName] = "$entryUuid|$cert"
        val obj = JSONObject()
        for ((k, v) in map) obj.put(k, v)
        prefs(context).edit().putString("map", obj.toString()).apply()
    }

    fun remove(
        context: Context,
        packageName: String,
    ) {
        val map = all(context).toMutableMap()
        map.remove(packageName)
        val obj = JSONObject()
        for ((k, v) in map) obj.put(k, v)
        prefs(context).edit().putString("map", obj.toString()).apply()
    }

    /** Чистая функция приоритизации (тестируется без Android): выбранная запись первой. */
    fun prioritizeUuids(
        uuids: List<String>,
        preferredUuid: String?,
    ): List<String> {
        if (preferredUuid.isNullOrBlank()) return uuids
        return uuids.sortedBy { if (it == preferredUuid) 0 else 1 }
    }
}
