package com.thodstein.vaultcore.util

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/**
 * Загрузка фавиконок напрямую с домена записи (только HTTPS, без сторонних сервисов).
 * Кэш в памяти процесса; лимит 128 КБ на иконку.
 */
object FaviconLoader {
    private val cache = ConcurrentHashMap<String, Bitmap>()
    private val missing = ConcurrentHashMap.newKeySet<String>()

    suspend fun load(host: String): Bitmap? =
        withContext(Dispatchers.IO) {
            val clean = host.trim().lowercase()
            if (clean.isEmpty() || clean.contains('/') || clean.contains(':')) return@withContext null
            cache[clean]?.let { return@withContext it }
            if (missing.contains(clean)) return@withContext null
            val bitmap = fetch(clean)
            if (bitmap != null) {
                cache[clean] = bitmap
            } else {
                missing.add(clean)
            }
            bitmap
        }

    private fun fetch(host: String): Bitmap? {
        for (path in listOf("/favicon.ico", "/apple-touch-icon.png")) {
            val conn =
                runCatching { URL("https://$host$path").openConnection() as HttpURLConnection }
                    .getOrNull() ?: continue
            try {
                conn.connectTimeout = 3000
                conn.readTimeout = 4000
                conn.instanceFollowRedirects = true
                conn.setRequestProperty("User-Agent", "VaultCore-Android")
                if (conn.responseCode !in 200..299) continue
                val bytes =
                    conn.inputStream.use { input ->
                        val out = java.io.ByteArrayOutputStream()
                        val buf = ByteArray(8192)
                        var total = 0
                        while (true) {
                            val n = input.read(buf)
                            if (n < 0) break
                            total += n
                            if (total > 128 * 1024) return@use null
                            out.write(buf, 0, n)
                        }
                        out.toByteArray()
                    } ?: continue
                val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size) ?: continue
                if (bmp.width > 64 || bmp.height > 64) {
                    return Bitmap.createScaledBitmap(bmp, 32, 32, true).also { if (it !== bmp) bmp.recycle() }
                }
                return bmp
            } catch (_: Exception) {
                // пробуем следующий путь
            } finally {
                conn.disconnect()
            }
        }
        return null
    }

    fun clear() {
        cache.clear()
        missing.clear()
    }
}
