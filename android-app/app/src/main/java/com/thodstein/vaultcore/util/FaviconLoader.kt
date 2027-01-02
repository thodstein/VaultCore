package com.thodstein.vaultcore.util

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.ConcurrentHashMap

/**
 * Загрузка фавиконок напрямую с домена записи (только HTTPS, без сторонних сервисов).
 * Кэш в памяти процесса; лимит 128 КБ на иконку.
 * Защита SSRF: хост и все DNS-адреса должны быть публичными, редиректы не выполняются.
 */
object FaviconLoader {
    private val cache = ConcurrentHashMap<String, Bitmap>()
    private val missing = ConcurrentHashMap.newKeySet<String>()

    internal fun isBlockedHostname(host: String): Boolean {
        val h = host.trim().lowercase().trimEnd('.')
        return h.isEmpty() ||
            h == "localhost" ||
            h.endsWith(".localhost") ||
            h.endsWith(".local") ||
            h == "metadata.google.internal"
    }

    internal fun isGlobalAddress(addr: InetAddress): Boolean {
        val raw = addr.address
        if (raw.size == 4) {
            val o = raw.map { it.toInt() and 0xff }
            return !(
                o[0] == 0 ||
                    o[0] == 10 ||
                    o[0] == 127 ||
                    (o[0] == 100 && o[1] in 64..127) ||
                    (o[0] == 169 && o[1] == 254) ||
                    (o[0] == 172 && o[1] in 16..31) ||
                    (o[0] == 192 && o[1] == 168) ||
                    (o[0] == 192 && o[1] == 0 && o[2] == 2) ||
                    (o[0] == 198 && (o[1] == 18 || o[1] == 19)) ||
                    (o[0] == 198 && o[1] == 51 && o[2] == 100) ||
                    (o[0] == 203 && o[1] == 0 && o[2] == 113) ||
                    o[0] >= 224
            )
        }
        if (raw.size == 16) {
            if (addr.isAnyLocalAddress || addr.isLoopbackAddress || addr.isLinkLocalAddress || addr.isMulticastAddress) {
                return false
            }
            val b = raw.map { it.toInt() and 0xff }
            if ((b[0] and 0xfe) == 0xfc) return false // fc00::/7 unique local
            if (b[0] == 0x20 && b[1] == 0x01 && b[2] == 0x0d && b[3] == 0xb8) return false // 2001:db8::/32
            return true
        }
        return false
    }

    internal fun isPublicHost(host: String): Boolean {
        if (isBlockedHostname(host)) return false
        val addrs = runCatching { InetAddress.getAllByName(host) }.getOrNull() ?: return false
        if (addrs.isEmpty()) return false
        return addrs.all { isGlobalAddress(it) }
    }

    suspend fun load(host: String): Bitmap? =
        withContext(Dispatchers.IO) {
            val clean = host.trim().lowercase()
            if (clean.isEmpty() || clean.contains('/') || clean.contains(':') || clean.contains('@')) return@withContext null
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
        if (!isPublicHost(host)) return null
        for (path in listOf("/favicon.ico", "/apple-touch-icon.png")) {
            val conn =
                runCatching { URL("https://$host$path").openConnection() as HttpURLConnection }
                    .getOrNull() ?: continue
            try {
                conn.connectTimeout = 3000
                conn.readTimeout = 4000
                conn.instanceFollowRedirects = false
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
