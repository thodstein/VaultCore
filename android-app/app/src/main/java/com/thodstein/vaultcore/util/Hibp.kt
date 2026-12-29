package com.thodstein.vaultcore.util

import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

/**
 * Опциональная проверка утечек Have I Been Pwned по k-anonymity (Range API):
 * наружу уходят только первые 5 hex-символов SHA-1, сам пароль не передаётся.
 */
object Hibp {
    fun checkPassword(password: String): Long {
        if (password.isEmpty()) return 0
        val digest =
            MessageDigest
                .getInstance("SHA-1")
                .digest(password.toByteArray(Charsets.UTF_8))
                .joinToString("") { "%02X".format(it) }
        val prefix = digest.substring(0, 5)
        val suffix = digest.substring(5)
        val conn = (URL("https://api.pwnedpasswords.com/range/$prefix").openConnection() as HttpURLConnection)
        conn.requestMethod = "GET"
        conn.connectTimeout = 8000
        conn.readTimeout = 12000
        conn.setRequestProperty("User-Agent", "VaultCore-Android")
        conn.setRequestProperty("Add-Padding", "true")
        try {
            val code = conn.responseCode
            if (code !in 200..299) throw IllegalStateException("HIBP HTTP $code")
            conn.inputStream.bufferedReader().useLines { lines ->
                lines.forEach { line ->
                    val parts = line.trim().split(':', limit = 2)
                    if (parts.size == 2 && parts[0].equals(suffix, ignoreCase = true)) {
                        return parts[1].trim().toLongOrNull() ?: 1L
                    }
                }
            }
            return 0
        } finally {
            conn.disconnect()
        }
    }
}
