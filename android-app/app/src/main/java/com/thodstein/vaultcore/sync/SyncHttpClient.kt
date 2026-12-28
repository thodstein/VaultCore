package com.thodstein.vaultcore.sync

import java.io.ByteArrayOutputStream
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

/**
 * Транспорт 1/3: HTTPS-клиент синхронизации с Certificate Pinning по `cert_sha256`
 * (SHA-256 DER-сертификата сервера из trusted_peers.json). Протокол — SYNC_PROTOCOL.md §4:
 * GET /api/v1/status, GET /api/v1/pull (If-None-Match), POST /api/v1/push (If-Match → 409).
 */
class SyncHttpClient(
    private val baseUrl: String,
    private val pinnedCertSha256: String,
) {
    data class StatusResponse(
        val vaultUuid: String,
        val etagSha256: String,
        val sizeBytes: Long,
        val lastModifiedUtc: String,
    )

    data class PullResponse(
        val code: Int,
        val etag: String?,
        val body: ByteArray,
    )

    data class PushResponse(
        val code: Int,
        val etag: String?,
        val body: String,
    )

    private fun connection(
        path: String,
        method: String,
        token: String? = null,
    ): HttpsURLConnection {
        val url = URL(baseUrl.trimEnd('/') + path)
        val conn = url.openConnection() as HttpsURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 5000
        conn.readTimeout = 15000
        conn.sslSocketFactory = pinnedSocketFactory()
        conn.hostnameVerifier =
            HostnameVerifier { hostname, session ->
                // Проверяем совпадение хоста Иsha-256 сертификата сессии с pin.
                HttpsURLConnection.getDefaultHostnameVerifier().verify(hostname, session) &&
                    certMatchesPin(session.peerCertificates.firstOrNull() as? X509Certificate)
            }
        token?.let { conn.setRequestProperty("Authorization", "Bearer $it") }
        return conn
    }

    private fun certMatchesPin(cert: X509Certificate?): Boolean {
        if (cert == null || pinnedCertSha256.isBlank()) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val hex = digest.joinToString("") { "%02x".format(it) }
        return hex.equals(pinnedCertSha256.trim(), ignoreCase = true)
    }

    private fun pinnedSocketFactory(): SSLSocketFactory {
        // Доверие определяется pin-проверкой в HostnameVerifier: принимаем сертификат,
        // только если его SHA-256 совпадает с cert_sha256 из trusted_peers.json.
        val trustAll =
            object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {}

                override fun checkServerTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {
                    val leaf = chain?.firstOrNull() ?: throw CertificateException("нет сертификата сервера")
                    if (!certMatchesPin(leaf)) throw CertificateException("cert_sha256 не совпадает с pinned значением")
                }

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(trustAll), SecureRandom())
        return ctx.socketFactory
    }

    fun status(vaultId: String): StatusResponse {
        val conn = connection("/api/v1/status?vault=$vaultId", "GET")
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val json = org.json.JSONObject(body)
        return StatusResponse(
            vaultUuid = json.optString("vault_uuid"),
            etagSha256 = json.optString("etag_sha256"),
            sizeBytes = json.optLong("size_bytes"),
            lastModifiedUtc = json.optString("last_modified_utc"),
        )
    }

    fun pull(
        vaultId: String,
        ifNoneMatch: String? = null,
    ): PullResponse {
        val conn = connection("/api/v1/pull?vault=$vaultId", "GET")
        ifNoneMatch?.let { conn.setRequestProperty("If-None-Match", it) }
        val code = conn.responseCode
        val etag = conn.getHeaderField("ETag")
        val body = if (code == 200) conn.inputStream.use { readAll(it) } else ByteArray(0)
        return PullResponse(code, etag, body)
    }

    fun push(
        vaultId: String,
        expectedEtag: String,
        kdbx: ByteArray,
    ): PushResponse {
        val conn = connection("/api/v1/push?vault=$vaultId", "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/octet-stream")
        conn.setRequestProperty("If-Match", expectedEtag)
        conn.outputStream.use { it.write(kdbx) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
        return PushResponse(code, conn.getHeaderField("ETag"), body)
    }

    private fun readAll(input: java.io.InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
