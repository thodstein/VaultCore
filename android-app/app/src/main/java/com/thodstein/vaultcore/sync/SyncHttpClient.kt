package com.thodstein.vaultcore.sync

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.HttpURLConnection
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
 * и mTLS-клиентским сертификатом (ClientIdentity). Протокол — SYNC_PROTOCOL.md §4:
 * /status, /pull (If-None-Match), /push (If-Match → 409), /api/v1/pair,
 * /api/v1/media/manifest, /api/v1/media/blob/{id} (Range/докачка/удаление).
 */
class SyncHttpClient(
    baseUrl: String,
    private val pinnedCertSha256: String,
    private val identity: ClientIdentity? = null,
) {
    private val base = baseUrl.trimEnd('/')

    data class StatusResponse(
        val vaultUuid: String,
        val etagSha256: String,
        val sizeBytes: Long,
        val lastModifiedUtc: String,
        val schemaVersion: Int,
    )

    data class PullResponse(
        val code: Int,
        val etag: String?,
        val body: ByteArray,
    )

    data class PushResponse(
        val code: Int,
        val etag: String?,
        val currentEtag: String?,
        val body: String,
    )

    data class MediaBlobInfo(
        val id: String,
        val kind: String,
        val mediaType: String,
        val sizeBytes: Long,
        val sha256: String,
        val deletedAt: String?,
    )

    data class BlobRange(
        val code: Int,
        val data: ByteArray,
        val start: Long,
        val end: Long,
        val total: Long,
    )

    private fun certMatchesPin(cert: X509Certificate?): Boolean {
        if (cert == null || pinnedCertSha256.isBlank()) return false
        val digest = MessageDigest.getInstance("SHA-256").digest(cert.encoded)
        val hex = digest.joinToString("") { "%02x".format(it) }
        return hex.equals(pinnedCertSha256.trim(), ignoreCase = true)
    }

    private fun pinnedTrustManager(): X509TrustManager =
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

    private fun socketFactory(): SSLSocketFactory {
        val tm = pinnedTrustManager()
        if (identity != null) {
            return identity.sslContext(tm).socketFactory
        }
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf<TrustManager>(tm), SecureRandom())
        return ctx.socketFactory
    }

    private fun connection(
        path: String,
        method: String,
    ): HttpURLConnection {
        val url = URL(base + path)
        val conn = url.openConnection() as HttpURLConnection
        conn.requestMethod = method
        conn.connectTimeout = 5000
        conn.readTimeout = 30000
        if (conn is HttpsURLConnection) {
            conn.sslSocketFactory = socketFactory()
            conn.hostnameVerifier =
                HostnameVerifier { hostname, session ->
                    // Принимаем самоподписанный сертификат VaultCore только при совпадении pin
                    // (SAN vaultcore.local/локальный IP не обязан входить в публичные CA).
                    certMatchesPin(session.peerCertificates.firstOrNull() as? X509Certificate)
                }
        }
        conn.useCaches = false
        return conn
    }

    private fun readAllError(conn: HttpURLConnection): String =
        runCatching {
            (conn.errorStream ?: conn.inputStream)?.bufferedReader()?.use { it.readText() }.orEmpty()
        }.getOrDefault("")

    fun pair(
        token: String,
        deviceId: String,
        deviceName: String,
        platform: String = "android",
        lanHosts: List<String> = emptyList(),
    ): JSONObject {
        val body =
            JSONObject()
                .put("token", token)
                .put("device_id", deviceId)
                .put("device_name", deviceName)
                .put("platform", platform)
                .put("client_cert_sha256", identity?.certSha256 ?: "")
                .put("lan_hosts", org.json.JSONArray(lanHosts))
                .toString()
        val conn = connection("/api/v1/pair", "POST")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/json")
        conn.outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
        val code = conn.responseCode
        val resp = (if (code in 200..299) conn.inputStream else conn.errorStream)?.bufferedReader()?.use { it.readText() }.orEmpty()
        if (code !in 200..299) throw IOException("pair HTTP $code: $resp")
        return JSONObject(resp)
    }

    fun status(vaultId: String): StatusResponse? {
        val conn = connection("/api/v1/status?vault=$vaultId", "GET")
        val code = conn.responseCode
        if (code == 404) return null
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        if (code !in 200..299) throw IOException("status HTTP $code: $body")
        val json = JSONObject(body)
        return StatusResponse(
            vaultUuid = json.optString("vault_uuid"),
            etagSha256 = json.optString("etag_sha256"),
            sizeBytes = json.optLong("size_bytes"),
            lastModifiedUtc = json.optString("last_modified_utc"),
            schemaVersion = json.optInt("schema_version", 3),
        )
    }

    fun pull(
        vaultId: String,
        ifNoneMatch: String? = null,
    ): PullResponse {
        val conn = connection("/api/v1/pull?vault=$vaultId", "GET")
        ifNoneMatch?.let { conn.setRequestProperty("If-None-Match", it) }
        val code = conn.responseCode
        val etag = conn.getHeaderField("ETag")?.trim('"')
        val body =
            if (code == 200) {
                conn.inputStream.use { readAll(it) }
            } else {
                ByteArray(0)
            }
        if (code != 200 && code != 304) throw IOException("pull HTTP $code: ${readAllError(conn)}")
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
        if (code !in 200..299 && code != 409) throw IOException("push HTTP $code: $body")
        val json = runCatching { JSONObject(body) }.getOrNull()
        return PushResponse(
            code = code,
            etag = conn.getHeaderField("ETag")?.trim('"') ?: json?.optString("etag"),
            currentEtag = json?.optString("current_etag"),
            body = body,
        )
    }

    fun mediaManifest(): List<MediaBlobInfo> {
        val conn = connection("/api/v1/media/manifest", "GET")
        val code = conn.responseCode
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        if (code !in 200..299) throw IOException("manifest HTTP $code: $body")
        val arr = org.json.JSONArray(body)
        val out = ArrayList<MediaBlobInfo>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            out.add(
                MediaBlobInfo(
                    id = o.optString("id"),
                    kind = o.optString("kind"),
                    mediaType = o.optString("media_type"),
                    sizeBytes = o.optLong("size_bytes"),
                    sha256 = o.optString("sha256"),
                    deletedAt = if (o.isNull("deleted_at")) null else o.optString("deleted_at"),
                ),
            )
        }
        return out
    }

    /** Скачать диапазон блоба (`Range: bytes=start-`); ответ 200/206. */
    fun getMediaRange(
        id: String,
        start: Long,
        maxLen: Int? = null,
    ): BlobRange {
        val conn = connection("/api/v1/media/blob/$id", "GET")
        val end = maxLen?.let { start + it - 1 }
        if (start > 0 || end != null) {
            conn.setRequestProperty("Range", if (end != null) "bytes=$start-$end" else "bytes=$start-")
        }
        val code = conn.responseCode
        if (code != 200 && code != 206) throw IOException("media blob $id HTTP $code: ${readAllError(conn)}")
        val data = conn.inputStream.use { readAll(it) }
        val cr = conn.getHeaderField("Content-Range")
        var s = start
        var e = start + data.size - 1
        var total = data.size.toLong()
        if (cr != null && cr.startsWith("bytes ")) {
            val spec = cr.removePrefix("bytes ")
            val slashParts = spec.split('/', limit = 2)
            val range = slashParts[0]
            val tot = slashParts.getOrElse(1) { "0" }
            val rangeParts = range.split('-', limit = 2)
            val rs = rangeParts[0]
            val re = rangeParts.getOrElse(1) { rs }
            s = rs.toLongOrNull() ?: s
            e = re.toLongOrNull() ?: e
            total = tot.toLongOrNull() ?: total
        }
        return BlobRange(code, data, s, e, total)
    }

    fun putMediaChunk(
        id: String,
        kind: String,
        offset: Long,
        data: ByteArray,
        sha256: String? = null,
    ): JSONObject {
        val conn = connection("/api/v1/media/blob/$id", "PUT")
        conn.doOutput = true
        conn.setRequestProperty("Content-Type", "application/octet-stream")
        conn.setRequestProperty("Upload-Offset", offset.toString())
        conn.setRequestProperty("X-Content-Kind", kind)
        if (sha256 != null) conn.setRequestProperty("X-Content-SHA256", sha256)
        conn.outputStream.use { it.write(data) }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val body = stream?.bufferedReader()?.use { it.readText() }.orEmpty()
        if (code !in 200..299) throw IOException("media PUT $id HTTP $code: $body")
        return JSONObject(body)
    }

    fun deleteMedia(id: String) {
        val conn = connection("/api/v1/media/blob/$id", "DELETE")
        val code = conn.responseCode
        if (code !in 200..299) throw IOException("media DELETE $id HTTP $code: ${readAllError(conn)}")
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
