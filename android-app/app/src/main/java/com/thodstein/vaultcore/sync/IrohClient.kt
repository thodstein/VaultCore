package com.thodstein.vaultcore.sync

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import uniffi.core_rust.p2pClientClose
import uniffi.core_rust.p2pClientOpen
import uniffi.core_rust.p2pClientRequest
import uniffi.core_rust.p2pGenerateSecret
import uniffi.core_rust.p2pNodeId
import java.io.IOException

/**
 * Постоянная Ed25519-идентичность iroh (P2P QUIC, транспорт 3C).
 * Приватный ключ (64 hex-символа) хранится только в приватном SharedPreferences приложения
 * (`vaultcore_p2p`), наружу отдаётся лишь публичный `node_id` (его добавляют в доверенные
 * на desktop-win в `trusted_peers.json` → `transports.iroh_node_id`).
 */
object IrohIdentity {
    private const val PREFS = "vaultcore_p2p"
    private const val KEY_SECRET = "iroh_secret_hex"

    fun loadOrCreate(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val existing = prefs.getString(KEY_SECRET, null)?.trim()
        if (existing != null && isSecretHex(existing)) return existing
        val secret = generateSecret()
        prefs.edit().putString(KEY_SECRET, secret).apply()
        return secret
    }

    fun nodeId(secret: String): String = nodeIdOf(secret)

    internal fun isSecretHex(value: String): Boolean =
        value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }

    internal fun generateSecret(): String = p2pGenerateSecret()

    internal fun nodeIdOf(secret: String): String = p2pNodeId(secret)
}

/**
 * P2P QUIC клиент (iroh) поверх UniFFI `core-rust`: тот же `/api/v1/...` контракт, что и
 * [SyncHttpClient], но поверх QUIC bi-stream с кадрированием
 * `[u32 BE len][JSON head][u32 BE len][body]` (ALPN `vaultcore/p2p/1`).
 *
 * Аутентификация пира — по Ed25519 `EndpointId` (iroh TLS), без mTLS-сертификатов;
 * pinning обеспечивается тем, что [peerNodeId] берётся из `trusted_peers.json`
 * (`transports.iroh_node_id`). Все методы блокирующие (FFI) — вызывать только
 * с `Dispatchers.IO`.
 */
class IrohClient(
    private val secretHex: String,
    private val peerNodeId: String,
) : AutoCloseable {
    data class Response(
        val status: Int,
        val headers: Map<String, String>,
        val body: ByteArray,
    ) {
        fun header(name: String): String? = IrohWire.header(headers, name)

        fun bodyText(): String = String(body, Charsets.UTF_8)
    }

    data class Status(
        val vaultUuid: String,
        val etagSha256: String,
        val sizeBytes: Long,
        val lastModifiedUtc: String,
        val schemaVersion: Int,
    )

    data class Pull(
        val code: Int,
        val etag: String?,
        val body: ByteArray,
    )

    data class Push(
        val code: Int,
        val etag: String?,
        val currentEtag: String?,
        val body: String,
    )

    data class MediaInfo(
        val id: String,
        val kind: String,
        val mediaType: String,
        val sizeBytes: Long,
        val sha256: String,
        val deletedAt: String?,
    )

    private var handle: ULong? = null

    /** Открыть iroh-endpoint и подключиться к пиру (повторный вызов безопасен). */
    @Synchronized
    fun open() {
        if (handle == null) {
            handle = p2pClientOpen(secretHex, peerNodeId)
        }
    }

    @Synchronized
    override fun close() {
        val current = handle ?: return
        handle = null
        p2pClientClose(current)
    }

    @Synchronized
    private fun ensureHandle(): ULong = handle ?: p2pClientOpen(secretHex, peerNodeId).also { handle = it }

    /** Низкоуровневый P2P-запрос по контракту `/api/v1/...`. */
    @Synchronized
    fun request(
        method: String,
        target: String,
        headers: Map<String, String> = emptyMap(),
        body: ByteArray = ByteArray(0),
    ): Response {
        val current = ensureHandle()
        val resp = p2pClientRequest(current, method, target, IrohWire.headersJson(headers), body)
        return Response(
            status = resp.status.toInt(),
            headers = IrohWire.parseHeadersJson(resp.headersJson),
            body = resp.body,
        )
    }

    /** `GET /api/v1/status?vault=`; `null` при 404 (базы на сервере ещё нет). */
    fun status(vault: String): Status? {
        val resp = request("GET", "/api/v1/status?vault=$vault")
        if (resp.status == 404) return null
        val text = resp.bodyText()
        if (resp.status !in 200..299) throw IOException("status HTTP ${resp.status}: $text")
        return IrohWire.parseStatus(text)
    }

    /** `GET /api/v1/pull?vault=` с `If-None-Match`; 200/304. */
    fun pull(
        vault: String,
        ifNoneMatch: String? = null,
    ): Pull {
        val headers = if (ifNoneMatch != null) mapOf("If-None-Match" to ifNoneMatch) else emptyMap()
        val resp = request("GET", "/api/v1/pull?vault=$vault", headers)
        if (resp.status != 200 && resp.status != 304) {
            throw IOException("pull HTTP ${resp.status}: ${resp.bodyText()}")
        }
        val etag = resp.header("ETag")?.trim('"')
        return Pull(resp.status, etag, if (resp.status == 200) resp.body else ByteArray(0))
    }

    /** `POST /api/v1/push?vault=` с `If-Match`; возвращает 200 или 409 (конфликт etag). */
    fun push(
        vault: String,
        ifMatch: String,
        kdbx: ByteArray,
    ): Push {
        val headers =
            mapOf(
                "Content-Type" to "application/octet-stream",
                "If-Match" to ifMatch,
            )
        val resp = request("POST", "/api/v1/push?vault=$vault", headers, kdbx)
        val body = resp.bodyText()
        if (resp.status !in 200..299 && resp.status != 409) {
            throw IOException("P2P push HTTP ${resp.status}: $body")
        }
        return IrohWire.parsePush(resp.status, resp.headers, body)
    }

    /** `GET /api/v1/media/manifest`. */
    fun mediaManifest(): List<MediaInfo> {
        val resp = request("GET", "/api/v1/media/manifest")
        val text = resp.bodyText()
        if (resp.status !in 200..299) throw IOException("manifest HTTP ${resp.status}: $text")
        return IrohWire.parseManifest(text)
    }

    /**
     * `GET /api/v1/media/blob/{id}` с `Range: bytes=start-endInclusive`.
     * `null` при 404; тело ответа (200/206) при успехе.
     */
    fun getMediaRange(
        id: String,
        start: Long,
        endInclusive: Long,
    ): ByteArray? {
        val headers = mapOf("Range" to IrohWire.rangeHeader(start, endInclusive))
        val resp = request("GET", "/api/v1/media/blob/$id", headers)
        if (resp.status == 404) return null
        if (resp.status != 200 && resp.status != 206) {
            throw IOException("media blob $id HTTP ${resp.status}: ${resp.bodyText()}")
        }
        return resp.body
    }

    /**
     * `PUT /api/v1/media/blob/{id}` с докачкой: `Upload-Offset`, `X-Content-Kind`,
     * при завершении — `X-Content-SHA256`. Возвращает JSON-ответ сервера.
     */
    fun putMediaChunk(
        id: String,
        kind: String,
        offset: Long,
        data: ByteArray,
        sha256: String? = null,
    ): JSONObject {
        val headers = LinkedHashMap<String, String>()
        headers["Content-Type"] = "application/octet-stream"
        headers["Upload-Offset"] = offset.toString()
        headers["X-Content-Kind"] = kind
        if (sha256 != null) headers["X-Content-SHA256"] = sha256
        val resp = request("PUT", "/api/v1/media/blob/$id", headers, data)
        val text = resp.bodyText()
        if (resp.status !in 200..299) throw IOException("media PUT $id HTTP ${resp.status}: $text")
        return JSONObject(text)
    }

    /** `DELETE /api/v1/media/blob/{id}` (tombstone на сервере). */
    fun deleteMedia(id: String) {
        val resp = request("DELETE", "/api/v1/media/blob/$id")
        if (resp.status !in 200..299) {
            throw IOException("media DELETE $id HTTP ${resp.status}: ${resp.bodyText()}")
        }
    }
}

/**
 * Чистые функции протокола P2P-синхронизации (сериализация заголовков, разбор ответов).
 * Выделены для JVM-тестов без вызова native-библиотеки.
 */
internal object IrohWire {
    fun headersJson(headers: Map<String, String>): String {
        if (headers.isEmpty()) return "{}"
        val o = JSONObject()
        for ((k, v) in headers) o.put(k, v)
        return o.toString()
    }

    fun parseHeadersJson(json: String): Map<String, String> {
        if (json.isBlank()) return emptyMap()
        val o = JSONObject(json)
        val out = LinkedHashMap<String, String>()
        val keys = o.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            if (!o.isNull(k)) out[k] = o.optString(k)
        }
        return out
    }

    fun header(
        headers: Map<String, String>,
        name: String,
    ): String? = headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value

    fun rangeHeader(
        start: Long,
        endInclusive: Long,
    ): String = if (endInclusive >= start) "bytes=$start-$endInclusive" else "bytes=$start-"

    fun parseStatus(body: String): IrohClient.Status {
        val json = JSONObject(body)
        return IrohClient.Status(
            vaultUuid = json.optString("vault_uuid"),
            etagSha256 = json.optString("etag_sha256"),
            sizeBytes = json.optLong("size_bytes"),
            lastModifiedUtc = json.optString("last_modified_utc"),
            schemaVersion = json.optInt("schema_version", 3),
        )
    }

    fun parsePush(
        code: Int,
        headers: Map<String, String>,
        body: String,
    ): IrohClient.Push {
        val json = runCatching { JSONObject(body) }.getOrNull()
        val headerEtag = header(headers, "ETag")?.trim('"')?.takeIf { it.isNotEmpty() }
        return IrohClient.Push(
            code = code,
            etag = headerEtag ?: json?.optString("etag")?.takeIf { it.isNotEmpty() },
            currentEtag = json?.optString("current_etag")?.takeIf { it.isNotEmpty() },
            body = body,
        )
    }

    fun parseManifest(body: String): List<IrohClient.MediaInfo> {
        val arr = JSONArray(body)
        val out = ArrayList<IrohClient.MediaInfo>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            out.add(
                IrohClient.MediaInfo(
                    id = o.optString("id"),
                    kind = o.optString("kind"),
                    mediaType = o.optString("media_type"),
                    sizeBytes = o.optLong("size_bytes"),
                    sha256 = o.optString("sha256"),
                    deletedAt = if (o.isNull("deleted_at")) null else o.optString("deleted_at").takeIf { it.isNotEmpty() },
                ),
            )
        }
        return out
    }
}
