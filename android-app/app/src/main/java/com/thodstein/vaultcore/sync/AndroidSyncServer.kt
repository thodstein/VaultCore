package com.thodstein.vaultcore.sync

import android.content.Context
import com.thodstein.vaultcore.data.VaultRepository
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.io.RandomAccessFile
import java.net.Inet4Address
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.X509TrustManager

/**
 * Сервер-режим Android для синхронизации телефон ↔ телефон по Wi-Fi (mTLS, порт 18443).
 * Использует ту же идентичность ECDSA P-256 (`ClientIdentity`) и REST-контракт
 * `/api/v1/status|pull|push|media/manifest|media/blob/{id}` (SYNC_PROTOCOL.md §4).
 * Клиентские сертификаты пиннятся по SHA-256 после сопряжения по QR (`/api/v1/pair`).
 */
object AndroidSyncServer {
    private const val PREFS = "vaultcore_sync_server"
    private const val KEY_ALLOWED = "allowed_certs"
    private const val TTL_MS = 120_000L

    @Volatile
    private var running: Running? = null

    @Volatile
    private var appContext: Context? = null

    data class Info(
        val port: Int,
        val certSha256: String,
        val lanHosts: List<String>,
        val pairToken: String,
        val expiresInSec: Long,
        val qrJson: String,
    )

    private class Running(
        val context: Context,
        val serverSocket: SSLServerSocket,
        val identity: ClientIdentity,
        val executor: java.util.concurrent.ExecutorService,
        var acceptThread: Thread,
        val stopped: AtomicBoolean = AtomicBoolean(false),
    ) {
        @Volatile
        var pairToken: String = randomToken()

        @Volatile
        var pairExpiresAt: Long = System.currentTimeMillis() + TTL_MS
    }

    fun isRunning(): Boolean = running != null

    fun info(): Info? {
        val r = running ?: return null
        val hosts = localHosts()
        val remaining = ((r.pairExpiresAt - System.currentTimeMillis()) / 1000L).coerceAtLeast(0L)
        val qr =
            JSONObject()
                .put("v", 3)
                .put("device_id", Pairing.localDeviceId(r.context))
                .put("device_name", Pairing.localDeviceName())
                .put("platform", "android")
                .put("lan_hosts", JSONArray(hosts))
                .put("port", r.serverSocket.localPort)
                .put("cert_sha256", r.identity.certSha256)
                .put("pair_token", r.pairToken)
                .put("vault_uuid", "vault")
                .toString()
        return Info(
            port = r.serverSocket.localPort,
            certSha256 = r.identity.certSha256,
            lanHosts = hosts,
            pairToken = r.pairToken,
            expiresInSec = remaining,
            qrJson = qr,
        )
    }

    fun refreshPairingToken(): Info? {
        val r = running ?: return null
        r.pairToken = randomToken()
        r.pairExpiresAt = System.currentTimeMillis() + TTL_MS
        return info()
    }

    @Synchronized
    fun start(
        context: Context,
        port: Int = 18443,
    ): Info {
        stop()
        appContext = context.applicationContext
        val identity = ClientIdentity.loadOrCreate(context)
        val trustAll =
            object : X509TrustManager {
                override fun checkClientTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {}

                override fun checkServerTrusted(
                    chain: Array<out X509Certificate>?,
                    authType: String?,
                ) {}

                override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            }
        val sslContext: SSLContext = identity.serverSslContext(trustAll)
        val serverSocket = sslContext.serverSocketFactory.createServerSocket() as SSLServerSocket
        serverSocket.reuseAddress = true
        serverSocket.bind(InetSocketAddress(port))
        serverSocket.needClientAuth = true
        val executor = Executors.newFixedThreadPool(4)
        val r = Running(context.applicationContext, serverSocket, identity, executor, Thread())
        val accept =
            Thread({
                while (!r.stopped.get()) {
                    try {
                        val raw = serverSocket.accept()
                        executor.execute { handleConnection(r, raw) }
                    } catch (_: SocketTimeoutException) {
                    } catch (_: Exception) {
                        if (r.stopped.get()) break
                    }
                }
            }, "vaultcore-sync-accept")
        accept.isDaemon = true
        r.acceptThread = accept
        running = r
        accept.start()
        return info()!!
    }

    @Synchronized
    fun stop() {
        val r = running ?: return
        running = null
        r.stopped.set(true)
        runCatching { r.serverSocket.close() }
        r.executor.shutdownNow()
        r.acceptThread.interrupt()
    }

    private fun randomToken(): String {
        val b = ByteArray(16)
        SecureRandom().nextBytes(b)
        return b.joinToString("") { "%02x".format(it) }
    }

    private fun localHosts(): List<String> {
        val out = LinkedHashSet<String>()
        runCatching {
            for (ni in NetworkInterface.getNetworkInterfaces()) {
                if (!ni.isUp || ni.isLoopback) continue
                for (addr in ni.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                        out.add(addr.hostAddress ?: continue)
                    }
                }
            }
        }
        if (out.isEmpty()) out.add("127.0.0.1")
        return out.toList()
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun allowedCerts(context: Context): MutableSet<String> =
        (prefs(context).getStringSet(KEY_ALLOWED, emptySet()) ?: emptySet()).toMutableSet()

    private fun addAllowedCert(
        context: Context,
        sha: String,
    ) {
        val set = allowedCerts(context)
        set.add(sha.lowercase())
        prefs(context).edit().putStringSet(KEY_ALLOWED, set).apply()
    }

    private fun isAllowed(
        context: Context,
        sha: String,
    ): Boolean {
        if (sha.isBlank()) return false
        if (allowedCerts(context).contains(sha.lowercase())) return true
        val file = File(context.filesDir, "trusted_peers.json")
        if (file.isFile) {
            runCatching {
                val policy = SyncPolicy.fromJson(file.readText())
                return policy.peers.any { it.certSha256.equals(sha, ignoreCase = true) }
            }
        }
        return false
    }

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

    private fun sha256(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))

    private fun sha256File(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return hex(md.digest())
    }

    private fun handleConnection(
        r: Running,
        raw: java.net.Socket,
    ) {
        try {
            raw.soTimeout = 20000
            val ssl = raw as SSLSocket
            ssl.use { s ->
                s.startHandshake()
                val peer = s.session.peerCertificates.firstOrNull() as? X509Certificate
                val clientSha = peer?.let { sha256(it.encoded) }.orEmpty()
                val input = BufferedInputStream(s.inputStream)
                val out = BufferedOutputStream(s.outputStream)
                val requestLine = readLine(input)
                if (requestLine.isNullOrEmpty()) return
                val parts = requestLine.split(" ", limit = 3)
                if (parts.size < 2) return
                val method = parts[0].uppercase()
                val target = parts[1]
                val headers = HashMap<String, String>()
                while (true) {
                    val line = readLine(input) ?: break
                    if (line.isEmpty()) break
                    val idx = line.indexOf(':')
                    if (idx > 0) headers[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
                }
                val contentLength = headers["content-length"]?.toLongOrNull() ?: 0L
                if (contentLength > 128L * 1024 * 1024) {
                    respond(out, 413, "Payload Too Large", "{}".toByteArray())
                    return
                }
                val body = if (contentLength > 0) readExact(input, contentLength.toInt()) else ByteArray(0)
                val pathAndQuery = target
                route(r, out, method, pathAndQuery, headers, body, clientSha)
                out.flush()
            }
        } catch (_: Exception) {
            runCatching { raw.close() }
        }
    }

    private fun route(
        r: Running,
        out: OutputStream,
        method: String,
        target: String,
        headers: Map<String, String>,
        body: ByteArray,
        clientSha: String,
    ) {
        val path = target.substringBefore('?')
        val query = target.substringAfter('?', "")

        fun queryParam(name: String): String? {
            for (part in query.split('&')) {
                val kv = part.split('=', limit = 2)
                if (kv.size == 2 && kv[0] == name) return java.net.URLDecoder.decode(kv[1], "UTF-8")
            }
            return null
        }

        if (method == "POST" && path == "/api/v1/pair") {
            if (System.currentTimeMillis() > r.pairExpiresAt) {
                respondJson(out, 403, JSONObject().put("error", "pair_token expired"))
                return
            }
            val json = runCatching { JSONObject(String(body, Charsets.UTF_8)) }.getOrNull()
            if (json == null || json.optString("token") != r.pairToken) {
                respondJson(out, 403, JSONObject().put("error", "invalid pair_token"))
                return
            }
            if (clientSha.isNotBlank()) {
                addAllowedCert(r.context, clientSha)
                // Сбросить одноразовый токен после успешного сопряжения.
                r.pairToken = randomToken()
                r.pairExpiresAt = System.currentTimeMillis() + TTL_MS
            }
            respondJson(
                out,
                200,
                JSONObject()
                    .put("ok", true)
                    .put("device_id", Pairing.localDeviceId(r.context))
                    .put("device_name", Pairing.localDeviceName())
                    .put("platform", "android")
                    .put("cert_sha256", r.identity.certSha256),
            )
            return
        }

        if (!isAllowed(r.context, clientSha)) {
            respondJson(out, 403, JSONObject().put("error", "client certificate is not paired"))
            return
        }

        try {
            when {
                method == "GET" && path == "/api/v1/status" -> handleStatus(r, out, queryParam("vault"))
                method == "GET" && path == "/api/v1/pull" -> handlePull(r, out, queryParam("vault"), headers["if-none-match"])
                method == "POST" && path == "/api/v1/push" -> handlePush(r, out, queryParam("vault"), headers["if-match"], body)
                method == "GET" && path == "/api/v1/media/manifest" -> handleMediaManifest(r, out)
                method == "GET" && path.startsWith("/api/v1/media/blob/") ->
                    handleMediaGet(r, out, path.removePrefix("/api/v1/media/blob/"), headers["range"])
                method == "PUT" && path.startsWith("/api/v1/media/blob/") ->
                    handleMediaPut(r, out, path.removePrefix("/api/v1/media/blob/"), headers, body)
                method == "DELETE" && path.startsWith("/api/v1/media/blob/") ->
                    handleMediaDelete(r, out, path.removePrefix("/api/v1/media/blob/"))
                else -> respondJson(out, 404, JSONObject().put("error", "not found"))
            }
        } catch (e: Exception) {
            respondJson(out, 500, JSONObject().put("error", e.message ?: e.javaClass.simpleName))
        }
    }

    private fun resolveVaultFile(
        r: Running,
        vaultName: String?,
    ): File {
        val name = (vaultName ?: "vault.kdbx").trim().ifEmpty { "vault.kdbx" }
        require(!name.contains('/') && !name.contains('\\') && !name.contains("..")) { "invalid vault name" }
        val active = VaultRepository.vaultPath
        if (active != null && File(active).name == name) return File(active)
        return File(r.context.filesDir, name)
    }

    private fun isoUtc(ms: Long): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(Date(ms))

    private fun handleStatus(
        r: Running,
        out: OutputStream,
        vault: String?,
    ) {
        val file = resolveVaultFile(r, vault)
        if (!file.isFile) {
            respondJson(out, 404, JSONObject().put("error", "vault not found"))
            return
        }
        val bytes = file.readBytes()
        respondJson(
            out,
            200,
            JSONObject()
                .put("vault_uuid", file.name.removeSuffix(".kdbx"))
                .put("etag_sha256", sha256(bytes))
                .put("size_bytes", bytes.size)
                .put("last_modified_utc", isoUtc(file.lastModified()))
                .put("schema_version", 3),
        )
    }

    private fun handlePull(
        r: Running,
        out: OutputStream,
        vault: String?,
        ifNoneMatch: String?,
    ) {
        val file = resolveVaultFile(r, vault)
        if (!file.isFile) {
            respondJson(out, 404, JSONObject().put("error", "vault not found"))
            return
        }
        val bytes = file.readBytes()
        val etag = sha256(bytes)
        if (!ifNoneMatch.isNullOrBlank() && ifNoneMatch.trim('"').equals(etag, ignoreCase = true)) {
            respond(out, 304, "Not Modified", ByteArray(0), mapOf("ETag" to "\"$etag\""))
            return
        }
        respond(out, 200, "OK", bytes, mapOf("ETag" to "\"$etag\"", "Content-Type" to "application/octet-stream"))
    }

    private fun handlePush(
        r: Running,
        out: OutputStream,
        vault: String?,
        ifMatch: String?,
        body: ByteArray,
    ) {
        if (body.isEmpty()) {
            respondJson(out, 400, JSONObject().put("error", "empty KDBX body"))
            return
        }
        val file = resolveVaultFile(r, vault)
        val exists = file.isFile
        val currentEtag = if (exists) sha256(file.readBytes()) else ""
        val expected = ifMatch?.trim('"') ?: ""
        val isNew = expected.isEmpty() || expected == "new"
        if (exists && !isNew && !expected.equals(currentEtag, ignoreCase = true)) {
            respondJson(out, 409, JSONObject().put("error", "conflict").put("current_etag", currentEtag))
            return
        }
        if (!exists && !isNew) {
            respondJson(out, 409, JSONObject().put("error", "vault not found on server").put("current_etag", ""))
            return
        }
        if (!exists) {
            val active = VaultRepository.vaultPath
            if (VaultRepository.isOpen.value && active != null && File(active).name == file.name) {
                // Локальная база уже существует в engine — сливаем входящий KDBX.
                val stats = kotlinx.coroutines.runBlocking { VaultRepository.mergeBytes(body).getOrThrow() }
                val newBytes = kotlinx.coroutines.runBlocking { VaultRepository.exportBytes().getOrThrow() }
                file.writeBytes(newBytes)
                respondJson(
                    out,
                    200,
                    JSONObject()
                        .put("etag", sha256(newBytes))
                        .put("merged", true)
                        .put("entries_added", stats.entriesAdded.toInt()),
                )
            } else {
                file.writeBytes(body)
                respondJson(out, 200, JSONObject().put("etag", sha256(body)).put("merged", false))
            }
            return
        }
        if (sha256(body).equals(currentEtag, ignoreCase = true)) {
            respondJson(out, 200, JSONObject().put("etag", currentEtag).put("merged", false))
            return
        }
        val active = VaultRepository.vaultPath
        if (!VaultRepository.isOpen.value || active == null || File(active).name != file.name) {
            respondJson(
                out,
                409,
                JSONObject().put("error", "vault must be unlocked on server device for merge").put("current_etag", currentEtag),
            )
            return
        }
        val stats = kotlinx.coroutines.runBlocking { VaultRepository.mergeBytes(body).getOrThrow() }
        val newBytes = kotlinx.coroutines.runBlocking { VaultRepository.exportBytes().getOrThrow() }
        file.writeBytes(newBytes)
        respondJson(
            out,
            200,
            JSONObject()
                .put("etag", sha256(newBytes))
                .put("merged", true)
                .put("entries_added", stats.entriesAdded.toInt()),
        )
    }

    private fun mediaDir(): File {
        val dir =
            if (VaultRepository.isOpen.value) {
                VaultRepository.mediaDir()
            } else {
                val base = VaultRepository.vaultPath?.let { File(it).parentFile } ?: appContext?.filesDir ?: File(".")
                File(base, "media-vault")
            }
        dir.mkdirs()
        return dir
    }

    private fun mediaTypeOf(fileName: String): Pair<String, String>? =
        when {
            fileName.endsWith(".photo.vcm") -> "photo" to "photo"
            fileName.endsWith(".video.vcm") -> "video" to "video"
            fileName.endsWith(".vct") -> "preview" to "preview"
            fileName.endsWith(".vcm") && !fileName.endsWith(".tmp") -> "vcm" to "other"
            else -> null
        }

    private fun mediaIdOf(fileName: String): String =
        fileName
            .removeSuffix(".vct")
            .removeSuffix(".vcm")
            .removeSuffix(".photo")
            .removeSuffix(".video")

    private fun handleMediaManifest(
        r: Running,
        out: OutputStream,
    ) {
        val arr = JSONArray()
        val dir = mediaDir()
        val files =
            dir
                .listFiles()
                ?.filter { it.isFile && !it.name.startsWith(".") && mediaTypeOf(it.name) != null }
                ?.sortedBy { it.name }
                .orEmpty()
        for (f in files) {
            val (kind, mediaType) = mediaTypeOf(f.name) ?: continue
            arr.put(
                JSONObject()
                    .put("id", mediaIdOf(f.name))
                    .put("kind", kind)
                    .put("media_type", mediaType)
                    .put("size_bytes", f.length())
                    .put("sha256", sha256File(f))
                    .put("deleted_at", JSONObject.NULL),
            )
        }
        respond(out, 200, "OK", arr.toString().toByteArray(Charsets.UTF_8), mapOf("Content-Type" to "application/json"))
    }

    private fun findMediaFile(
        dir: File,
        id: String,
    ): File? {
        if (id.contains('/') || id.contains('\\') || id.contains("..")) return null
        for (name in listOf("$id.photo.vcm", "$id.video.vcm", "$id.vcm", "$id.vct")) {
            val f = File(dir, name)
            if (f.isFile) return f
        }
        return null
    }

    private fun handleMediaGet(
        r: Running,
        out: OutputStream,
        id: String,
        rangeHeader: String?,
    ) {
        val file = findMediaFile(mediaDir(), id)
        if (file == null) {
            respondJson(out, 404, JSONObject().put("error", "media blob not found"))
            return
        }
        val total = file.length()
        var start = 0L
        var end = if (total > 0) total - 1 else 0L
        var partial = false
        if (!rangeHeader.isNullOrBlank() && rangeHeader.startsWith("bytes=")) {
            val spec = rangeHeader.removePrefix("bytes=").substringBefore(',')
            val parts = spec.split('-', limit = 2)
            val s = parts.getOrNull(0)?.toLongOrNull()
            val e = parts.getOrNull(1)?.toLongOrNull()
            if (s != null) {
                start = s
                end = e ?: (total - 1)
            } else if (e != null) {
                // bytes=-N — последние N байт (в клиенте не используется, но поддерживаем).
                start = (total - e).coerceAtLeast(0)
                end = total - 1
            }
            if (start >= total) {
                respond(out, 416, "Range Not Satisfiable", ByteArray(0), mapOf("Content-Range" to "bytes */$total"))
                return
            }
            end = end.coerceAtMost(if (total > 0) total - 1 else 0)
            partial = true
        }
        val len = if (total == 0L) 0 else (end - start + 1).coerceAtLeast(0)
        val bytes = ByteArray(len.toInt())
        if (len > 0) {
            RandomAccessFile(file, "r").use { raf ->
                raf.seek(start)
                raf.readFully(bytes)
            }
        }
        val hdrs = HashMap<String, String>()
        hdrs["Content-Type"] = "application/octet-stream"
        hdrs["Accept-Ranges"] = "bytes"
        if (partial) hdrs["Content-Range"] = "bytes $start-$end/$total"
        respond(out, if (partial) 206 else 200, if (partial) "Partial Content" else "OK", bytes, hdrs)
    }

    private fun handleMediaPut(
        r: Running,
        out: OutputStream,
        id: String,
        headers: Map<String, String>,
        body: ByteArray,
    ) {
        if (id.isEmpty() || id.contains('/') || id.contains('\\') || id.contains("..")) {
            respondJson(out, 400, JSONObject().put("error", "invalid media id"))
            return
        }
        val kind = (headers["x-content-kind"] ?: "vcm").lowercase()
        val offset = headers["upload-offset"]?.toLongOrNull() ?: 0L
        val dir = mediaDir()
        val temp = File(dir, ".$id.$kind.upload")
        if (offset == 0L) {
            RandomAccessFile(temp, "rw").use { raf ->
                raf.setLength(0)
                raf.write(body)
            }
        } else {
            if (!temp.isFile) {
                respondJson(out, 409, JSONObject().put("error", "upload temp missing at offset $offset"))
                return
            }
            RandomAccessFile(temp, "rw").use { raf ->
                if (offset > raf.length()) {
                    respondJson(out, 409, JSONObject().put("error", "offset gap"))
                    return
                }
                raf.seek(offset)
                raf.write(body)
            }
        }
        val total = temp.length()
        val expectedSha = headers["x-content-sha256"]?.trim()?.lowercase()
        if (!expectedSha.isNullOrEmpty()) {
            val actual = sha256File(temp)
            if (!actual.equals(expectedSha, ignoreCase = true)) {
                temp.delete()
                respondJson(out, 422, JSONObject().put("error", "sha256 mismatch").put("actual", actual))
                return
            }
            val finalName =
                when (kind) {
                    "photo" -> "$id.photo.vcm"
                    "video" -> "$id.video.vcm"
                    "preview" -> "$id.vct"
                    else -> "$id.vcm"
                }
            val target = File(dir, finalName)
            // Удалить старые варианты этого id с другим суффиксом.
            for (old in listOf("$id.photo.vcm", "$id.video.vcm", "$id.vcm", "$id.vct")) {
                val f = File(dir, old)
                if (f.absolutePath != target.absolutePath && f.exists()) f.delete()
            }
            if (target.exists()) target.delete()
            if (!temp.renameTo(target)) {
                temp.copyTo(target, overwrite = true)
                temp.delete()
            }
            respondJson(out, 200, JSONObject().put("ok", true).put("id", id).put("size_bytes", target.length()))
        } else {
            respondJson(out, 200, JSONObject().put("ok", true).put("offset", total))
        }
    }

    private fun handleMediaDelete(
        r: Running,
        out: OutputStream,
        id: String,
    ) {
        val dir = mediaDir()
        if (id.isEmpty() || id.contains('/') || id.contains('\\') || id.contains("..")) {
            respondJson(out, 400, JSONObject().put("error", "invalid media id"))
            return
        }
        for (name in listOf("$id.photo.vcm", "$id.video.vcm", "$id.vcm", "$id.vct")) {
            val f = File(dir, name)
            if (f.exists()) f.delete()
        }
        respondJson(out, 200, JSONObject().put("ok", true))
    }

    private fun readLine(input: InputStream): String? {
        val out = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b < 0) return if (out.size() == 0) null else out.toString("UTF-8")
            if (b == '\n'.code) {
                var bytes = out.toByteArray()
                if (bytes.isNotEmpty() && bytes[bytes.size - 1] == '\r'.code.toByte()) {
                    bytes = bytes.copyOf(bytes.size - 1)
                }
                return String(bytes, Charsets.UTF_8)
            }
            out.write(b)
        }
    }

    private fun readExact(
        input: InputStream,
        len: Int,
    ): ByteArray {
        val out = ByteArray(len)
        var off = 0
        while (off < len) {
            val n = input.read(out, off, len - off)
            if (n < 0) break
            off += n
        }
        return if (off == len) out else out.copyOf(off)
    }

    private fun reason(code: Int): String =
        when (code) {
            200 -> "OK"
            202 -> "Accepted"
            206 -> "Partial Content"
            304 -> "Not Modified"
            400 -> "Bad Request"
            403 -> "Forbidden"
            404 -> "Not Found"
            409 -> "Conflict"
            413 -> "Payload Too Large"
            416 -> "Range Not Satisfiable"
            422 -> "Unprocessable Entity"
            500 -> "Internal Server Error"
            else -> "Error"
        }

    private fun respondJson(
        out: OutputStream,
        code: Int,
        json: JSONObject,
    ) {
        respond(out, code, reason(code), json.toString().toByteArray(Charsets.UTF_8), mapOf("Content-Type" to "application/json"))
    }

    private fun respond(
        out: OutputStream,
        code: Int,
        reason: String,
        body: ByteArray,
        headers: Map<String, String> = emptyMap(),
    ) {
        val sb = StringBuilder()
        sb
            .append("HTTP/1.1 ")
            .append(code)
            .append(' ')
            .append(reason)
            .append("\r\n")
        sb.append("Content-Length: ").append(body.size).append("\r\n")
        sb.append("Connection: close\r\n")
        for ((k, v) in headers) {
            sb
                .append(k)
                .append(": ")
                .append(v)
                .append("\r\n")
        }
        sb.append("\r\n")
        out.write(sb.toString().toByteArray(Charsets.UTF_8))
        if (body.isNotEmpty()) out.write(body)
        out.flush()
    }
}
