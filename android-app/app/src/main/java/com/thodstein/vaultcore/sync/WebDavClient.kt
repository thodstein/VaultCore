package com.thodstein.vaultcore.sync

import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URL
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocketFactory

/**
 * Минимальный WebDAV-клиент (GET/PUT/DELETE/MKCOL) без внешних зависимостей.
 * Использует raw TLS-сокет (системные CA), т.к. HttpURLConnection на Android
 * запрещает нестандартные методы MKCOL; Basic-auth; ETag/If-Match/If-None-Match.
 */
class WebDavClient(
    baseUrl: String,
    private val username: String = "",
    private val password: String = "",
) {
    private val base = baseUrl.trim().trimEnd('/')

    data class RemoteFile(
        val data: ByteArray,
        val etag: String?,
    )

    sealed class PutResult {
        data class Ok(
            val etag: String?,
        ) : PutResult()

        object Conflict : PutResult()
    }

    private data class Resp(
        val code: Int,
        val headers: Map<String, String>,
        val body: ByteArray,
    )

    private fun authHeader(): String? {
        if (username.isEmpty()) return null
        val token = "$username:$password".toByteArray(Charsets.UTF_8)
        val b64 = android.util.Base64.encodeToString(token, android.util.Base64.NO_WRAP)
        return "Basic $b64"
    }

    private fun urlFor(rel: String): String {
        val clean = rel.trimStart('/')
        return if (clean.isEmpty()) base else "$base/$clean"
    }

    private fun request(
        method: String,
        urlStr: String,
        body: ByteArray? = null,
        headers: Map<String, String> = emptyMap(),
    ): Resp {
        val url = URL(urlStr.replace(" ", "%20"))
        val https = url.protocol.equals("https", ignoreCase = true)
        val port =
            if (url.port > 0) {
                url.port
            } else if (https) {
                443
            } else {
                80
            }
        val host = url.host
        val path = (url.file.ifEmpty { "/" })
        val socket: Socket =
            if (https) {
                val factory = SSLContext.getDefault().socketFactory as SSLSocketFactory
                factory.createSocket()
            } else {
                Socket()
            }
        socket.connect(InetSocketAddress(host, port), 8000)
        socket.soTimeout = 60000
        if (socket is javax.net.ssl.SSLSocket) {
            socket.startHandshake()
        }
        try {
            val out = socket.getOutputStream()
            val head = StringBuilder()
            head.append("$method $path HTTP/1.1\r\n")
            val hostHeader = if (url.port > 0) "${url.host}:${url.port}" else url.host
            head.append("Host: $hostHeader\r\n")
            head.append("Connection: close\r\n")
            head.append("User-Agent: VaultCore-Android/1.0\r\n")
            authHeader()?.let { head.append("Authorization: $it\r\n") }
            for ((k, v) in headers) head.append("$k: $v\r\n")
            val payload = body ?: ByteArray(0)
            if (body != null || method == "PUT" || method == "POST") {
                head.append("Content-Length: ${payload.size}\r\n")
            }
            if (body != null) head.append("Content-Type: application/octet-stream\r\n")
            head.append("\r\n")
            out.write(head.toString().toByteArray(Charsets.ISO_8859_1))
            if (payload.isNotEmpty()) out.write(payload)
            out.flush()

            val input = socket.getInputStream()
            val headerBytes = readHeaders(input)
            val text = String(headerBytes, Charsets.ISO_8859_1)
            val lines = text.split("\r\n")
            val statusLine = lines.firstOrNull().orEmpty()
            val code = statusLine.split(' ').getOrNull(1)?.toIntOrNull() ?: throw IOException("WebDAV: некорректный ответ: $statusLine")
            val hdrs = HashMap<String, String>()
            for (line in lines.drop(1)) {
                val idx = line.indexOf(':')
                if (idx > 0) hdrs[line.substring(0, idx).trim().lowercase()] = line.substring(idx + 1).trim()
            }
            val respBody =
                when {
                    method == "HEAD" || code == 204 || code == 304 || code == 404 && hdrs["content-length"] == "0" -> ByteArray(0)
                    hdrs["transfer-encoding"]?.contains("chunked", true) == true -> readChunked(input)
                    hdrs["content-length"] != null -> {
                        val len = hdrs["content-length"]!!.toIntOrNull() ?: 0
                        val buf = ByteArray(len)
                        var off = 0
                        while (off < len) {
                            val n = input.read(buf, off, len - off)
                            if (n < 0) break
                            off += n
                        }
                        if (off == len) buf else buf.copyOf(off)
                    }
                    code == 404 || code == 405 || code == 412 -> readFully(input)
                    else -> readFully(input)
                }
            return Resp(code, hdrs, respBody)
        } finally {
            runCatching { socket.close() }
        }
    }

    private fun readHeaders(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        var state = 0
        while (out.size() < 64 * 1024) {
            val b = input.read()
            if (b < 0) break
            out.write(b)
            state =
                when {
                    b == '\r'.code && (state == 0 || state == 2) -> state + 1
                    b == '\n'.code && (state == 1 || state == 3) -> state + 1
                    else -> if (b == '\r'.code) 1 else 0
                }
            if (state == 4) break
        }
        return out.toByteArray()
    }

    private fun readFully(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun readChunked(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()

        fun readLine(): String {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0) break
                if (b == '\n'.code) break
                if (b != '\r'.code) sb.append(b.toChar())
            }
            return sb.toString()
        }
        while (true) {
            val sizeLine = readLine().trim().substringBefore(';')
            val size = sizeLine.toIntOrNull(16) ?: break
            if (size == 0) {
                readLine()
                break
            }
            val buf = ByteArray(size)
            var off = 0
            while (off < size) {
                val n = input.read(buf, off, size - off)
                if (n < 0) break
                off += n
            }
            out.write(buf, 0, off)
            readLine()
        }
        return out.toByteArray()
    }

    fun ensureCollections(relDir: String) {
        var acc = ""
        for (seg in relDir.split('/').filter { it.isNotEmpty() }) {
            acc = if (acc.isEmpty()) seg else "$acc/$seg"
            val resp = request("MKCOL", urlFor(acc))
            if (resp.code !in 200..299 && resp.code != 405 && resp.code != 301 && resp.code != 409) {
                throw IOException("WebDAV MKCOL $acc: HTTP ${resp.code}")
            }
        }
    }

    fun get(rel: String): RemoteFile? {
        val resp = request("GET", urlFor(rel))
        if (resp.code == 404) return null
        if (resp.code !in 200..299) throw IOException("WebDAV GET $rel: HTTP ${resp.code} ${String(resp.body, Charsets.UTF_8).take(200)}")
        return RemoteFile(resp.body, resp.headers["etag"]?.trim('"'))
    }

    fun put(
        rel: String,
        data: ByteArray,
        ifMatch: String? = null,
        createOnly: Boolean = false,
    ): PutResult {
        fun doPut(): Resp {
            val headers = HashMap<String, String>()
            ifMatch?.let { headers["If-Match"] = "\"${it.trim('"')}\"" }
            if (createOnly) headers["If-None-Match"] = "*"
            return request("PUT", urlFor(rel), data, headers)
        }
        var resp = doPut()
        if (resp.code == 409) {
            val dir = rel.substringBeforeLast('/', "")
            if (dir.isNotEmpty()) ensureCollections(dir)
            resp = doPut()
        }
        return when {
            resp.code == 412 -> PutResult.Conflict
            resp.code in 200..299 -> PutResult.Ok(resp.headers["etag"]?.trim('"'))
            else -> throw IOException("WebDAV PUT $rel: HTTP ${resp.code} ${String(resp.body, Charsets.UTF_8).take(200)}")
        }
    }

    fun delete(rel: String) {
        val resp = request("DELETE", urlFor(rel))
        if (resp.code !in 200..299 && resp.code != 404) throw IOException("WebDAV DELETE $rel: HTTP ${resp.code}")
    }
}
