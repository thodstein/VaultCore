package com.thodstein.vaultcore.sync

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import uniffi.core_rust.FfiBtChannel
import uniffi.core_rust.btEncodeHello
import uniffi.core_rust.btFingerprint
import uniffi.core_rust.btGenerateIdentity
import uniffi.core_rust.btInitiatorChannel
import uniffi.core_rust.btPublicKey
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * Транспорт 2 — Bluetooth RFCOMM/SPP клиент Android с прикладным E2E-шифрованием.
 * Рукопожатие X25519 (`VCHE`, pinning cert_sha256) и шифрование кадров XChaCha20-Poly1305
 * выполняются в core-rust через UniFFI (`FfiBtChannel`), кадры/чанки — по протоколу
 * `core-rust::sync_bt_session` (совместим с Windows RFCOMM-сервером).
 */
class BtSyncClient private constructor(
    private val input: InputStream,
    private val output: OutputStream,
    private val channel: FfiBtChannel,
) {
    data class Status(
        val etag: String,
        val sizeBytes: Long,
        val vaultUuid: String,
    )

    sealed class PushOutcome {
        data class Ok(
            val newEtag: String,
        ) : PushOutcome()

        data class Conflict(
            val currentEtag: String,
        ) : PushOutcome()
    }

    data class ManifestItem(
        val id: String,
        val kind: String,
        val mediaType: String,
        val sizeBytes: Long,
        val sha256: String,
        val deletedAt: String?,
    )

    data class BlobRange(
        val data: ByteArray,
        val start: Long,
        val end: Long,
        val total: Long,
    )

    private var seq = 1

    private fun nextSeq(): Int {
        val s = seq
        seq += 1
        return s
    }

    private fun sendFrame(
        opcode: Int,
        seq: Int,
        payload: ByteArray,
    ) {
        val sealed = channel.seal(opcode.toUByte(), seq.toUInt(), payload)
        writeIntBe(output, sealed.size)
        output.write(sealed)
        output.flush()
    }

    private fun readFrame(): Triple<Int, Int, ByteArray> {
        val lenBuf = ByteArray(4)
        readFully(input, lenBuf)
        val len = readIntBe(lenBuf, 0)
        if (len < 28 || len > 1024 * 1024) throw IOException("Некорректная длина BT-конверта: $len")
        val blob = ByteArray(len)
        readFully(input, blob)
        val frame = channel.open(blob)
        return Triple(frame.opcode.toInt(), frame.seq.toInt(), frame.payload)
    }

    private fun errorPayload(payload: ByteArray): Triple<String, Boolean, String?> {
        val text = String(payload, Charsets.UTF_8)
        val json = runCatching { JSONObject(text) }.getOrNull()
        if (json != null) {
            return Triple(
                json.optString("error", text),
                json.optBoolean("conflict", false),
                if (json.has("etag") && !json.isNull("etag")) json.optString("etag") else null,
            )
        }
        return Triple(text, false, null)
    }

    private fun readReply(expectedSeq: Int): Triple<Int, Int, ByteArray> {
        val (op, s, payload) = readFrame()
        if (s != expectedSeq) throw IOException("BT: seq ответа $s != $expectedSeq")
        return Triple(op, s, payload)
    }

    fun status(vault: String): Status {
        val s = nextSeq()
        sendFrame(OP_STATUS, s, vault.toByteArray(Charsets.UTF_8))
        val (op, _, payload) = readReply(s)
        if (op != OP_ACK) throw IOException("BT status: ${errorPayload(payload).first}")
        val json = JSONObject(String(payload, Charsets.UTF_8))
        return Status(
            etag = json.optString("etag_sha256"),
            sizeBytes = json.optLong("size_bytes"),
            vaultUuid = json.optString("vault_uuid"),
        )
    }

    fun pull(vault: String): Pair<String, ByteArray> {
        val s = nextSeq()
        sendFrame(OP_PULL_REQ, s, vault.toByteArray(Charsets.UTF_8))
        val out = java.io.ByteArrayOutputStream()
        var idx = 0
        while (true) {
            val (op, _, payload) = readReply(s)
            when (op) {
                OP_PULL_CHUNK -> {
                    if (payload.size < 4) throw IOException("BT: короткий PullChunk")
                    val chunkIdx = readIntBe(payload, 0)
                    if (chunkIdx != idx) throw IOException("BT: порядок PullChunk нарушен ($chunkIdx != $idx)")
                    out.write(payload, 4, payload.size - 4)
                    idx++
                }
                OP_ACK -> return Pair(String(payload, Charsets.UTF_8), out.toByteArray())
                OP_ERR -> throw IOException("BT pull: ${errorPayload(payload).first}")
                else -> throw IOException("BT pull: неожиданный opcode $op")
            }
        }
    }

    fun push(
        vault: String,
        expectedEtag: String,
        data: ByteArray,
    ): PushOutcome {
        val s = nextSeq()
        val init =
            JSONObject()
                .put("vault", vault)
                .put("etag", expectedEtag)
                .put("size", data.size.toLong())
                .toString()
        sendFrame(OP_PUSH_INIT, s, init.toByteArray(Charsets.UTF_8))
        var (op, _, payload) = readReply(s)
        if (op != OP_ACK) {
            val (err, conflict, etag) = errorPayload(payload)
            if (conflict) return PushOutcome.Conflict(etag ?: "")
            throw IOException("BT push init: $err")
        }
        var offset = 0
        while (offset < data.size) {
            val end = minOf(offset + CHUNK_DATA, data.size)
            val chunk = ByteArray(4 + end - offset)
            putIntBe(chunk, 0, offset)
            System.arraycopy(data, offset, chunk, 4, end - offset)
            sendFrame(OP_PUSH_CHUNK, s, chunk)
            offset = end
        }
        sendFrame(OP_PUSH_COMMIT, s, ByteArray(0))
        val (cop, _, cpayload) = readReply(s)
        return if (cop == OP_ACK) {
            PushOutcome.Ok(String(cpayload, Charsets.UTF_8))
        } else {
            val (err, conflict, etag) = errorPayload(cpayload)
            if (conflict) PushOutcome.Conflict(etag ?: "") else throw IOException("BT push commit: $err")
        }
    }

    fun mediaManifest(): List<ManifestItem> {
        val s = nextSeq()
        sendFrame(OP_MEDIA_MANIFEST, s, ByteArray(0))
        val (op, _, payload) = readReply(s)
        if (op != OP_ACK) throw IOException("BT manifest: ${errorPayload(payload).first}")
        val arr = JSONArray(String(payload, Charsets.UTF_8))
        val out = ArrayList<ManifestItem>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.getJSONObject(i)
            out.add(
                ManifestItem(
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

    fun mediaGetRange(
        id: String,
        start: Long,
        len: Long,
    ): BlobRange {
        val s = nextSeq()
        val req =
            JSONObject()
                .put("id", id)
                .put("start", start)
                .put("len", len)
                .toString()
        sendFrame(OP_MEDIA_BLOB_RANGE, s, req.toByteArray(Charsets.UTF_8))
        val out = java.io.ByteArrayOutputStream()
        var idx = 0
        while (true) {
            val (op, _, payload) = readReply(s)
            when (op) {
                OP_PULL_CHUNK -> {
                    if (payload.size < 4) throw IOException("BT: короткий PullChunk")
                    val chunkIdx = readIntBe(payload, 0)
                    if (chunkIdx != idx) throw IOException("BT: порядок PullChunk нарушен")
                    out.write(payload, 4, payload.size - 4)
                    idx++
                }
                OP_ACK -> {
                    val ack = JSONObject(String(payload, Charsets.UTF_8))
                    return BlobRange(out.toByteArray(), ack.optLong("start"), ack.optLong("end"), ack.optLong("total"))
                }
                OP_ERR -> throw IOException("BT media range: ${errorPayload(payload).first}")
                else -> throw IOException("BT media range: неожиданный opcode $op")
            }
        }
    }

    fun close() {
        runCatching { channel.close() }
        runCatching { input.close() }
        runCatching { output.close() }
    }

    companion object {
        const val OP_HELLO = 1
        const val OP_PAIR = 2
        const val OP_STATUS = 3
        const val OP_PULL_REQ = 4
        const val OP_PULL_CHUNK = 5
        const val OP_PUSH_INIT = 6
        const val OP_PUSH_CHUNK = 7
        const val OP_PUSH_COMMIT = 8
        const val OP_MEDIA_MANIFEST = 9
        const val OP_MEDIA_BLOB_RANGE = 10
        const val OP_ACK = 11
        const val OP_ERR = 12
        const val CHUNK_DATA = 32 * 1024 - 4

        /** Получить/создать постоянную X25519-идентичность BT (hex приватного ключа). */
        fun identitySecret(context: Context): String {
            val prefs = context.applicationContext.getSharedPreferences("vaultcore_bt", Context.MODE_PRIVATE)
            prefs.getString("secret_hex", null)?.let { if (it.length == 64) return it }
            val secret = btGenerateIdentity()
            prefs.edit().putString("secret_hex", secret).apply()
            return secret
        }

        fun identityPublicKey(context: Context): ByteArray = btPublicKey(identitySecret(context))

        fun identityFingerprint(context: Context): String = btFingerprint(identityPublicKey(context))

        fun connect(
            socketInput: InputStream,
            socketOutput: OutputStream,
            context: Context,
            expectedPeerFp: String,
        ): BtSyncClient {
            val secret = identitySecret(context)
            val pub = btPublicKey(secret)
            val nonce = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
            val hello = btEncodeHello(pub, nonce)
            socketOutput.write(hello)
            socketOutput.flush()
            val reply = ByteArray(56)
            readFully(socketInput, reply)
            val channel = btInitiatorChannel(secret, nonce, expectedPeerFp, reply)
            return BtSyncClient(socketInput, socketOutput, channel)
        }

        private fun readFully(
            input: InputStream,
            buf: ByteArray,
        ) {
            var off = 0
            while (off < buf.size) {
                val n = input.read(buf, off, buf.size - off)
                if (n < 0) throw IOException("Поток RFCOMM закрыт")
                off += n
            }
        }

        private fun readIntBe(
            buf: ByteArray,
            off: Int,
        ): Int =
            ((buf[off].toInt() and 0xFF) shl 24) or
                ((buf[off + 1].toInt() and 0xFF) shl 16) or
                ((buf[off + 2].toInt() and 0xFF) shl 8) or
                (buf[off + 3].toInt() and 0xFF)

        private fun putIntBe(
            buf: ByteArray,
            off: Int,
            v: Int,
        ) {
            buf[off] = (v ushr 24).toByte()
            buf[off + 1] = (v ushr 16).toByte()
            buf[off + 2] = (v ushr 8).toByte()
            buf[off + 3] = v.toByte()
        }

        private fun writeIntBe(
            out: OutputStream,
            v: Int,
        ) {
            out.write(byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte()))
        }
    }
}
