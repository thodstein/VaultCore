package com.thodstein.vaultcore.sync

import android.content.Context
import com.thodstein.vaultcore.data.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Оркестратор синхронизации Android: Smart Transport Fallback
 * (Wi-Fi/VPN HTTPS mTLS → Bluetooth RFCOMM E2E → WebDAV → P2P QUIC iroh) для KDBX и Медиа-сейфа.
 * KDBX сливается детерминированно в core-rust (`mergeBytes`), 409/412 → pull+merge+retry.
 */
object SyncEngine {
    data class SyncOutcome(
        val device: String,
        val transport: String,
        val ok: Boolean,
        val message: String,
    )

    data class SyncReport(
        val outcomes: List<SyncOutcome>,
        val mergedEntries: Int,
        val mediaDownloaded: Int,
        val mediaUploaded: Int,
        val mediaSkipped: Int,
    )

    data class VaultSyncResult(
        val mergedEntries: Int,
        val uploaded: Boolean,
        val message: String,
    )

    private const val HTTP_MEDIA_CHUNK = 1024 * 1024
    private const val DAV_MEDIA_CHUNK = 1024 * 1024

    private fun isoNow(): String =
        SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(Date())

    fun sha256Hex(data: ByteArray): String = MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    fun sha256Hex(file: File): String {
        val md = MessageDigest.getInstance("SHA-256")
        file.inputStream().use { input ->
            val buf = ByteArray(64 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n < 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    private fun mediaFileName(
        id: String,
        mediaType: String,
    ): String =
        when (mediaType) {
            "photo" -> "$id.photo.vcm"
            "video" -> "$id.video.vcm"
            "preview" -> "$id.vct"
            else -> "$id.vcm"
        }

    private fun findLocalMedia(
        dir: File,
        id: String,
        preferType: String = "",
    ): File? {
        if (preferType.isNotEmpty()) {
            val f = File(dir, mediaFileName(id, preferType))
            if (f.isFile) return f
        }
        val candidates = arrayOf("$id.photo.vcm", "$id.video.vcm", "$id.vcm", "$id.vct")
        for (name in candidates) {
            val f = File(dir, name)
            if (f.isFile) return f
        }
        return dir.listFiles()?.firstOrNull { it.isFile && it.name.startsWith("$id.") }
    }

    private fun uploadKindOf(fileName: String): String =
        when {
            fileName.endsWith(".vct") -> "preview"
            fileName.endsWith(".photo.vcm") -> "photo"
            fileName.endsWith(".video.vcm") -> "video"
            else -> "vcm"
        }

    private fun mediaIdOf(fileName: String): String =
        fileName
            .removeSuffix(".vct")
            .removeSuffix(".vcm")
            .removeSuffix(".photo")
            .removeSuffix(".video")

    private fun validateVaultName(name: String): String {
        val clean = name.trim().ifEmpty { "vault.kdbx" }
        require(!clean.contains('/') && !clean.contains('\\') && !clean.contains("..")) { "недопустимое имя базы" }
        return if (clean.endsWith(".kdbx")) clean else "$clean.kdbx"
    }

    // ===================== HTTPS / VPN (mTLS + pinning) =====================

    private suspend fun syncVaultHttps(
        client: SyncHttpClient,
        vaultName: String,
    ): VaultSyncResult {
        var merged = 0
        var status = client.status(vaultName)
        if (status == null) {
            val local = VaultRepository.exportBytes().getOrThrow()
            val push = client.push(vaultName, "new", local)
            if (push.code in 200..299) {
                return VaultSyncResult(0, uploaded = true, message = "KDBX загружен на сервер")
            }
            status = client.status(vaultName) ?: throw IOException("push отклонён (${push.code}): ${push.body.take(160)}")
        }
        val localBefore = VaultRepository.exportBytes().getOrThrow()
        val pull = client.pull(vaultName)
        var etag = pull.etag ?: status.etagSha256
        if (pull.code == 200) {
            if (sha256Hex(localBefore) != sha256Hex(pull.body)) {
                val stats = VaultRepository.mergeBytes(pull.body).getOrThrow()
                merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
            }
        }
        for (attempt in 0..3) {
            val local = VaultRepository.exportBytes().getOrThrow()
            val push = client.push(vaultName, etag, local)
            if (push.code in 200..299) {
                return VaultSyncResult(
                    merged,
                    uploaded = true,
                    message = if (merged > 0) "KDBX синхронизирован (слито записей: $merged)" else "KDBX синхронизирован",
                )
            }
            if (push.code != 409) throw IOException("push HTTP ${push.code}: ${push.body.take(160)}")
            val latest = client.pull(vaultName)
            if (latest.code != 200) throw IOException("pull после 409 вернул ${latest.code}")
            etag = latest.etag ?: push.currentEtag ?: ""
            val stats = VaultRepository.mergeBytes(latest.body).getOrThrow()
            merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
        }
        throw IOException("не удалось разрешить конфликт KDBX за 4 попытки")
    }

    internal data class MediaCounts(
        var downloaded: Int = 0,
        var uploaded: Int = 0,
        var skipped: Int = 0,
    )

    internal suspend fun syncMediaHttps(
        client: SyncHttpClient,
        context: Context,
    ): MediaCounts {
        val counts = MediaCounts()
        val dir = VaultRepository.mediaDir().apply { mkdirs() }
        val manifest = client.mediaManifest()
        val remoteById = manifest.associateBy { it.id }

        // 1. Скачивание отсутствующих/устаревших и удаление tombstone.
        for (item in manifest) {
            if (item.deletedAt != null) {
                findLocalMedia(dir, item.id)?.let { runCatching { it.delete() } }
                continue
            }
            // Smart Offload: видео, выгруженное на ПК, не скачиваем повторно (превью .vct остаётся).
            if (item.mediaType == "video" && SmartOffload.isOffloaded(context, item.id)) {
                counts.skipped++
                continue
            }
            val local = findLocalMedia(dir, item.id, item.mediaType)
            if (local != null &&
                local.length() == item.sizeBytes &&
                (item.sha256.isEmpty() || sha256Hex(local) == item.sha256)
            ) {
                counts.skipped++
                continue
            }
            if (item.sizeBytes <= 0 || item.sha256.isEmpty()) {
                counts.skipped++
                continue
            }
            val part = File(dir, ".${item.id}.part")
            var offset = if (part.isFile && part.length() <= item.sizeBytes) part.length() else 0L
            if (offset == 0L) part.writeBytes(ByteArray(0))
            part.outputStream().use { out ->
                out.channel.truncate(offset)
            }
            while (offset < item.sizeBytes) {
                val want = minOf(HTTP_MEDIA_CHUNK.toLong(), item.sizeBytes - offset).toInt()
                val range = client.getMediaRange(item.id, offset, want)
                if (range.data.isEmpty()) break
                part.appendBytes(range.data)
                offset += range.data.size
            }
            if (part.length() != item.sizeBytes || sha256Hex(part) != item.sha256) {
                part.delete()
                throw IOException("SHA-256 медиа-блоба ${item.id} не совпал после загрузки")
            }
            val target = File(dir, mediaFileName(item.id, item.mediaType))
            local?.takeIf { it.absolutePath != target.absolutePath }?.delete()
            if (target.exists()) target.delete()
            if (!part.renameTo(target)) {
                part.copyTo(target, overwrite = true)
                part.delete()
            }
            counts.downloaded++
        }

        // 2. Загрузка локальных блобов, отсутствующих/изменившихся на сервере.
        val localFiles =
            dir
                .listFiles()
                ?.filter { it.isFile && !it.name.startsWith(".") && (it.name.endsWith(".vcm") || it.name.endsWith(".vct")) }
                .orEmpty()
        for (file in localFiles) {
            val id = mediaIdOf(file.name)
            val remote = remoteById[id]
            val localSha = sha256Hex(file)
            if (remote != null && remote.deletedAt == null && remote.sha256 == localSha) continue
            val kind = uploadKindOf(file.name)
            var offset = 0L
            val total = file.length()
            file.inputStream().use { input ->
                val buf = ByteArray(HTTP_MEDIA_CHUNK)
                while (offset < total) {
                    var read = 0
                    while (read < HTTP_MEDIA_CHUNK && offset + read < total) {
                        val n = input.read(buf, read, minOf(HTTP_MEDIA_CHUNK - read, (total - offset - read).toInt()))
                        if (n < 0) break
                        read += n
                    }
                    if (read == 0) break
                    val last = offset + read >= total
                    client.putMediaChunk(id, kind, offset, buf.copyOf(read), if (last) localSha else null)
                    offset += read
                }
            }
            counts.uploaded++
        }
        return counts
    }

    // ===================== P2P QUIC (iroh) =====================

    private suspend fun syncVaultIroh(
        client: IrohClient,
        vaultName: String,
    ): VaultSyncResult {
        var merged = 0
        var status = client.status(vaultName)
        if (status == null) {
            val local = VaultRepository.exportBytes().getOrThrow()
            val push = client.push(vaultName, "new", local)
            if (push.code in 200..299) {
                return VaultSyncResult(0, uploaded = true, message = "KDBX загружен на сервер (P2P)")
            }
            status = client.status(vaultName) ?: throw IOException("P2P push отклонён (${push.code}): ${push.body.take(160)}")
        }
        val localBefore = VaultRepository.exportBytes().getOrThrow()
        val pull = client.pull(vaultName)
        var etag = pull.etag ?: status.etagSha256
        if (pull.code == 200) {
            if (sha256Hex(localBefore) != sha256Hex(pull.body)) {
                val stats = VaultRepository.mergeBytes(pull.body).getOrThrow()
                merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
            }
        }
        for (attempt in 0..3) {
            val local = VaultRepository.exportBytes().getOrThrow()
            val push = client.push(vaultName, etag, local)
            if (push.code in 200..299) {
                return VaultSyncResult(
                    merged,
                    uploaded = true,
                    message = if (merged > 0) "KDBX синхронизирован по P2P (слито записей: $merged)" else "KDBX синхронизирован по P2P",
                )
            }
            if (push.code != 409) throw IOException("P2P push HTTP ${push.code}: ${push.body.take(160)}")
            val latest = client.pull(vaultName)
            if (latest.code != 200) throw IOException("P2P pull после 409 вернул ${latest.code}")
            etag = latest.etag ?: push.currentEtag ?: ""
            val stats = VaultRepository.mergeBytes(latest.body).getOrThrow()
            merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
        }
        throw IOException("P2P: не удалось разрешить конфликт KDBX за 4 попытки")
    }

    internal fun syncMediaIroh(
        client: IrohClient,
        context: Context,
    ): MediaCounts {
        val counts = MediaCounts()
        val dir = VaultRepository.mediaDir().apply { mkdirs() }
        val manifest = client.mediaManifest()
        val remoteById = manifest.associateBy { it.id }

        // 1. Скачивание отсутствующих/устаревших и удаление tombstone.
        for (item in manifest) {
            if (item.deletedAt != null) {
                findLocalMedia(dir, item.id)?.let { runCatching { it.delete() } }
                continue
            }
            // Smart Offload: видео, выгруженное на ПК, не скачиваем повторно (превью .vct остаётся).
            if (item.mediaType == "video" && SmartOffload.isOffloaded(context, item.id)) {
                counts.skipped++
                continue
            }
            val local = findLocalMedia(dir, item.id, item.mediaType)
            if (local != null &&
                local.length() == item.sizeBytes &&
                (item.sha256.isEmpty() || sha256Hex(local) == item.sha256)
            ) {
                counts.skipped++
                continue
            }
            if (item.sizeBytes <= 0 || item.sha256.isEmpty()) {
                counts.skipped++
                continue
            }
            val part = File(dir, ".${item.id}.part")
            var offset = if (part.isFile && part.length() <= item.sizeBytes) part.length() else 0L
            if (offset == 0L) part.writeBytes(ByteArray(0))
            part.outputStream().use { out ->
                out.channel.truncate(offset)
            }
            while (offset < item.sizeBytes) {
                val want = minOf(HTTP_MEDIA_CHUNK.toLong(), item.sizeBytes - offset).toInt()
                val chunk = client.getMediaRange(item.id, offset, offset + want - 1) ?: break
                if (chunk.isEmpty()) break
                part.appendBytes(chunk)
                offset += chunk.size
            }
            if (part.length() != item.sizeBytes || sha256Hex(part) != item.sha256) {
                part.delete()
                throw IOException("P2P: SHA-256 медиа-блоба ${item.id} не совпал после загрузки")
            }
            val target = File(dir, mediaFileName(item.id, item.mediaType))
            local?.takeIf { it.absolutePath != target.absolutePath }?.delete()
            if (target.exists()) target.delete()
            if (!part.renameTo(target)) {
                part.copyTo(target, overwrite = true)
                part.delete()
            }
            counts.downloaded++
        }

        // 2. Загрузка локальных блобов, отсутствующих/изменившихся на сервере.
        val localFiles =
            dir
                .listFiles()
                ?.filter { it.isFile && !it.name.startsWith(".") && (it.name.endsWith(".vcm") || it.name.endsWith(".vct")) }
                .orEmpty()
        for (file in localFiles) {
            val id = mediaIdOf(file.name)
            val remote = remoteById[id]
            val localSha = sha256Hex(file)
            if (remote != null && remote.deletedAt == null && remote.sha256 == localSha) continue
            val kind = uploadKindOf(file.name)
            var offset = 0L
            val total = file.length()
            file.inputStream().use { input ->
                val buf = ByteArray(HTTP_MEDIA_CHUNK)
                while (offset < total) {
                    var read = 0
                    while (read < HTTP_MEDIA_CHUNK && offset + read < total) {
                        val n = input.read(buf, read, minOf(HTTP_MEDIA_CHUNK - read, (total - offset - read).toInt()))
                        if (n < 0) break
                        read += n
                    }
                    if (read == 0) break
                    val last = offset + read >= total
                    client.putMediaChunk(id, kind, offset, buf.copyOf(read), if (last) localSha else null)
                    offset += read
                }
            }
            counts.uploaded++
        }
        return counts
    }

    // ===================== Bluetooth RFCOMM (E2E VCBT) =====================

    private suspend fun syncVaultBt(
        client: BtSyncClient,
        vaultName: String,
    ): VaultSyncResult {
        var merged = 0
        var etag = "new"
        try {
            val st = client.status(vaultName)
            etag = st.etag
            val (pullEtag, remote) = client.pull(vaultName)
            etag = pullEtag.ifEmpty { etag }
            val local = VaultRepository.exportBytes().getOrThrow()
            if (sha256Hex(local) != sha256Hex(remote)) {
                val stats = VaultRepository.mergeBytes(remote).getOrThrow()
                merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
            }
        } catch (_: IOException) {
            // База на сервере ещё не создана — push с фильтром "new" создаст её.
            etag = "new"
        }
        for (attempt in 0..3) {
            val local = VaultRepository.exportBytes().getOrThrow()
            when (val out = client.push(vaultName, etag, local)) {
                is BtSyncClient.PushOutcome.Ok ->
                    return VaultSyncResult(
                        merged,
                        true,
                        if (merged > 0) "KDBX синхронизирован по BT (слито: $merged)" else "KDBX синхронизирован по BT",
                    )
                is BtSyncClient.PushOutcome.Conflict -> {
                    val (newEtag, remote) = client.pull(vaultName)
                    etag = newEtag.ifEmpty { out.currentEtag }
                    val stats = VaultRepository.mergeBytes(remote).getOrThrow()
                    merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
                }
            }
        }
        throw IOException("Bluetooth: не удалось разрешить конфликт KDBX")
    }

    private suspend fun syncMediaBt(
        client: BtSyncClient,
        allowHeavyVideo: Boolean,
    ): MediaCounts {
        val counts = MediaCounts()
        val dir = VaultRepository.mediaDir().apply { mkdirs() }
        for (item in client.mediaManifest()) {
            if (item.deletedAt != null) {
                findLocalMedia(dir, item.id)?.let { runCatching { it.delete() } }
                continue
            }
            if (item.kind != "vct" && !allowHeavyVideo) {
                counts.skipped++
                continue
            }
            val local = findLocalMedia(dir, item.id, item.mediaType)
            if (local != null &&
                local.length() == item.sizeBytes &&
                (item.sha256.isEmpty() || sha256Hex(local) == item.sha256)
            ) {
                counts.skipped++
                continue
            }
            if (item.sizeBytes <= 0 || item.sha256.isEmpty()) {
                counts.skipped++
                continue
            }
            val part = File(dir, ".${item.id}.part")
            var offset = if (part.isFile && part.length() <= item.sizeBytes) part.length() else 0L
            if (offset == 0L) part.writeBytes(ByteArray(0))
            while (offset < item.sizeBytes) {
                val want = minOf(256 * 1024L, item.sizeBytes - offset)
                val range = client.mediaGetRange(item.id, offset, want)
                if (range.data.isEmpty()) break
                part.appendBytes(range.data)
                offset += range.data.size
            }
            if (part.length() != item.sizeBytes || sha256Hex(part) != item.sha256) {
                part.delete()
                throw IOException("BT: SHA-256 медиа-блоба ${item.id} не совпал")
            }
            val target = File(dir, mediaFileName(item.id, item.mediaType))
            local?.takeIf { it.absolutePath != target.absolutePath }?.delete()
            if (target.exists()) target.delete()
            if (!part.renameTo(target)) {
                part.copyTo(target, overwrite = true)
                part.delete()
            }
            counts.downloaded++
        }
        return counts
    }

    // ===================== WebDAV (асинхронный, при выключенном ПК) =====================

    private suspend fun syncVaultWebDav(
        client: WebDavClient,
        vaultName: String,
    ): VaultSyncResult {
        val rel = "vaults/$vaultName"
        client.ensureCollections("vaults")
        var merged = 0
        for (attempt in 0..3) {
            val local = VaultRepository.exportBytes().getOrThrow()
            val remote = client.get(rel)
            if (remote == null) {
                return when (val put = client.put(rel, local, createOnly = true)) {
                    is WebDavClient.PutResult.Ok -> VaultSyncResult(0, true, "KDBX загружен в WebDAV")
                    is WebDavClient.PutResult.Conflict -> continue
                }
            }
            if (sha256Hex(remote.data) == sha256Hex(local)) {
                return VaultSyncResult(merged, false, "WebDAV: KDBX актуален")
            }
            val stats = VaultRepository.mergeBytes(remote.data).getOrThrow()
            merged += stats.entriesAdded.toInt() + stats.entriesUpdated.toInt()
            val mergedBytes = VaultRepository.exportBytes().getOrThrow()
            val put = client.put(rel, mergedBytes, ifMatch = remote.etag)
            when (put) {
                is WebDavClient.PutResult.Ok -> return VaultSyncResult(merged, true, "WebDAV: KDBX слит и загружен")
                is WebDavClient.PutResult.Conflict -> continue
            }
        }
        throw IOException("WebDAV: конфликт KDBX не разрешён за 4 попытки")
    }

    private data class DavManifestEntry(
        val filename: String,
        val sha256: String,
        val sizeBytes: Long,
    )

    private fun parseDavManifest(bytes: ByteArray): MutableMap<String, DavManifestEntry> {
        val out = LinkedHashMap<String, DavManifestEntry>()
        runCatching {
            val arr = JSONArray(String(bytes, Charsets.UTF_8))
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val filename = o.optString("filename")
                if (filename.isNotEmpty()) {
                    out[filename] = DavManifestEntry(filename, o.optString("sha256"), o.optLong("size_bytes"))
                }
            }
        }
        return out
    }

    private suspend fun syncMediaWebDav(
        client: WebDavClient,
        remoteDir: String = "media",
    ): MediaCounts {
        val counts = MediaCounts()
        client.ensureCollections(remoteDir)
        val dir = VaultRepository.mediaDir().apply { mkdirs() }
        val manifestRel = "$remoteDir/media-manifest.json"
        val remoteManifest = client.get(manifestRel)?.let { parseDavManifest(it.data) } ?: LinkedHashMap()
        val merged = LinkedHashMap<String, DavManifestEntry>()

        // 1. Скачать отсутствующие/изменившиеся удалённые блобы.
        for ((name, entry) in remoteManifest) {
            val local = File(dir, name)
            if (local.isFile && local.length() == entry.sizeBytes && sha256Hex(local) == entry.sha256) {
                counts.skipped++
                merged[name] = entry
                continue
            }
            val remote = client.get("$remoteDir/$name") ?: continue
            if (entry.sha256.isNotEmpty() && sha256Hex(remote.data) != entry.sha256) {
                throw IOException("WebDAV: SHA-256 блоба $name не совпал")
            }
            val part = File(dir, ".$name.part")
            part.writeBytes(remote.data)
            if (local.exists()) local.delete()
            if (!part.renameTo(local)) {
                part.copyTo(local, overwrite = true)
                part.delete()
            }
            counts.downloaded++
            merged[name] = entry
        }

        // 2. Загрузить новые/изменённые локальные блобы.
        val localFiles =
            dir
                .listFiles()
                ?.filter { it.isFile && !it.name.startsWith(".") && (it.name.endsWith(".vcm") || it.name.endsWith(".vct")) }
                .orEmpty()
        for (file in localFiles) {
            val sha = sha256Hex(file)
            val remoteEntry = remoteManifest[file.name]
            if (remoteEntry == null || remoteEntry.sha256 != sha) {
                val bytes = file.readBytes()
                // Разбиваем на части (WebDAV PUT без Content-Range — атомарный файл целиком).
                if (bytes.size > 8 * DAV_MEDIA_CHUNK) {
                    // Крупные видео через WebDAV не льём по мобильной сети без явного разрешения;
                    // для <= 8 МиБ и превью загружаем целиком.
                    counts.skipped++
                    continue
                }
                when (client.put("$remoteDir/${file.name}", bytes)) {
                    is WebDavClient.PutResult.Ok -> counts.uploaded++
                    is WebDavClient.PutResult.Conflict -> counts.skipped++
                }
            }
            merged[file.name] = DavManifestEntry(file.name, sha, file.length())
        }

        val arr = JSONArray()
        for (e in merged.values) {
            arr.put(JSONObject().put("filename", e.filename).put("sha256", e.sha256).put("size_bytes", e.sizeBytes))
        }
        val bytes = arr.toString(2).toByteArray(Charsets.UTF_8)
        client.put(manifestRel, bytes)
        return counts
    }

    data class SmartOffloadResult(
        val offloaded: Int,
        val skipped: Int,
        val message: String,
    )

    /**
     * Smart Offload (v1.2+): синхронизирует медиа с ПК по HTTPS (Wi-Fi/VPN) и удаляет локальные
     * `.video.vcm`, для которых на ПК подтверждён тот же SHA-256. Превью `.vct` остаётся,
     * id заносится в реестр offloaded, чтобы последующие синхронизации не скачивали видео снова.
     */
    suspend fun smartOffloadToPc(
        context: Context,
        policy: SyncPolicy,
        reach: TransportReachability,
    ): SmartOffloadResult =
        withContext(Dispatchers.IO) {
            val identity = ClientIdentity.loadOrCreate(context)
            var offloaded = 0
            var skipped = 0
            var attempted = false
            val messages = ArrayList<String>()
            for (peer in policy.effectivePeers()) {
                if (!peer.syncMedia) continue
                val chosen =
                    when (val r = policy.selectTransport(peer, null, true, reach)) {
                        is TransportResult.Chosen -> r.transport
                        is TransportResult.Denied -> continue
                    }
                if (chosen != TransportKind.WIFI && chosen != TransportKind.MOBILE_VPN && chosen != TransportKind.USB_ADB) continue
                val host =
                    when (chosen) {
                        TransportKind.WIFI -> peer.transports.lanHosts.firstOrNull() ?: continue
                        TransportKind.MOBILE_VPN -> peer.transports.vpnHost ?: continue
                        else -> "127.0.0.1"
                    }
                val port =
                    when (chosen) {
                        TransportKind.WIFI -> peer.transports.lanPort
                        TransportKind.MOBILE_VPN -> peer.transports.vpnPort ?: 18443
                        else -> 18443
                    }
                val client = SyncHttpClient("https://$host:$port", peer.certSha256, identity)
                try {
                    syncMediaHttps(client, context)
                    val manifest = client.mediaManifest().associateBy { it.id }
                    val dir = VaultRepository.mediaDir().apply { mkdirs() }
                    val videos = dir.listFiles()?.filter { it.isFile && it.name.endsWith(".video.vcm") }.orEmpty()
                    var peerOffloaded = 0
                    for (f in videos) {
                        val id = f.name.removeSuffix(".video.vcm")
                        val localSha = sha256Hex(f)
                        val remote = manifest[id]
                        if (SmartOffload.remoteMatches(localSha, remote?.sha256, remote?.deletedAt)) {
                            if (f.delete()) {
                                SmartOffload.markOffloaded(context, id)
                                peerOffloaded++
                                offloaded++
                            }
                        } else {
                            skipped++
                        }
                    }
                    attempted = true
                    messages.add("${peer.deviceName}: offload $peerOffloaded, пропущено $skipped")
                } catch (e: Exception) {
                    messages.add("${peer.deviceName}: ${e.message ?: e.javaClass.simpleName}")
                }
            }
            if (!attempted) {
                SmartOffloadResult(
                    offloaded = 0,
                    skipped = 0,
                    message = "Smart Offload: нет доступного Wi-Fi/VPN HTTPS-узла с Медиа-сейфом (${messages.joinToString("; ")})",
                )
            } else {
                SmartOffloadResult(
                    offloaded,
                    skipped,
                    "Smart Offload: выгружено видео $offloaded, пропущено $skipped (${messages.joinToString("; ")})",
                )
            }
        }

    // ===================== Публичный оркестратор =====================

    suspend fun syncAll(
        context: Context,
        policy: SyncPolicy,
        reach: TransportReachability,
        vaultNameInput: String = "vault.kdbx",
        allowHeavyVideoOverBluetooth: Boolean = false,
    ): SyncReport =
        withContext(Dispatchers.IO) {
            val vaultName = validateVaultName(vaultNameInput)
            val identity = ClientIdentity.loadOrCreate(context)
            val outcomes = ArrayList<SyncOutcome>()
            var mergedEntries = 0
            val media = MediaCounts()

            for (peer in policy.effectivePeers()) {
                if (!peer.syncsVault(vaultName)) continue
                val selected =
                    when (val r = policy.selectTransport(peer, null, false, reach)) {
                        is TransportResult.Chosen -> r.transport
                        is TransportResult.Denied -> null
                    }
                if (selected == null) {
                    outcomes.add(SyncOutcome(peer.deviceName, "—", false, "Не в сети (синхронизируется при подключении)"))
                    continue
                }
                var mediaCounts = MediaCounts()
                try {
                    val vaultRes =
                        when (selected) {
                            TransportKind.WIFI, TransportKind.MOBILE_VPN, TransportKind.USB_ADB -> {
                                val host =
                                    when (selected) {
                                        TransportKind.WIFI -> peer.transports.lanHosts.first()
                                        TransportKind.MOBILE_VPN -> peer.transports.vpnHost ?: error("нет VPN-адреса")
                                        else -> "127.0.0.1"
                                    }
                                val port =
                                    when (selected) {
                                        TransportKind.WIFI -> peer.transports.lanPort
                                        TransportKind.MOBILE_VPN -> peer.transports.vpnPort ?: 18443
                                        else -> 18443
                                    }
                                val client = SyncHttpClient("https://$host:$port", peer.certSha256, identity)
                                syncVaultHttps(client, vaultName).also {
                                    if (peer.syncMedia) {
                                        val mediaDecision = policy.selectTransport(peer, null, true, reach)
                                        if (mediaDecision is TransportResult.Chosen) {
                                            mediaCounts = syncMediaHttps(client, context)
                                            media.downloaded += mediaCounts.downloaded
                                            media.uploaded += mediaCounts.uploaded
                                            media.skipped += mediaCounts.skipped
                                        }
                                    }
                                }
                            }
                            TransportKind.BLUETOOTH -> {
                                val mac = peer.transports.btMac ?: error("нет Bluetooth MAC")
                                val bt = BtRfcommTransport(context)
                                if (!bt.hasPermissions()) error("нет разрешений BLUETOOTH_CONNECT/SCAN")
                                val socket = bt.connect(mac) ?: error("не удалось подключиться по RFCOMM к $mac")
                                try {
                                    val client =
                                        BtSyncClient.connect(
                                            socket.inputStream,
                                            socket.outputStream,
                                            context,
                                            peer.certSha256,
                                        )
                                    try {
                                        val res = syncVaultBt(client, vaultName)
                                        if (peer.syncMedia) {
                                            val mediaDecision = policy.selectTransport(peer, null, true, reach)
                                            if (mediaDecision is TransportResult.Chosen) {
                                                mediaCounts = syncMediaBt(client, allowHeavyVideoOverBluetooth)
                                                media.downloaded += mediaCounts.downloaded
                                                media.skipped += mediaCounts.skipped
                                            }
                                        }
                                        res
                                    } finally {
                                        client.close()
                                    }
                                } finally {
                                    runCatching { socket.close() }
                                    bt.close()
                                }
                            }
                            TransportKind.P2P_QUIC -> {
                                val peerId =
                                    peer.transports.irohNodeId
                                        ?.trim()
                                        ?.takeIf { it.isNotEmpty() } ?: error("нет iroh node_id")
                                val secret = IrohIdentity.loadOrCreate(context)
                                val client = IrohClient(secret, peerId)
                                try {
                                    client.open()
                                    syncVaultIroh(client, vaultName).also {
                                        if (peer.syncMedia) {
                                            val mediaDecision = policy.selectTransport(peer, null, true, reach)
                                            if (mediaDecision is TransportResult.Chosen &&
                                                mediaDecision.transport == TransportKind.P2P_QUIC
                                            ) {
                                                mediaCounts = syncMediaIroh(client, context)
                                                media.downloaded += mediaCounts.downloaded
                                                media.uploaded += mediaCounts.uploaded
                                                media.skipped += mediaCounts.skipped
                                            }
                                        }
                                    }
                                } finally {
                                    client.close()
                                }
                            }
                            TransportKind.WEBDAV -> {
                                val profile =
                                    policy.webdavProfiles.firstOrNull {
                                        it.enabled &&
                                            it.url.isNotBlank() &&
                                            (it.syncVaults.isEmpty() || it.syncVaults.contains(vaultName))
                                    } ?: error("нет активного WebDAV-профиля")
                                val client = WebDavClient(profile.url)
                                val res = syncVaultWebDav(client, vaultName)
                                if (peer.syncMedia && profile.syncMedia && policy.policy.allowMediaOverCellular) {
                                    mediaCounts = syncMediaWebDav(client)
                                    media.downloaded += mediaCounts.downloaded
                                    media.uploaded += mediaCounts.uploaded
                                    media.skipped += mediaCounts.skipped
                                }
                                res
                            }
                            else -> error("транспорт ${selected.wire} не поддерживает автоматическую синхронизацию")
                        }
                    mergedEntries += vaultRes.mergedEntries
                    val idx = policy.peers.indexOfFirst { it.deviceId == peer.deviceId }
                    if (idx >= 0) policy.peers[idx] = policy.peers[idx].copy(lastSyncUtc = isoNow())
                    val mediaSummary =
                        if (mediaCounts.downloaded + mediaCounts.uploaded > 0) {
                            " · медиа: ↓${mediaCounts.downloaded} ↑${mediaCounts.uploaded}"
                        } else {
                            ""
                        }
                    outcomes.add(SyncOutcome(peer.deviceName, selected.wire, true, vaultRes.message + mediaSummary))
                } catch (e: Exception) {
                    outcomes.add(SyncOutcome(peer.deviceName, selected.wire, false, e.message ?: e.javaClass.simpleName))
                }
            }

            // Асинхронный WebDAV-профиль может синхронизироваться и без сопряжённого ПК (режим «На все»).
            if (reach.webdav && policy.mode == SyncMode.ALL) {
                for (profile in policy.webdavProfiles) {
                    if (!profile.enabled || profile.url.isBlank()) continue
                    if (profile.syncVaults.isNotEmpty() && !profile.syncVaults.contains(vaultName)) continue
                    if (outcomes.any { it.transport == TransportKind.WEBDAV.wire && it.ok && it.device.contains(profile.name) }) continue
                    try {
                        val client = WebDavClient(profile.url)
                        val res = syncVaultWebDav(client, vaultName)
                        mergedEntries += res.mergedEntries
                        var davMedia = MediaCounts()
                        if (profile.syncMedia && policy.policy.allowMediaOverCellular) {
                            davMedia = syncMediaWebDav(client)
                            media.downloaded += davMedia.downloaded
                            media.uploaded += davMedia.uploaded
                            media.skipped += davMedia.skipped
                        }
                        outcomes.add(
                            SyncOutcome(
                                "WebDAV: ${profile.name}",
                                TransportKind.WEBDAV.wire,
                                true,
                                res.message +
                                    if (davMedia.downloaded + davMedia.uploaded >
                                        0
                                    ) {
                                        " · медиа ↓${davMedia.downloaded} ↑${davMedia.uploaded}"
                                    } else {
                                        ""
                                    },
                            ),
                        )
                    } catch (e: Exception) {
                        outcomes.add(
                            SyncOutcome(
                                "WebDAV: ${profile.name}",
                                TransportKind.WEBDAV.wire,
                                false,
                                e.message ?: e.javaClass.simpleName,
                            ),
                        )
                    }
                }
            }

            SyncReport(
                outcomes = outcomes,
                mergedEntries = mergedEntries,
                mediaDownloaded = media.downloaded,
                mediaUploaded = media.uploaded,
                mediaSkipped = media.skipped,
            )
        }
}
