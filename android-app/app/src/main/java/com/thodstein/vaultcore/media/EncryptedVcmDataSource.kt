package com.thodstein.vaultcore.media

import android.content.Context
import android.net.Uri
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSource
import androidx.media3.datasource.DataSpec
import com.thodstein.vaultcore.data.VaultRepository
import uniffi.core_rust.mediaList
import uniffi.core_rust.mediaReadRange
import java.io.IOException

/**
 * Кастомный DataSource для Jetpack Media3 (ExoPlayer): читает `.vcm` из Медиа-сейфа
 * через UniFFI → core-rust::media_vault::read_range (Random-Access Seek, только 1–2 чанка
 * по 1 МиБ в RAM, zeroize в Rust). Расшифрованные данные НИКОГДА не пишутся на диск.
 *
 * URI: `vcm://<uuid>` (передаётся в MediaItem.fromUri("vcm://<uuid>")).
 */
@UnstableApi
class EncryptedVcmDataSource(
    context: Context,
) : BaseDataSource(/* isNetwork = */ false) {
    private val appContext = context.applicationContext
    private var uri: Uri? = null
    private var id: String? = null
    private var position: Long = 0
    private var bytesRemaining: Long = 0
    private var totalSize: Long = 0
    private var opened: Boolean = false

    override fun open(dataSpec: DataSpec): Long {
        uri = dataSpec.uri
        val mediaId = dataSpec.uri.schemeSpecificPart.ifBlank { dataSpec.uri.toString().removePrefix("vcm://") }
        id = mediaId
        val root = VaultRepository.vaultDir()
        val key = VaultRepository.mediaMasterKeyHex(appContext)
        val profile = VaultRepository.mediaProfile()
        val meta =
            mediaList(root, key, profile).firstOrNull { it.id == mediaId }
                ?: throw IOException("Медиа-блоб $mediaId не найден в Медиа-сейфе")
        totalSize = meta.originalSize.toLong()
        position = dataSpec.position.coerceAtLeast(0)
        val requested =
            if (dataSpec.length == C.LENGTH_UNSET.toLong() || dataSpec.length < 0) {
                totalSize - position
            } else {
                minOf(dataSpec.length, totalSize - position)
            }
        if (position < 0 || position > totalSize || requested < 0) {
            throw IOException("Некорректный Range для $mediaId: position=$position, length=${dataSpec.length}, size=$totalSize")
        }
        bytesRemaining = requested
        opened = true
        transferInitializing(dataSpec)
        transferStarted(dataSpec)
        return bytesRemaining
    }

    override fun read(
        buffer: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        if (length == 0) return 0
        if (bytesRemaining <= 0) return C.RESULT_END_OF_INPUT
        val mediaId = id ?: return C.RESULT_END_OF_INPUT
        val toRead = minOf(length.toLong(), bytesRemaining).toInt()
        val root = VaultRepository.vaultDir()
        val key = VaultRepository.mediaMasterKeyHex(appContext)
        val profile = VaultRepository.mediaProfile()
        val chunk =
            try {
                mediaReadRange(root, key, profile, mediaId, position.toULong(), toRead.toUInt())
            } catch (e: Exception) {
                throw IOException("Ошибка расшифровки .vcm: ${e.message}", e)
            }
        if (chunk.isEmpty()) return C.RESULT_END_OF_INPUT
        System.arraycopy(chunk, 0, buffer, offset, chunk.size)
        position += chunk.size
        bytesRemaining -= chunk.size
        bytesTransferred(chunk.size)
        // chunk затрётся GC; Rust-ядро уже затирает Zeroizing-буферы чанков.
        return chunk.size
    }

    override fun getUri(): Uri? = uri

    override fun close() {
        if (opened) {
            opened = false
            transferEnded()
        }
        uri = null
        id = null
        bytesRemaining = 0
    }

    class Factory(
        private val context: Context,
    ) : DataSource.Factory {
        override fun createDataSource(): DataSource = EncryptedVcmDataSource(context)
    }
}
