package com.thodstein.vaultcore.media

import android.app.PendingIntent
import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Matrix
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import androidx.exifinterface.media.ExifInterface
import com.thodstein.vaultcore.data.VaultRepository
import uniffi.core_rust.FfiMediaMeta
import java.io.InputStream
import java.util.UUID

/**
 * Импорт фото/видео в Медиа-сейф с Zero-Trace:
 * - фото декодируется в RAM, поворачивается по EXIF, перекодируется в WebP (EXIF/GPS удаляются),
 *   шифруется в `.vcm` через UniFFI (`mediaEncryptBytes`), превью 320×320 WebP → `.vct`;
 * - видео потоково шифруется в `.vcm` через `mediaWriterStart` (без временных файлов на диске);
 * - оригиналы в галерее не трогаются, пока пользователь не подтвердит удаление (MediaStore).
 */
object MediaImporter {
    private const val MAX_IMAGE_SIDE = 4096
    private const val PREVIEW_SIZE = 320

    data class ImportResult(
        val meta: FfiMediaMeta,
        val previewSaved: Boolean,
    )

    suspend fun importUri(
        context: Context,
        uri: Uri,
        kind: String,
    ): ImportResult {
        val id = UUID.randomUUID().toString()
        return if (kind == "video") importVideo(context, uri, id) else importPhoto(context, uri, id)
    }

    private suspend fun importPhoto(
        context: Context,
        uri: Uri,
        id: String,
    ): ImportResult {
        val bitmap =
            decodeScaledBitmap(context, uri, MAX_IMAGE_SIDE)
                ?: error("Не удалось декодировать изображение")
        return encryptBitmapAsPhoto(context, id, bitmap)
    }

    /** Зашифровать готовый Bitmap (импорт/защищённая камера) в WebP и превью 320×320. */
    suspend fun encryptBitmapAsPhoto(
        context: Context,
        id: String,
        bitmap: Bitmap,
    ): ImportResult {
        try {
            val full = compressWebp(bitmap, 88)
            val meta = VaultRepository.mediaEncryptBytes(context, id, "photo", full).getOrThrow()
            val thumb = makeSquarePreview(bitmap)
            val preview = compressWebp(thumb, 78)
            if (thumb !== bitmap) thumb.recycle()
            val previewSaved = VaultRepository.mediaPutPreview(context, id, preview).isSuccess
            return ImportResult(meta, previewSaved)
        } finally {
            if (!bitmap.isRecycled) bitmap.recycle()
        }
    }

    private suspend fun importVideo(
        context: Context,
        uri: Uri,
        id: String,
    ): ImportResult {
        val writer = VaultRepository.mediaWriterStart(context, id, "video")
        try {
            val input =
                context.contentResolver.openInputStream(uri)
                    ?: error("Не удалось открыть видео")
            input.use {
                val buf = ByteArray(1024 * 1024)
                while (true) {
                    val n = it.read(buf)
                    if (n < 0) break
                    if (n > 0) writer.append(buf.copyOf(n))
                }
            }
            val meta = writer.finish()
            val previewBitmap = extractVideoPreview(context, uri)
            val previewSaved =
                if (previewBitmap != null) {
                    try {
                        VaultRepository.mediaPutPreview(context, id, compressWebp(previewBitmap, 78)).isSuccess
                    } finally {
                        previewBitmap.recycle()
                    }
                } else {
                    false
                }
            return ImportResult(meta, previewSaved)
        } catch (e: Exception) {
            runCatching { writer.close() }
            runCatching { VaultRepository.mediaRemove(context, id) }
            throw e
        }
    }

    private fun extractVideoPreview(
        context: Context,
        uri: Uri,
    ): Bitmap? =
        runCatching {
            val retriever = MediaMetadataRetriever()
            try {
                retriever.setDataSource(context, uri)
                val frame = retriever.getFrameAtTime(0) ?: return null
                val bmp = makeSquarePreview(frame)
                if (bmp !== frame) frame.recycle()
                bmp
            } finally {
                runCatching { retriever.release() }
            }
        }.getOrNull()

    private fun decodeScaledBitmap(
        context: Context,
        uri: Uri,
        maxSide: Int,
    ): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, bounds) }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null
        var sample = 1
        while (maxOf(bounds.outWidth, bounds.outHeight) / sample > maxSide * 2) sample *= 2
        val opts =
            BitmapFactory.Options().apply {
                inSampleSize = sample
                inPreferredConfig = Bitmap.Config.ARGB_8888
            }
        val decoded =
            context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it, null, opts) }
                ?: return null
        val rotated = applyExifOrientation(context, uri, decoded)
        if (rotated !== decoded) decoded.recycle()
        val maxDim = maxOf(rotated.width, rotated.height)
        if (maxDim <= maxSide) return rotated
        val scale = maxSide.toFloat() / maxDim
        val w = (rotated.width * scale).toInt().coerceAtLeast(1)
        val h = (rotated.height * scale).toInt().coerceAtLeast(1)
        val scaled = Bitmap.createScaledBitmap(rotated, w, h, true)
        if (scaled !== rotated) rotated.recycle()
        return scaled
    }

    private fun applyExifOrientation(
        context: Context,
        uri: Uri,
        bitmap: Bitmap,
    ): Bitmap {
        val orientation =
            runCatching {
                context.contentResolver.openInputStream(uri)?.use { input ->
                    ExifInterface(input).getAttributeInt(
                        ExifInterface.TAG_ORIENTATION,
                        ExifInterface.ORIENTATION_NORMAL,
                    )
                } ?: ExifInterface.ORIENTATION_NORMAL
            }.getOrDefault(ExifInterface.ORIENTATION_NORMAL)
        val matrix = Matrix()
        when (orientation) {
            ExifInterface.ORIENTATION_ROTATE_90 -> matrix.postRotate(90f)
            ExifInterface.ORIENTATION_ROTATE_180 -> matrix.postRotate(180f)
            ExifInterface.ORIENTATION_ROTATE_270 -> matrix.postRotate(270f)
            ExifInterface.ORIENTATION_FLIP_HORIZONTAL -> matrix.postScale(-1f, 1f)
            ExifInterface.ORIENTATION_FLIP_VERTICAL -> matrix.postScale(1f, -1f)
            ExifInterface.ORIENTATION_TRANSPOSE -> {
                matrix.postRotate(90f)
                matrix.postScale(-1f, 1f)
            }
            ExifInterface.ORIENTATION_TRANSVERSE -> {
                matrix.postRotate(270f)
                matrix.postScale(-1f, 1f)
            }
            else -> return bitmap
        }
        return Bitmap.createBitmap(bitmap, 0, 0, bitmap.width, bitmap.height, matrix, true)
    }

    private fun makeSquarePreview(src: Bitmap): Bitmap {
        val side = minOf(src.width, src.height)
        val x = (src.width - side) / 2
        val y = (src.height - side) / 2
        val square = Bitmap.createBitmap(src, x, y, side, side)
        val out = Bitmap.createScaledBitmap(square, PREVIEW_SIZE, PREVIEW_SIZE, true)
        if (out !== square && square !== src) square.recycle()
        return out
    }

    private fun compressWebp(
        bitmap: Bitmap,
        quality: Int,
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream()

        @Suppress("DEPRECATION")
        val format =
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                Bitmap.CompressFormat.WEBP_LOSSY
            } else {
                Bitmap.CompressFormat.WEBP
            }
        bitmap.compress(format, quality, out)
        return out.toByteArray()
    }

    /** Прямое удаление оригинала (если приложение имеет право); иначе — через запрос MediaStore. */
    fun deleteOriginalDirect(
        context: Context,
        uri: Uri,
    ): Boolean = runCatching { context.contentResolver.delete(uri, null, null) > 0 }.getOrDefault(false)

    /** Запрос подтверждения удаления оригинала в MediaStore (Android 11+). */
    fun createDeleteRequest(
        context: Context,
        uri: Uri,
    ): PendingIntent? =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                MediaStore.createDeleteRequest(context.contentResolver, listOf(uri))
            } else {
                null
            }
        }.getOrNull()

    @Suppress("unused")
    private fun unusedStreamRef(s: InputStream?) = s
}
