package com.thodstein.vaultcore.data
import android.graphics.Bitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter

import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.pdf.PdfDocument
import uniffi.core_rust.FfiVaultInfo
import java.io.OutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Emergency Kit PDF (v1.2+): офлайн-инструкция восстановления доступа с параметрами KDBX
 * и опциональными долями Шамира 2-из-3. Генерация через нативный Android PdfDocument.
 */
object EmergencyKit {
    fun buildLines(
        vaultPath: String,
        info: FfiVaultInfo?,
        shares: List<String>,
        notes: String,
        dateUtc: String,
    ): List<String> {
        val out = ArrayList<String>()
        out.add("VaultCore Emergency Kit (восстановление доступа)")
        out.add("Дата формирования (UTC): $dateUtc")
        out.add("Файл базы: $vaultPath")
        if (info != null) {
            out.add(
                "KDBX ${info.version} · шифр ${info.cipher} · KDF ${info.kdf} · записей ${info.entryCount} · " +
                    "групп ${info.groupCount} · удалённых ${info.deletedCount} · размер ${info.sizeBytes} Б",
            )
        }
        out.add("")
        out.add("Инструкция:")
        out.add("• Мастер-пароль в документ не записывается. Храните PDF и доли восстановления раздельно.")
        out.add("• Для восстановления используйте схему Шамира 2-из-3: любые 2 доли из 3.")
        out.add("• Откройте vault.kdbx в VaultCore/KeePassXC/KeePassDX с мастер-паролем (и keyfile, если настроен).")
        out.add("• Резервные копии vault.kdbx лежат рядом в каталоге backups (ротация 5).")
        out.add("• Медиа-сейф media-vault/ восстанавливается отдельно ключом из служебной записи media_vault_config.")
        out.add("• При компрометации немедленно смените мастер-пароль и восстановите базу из офлайн-копии.")
        if (shares.isNotEmpty()) {
            out.add("")
            out.add("Доли восстановления Шамира 2-из-3:")
            shares.forEachIndexed { i, s -> out.add("Доля ${i + 1}: $s") }
        }
        if (notes.isNotBlank()) {
            out.add("")
            out.add("Заметки владельца:")
            notes.lines().forEach { if (it.isNotBlank()) out.add(it) }
        }
        out.add("")
        out.add("Документ сформирован локально VaultCore; данные в сеть не передавались.")
        return out
    }

    fun nowUtc(): String =
        SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
            .apply { timeZone = TimeZone.getTimeZone("UTC") }
            .format(Date())

    fun writePdf(
        out: OutputStream,
        lines: List<String>,
        qrPayloads: List<String> = emptyList(),
    ) {
        val doc = PdfDocument()
        val paint =
            Paint().apply {
                isAntiAlias = true
                textSize = 10f
                color = Color.BLACK
                typeface = android.graphics.Typeface.DEFAULT
            }
        val titlePaint =
            Paint().apply {
                isAntiAlias = true
                textSize = 15f
                color = Color.BLACK
                typeface = android.graphics.Typeface.DEFAULT_BOLD
            }
        val pageWidth = 595
        val pageHeight = 842
        val margin = 40f
        val maxWidth = pageWidth - margin * 2
        val lineHeight = 14f
        var pageNumber = 1
        var page = doc.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
        var canvas: Canvas = page.canvas
        var y = margin + 12f
        var first = true

        fun newPageIfNeeded(needed: Float) {
            if (y + needed > pageHeight - margin) {
                doc.finishPage(page)
                pageNumber++
                page = doc.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
                canvas = page.canvas
                y = margin + 12f
            }
        }
        for (raw in lines) {
            val isTitle = first
            val p = if (isTitle) titlePaint else paint
            first = false
            if (raw.isBlank()) {
                y += lineHeight * 0.7f
                continue
            }
            val wrapped = wrap(raw, p, maxWidth)
            for (line in wrapped) {
                newPageIfNeeded(lineHeight)
                canvas.drawText(line, margin, y, p)
                y += if (isTitle) 20f else lineHeight
            }
        }
        // QR-коды для долей восстановления (как в Ente Legacy Kit): каждый share — отдельный QR.
        for ((idx, payload) in qrPayloads.withIndex()) {
            val qr = qrBitmap(payload, 150)
            if (qr == null) continue
            newPageIfNeeded(190f)
            if (y + 20f > pageHeight - margin) {
                doc.finishPage(page)
                pageNumber++
                page = doc.startPage(PdfDocument.PageInfo.Builder(pageWidth, pageHeight, pageNumber).create())
                canvas = page.canvas
                y = margin + 12f
            }
            canvas.drawText("QR доля восстановления ${idx + 1}", margin, y, paint)
            y += 8f
            canvas.drawBitmap(qr, margin, y, null)
            qr.recycle()
            y += 165f
        }
        doc.finishPage(page)
        doc.writeTo(out)
        doc.close()
    }

    private fun qrBitmap(
        text: String,
        size: Int,
    ): Bitmap? =
        runCatching {
            val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, size, size)
            val pixels = IntArray(size * size)
            for (y in 0 until size) {
                for (x in 0 until size) {
                    pixels[y * size + x] = if (matrix.get(x, y)) Color.BLACK else Color.WHITE
                }
            }
            Bitmap.createBitmap(pixels, size, size, Bitmap.Config.ARGB_8888)
        }.getOrNull()

    private fun wrap(
        text: String,
        paint: Paint,
        maxWidth: Float,
    ): List<String> {
        val out = ArrayList<String>()
        val words = text.split(' ')
        var current = StringBuilder()
        for (word in words) {
            val candidate = if (current.isEmpty()) word else "$current $word"
            if (paint.measureText(candidate) <= maxWidth || current.isEmpty()) {
                current = StringBuilder(candidate)
            } else {
                out.add(current.toString())
                current = StringBuilder(word)
            }
        }
        if (current.isNotEmpty()) out.add(current.toString())
        return out
    }
}
