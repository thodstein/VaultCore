package com.thodstein.vaultcore.ocr

import android.graphics.Bitmap
import android.os.SystemClock
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy

/**
 * Анализатор CameraX для живой камеры «онлайн»: ~4 FPS, кадры обрабатываются строго в RAM
 * и сразу закрываются (0 записей в галерею/кэш).
 *
 * Стабилизация: результат считается стабильным только когда одинаковый непустой нормализованный
 * текст распознан на 2 последовательных проанализированных кадрах. Для стабильного текста
 * вызывается [onStable] (если задан), иначе — [onText] (обратная совместимость).
 *
 * Порядок параметров: [onStable] стоит перед [onText], чтобы существующий вызов с trailing lambda
 * `OcrAnalyzer(engine) { text, ts -> ... }` продолжал привязываться к [onText].
 */
class OcrAnalyzer(
    private val engine: OcrEngine,
    private val onStable: ((String) -> Unit)? = null,
    private val onText: (String, Long) -> Unit,
) : ImageAnalysis.Analyzer {
    private var lastAnalysisMs = 0L
    private var previousCandidate: String = ""
    private var lastEmitted: String = ""

    override fun analyze(image: ImageProxy) {
        try {
            val now = SystemClock.elapsedRealtime()
            if (now - lastAnalysisMs < 250) return // ~4 FPS
            lastAnalysisMs = now
            var bitmap: Bitmap? = null
            val rawText =
                try {
                    val bmp = image.toBitmap()
                    bitmap = bmp
                    runCatching { engine.recognize(bmp) }.getOrNull().orEmpty()
                } finally {
                    bitmap?.recycle()
                }
            val text = normalize(rawText)
            if (text.isBlank()) {
                previousCandidate = ""
                return
            }
            if (text != previousCandidate) {
                // первый кадр с этим текстом — ждём подтверждения на следующем кадре
                previousCandidate = text
                return
            }
            if (text != lastEmitted) {
                lastEmitted = text
                if (onStable != null) {
                    onStable.invoke(text)
                } else {
                    onText(text, now)
                }
            }
        } finally {
            image.close()
        }
    }

    private fun normalize(text: String): String =
        text
            .lines()
            .map { it.trim().replace(Regex("[ \\t]+"), " ") }
            .filter { it.isNotEmpty() }
            .joinToString("\n")
}
