package com.thodstein.vaultcore.ocr

import android.os.SystemClock
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy

/**
 * Анализатор CameraX для живой камеры «онлайн»: 2–4 FPS, кадры обрабатываются строго в RAM
 * и сразу закрываются (0 записей в галерею/кэш).
 */
class OcrAnalyzer(
    private val engine: OcrEngine,
    private val onText: (String, Long) -> Unit,
) : ImageAnalysis.Analyzer {
    private var lastAnalysisMs = 0L
    private var lastEmitted: String = ""

    override fun analyze(image: ImageProxy) {
        try {
            val now = SystemClock.elapsedRealtime()
            if (now - lastAnalysisMs < 250) return // ~4 FPS
            lastAnalysisMs = now
            val bitmap = image.toBitmap()
            val text = runCatching { engine.recognize(bitmap) }.getOrNull().orEmpty()
            bitmap.recycle()
            if (text.isNotBlank() && text != lastEmitted) {
                lastEmitted = text
                onText(text, now)
            }
        } finally {
            image.close()
        }
    }
}
