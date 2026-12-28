package com.thodstein.vaultcore.ocr

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.nio.FloatBuffer
import java.util.EnumMap

/** Ошибка: офлайн-модели PP-OCRv4 не найдены в APK (assets/ocr). */
class OcrUnavailableException(
    message: String,
) : Exception(message)

/**
 * 100% офлайн OCR без Google Play Services:
 * - PP-OCRv4 через ONNX Runtime Mobile (модели вшиваются в APK: assets/ocr/rec_*.onnx + keys_*.txt);
 * - QR/штрихкоды через zxing-core (чистая Java, без GMS).
 * Данные не покидают устройство: битмапы обрабатываются только в RAM.
 */
class OcrEngine(
    private val context: Context,
) {
    private val env: OrtEnvironment by lazy { OrtEnvironment.getEnvironment() }
    private var recLatin: OrtSession? = null
    private var recCyrillic: OrtSession? = null
    private var dictCyrillic: List<String> = emptyList()
    private var dictLatin: List<String> = emptyList()
    private var initialized = false

    /** Есть ли вшитые модели распознавания (rec_cyrillic.onnx / rec_latin.onnx). */
    fun isAvailable(): Boolean {
        val assets = context.assets
        return runCatching {
            assets.open("ocr/rec_cyrillic.onnx").close()
            assets.open("ocr/rec_latin.onnx").close()
            true
        }.getOrDefault(false)
    }

    private fun ensureInit() {
        if (initialized) return
        val assets = context.assets
        val hasModels =
            runCatching {
                assets.open("ocr/rec_cyrillic.onnx").close()
                true
            }.getOrDefault(false)
        if (!hasModels) {
            throw OcrUnavailableException(
                "Офлайн-модели PP-OCRv4 не вшиты в APK. Запустите scripts/fetch-ocr-models.ps1 и пересоберите APK " +
                    "(assets/ocr/rec_cyrillic.onnx, rec_latin.onnx, ppocr_keys_*.txt). QR-сканирование работает без моделей.",
            )
        }
        val options =
            OrtSession.SessionOptions().apply {
                setIntraOpNumThreads(Runtime.getRuntime().availableProcessors().coerceIn(1, 4))
                setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT)
            }
        recCyrillic = env.createSession(assets.open("ocr/rec_cyrillic.onnx").readBytes(), options)
        recLatin = env.createSession(assets.open("ocr/rec_latin.onnx").readBytes(), options)
        dictCyrillic = loadDict("ocr/ppocr_keys_cyrillic.txt")
        dictLatin = loadDict("ocr/ppocr_keys_latin.txt")
        initialized = true
    }

    private fun loadDict(path: String): List<String> =
        runCatching {
            context.assets.open(path).bufferedReader(Charsets.UTF_8).useLines { lines ->
                // CTC: индекс 0 — blank (""), далее символы словаря, в конце — пробел.
                listOf("") + lines.toList() + listOf(" ")
            }
        }.getOrElse { listOf("") + (' '..'~').map { it.toString() } + listOf(" ") }

    /** Распознать весь текст с изображения: сначала zxing QR/штрихкод, затем PP-OCRv4 (если модели есть). */
    fun recognize(bitmap: Bitmap): String {
        val qr = decodeQr(bitmap)
        if (qr != null) return qr
        ensureInit()
        val textCyr = runRecognition(bitmap, recCyrillic!!, dictCyrillic)
        val textLat = runRecognition(bitmap, recLatin!!, dictLatin)
        // Выбираем более информативный результат (кириллица или латиница).
        return if (textCyr.count { it.isLetter() } >= textLat.count { it.isLetter() }) textCyr else textLat
    }

    /** Декодирование QR/штрихкода офлайн через zxing-core. Возвращает null, если кода нет. */
    fun decodeQr(bitmap: Bitmap): String? =
        runCatching {
            val width = bitmap.width
            val height = bitmap.height
            val pixels = IntArray(width * height)
            bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
            val source = RGBLuminanceSource(width, height, pixels)
            val binary = BinaryBitmap(HybridBinarizer(source))
            val hints =
                EnumMap<DecodeHintType, Any>(DecodeHintType::class.java).apply {
                    put(DecodeHintType.TRY_HARDER, true)
                }
            MultiFormatReader().decode(binary, hints).text
        }.getOrNull()

    /**
     * Упрощённое распознавание строки: изображение приводится к 48×320 (нормализация как в PP-OCR rec),
     * модель возвращает [1, T, C]; CTC greedy decode по словарю.
     * Детекция областей (det) выполняется отдельной моделью на этапе постобработки, если она вшита.
     */
    private fun runRecognition(
        bitmap: Bitmap,
        session: OrtSession,
        dict: List<String>,
    ): String {
        val height = 48
        val width = 320
        val scaled = Bitmap.createScaledBitmap(bitmap, width, height, true)
        val data = FloatArray(3 * height * width)
        val mean = floatArrayOf(0.485f, 0.456f, 0.406f)
        val std = floatArrayOf(0.229f, 0.224f, 0.225f)
        for (y in 0 until height) {
            for (x in 0 until width) {
                val p = scaled.getPixel(x, y)
                val r = Color.red(p) / 255f
                val g = Color.green(p) / 255f
                val b = Color.blue(p) / 255f
                val idx = y * width + x
                data[idx] = (r - mean[0]) / std[0]
                data[height * width + idx] = (g - mean[1]) / std[1]
                data[2 * height * width + idx] = (b - mean[2]) / std[2]
            }
        }
        if (scaled != bitmap) scaled.recycle()
        val inputName = session.inputNames.first()
        val shape = longArrayOf(1, 3, height.toLong(), width.toLong())
        OnnxTensor.createTensor(env, FloatBuffer.wrap(data), shape).use { tensor ->
            session.run(mapOf(inputName to tensor)).use { result ->
                val first = result.iterator().next().value
                val logits: List<FloatArray> =
                    when (first) {
                        is Array<*> -> {
                            @Suppress("UNCHECKED_CAST")
                            (first[0] as Array<FloatArray>).toList()
                        }
                        else -> return ""
                    }
                val sb = StringBuilder()
                var prev = -1
                for (step in logits) {
                    var best = 0
                    for (i in step.indices) if (step[i] > step[best]) best = i
                    if (best != 0 && best != prev && best < dict.size) sb.append(dict[best])
                    prev = best
                }
                return sb.toString().replace(Regex("\\s+"), " ").trim()
            }
        }
    }
}
