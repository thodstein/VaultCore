package com.thodstein.vaultcore.ocr

import ai.onnxruntime.OnnxTensor
import ai.onnxruntime.OnnxValue
import ai.onnxruntime.OrtEnvironment
import ai.onnxruntime.OrtSession
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Rect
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

/** Распознанная строка документа: текст, уверенность CTC и рамка в координатах исходного bitmap. */
data class OcrLine(
    val text: String,
    val confidence: Float,
    val box: Rect?,
)

/**
 * 100% офлайн OCR без Google Play Services:
 * - PP-OCRv4 через ONNX Runtime Mobile (модели вшиваются в APK: assets/ocr/det_ppocrv4.onnx +
 *   rec_cyrillic.onnx + rec_latin.onnx + словари ppocr_keys_*.txt);
 * - QR/штрихкоды через zxing-core (чистая Java, без GMS).
 * Пайплайн: zxing QR -> DBNet-детекция строк -> вырезка кропов -> rec_cyrillic/rec_latin -> CTC greedy decode.
 * Данные не покидают устройство: битмапы обрабатываются только в RAM.
 */
class OcrEngine(
    private val context: Context,
) : AutoCloseable {
    private val env: OrtEnvironment by lazy { OrtEnvironment.getEnvironment() }
    private var det: OrtSession? = null
    private var recLatin: OrtSession? = null
    private var recCyrillic: OrtSession? = null
    private var dictCyrillic: List<String> = emptyList()
    private var dictLatin: List<String> = emptyList()
    private var initialized = false

    /** Есть ли вшитые модели и словари (det_ppocrv4.onnx, rec_*.onnx, ppocr_keys_*.txt). */
    fun isAvailable(): Boolean {
        val assets = context.assets
        return REQUIRED_ASSETS.all { name ->
            runCatching { assets.open("ocr/$name").close() }.isSuccess
        }
    }

    private fun readAsset(path: String): ByteArray = context.assets.open(path).use { it.readBytes() }

    private fun ensureInit() {
        if (initialized) return
        synchronized(this) {
            if (initialized) return
            val assets = context.assets
            val missing =
                REQUIRED_ASSETS.filter { name ->
                    runCatching { assets.open("ocr/$name").close() }.isFailure
                }
            if (missing.isNotEmpty()) {
                throw OcrUnavailableException(
                    "Офлайн-модели PP-OCRv4 не вшиты в APK (assets/ocr): отсутствуют ${missing.joinToString(", ")}. " +
                        "Запустите scripts/fetch-ocr-models.ps1 и пересоберите APK. QR-сканирование работает без моделей.",
                )
            }
            try {
                val threads = Runtime.getRuntime().availableProcessors().coerceIn(1, 4)
                OrtSession.SessionOptions().use { options ->
                    options.setIntraOpNumThreads(threads)
                    options.setOptimizationLevel(OrtSession.SessionOptions.OptLevel.ALL_OPT)
                    det = env.createSession(readAsset("ocr/det_ppocrv4.onnx"), options)
                    recCyrillic = env.createSession(readAsset("ocr/rec_cyrillic.onnx"), options)
                    recLatin = env.createSession(readAsset("ocr/rec_latin.onnx"), options)
                }
                dictCyrillic = loadDict("ocr/ppocr_keys_cyrillic.txt")
                dictLatin = loadDict("ocr/ppocr_keys_latin.txt")
                initialized = true
            } catch (t: Throwable) {
                close()
                throw t
            }
        }
    }

    private fun loadDict(path: String): List<String> =
        runCatching {
            context.assets.open(path).bufferedReader(Charsets.UTF_8).useLines { lines ->
                OcrPostprocess.buildCtcDict(lines.toList())
            }
        }.getOrElse { OcrPostprocess.buildCtcDict((' '..'~').map { it.toString() }) }

    /** Распознать весь текст с изображения: сначала zxing QR/штрихкод, затем PP-OCRv4 (det + rec). */
    fun recognize(bitmap: Bitmap): String {
        val qr = decodeQr(bitmap)
        if (qr != null) return qr
        return recognizeLines(bitmap).joinToString("\n") { it.text }
    }

    /**
     * Полный офлайн-пайплайн PP-OCRv4: детекция строк (DBNet), распознавание каждой строки
     * кириллической и латинской моделью, выбор лучшего результата, сортировка в порядке чтения.
     * Бросает [OcrUnavailableException], если модели/словари отсутствуют в assets.
     */
    fun recognizeLines(bitmap: Bitmap): List<OcrLine> {
        ensureInit()
        if (bitmap.width <= 0 || bitmap.height <= 0) return emptyList()
        val boxes = detectLines(bitmap)
        if (boxes.isEmpty()) return emptyList()
        val cyrSession = recCyrillic ?: throw OcrUnavailableException("Модель rec_cyrillic не загружена")
        val latSession = recLatin ?: throw OcrUnavailableException("Модель rec_latin не загружена")
        val lines = ArrayList<OcrLine>(boxes.size)
        for (box in boxes) {
            val w = box.width
            val h = box.height
            if (w <= 0 || h <= 0) continue
            val crop =
                runCatching { Bitmap.createBitmap(bitmap, box.left, box.top, w, h) }.getOrNull()
                    ?: continue
            try {
                val cyr = runRecognition(crop, cyrSession, dictCyrillic)
                val lat = runRecognition(crop, latSession, dictLatin)
                val chosen = OcrPostprocess.chooseRecognition(cyr, lat)
                val text = normalizeRecText(chosen.text)
                if (text.isNotEmpty()) {
                    lines.add(
                        OcrLine(
                            text = text,
                            confidence = chosen.confidence,
                            box = Rect(box.left, box.top, box.right, box.bottom),
                        ),
                    )
                }
            } finally {
                if (crop !== bitmap) crop.recycle()
            }
        }
        return lines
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

    /** Детекция строк DBNet: preprocess (BGR, /255 -> [-1,1], CHW) -> ONNX -> probability map -> рамки. */
    private fun detectLines(bitmap: Bitmap): List<IntBox> {
        val session = det ?: return emptyList()
        val (mapW, mapH) = OcrPostprocess.detResizeDims(bitmap.width, bitmap.height)
        val data = preprocessDet(bitmap, mapW, mapH)
        val inputName = session.inputNames.first()
        val shape = longArrayOf(1, 3, mapH.toLong(), mapW.toLong())
        OnnxTensor.createTensor(env, FloatBuffer.wrap(data), shape).use { tensor ->
            session.run(mapOf(inputName to tensor)).use { result ->
                val flat = readFlatFloats(result.get(0)) ?: return emptyList()
                if (flat.size < mapW * mapH) return emptyList()
                val prob = if (flat.size == mapW * mapH) flat else flat.copyOf(mapW * mapH)
                val boxes =
                    OcrPostprocess.extractDetBoxes(
                        prob = prob,
                        mapW = mapW,
                        mapH = mapH,
                        origW = bitmap.width,
                        origH = bitmap.height,
                    )
                return OcrPostprocess.sortReadingOrder(boxes)
            }
        }
    }

    /** BGR float, нормализация (v/255 - 0.5)/0.5, layout CHW [1,3,H,W]. */
    private fun preprocessDet(
        bitmap: Bitmap,
        targetW: Int,
        targetH: Int,
    ): FloatArray {
        val scaled =
            if (bitmap.width == targetW && bitmap.height == targetH) {
                bitmap
            } else {
                Bitmap.createScaledBitmap(bitmap, targetW, targetH, true)
            }
        try {
            val pixels = IntArray(targetW * targetH)
            scaled.getPixels(pixels, 0, targetW, 0, 0, targetW, targetH)
            val plane = targetW * targetH
            val data = FloatArray(3 * plane)
            for (i in pixels.indices) {
                val p = pixels[i]
                data[i] = normalizeChannel(p and 0xFF)
                data[plane + i] = normalizeChannel((p shr 8) and 0xFF)
                data[2 * plane + i] = normalizeChannel((p shr 16) and 0xFF)
            }
            return data
        } finally {
            if (scaled !== bitmap) scaled.recycle()
        }
    }

    /**
     * Preprocess кропа строки: ресайз к (contentWidth x 48), BGR, нормализация (v/255 - 0.5)/0.5,
     * CHW [1,3,48,targetWidth] с нулевым паддингом справа до targetWidth.
     */
    private fun preprocessRec(
        crop: Bitmap,
        layout: RecLayout,
    ): FloatArray {
        val scaledW = layout.contentWidth
        val height = layout.height
        val targetW = layout.targetWidth
        val scaled =
            if (crop.width == scaledW && crop.height == height) {
                crop
            } else {
                Bitmap.createScaledBitmap(crop, scaledW, height, true)
            }
        try {
            val pixels = IntArray(scaledW * height)
            scaled.getPixels(pixels, 0, scaledW, 0, 0, scaledW, height)
            val plane = height * targetW
            val data = FloatArray(3 * plane) // правая часть (padding) остаётся 0f
            for (y in 0 until height) {
                val rowBase = y * targetW
                val pixBase = y * scaledW
                for (x in 0 until scaledW) {
                    val p = pixels[pixBase + x]
                    val idx = rowBase + x
                    data[idx] = normalizeChannel(p and 0xFF)
                    data[plane + idx] = normalizeChannel((p shr 8) and 0xFF)
                    data[2 * plane + idx] = normalizeChannel((p shr 16) and 0xFF)
                }
            }
            return data
        } finally {
            if (scaled !== crop) scaled.recycle()
        }
    }

    private fun normalizeChannel(v: Int): Float = (v / 255f - 0.5f) / 0.5f

    /** Распознавание одного кропа строки: модель возвращает [1,T,C], CTC greedy decode по словарю. */
    private fun runRecognition(
        crop: Bitmap,
        session: OrtSession,
        dict: List<String>,
    ): CtcResult {
        if (crop.width <= 0 || crop.height <= 0) return CtcResult("", 0f)
        val layout = OcrPostprocess.recLayout(crop.width, crop.height)
        val data = preprocessRec(crop, layout)
        val inputName = session.inputNames.first()
        val shape = longArrayOf(1, 3, layout.height.toLong(), layout.targetWidth.toLong())
        OnnxTensor.createTensor(env, FloatBuffer.wrap(data), shape).use { tensor ->
            session.run(mapOf(inputName to tensor)).use { result ->
                val steps = extractSteps(result.get(0), dict.size) ?: return CtcResult("", 0f)
                return OcrPostprocess.ctcGreedyDecode(steps, dict)
            }
        }
    }

    private fun normalizeRecText(text: String): String = text.replace(Regex("\\s+"), " ").trim()

    /**
     * Чтение float-выхода ONNX Runtime: через OnnxTensor.floatBuffer (без промежуточных копий),
     * а при недоступности — обход вложенных массивов (Array<Array<FloatArray>> и т.п.).
     */
    private fun readFlatFloats(value: OnnxValue?): FloatArray? {
        if (value == null) return null
        if (value is OnnxTensor) {
            val buffer = runCatching { value.floatBuffer }.getOrNull()
            if (buffer != null) {
                val dup = buffer.duplicate()
                val out = FloatArray(dup.remaining())
                dup.get(out)
                return out
            }
        }
        val raw = runCatching { value.value }.getOrNull()
        return flattenFloats(raw)
    }

    private fun flattenFloats(value: Any?): FloatArray? =
        when (value) {
            is FloatArray -> value
            is Array<*> -> {
                if (value.isEmpty()) {
                    FloatArray(0)
                } else if (value[0] is FloatArray) {
                    var total = 0
                    for (e in value) total += (e as? FloatArray)?.size ?: 0
                    val out = FloatArray(total)
                    var offset = 0
                    for (e in value) {
                        val row = e as? FloatArray ?: continue
                        row.copyInto(out, offset)
                        offset += row.size
                    }
                    out
                } else {
                    val parts = value.mapNotNull { flattenFloats(it) }
                    var total = 0
                    for (p in parts) total += p.size
                    val out = FloatArray(total)
                    var offset = 0
                    for (p in parts) {
                        p.copyInto(out, offset)
                        offset += p.size
                    }
                    out
                }
            }
            else -> null
        }

    /**
     * Разбор выхода rec-модели [1,T,C] в шаги T x FloatArray(C).
     * Поддерживает как OnnxTensor (чтение буфера + shape), так и вложенные массивы ORT
     * (для [1,T,C] это Array<Array<FloatArray>>, где первый элемент — шаги).
     */
    private fun extractSteps(
        value: OnnxValue?,
        dictSize: Int,
    ): Array<FloatArray>? {
        if (value == null) return null
        if (value is OnnxTensor) {
            val shape = runCatching { value.info.shape }.getOrNull()
            val cols = shape?.lastOrNull()?.toInt()?.takeIf { it > 0 }
            val flat = readFlatFloats(value) ?: return null
            val width = cols ?: dictSize
            if (width <= 0 || flat.size < width) return null
            val rows = flat.size / width
            if (rows <= 0) return null
            return Array(rows) { i -> flat.copyOfRange(i * width, (i + 1) * width) }
        }
        val raw = runCatching { value.value }.getOrNull()
        if (raw is Array<*>) {
            val first = raw.getOrNull(0)
            if (first is Array<*> && first.isNotEmpty() && first[0] is FloatArray) {
                @Suppress("UNCHECKED_CAST")
                return Array(first.size) { i -> first[i] as FloatArray }
            }
        }
        val flat = flattenFloats(raw) ?: return null
        val width = dictSize
        if (width <= 0 || flat.size < width || flat.size % width != 0) return null
        val rows = flat.size / width
        return Array(rows) { i -> flat.copyOfRange(i * width, (i + 1) * width) }
    }

    /** Освобождает ORT-сессии (повторный вызов безопасен). */
    override fun close() {
        runCatching { det?.close() }
        runCatching { recCyrillic?.close() }
        runCatching { recLatin?.close() }
        det = null
        recCyrillic = null
        recLatin = null
        initialized = false
    }

    private companion object {
        val REQUIRED_ASSETS =
            listOf(
                "det_ppocrv4.onnx",
                "rec_cyrillic.onnx",
                "rec_latin.onnx",
                "ppocr_keys_cyrillic.txt",
                "ppocr_keys_latin.txt",
            )
    }
}
