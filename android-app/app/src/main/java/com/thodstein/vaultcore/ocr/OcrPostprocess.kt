package com.thodstein.vaultcore.ocr

import kotlin.math.abs
import kotlin.math.ceil
import kotlin.math.floor
import kotlin.math.max

/**
 * Прямоугольник в целочисленных координатах: left/top включительно, right/bottom исключительно
 * (как android.graphics.Rect). Чистый Kotlin — используется в JVM-тестах без Android-зависимостей.
 */
data class IntBox(
    val left: Int,
    val top: Int,
    val right: Int,
    val bottom: Int,
) {
    val width: Int get() = (right - left).coerceAtLeast(0)
    val height: Int get() = (bottom - top).coerceAtLeast(0)
    val area: Int get() = width * height
}

/**
 * Результат CTC greedy-декодирования строки.
 * confidence — средняя вероятность (max softmax) по испущенным не-blank токенам после collapse;
 * если токенов нет, confidence = 0.
 */
data class CtcResult(
    val text: String,
    val confidence: Float,
)

/** Геометрия входа rec-модели: высота 48, ширина контента (до паддинга) и итоговая ширина тензора. */
data class RecLayout(
    val height: Int,
    val contentWidth: Int,
    val targetWidth: Int,
)

/**
 * Чистые (без android.*) функции пре-/постобработки офлайн PP-OCRv4 по конвенциям RapidOCR/PaddleOCR:
 * - ресайз детектора (limit_type=min, 736, кратность 32, ограничение 1600);
 * - CTC greedy decode со словарём [blank, ...symbols, space];
 * - извлечение рамок из probability map DBNet (порог 0.3, связные компоненты, box_thresh 0.5, unclip 1.6);
 * - сортировка в порядке чтения;
 * - расчёт ширины входа rec-модели (min 320, cap 1280);
 * - выбор между кириллическим и латинским распознаванием.
 */
object OcrPostprocess {
    const val DET_LIMIT_SIDE_LEN = 736
    const val DET_MAX_SIDE_LEN = 1600
    const val DET_BIN_THRESH = 0.3f
    const val DET_BOX_THRESH = 0.5f
    const val DET_MIN_SIZE = 3f
    const val DET_UNCLIP_RATIO = 1.6f
    const val REC_HEIGHT = 48
    const val REC_MIN_WIDTH = 320
    const val REC_MAX_WIDTH = 1280

    /** CTC-словарь PaddleOCR: индекс 0 — blank, далее строки словаря, в конце — пробел. */
    fun buildCtcDict(lines: List<String>): List<String> = listOf("") + lines + listOf(" ")

    /**
     * Размеры входа детектора DBNet:
     * 1) min(H,W) растягивается минимум до limitSideLen (limit_type=min) с сохранением пропорций;
     * 2) каждая сторона округляется к ближайшему кратному 32 (минимум 32);
     * 3) если максимальная сторона > maxSideLen, обе стороны пропорционально уменьшаются
     *    (с сохранением кратности 32) до maxSideLen.
     */
    fun detResizeDims(
        origW: Int,
        origH: Int,
        limitSideLen: Int = DET_LIMIT_SIDE_LEN,
        maxSideLen: Int = DET_MAX_SIDE_LEN,
    ): Pair<Int, Int> {
        val w = origW.coerceAtLeast(1)
        val h = origH.coerceAtLeast(1)
        val minSide = minOf(w, h)
        val ratio = if (minSide < limitSideLen) limitSideLen.toDouble() / minSide else 1.0
        var rw = roundToMultipleOf32(w * ratio)
        var rh = roundToMultipleOf32(h * ratio)
        val maxSide = maxOf(rw, rh)
        if (maxSide > maxSideLen) {
            val cap = (maxSideLen / 32).coerceAtLeast(1) * 32
            val scale = cap.toDouble() / maxSide
            rw = roundToMultipleOf32(rw * scale).coerceAtMost(cap)
            rh = roundToMultipleOf32(rh * scale).coerceAtMost(cap)
        }
        return rw to rh
    }

    private fun roundToMultipleOf32(v: Double): Int = (Math.round(v / 32.0) * 32L).toInt().coerceAtLeast(32)

    /**
     * CTC greedy decode: argmax на каждом шаге, blank (индекс 0) пропускается,
     * подряд идущие одинаковые индексы схлопываются, неизвестные индексы (>= dict.size) игнорируются.
     * Входные значения — уже softmax-вероятности (повторно softmax не применяется).
     * Уверенность — среднее max-вероятности по реально добавленным не-blank токенам.
     */
    fun ctcGreedyDecode(
        steps: Array<FloatArray>,
        dict: List<String>,
    ): CtcResult {
        val sb = StringBuilder()
        var confSum = 0.0
        var emitted = 0
        var prev = -1
        for (step in steps) {
            if (step.isEmpty()) continue
            var best = 0
            var bestProb = step[0]
            for (i in 1 until step.size) {
                if (step[i] > bestProb) {
                    bestProb = step[i]
                    best = i
                }
            }
            if (best != 0 && best != prev && best < dict.size) {
                sb.append(dict[best])
                confSum += bestProb
                emitted++
            }
            prev = best
        }
        val confidence = if (emitted > 0) (confSum / emitted).toFloat() else 0f
        return CtcResult(sb.toString(), confidence)
    }

    /** Ширина контента после ресайза кропа строки до высоты targetHeight с сохранением пропорций. */
    fun recResizeWidth(
        cropW: Int,
        cropH: Int,
        targetHeight: Int = REC_HEIGHT,
    ): Int {
        if (cropW <= 0 || cropH <= 0 || targetHeight <= 0) return 1
        return ceil(targetHeight.toDouble() * cropW / cropH).toInt().coerceAtLeast(1)
    }

    /**
     * Раскладка входа rec-модели: контент ресайзится до (contentWidth × height),
     * затем справа добивается нулями до targetWidth >= 320; чрезмерно широкие строки
     * сжимаются до maxWidth (1280).
     */
    fun recLayout(
        cropW: Int,
        cropH: Int,
        targetHeight: Int = REC_HEIGHT,
        minWidth: Int = REC_MIN_WIDTH,
        maxWidth: Int = REC_MAX_WIDTH,
    ): RecLayout {
        val aspectWidth = recResizeWidth(cropW, cropH, targetHeight)
        val targetWidth = aspectWidth.coerceIn(minWidth, maxOf(minWidth, maxWidth))
        val contentWidth = aspectWidth.coerceAtMost(targetWidth).coerceAtLeast(1)
        return RecLayout(height = targetHeight, contentWidth = contentWidth, targetWidth = targetWidth)
    }

    /** Итоговая ширина входа rec-модели (>= 320, <= 1280). */
    fun recTargetWidth(
        cropW: Int,
        cropH: Int,
        targetHeight: Int = REC_HEIGHT,
        minWidth: Int = REC_MIN_WIDTH,
        maxWidth: Int = REC_MAX_WIDTH,
    ): Int = recLayout(cropW, cropH, targetHeight, minWidth, maxWidth).targetWidth

    /**
     * Постобработка probability map DBNet (без OpenCV):
     * порог бинаризации 0.3 -> связные компоненты (8-соседство) -> bbox;
     * фильтр крошечных рамок (< minSize px в координатах карты) и слабых рамок
     * (средняя вероятность компоненты < boxThresh);
     * unclip: distance = area * unclipRatio / perimeter, расширение прямоугольника наружу;
     * масштабирование координат карты обратно в координаты оригинала и округление до IntBox.
     * Возвращает рамки в порядке обнаружения (без сортировки — см. [sortReadingOrder]).
     */
    fun extractDetBoxes(
        prob: FloatArray,
        mapW: Int,
        mapH: Int,
        origW: Int,
        origH: Int,
        binThresh: Float = DET_BIN_THRESH,
        boxThresh: Float = DET_BOX_THRESH,
        minSize: Float = DET_MIN_SIZE,
        unclipRatio: Float = DET_UNCLIP_RATIO,
    ): List<IntBox> {
        if (mapW <= 0 || mapH <= 0 || origW <= 0 || origH <= 0) return emptyList()
        if (prob.size < mapW * mapH) return emptyList()
        val visited = BooleanArray(mapW * mapH)
        var queue = IntArray(1024)
        val scaleX = origW.toFloat() / mapW
        val scaleY = origH.toFloat() / mapH
        val boxes = ArrayList<IntBox>()

        for (startY in 0 until mapH) {
            val rowOffset = startY * mapW
            for (startX in 0 until mapW) {
                val startIdx = rowOffset + startX
                if (visited[startIdx] || prob[startIdx] < binThresh) continue
                visited[startIdx] = true
                var head = 0
                var tail = 0
                queue[tail++] = startIdx
                var minX = startX
                var maxX = startX
                var minY = startY
                var maxY = startY
                var sum = 0.0
                var count = 0

                while (head < tail) {
                    val idx = queue[head++]
                    val x = idx % mapW
                    val y = idx / mapW
                    if (x < minX) minX = x
                    if (x > maxX) maxX = x
                    if (y < minY) minY = y
                    if (y > maxY) maxY = y
                    sum += prob[idx]
                    count++
                    for (dy in -1..1) {
                        val ny = y + dy
                        if (ny < 0 || ny >= mapH) continue
                        val nRow = ny * mapW
                        for (dx in -1..1) {
                            if (dx == 0 && dy == 0) continue
                            val nx = x + dx
                            if (nx < 0 || nx >= mapW) continue
                            val nIdx = nRow + nx
                            if (visited[nIdx] || prob[nIdx] < binThresh) continue
                            visited[nIdx] = true
                            if (tail == queue.size) queue = queue.copyOf(queue.size * 2)
                            queue[tail++] = nIdx
                        }
                    }
                }

                val bw = (maxX - minX + 1).toFloat()
                val bh = (maxY - minY + 1).toFloat()
                if (bw < minSize || bh < minSize) continue
                val mean = if (count > 0) (sum / count).toFloat() else 0f
                if (mean < boxThresh) continue
                val box =
                    unclipAndScale(
                        x1 = minX.toFloat(),
                        y1 = minY.toFloat(),
                        x2 = (maxX + 1).toFloat(),
                        y2 = (maxY + 1).toFloat(),
                        unclipRatio = unclipRatio,
                        scaleX = scaleX,
                        scaleY = scaleY,
                        origW = origW,
                        origH = origH,
                    ) ?: continue
                boxes.add(box)
            }
        }
        return boxes
    }

    private fun unclipAndScale(
        x1: Float,
        y1: Float,
        x2: Float,
        y2: Float,
        unclipRatio: Float,
        scaleX: Float,
        scaleY: Float,
        origW: Int,
        origH: Int,
    ): IntBox? {
        var left = x1
        var top = y1
        var right = x2
        var bottom = y2
        val bw = right - left
        val bh = bottom - top
        if (bw <= 0f || bh <= 0f) return null
        if (unclipRatio > 0f) {
            val area = bw * bh
            val perimeter = 2f * (bw + bh)
            val distance = area * unclipRatio / perimeter
            left -= distance
            top -= distance
            right += distance
            bottom += distance
        }
        val maxW = origW.toFloat()
        val maxH = origH.toFloat()
        val il = floor((left * scaleX).coerceIn(0f, maxW)).toInt().coerceIn(0, origW)
        val it = floor((top * scaleY).coerceIn(0f, maxH)).toInt().coerceIn(0, origH)
        val ir = ceil((right * scaleX).coerceIn(0f, maxW)).toInt().coerceIn(0, origW)
        val ib = ceil((bottom * scaleY).coerceIn(0f, maxH)).toInt().coerceIn(0, origH)
        if (ir <= il || ib <= it) return null
        return IntBox(il, it, ir, ib)
    }

    /**
     * Сортировка рамок в порядке чтения: сверху вниз по строкам (допуск группировки —
     * половина медианной высоты рамки), внутри строки — слева направо.
     */
    fun sortReadingOrder(
        boxes: List<IntBox>,
        lineToleranceFactor: Float = 0.5f,
    ): List<IntBox> {
        if (boxes.size <= 1) return boxes.toList()
        val heights = boxes.map { it.height }.filter { it > 0 }.sorted()
        val medianHeight = if (heights.isEmpty()) 1f else heights[heights.size / 2].toFloat()
        val tolerance = max(1f, medianHeight * lineToleranceFactor)
        val lines = ArrayList<MutableList<IntBox>>()
        val lineCenters = ArrayList<Float>()

        val initial = boxes.sortedWith(compareBy<IntBox>({ centerY(it) }, { it.left }, { it.top }))
        for (box in initial) {
            val cy = centerY(box)
            var bestLine = -1
            var bestDist = Float.MAX_VALUE
            for (i in lineCenters.indices) {
                val dist = abs(lineCenters[i] - cy)
                if (dist <= tolerance && dist < bestDist) {
                    bestDist = dist
                    bestLine = i
                }
            }
            if (bestLine >= 0) {
                val line = lines[bestLine]
                line.add(box)
                var sum = 0.0
                for (b in line) sum += centerY(b)
                lineCenters[bestLine] = (sum / line.size).toFloat()
            } else {
                lines.add(mutableListOf(box))
                lineCenters.add(cy)
            }
        }

        val result = ArrayList<IntBox>(boxes.size)
        val lineOrder = lines.indices.sortedBy { lineCenters[it] }
        for (i in lineOrder) {
            result.addAll(lines[i].sortedWith(compareBy<IntBox>({ it.left }, { it.top })))
        }
        return result
    }

    private fun centerY(box: IntBox): Float = (box.top + box.bottom) / 2f

    /** Есть ли в строке хотя бы один кириллический символ (U+0400..U+04FF). */
    fun containsCyrillic(text: String): Boolean = text.any { it in '\u0400'..'\u04FF' }

    /**
     * Выбор между кириллической и латинской rec-моделями:
     * если в кириллическом результате есть кириллица и его уверенность >= latin.confidence - 0.05,
     * берём кириллицу; иначе сравниваем эвристику confidence * (1 + 0.05 * число букв).
     */
    fun chooseRecognition(
        cyrillic: CtcResult,
        latin: CtcResult,
    ): CtcResult {
        if (containsCyrillic(cyrillic.text) && cyrillic.confidence >= latin.confidence - 0.05f) {
            return cyrillic
        }
        return if (recScore(latin) >= recScore(cyrillic)) latin else cyrillic
    }

    private fun recScore(result: CtcResult): Float = result.confidence * (1f + 0.05f * result.text.count { it.isLetter() })
}
