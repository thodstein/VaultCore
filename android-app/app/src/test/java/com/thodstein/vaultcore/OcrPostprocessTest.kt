package com.thodstein.vaultcore

import com.thodstein.vaultcore.ocr.CtcResult
import com.thodstein.vaultcore.ocr.IntBox
import com.thodstein.vaultcore.ocr.OcrPostprocess
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OcrPostprocessTest {
    // ---------- CTC ----------

    private fun step(
        vararg entries: Pair<Int, Float>,
        size: Int = 6,
    ): FloatArray {
        val out = FloatArray(size) { 0.01f }
        for ((idx, prob) in entries) out[idx] = prob
        return out
    }

    @Test
    fun ctcDictStartsWithBlankAndEndsWithSpace() {
        val lines = (1..163).map { 'a' + (it % 26) }.map { it.toString() }
        val dict = OcrPostprocess.buildCtcDict(lines)
        assertEquals(165, dict.size)
        assertEquals("", dict[0])
        assertEquals(lines, dict.subList(1, 164))
        assertEquals(" ", dict[164])

        val latinLines = (1..185).map { "x$it" }
        val latinDict = OcrPostprocess.buildCtcDict(latinLines)
        assertEquals(187, latinDict.size)
        assertEquals("", latinDict[0])
        assertEquals(" ", latinDict[186])
    }

    @Test
    fun ctcGreedyDecodeCollapsesBlanksAndRepeats() {
        // dict: 0=blank, 1=a, 2=b, 3=space, 4=space
        val dict = listOf("", "a", "b", " ", " ")
        val steps =
            arrayOf(
                step(0 to 0.99f), // blank
                step(1 to 0.9f), // a (испущен)
                step(1 to 0.8f), // повтор a — collapse
                step(0 to 0.95f), // blank разделяет одинаковые символы
                step(1 to 0.6f), // a (испущен)
                step(2 to 0.7f), // b (испущен)
                step(3 to 0.5f), // space (испущен)
            )
        val res = OcrPostprocess.ctcGreedyDecode(steps, dict)
        assertEquals("aab ", res.text)
        // среднее по испущенным не-blank токенам: (0.9 + 0.6 + 0.7 + 0.5) / 4 = 0.675
        assertEquals(0.675f, res.confidence, 1e-4f)
    }

    @Test
    fun ctcGreedyDecodeSkipsUnknownIndexAndEmptyResultHasZeroConfidence() {
        val dict = listOf("", "a", "b", " ")
        // index 7 вне словаря: не добавляется и не учитывается в confidence
        val steps =
            arrayOf(
                step(7 to 0.9f, size = 8),
                step(1 to 0.8f, size = 8),
                step(0 to 0.99f, size = 8),
            )
        val res = OcrPostprocess.ctcGreedyDecode(steps, dict)
        assertEquals("a", res.text)
        assertEquals(0.8f, res.confidence, 1e-4f)

        val empty = OcrPostprocess.ctcGreedyDecode(arrayOf(step(0 to 0.99f, size = 4)), dict)
        assertEquals("", empty.text)
        assertEquals(0f, empty.confidence, 1e-6f)
    }

    @Test
    fun ctcGreedyDecodeConfidenceIsAverageOfMaxProbabilities() {
        val dict = listOf("", "a", "b", " ")
        val first =
            FloatArray(dict.size) { 0.01f }.also {
                it[0] = 0.1f
                it[1] = 0.9f
            } // a, max 0.9
        val second =
            FloatArray(dict.size) { 0.01f }.also {
                it[0] = 0.2f
                it[2] = 0.7f
            } // b, max 0.7
        val res = OcrPostprocess.ctcGreedyDecode(arrayOf(first, second), dict)
        assertEquals("ab", res.text)
        assertEquals(0.8f, res.confidence, 1e-4f)
    }

    // ---------- Det resize ----------

    @Test
    fun detResizeDimsGuaranteesMinSideAndMultipleOf32() {
        val (w1, h1) = OcrPostprocess.detResizeDims(300, 500)
        assertTrue("min side >= 736", minOf(w1, h1) >= 736)
        assertEquals(0, w1 % 32)
        assertEquals(0, h1 % 32)
        assertEquals(736, w1)
        assertEquals(1216, h1)

        val (w2, h2) = OcrPostprocess.detResizeDims(1000, 800)
        assertEquals(992, w2)
        assertEquals(800, h2)
        assertEquals(0, w2 % 32)
        assertEquals(0, h2 % 32)
        assertTrue(minOf(w2, h2) >= 736)

        val (w3, h3) = OcrPostprocess.detResizeDims(10, 10)
        assertEquals(736, w3)
        assertEquals(736, h3)
    }

    @Test
    fun detResizeDimsClampsMaxSideTo1600() {
        val (w, h) = OcrPostprocess.detResizeDims(4000, 3000)
        assertTrue(maxOf(w, h) <= 1600)
        assertEquals(1600, w)
        assertEquals(0, w % 32)
        assertEquals(0, h % 32)
        assertEquals(1216, h)

        val (w2, h2) = OcrPostprocess.detResizeDims(6000, 4000)
        assertTrue(maxOf(w2, h2) <= 1600)
        assertTrue(minOf(w2, h2) >= 32)
        assertEquals(0, w2 % 32)
        assertEquals(0, h2 % 32)
    }

    // ---------- Det postprocess ----------

    private fun makeProbMap(
        w: Int,
        h: Int,
        rects: List<Pair<IntBox, Float>>,
    ): FloatArray {
        val prob = FloatArray(w * h)
        for ((box, value) in rects) {
            for (y in box.top until box.bottom) {
                for (x in box.left until box.right) {
                    prob[y * w + x] = value
                }
            }
        }
        return prob
    }

    @Test
    fun extractDetBoxesFindsTwoRectsAndFiltersWeakAndTiny() {
        val mapW = 64
        val mapH = 64
        val rectA = IntBox(8, 8, 24, 24) // 16x16, 0.9
        val rectB = IntBox(40, 30, 52, 42) // 12x12, 0.8
        val rectWeak = IntBox(8, 44, 24, 60) // 16x16, 0.4: выше bin 0.3, но ниже box_thresh 0.5
        val rectTiny = IntBox(55, 5, 57, 7) // 2x2, 0.95: отсекается по minSize
        val prob =
            makeProbMap(
                mapW,
                mapH,
                listOf(
                    rectA to 0.9f,
                    rectB to 0.8f,
                    rectWeak to 0.4f,
                    rectTiny to 0.95f,
                ),
            )
        val boxes =
            OcrPostprocess.extractDetBoxes(
                prob = prob,
                mapW = mapW,
                mapH = mapH,
                origW = mapW,
                origH = mapH,
                unclipRatio = 0f,
            )
        assertEquals(2, boxes.size)
        assertEquals(rectA, boxes[0])
        assertEquals(rectB, boxes[1])
    }

    @Test
    fun extractDetBoxesScalesMapCoordsToOriginalBitmap() {
        val mapW = 64
        val mapH = 32
        val rect = IntBox(8, 8, 20, 24)
        val prob = makeProbMap(mapW, mapH, listOf(rect to 0.9f))
        val boxes =
            OcrPostprocess.extractDetBoxes(
                prob = prob,
                mapW = mapW,
                mapH = mapH,
                origW = 128,
                origH = 64,
                unclipRatio = 0f,
            )
        assertEquals(1, boxes.size)
        assertEquals(IntBox(16, 16, 40, 48), boxes[0])
    }

    @Test
    fun unclipExpandsBoxOutwardByAreaTimesRatioOverPerimeter() {
        // 10x10 px: area=100, perimeter=40, distance = 100*1.6/40 = 4 -> рамка 10..20 -> 6..24
        val mapW = 40
        val mapH = 40
        val rect = IntBox(10, 10, 20, 20)
        val prob = makeProbMap(mapW, mapH, listOf(rect to 0.9f))
        val boxes =
            OcrPostprocess.extractDetBoxes(
                prob = prob,
                mapW = mapW,
                mapH = mapH,
                origW = mapW,
                origH = mapH,
                unclipRatio = 1.6f,
            )
        assertEquals(1, boxes.size)
        assertEquals(IntBox(6, 6, 24, 24), boxes[0])

        // Крупная рамка 16x16: d = 256*1.6/64 = 6.4, расширение наружу с округлением floor/ceil.
        val prob2 = makeProbMap(mapW, mapH, listOf(IntBox(8, 8, 24, 24) to 0.9f))
        val unclipped =
            OcrPostprocess
                .extractDetBoxes(
                    prob = prob2,
                    mapW = mapW,
                    mapH = mapH,
                    origW = mapW,
                    origH = mapH,
                    unclipRatio = 1.6f,
                ).single()
        assertEquals(IntBox(1, 1, 31, 31), unclipped)
        assertTrue(unclipped.left < 8 && unclipped.top < 8)
        assertTrue(unclipped.right > 24 && unclipped.bottom > 24)
    }

    @Test
    fun unclipClampsToImageBounds() {
        val mapW = 16
        val mapH = 16
        val rect = IntBox(0, 0, 8, 8) // d = 64*1.6/32 = 3.2
        val prob = makeProbMap(mapW, mapH, listOf(rect to 0.9f))
        val boxes =
            OcrPostprocess.extractDetBoxes(
                prob = prob,
                mapW = mapW,
                mapH = mapH,
                origW = mapW,
                origH = mapH,
                unclipRatio = 1.6f,
            )
        assertEquals(1, boxes.size)
        assertEquals(IntBox(0, 0, 12, 12), boxes[0])
    }

    @Test
    fun extractDetBoxesEmptyForBlankMap() {
        val boxes = OcrPostprocess.extractDetBoxes(FloatArray(32 * 32), 32, 32, 64, 64)
        assertTrue(boxes.isEmpty())
    }

    // ---------- Reading order ----------

    @Test
    fun sortReadingOrderSortsTopToBottomThenLeftToRight() {
        val topRight = IntBox(100, 10, 150, 30)
        val bottom = IntBox(20, 100, 80, 120)
        val topLeft = IntBox(10, 12, 60, 32) // та же строка, что topRight (центры 20 и 22)
        val secondLineRight = IntBox(120, 96, 170, 116)
        val sorted =
            OcrPostprocess.sortReadingOrder(listOf(topRight, bottom, topLeft, secondLineRight))
        assertEquals(listOf(topLeft, topRight, bottom, secondLineRight), sorted)
    }

    @Test
    fun sortReadingOrderKeepsSingleBoxOrEmpty() {
        val box = IntBox(1, 2, 11, 22)
        assertEquals(listOf(box), OcrPostprocess.sortReadingOrder(listOf(box)))
        assertTrue(OcrPostprocess.sortReadingOrder(emptyList()).isEmpty())
    }

    // ---------- Rec layout ----------

    @Test
    fun recLayoutPadsNarrowCropToAtLeast320() {
        val layout = OcrPostprocess.recLayout(100, 50)
        assertEquals(48, layout.height)
        assertEquals(96, layout.contentWidth) // ceil(48 * 100 / 50)
        assertEquals(320, layout.targetWidth)
        assertTrue(layout.targetWidth >= OcrPostprocess.REC_MIN_WIDTH)
        assertTrue(layout.contentWidth < layout.targetWidth) // справа нулевой padding

        assertEquals(320, OcrPostprocess.recTargetWidth(10, 10))
        assertEquals(96, OcrPostprocess.recResizeWidth(100, 50))
    }

    @Test
    fun recLayoutWidensAndCapsAt1280() {
        val wide = OcrPostprocess.recLayout(1000, 50)
        assertEquals(960, wide.contentWidth) // ceil(48 * 1000 / 50)
        assertEquals(960, wide.targetWidth)

        val huge = OcrPostprocess.recLayout(5000, 50)
        assertEquals(1280, huge.targetWidth)
        assertEquals(1280, huge.contentWidth)
        assertEquals(OcrPostprocess.REC_MAX_WIDTH, OcrPostprocess.recTargetWidth(5000, 50))
    }

    // ---------- Выбор rec-модели ----------

    @Test
    fun chooseRecognitionPrefersCyrillicWhenConfidenceClose() {
        val cyr = CtcResult("Привет", 0.80f)
        val lat = CtcResult("NpubeT", 0.84f) // cyr >= lat - 0.05
        assertEquals(cyr, OcrPostprocess.chooseRecognition(cyr, lat))
        assertTrue(OcrPostprocess.containsCyrillic("Привет"))
        assertFalse(OcrPostprocess.containsCyrillic("Hello 123"))
    }

    @Test
    fun chooseRecognitionFallsBackToWeightedConfidence() {
        val cyr = CtcResult("Привет", 0.50f)
        val lat = CtcResult("NpubeT", 0.90f) // слишком низкая уверенность кириллицы
        assertEquals(lat, OcrPostprocess.chooseRecognition(cyr, lat))

        val digitsCyr = CtcResult("123456", 0.80f)
        val digitsLat = CtcResult("123456", 0.80f)
        assertEquals(digitsLat, OcrPostprocess.chooseRecognition(digitsCyr, digitsLat))

        // Без кириллицы сравнивается эвристика: длиннее и увереннее -> cyrillic-результат
        val longer = CtcResult("12345678", 0.90f)
        val shorter = CtcResult("1234", 0.50f)
        assertEquals(longer, OcrPostprocess.chooseRecognition(longer, shorter))
    }
}
