package com.thodstein.vaultcore.util

import kotlin.math.ln

/**
 * Локальная оценка стойкости пароля для цветовой подсветки (0..4) и энтропии (бит).
 * Не заменяет zxcvbn в core-rust, но мгновенно работает в UI.
 */
object PasswordStrength {
    data class Result(
        val score: Int,
        val entropyBits: Double,
        val label: String,
    )

    fun estimate(password: String): Result {
        if (password.isEmpty()) return Result(0, 0.0, "пусто")
        var pool = 0
        if (password.any { it in 'a'..'z' }) pool += 26
        if (password.any { it in 'A'..'Z' }) pool += 26
        if (password.any { it in '0'..'9' }) pool += 10
        if (password.any { !it.isLetterOrDigit() }) pool += 33
        if (password.any { it.code > 127 }) pool += 100
        pool = pool.coerceAtLeast(1)
        var bits = password.length * (ln(pool.toDouble()) / ln(2.0))
        // Штрафы за предсказуемые шаблоны.
        val lower = password.lowercase()
        val repeats = Regex("(.)\\1{2,}").find(lower) != null
        val sequences = listOf("1234", "qwerty", "password", "admin", "0000", "пароль").any { lower.contains(it) }
        val uniqueChars = password.toSet().size
        if (uniqueChars <= 2) {
            bits *= 0.25
        } else if (repeats) {
            bits *= 0.7
        }
        if (sequences) bits *= 0.45
        if (password.length < 8) bits *= 0.6
        val score =
            when {
                bits < 28 -> 0
                bits < 40 -> 1
                bits < 60 -> 2
                bits < 85 -> 3
                else -> 4
            }
        val label =
            when (score) {
                0 -> "очень слабый"
                1 -> "слабый"
                2 -> "средний"
                3 -> "надёжный"
                else -> "отличный"
            }
        return Result(score, bits, label)
    }

    /** Цвет подсветки (ARGB) по оценке 0..4: красный → жёлтый → зелёный. */
    fun colorArgb(score: Int): Long =
        when (score) {
            0 -> 0xFFFF3B30
            1 -> 0xFFFF9500
            2 -> 0xFFFFCC00
            3 -> 0xFF34C759
            else -> 0xFF00E68A
        }
}
