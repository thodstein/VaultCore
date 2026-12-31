package com.thodstein.vaultcore.otp

/**
 * Извлечение OTP-кода из SMS или push-уведомления (эвристики без сетевых сервисов).
 * Приоритет — код рядом со словом «код/code/otp/pin/пароль/verification»; для коротких
 * сообщений допускается отдельное 4–8-значное число (годы 1900–2099 отбрасываются).
 */
object OtpParser {
    private val KEYWORD =
        Regex(
            "(?i)(?:код|code|otp|pin|пароль|password|verification|подтвержден\\p{L}*)[^0-9]{0,24}(\\d{4,8})(?!\\d)",
        )
    private val NUMBERS = Regex("(?<!\\d)(\\d{4,8})(?!\\d)")

    fun extract(text: String): String? {
        val clean = text.trim()
        if (clean.isEmpty()) return null
        KEYWORD.find(clean)?.let { m ->
            val code = m.groupValues[1]
            if (!isYear(code)) return code
        }
        if (clean.length > 220) return null
        return NUMBERS
            .findAll(clean)
            .map { it.value }
            .firstOrNull { !isYear(it) && !isDateFragment(clean, it) }
    }

    private fun isYear(code: String): Boolean = code.length == 4 && code.toIntOrNull()?.let { it in 1900..2099 } == true

    private fun isDateFragment(
        text: String,
        code: String,
    ): Boolean {
        // Исключаем фрагменты дат вида 01.01.2027 / 2027-01-01.
        val idx = text.indexOf(code)
        if (idx > 0 && text[idx - 1] == '.') return true
        if (idx >= 0 && idx + code.length < text.length && text[idx + code.length] == '-') return true
        return false
    }
}
