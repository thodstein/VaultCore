package com.thodstein.vaultcore.util

import java.net.URI
import java.util.Locale

/**
 * Сопоставление доменов (eTLD+1) и защита от фишинга/Punycode без сетевых зависимостей.
 * Используется автозаполнением Android и расширением (единая логика в core-rust/domain.rs).
 */
object DomainUtils {
    private val multiLabelSuffixes =
        setOf(
            "co.uk",
            "org.uk",
            "ac.uk",
            "gov.uk",
            "com.au",
            "net.au",
            "org.au",
            "co.jp",
            "ne.jp",
            "or.jp",
            "com.br",
            "com.cn",
            "co.in",
            "com.mx",
            "com.tr",
            "com.ua",
            "co.kr",
            "com.tw",
            "com.hk",
            "co.za",
            "com.sg",
            "co.nz",
            "com.ru",
            "github.io",
            "pages.dev",
            "vercel.app",
            "netlify.app",
            "herokuapp.com",
            "blogspot.com",
            "azurewebsites.net",
        )

    fun normalizeHost(input: String): String {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return ""
        val host =
            try {
                val uri = URI(if (trimmed.contains("://")) trimmed else "https://$trimmed")
                uri.host ?: ""
            } catch (_: Exception) {
                return ""
            }
        return host.trimEnd('.').lowercase(Locale.ROOT)
    }

    fun registrableDomain(input: String): String {
        val host = normalizeHost(input)
        if (host.isEmpty()) return ""
        if (host.contains(':') || host.matches(Regex("^[0-9.]+$"))) return host
        val parts = host.split('.').filter { it.isNotEmpty() }
        if (parts.size <= 2) return host
        val lastTwo = parts.takeLast(2).joinToString(".")
        return if (lastTwo in multiLabelSuffixes) parts.takeLast(3).joinToString(".") else lastTwo
    }

    fun domainMatches(
        entryUrl: String,
        pageUrl: String,
    ): Boolean {
        val a = registrableDomain(entryUrl)
        val b = registrableDomain(pageUrl)
        return a.isNotEmpty() && a == b
    }

    /** Возвращает true, если хост содержит Punycode-метку (возможна омоглиф-атака). */
    fun isPunycodeHost(host: String): Boolean = host.lowercase(Locale.ROOT).split('.').any { it.startsWith("xn--") }

    /** Человекочитаемое предупреждение для UI (пустая строка — всё в порядке). */
    fun phishingWarning(host: String): String {
        if (host.isBlank()) return ""
        if (isPunycodeHost(host)) {
            return "Домен $host использует Punycode — автозаполнение отключено (возможна омоглиф-атака)."
        }
        return ""
    }
}
