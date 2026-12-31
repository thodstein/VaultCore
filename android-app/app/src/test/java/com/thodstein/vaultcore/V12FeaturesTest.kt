package com.thodstein.vaultcore

import com.thodstein.vaultcore.autofill.AppAssociations
import com.thodstein.vaultcore.data.EmergencyKit
import com.thodstein.vaultcore.otp.OtpParser
import com.thodstein.vaultcore.sync.SmartOffload
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class V12FeaturesTest {
    @Test
    fun otpParserExtractsKeywordAndFallbackCodes() {
        assertEquals("123456", OtpParser.extract("Ваш код подтверждения: 123456. Никому не сообщайте."))
        assertEquals("9081", OtpParser.extract("Your verification code is 9081"))
        assertEquals("654321", OtpParser.extract("654321 — код входа в приложение"))
        assertEquals("777888", OtpParser.extract("777888"))
        assertNull(OtpParser.extract("Сегодня 01.01.2027, хорошего дня"))
        assertNull(OtpParser.extract(""))
    }

    @Test
    fun smartOffloadRequiresRemoteShaAndNoTombstone() {
        assertTrue(SmartOffload.remoteMatches("abc123", "ABC123", null))
        assertFalse(SmartOffload.remoteMatches("abc123", "other", null))
        assertFalse(SmartOffload.remoteMatches("abc123", "abc123", "2026-12-30T00:00:00Z"))
        assertFalse(SmartOffload.remoteMatches("", "abc123", null))
    }

    @Test
    fun appAssociationPrioritizesPreferredEntryFirst() {
        assertEquals(listOf("b", "a", "c"), AppAssociations.prioritizeUuids(listOf("a", "b", "c"), "b"))
        assertEquals(listOf("a", "b"), AppAssociations.prioritizeUuids(listOf("a", "b"), null))
        assertEquals(listOf("a", "b"), AppAssociations.prioritizeUuids(listOf("a", "b"), "unknown"))
    }

    @Test
    fun emergencyKitLinesContainVaultInfoSharesAndZeroKnowledgeNote() {
        val lines =
            EmergencyKit.buildLines(
                vaultPath = "/data/user/0/com.thodstein.vaultcore/files/vault.kdbx",
                info = null,
                shares = listOf("vcshamir1:1:aa", "vcshamir1:2:bb"),
                notes = "хранить в сейфе",
                dateUtc = "2027-01-01 00:00:00",
            )
        val text = lines.joinToString("\n")
        assertTrue(text.contains("Emergency Kit"))
        assertTrue(text.contains("vault.kdbx"))
        assertTrue(text.contains("vcshamir1:1:aa"))
        assertTrue(text.contains("vcshamir1:2:bb"))
        assertTrue(text.contains("хранить в сейфе"))
        assertTrue(text.contains("2-из-3"))
        assertTrue(text.contains("локально"))
    }
}
