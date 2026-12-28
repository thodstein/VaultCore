package com.thodstein.vaultcore

import com.thodstein.vaultcore.util.DomainUtils
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DomainUtilsTest {
    @Test
    fun registrableDomainHandlesSimpleAndMultiLabelSuffixes() {
        assertEquals("example.com", DomainUtils.registrableDomain("https://www.example.com/login"))
        assertEquals("example.co.uk", DomainUtils.registrableDomain("https://login.example.co.uk/path"))
        assertEquals("example.com", DomainUtils.registrableDomain("example.com"))
        assertEquals("user.github.io", DomainUtils.registrableDomain("https://sub.user.github.io/repo"))
        assertEquals("192.168.1.1", DomainUtils.registrableDomain("http://192.168.1.1:8080/"))
    }

    @Test
    fun phishingStyleSubdomainsDoNotMatch() {
        assertTrue(DomainUtils.domainMatches("https://example.com/login", "https://accounts.example.com/"))
        assertFalse(DomainUtils.domainMatches("https://example.com/login", "https://example.com.evil.com/"))
        assertFalse(DomainUtils.domainMatches("https://example.com/login", "https://examp1e.com/"))
        assertFalse(DomainUtils.domainMatches("https://example.com", "https://example.com@evil.org/"))
    }

    @Test
    fun punycodeHostsAreFlagged() {
        assertTrue(DomainUtils.isPunycodeHost("xn--d1abbgf6aiiy.xn--p1ai"))
        assertTrue(DomainUtils.isPunycodeHost("sub.xn--e1afmkfd.xn--p1ai"))
        assertFalse(DomainUtils.isPunycodeHost("github.com"))
        assertTrue(DomainUtils.phishingWarning("xn--d1abbgf6aiiy.xn--p1ai").contains("Punycode"))
        assertEquals("", DomainUtils.phishingWarning("github.com"))
    }
}
