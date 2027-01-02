package com.thodstein.vaultcore

import com.thodstein.vaultcore.util.FaviconLoader
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetAddress

class FaviconLoaderSecurityTest {
    @Test
    fun blockedHostnames() {
        assertTrue(FaviconLoader.isBlockedHostname("localhost"))
        assertTrue(FaviconLoader.isBlockedHostname("a.localhost"))
        assertTrue(FaviconLoader.isBlockedHostname("printer.local"))
        assertTrue(FaviconLoader.isBlockedHostname("metadata.google.internal"))
        assertTrue(FaviconLoader.isBlockedHostname(""))
        assertFalse(FaviconLoader.isBlockedHostname("example.com"))
    }

    @Test
    fun blocksPrivateAndKeepsGlobalAddresses() {
        for (ip in listOf(
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
        )) {
            assertFalse("must block $ip", FaviconLoader.isGlobalAddress(InetAddress.getByName(ip)))
        }
        for (ip in listOf("8.8.8.8", "1.1.1.1", "2606:4700:4700::1111")) {
            assertTrue("must allow $ip", FaviconLoader.isGlobalAddress(InetAddress.getByName(ip)))
        }
        // localhost резолвится в loopback → публичным хостом не считается.
        assertFalse(FaviconLoader.isPublicHost("localhost"))
        assertFalse(FaviconLoader.isPublicHost("127.0.0.1"))
    }
}
