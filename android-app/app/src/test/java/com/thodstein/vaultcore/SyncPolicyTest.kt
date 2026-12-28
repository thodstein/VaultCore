package com.thodstein.vaultcore

import com.thodstein.vaultcore.sync.MobileDataPolicy
import com.thodstein.vaultcore.sync.PeerTransports
import com.thodstein.vaultcore.sync.SyncMode
import com.thodstein.vaultcore.sync.SyncPolicy
import com.thodstein.vaultcore.sync.TransportKind
import com.thodstein.vaultcore.sync.TransportReachability
import com.thodstein.vaultcore.sync.TransportResult
import com.thodstein.vaultcore.sync.TrustedPeer
import com.thodstein.vaultcore.sync.WebDavProfile
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncPolicyTest {
    private fun peer(id: String) =
        TrustedPeer(
            deviceId = id,
            deviceName = "Device $id",
            platform = "windows",
            certSha256 = "ab".repeat(32),
            transports = PeerTransports(lanHosts = listOf("192.168.1.10"), btMac = "AA:BB:CC:DD:EE:FF", vpnHost = "10.8.0.2"),
            syncMedia = true,
        )

    @Test
    fun smartFallbackPriorityWifiThenBluetoothThenCellular() {
        val policy = SyncPolicy()
        val p = peer("pc")
        val all = TransportReachability(wifi = true, bluetooth = true, vpn = true, webdav = true, iroh = true)
        assertEquals(TransportKind.WIFI, (policy.selectTransport(p, null, false, all) as TransportResult.Chosen).transport)
        assertEquals(
            TransportKind.BLUETOOTH,
            (policy.selectTransport(p, null, false, all.copy(wifi = false)) as TransportResult.Chosen).transport,
        )
        assertEquals(
            TransportKind.MOBILE_VPN,
            (policy.selectTransport(p, null, false, TransportReachability(vpn = true)) as TransportResult.Chosen).transport,
        )
        assertTrue(policy.selectTransport(p, null, false, TransportReachability()) is TransportResult.Denied)
    }

    @Test
    fun mediaOverBluetoothAndCellularBlockedByDefault() {
        val policy = SyncPolicy()
        val p = peer("pc")
        val btOnly = TransportReachability(bluetooth = true)
        assertTrue(policy.selectTransport(p, null, false, btOnly) is TransportResult.Chosen)
        assertTrue(policy.selectTransport(p, null, true, btOnly) is TransportResult.Denied)
        val vpnOnly = TransportReachability(vpn = true)
        assertTrue(policy.selectTransport(p, null, false, vpnOnly) is TransportResult.Chosen)
        assertTrue(policy.selectTransport(p, null, true, vpnOnly) is TransportResult.Denied)
        val relaxed = SyncPolicy(policy = MobileDataPolicy(allowMediaOverCellular = true, allowMediaOverBluetooth = true))
        assertEquals(TransportKind.BLUETOOTH, (relaxed.selectTransport(p, null, true, btOnly) as TransportResult.Chosen).transport)
        assertEquals(TransportKind.MOBILE_VPN, (relaxed.selectTransport(p, null, true, vpnOnly) as TransportResult.Chosen).transport)
    }

    @Test
    fun allVersusSelectedAndPerPeerRules() {
        val policy = SyncPolicy()
        policy.upsertPeer(peer("phone1"))
        policy.upsertPeer(peer("phone2"))
        policy.upsertPeer(peer("laptop"))
        policy.upsertPeer(peer("tablet").copy(enabled = false))
        assertEquals(3, policy.effectivePeers().size)
        policy.mode = SyncMode.SELECTED
        policy.setSelected("phone1", false)
        policy.setSelected("phone2", false)
        assertEquals(listOf("laptop"), policy.effectivePeers().map { it.deviceId })
        policy.setRules("laptop", listOf("work.kdbx"), syncMedia = false, allowed = listOf(TransportKind.WIFI))
        val lp = policy.effectivePeers().first()
        assertFalse(lp.syncsVault("personal.kdbx"))
        assertTrue(lp.syncsVault("work.kdbx"))
        assertFalse(lp.syncMedia)
        assertTrue(policy.selectTransport(lp, null, false, TransportReachability(bluetooth = true)) is TransportResult.Denied)
        assertTrue(policy.selectTransport(lp, null, false, TransportReachability(wifi = true)) is TransportResult.Chosen)
    }

    @Test
    fun webDavFallbackAndJsonRoundtrip() {
        val policy = SyncPolicy()
        policy.upsertPeer(peer("pc").copy(transports = PeerTransports(lanHosts = listOf("192.168.1.10"))))
        policy.webdavProfiles.add(
            WebDavProfile("home-dav", "Домашний роутер", "https://dav.example.org/vaultcore/", true, listOf("personal.kdbx"), false),
        )
        val dav = TransportReachability(webdav = true)
        assertEquals(TransportKind.WEBDAV, (policy.selectTransport(policy.peers[0], null, false, dav) as TransportResult.Chosen).transport)
        assertTrue(policy.selectTransport(policy.peers[0], null, true, dav) is TransportResult.Denied)

        policy.upsertPeer(peer("pc").copy(syncMedia = true, selected = false))
        policy.mode = SyncMode.SELECTED
        val json = policy.toJson()
        val parsed = SyncPolicy.fromJson(json)
        assertEquals(SyncMode.SELECTED, parsed.mode)
        assertEquals(policy.peers.size, parsed.peers.size)
        assertEquals("pc", parsed.peers[0].deviceId)
        assertEquals("AA:BB:CC:DD:EE:FF", parsed.peers[0].transports.btMac)
        assertEquals(listOf("192.168.1.10"), parsed.peers[0].transports.lanHosts)
        assertEquals("https://dav.example.org/vaultcore/", parsed.webdavProfiles[0].url)
        assertTrue(parsed.policy.allowKdbxOverCellular)
        assertFalse(parsed.policy.allowMediaOverCellular)
    }
}
