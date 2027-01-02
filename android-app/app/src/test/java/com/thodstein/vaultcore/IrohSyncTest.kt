package com.thodstein.vaultcore

import com.thodstein.vaultcore.sync.IrohIdentity
import com.thodstein.vaultcore.sync.IrohWire
import com.thodstein.vaultcore.sync.MobileDataPolicy
import com.thodstein.vaultcore.sync.PeerTransports
import com.thodstein.vaultcore.sync.SyncMode
import com.thodstein.vaultcore.sync.SyncPolicy
import com.thodstein.vaultcore.sync.TransportKind
import com.thodstein.vaultcore.sync.TransportReachability
import com.thodstein.vaultcore.sync.TransportResult
import com.thodstein.vaultcore.sync.TrustedPeer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class IrohSyncTest {
    private val nodeId = "a".repeat(52)

    private fun p2pPeer(id: String = "pc") =
        TrustedPeer(
            deviceId = id,
            deviceName = "Windows PC",
            platform = "windows",
            transports = PeerTransports(irohNodeId = nodeId),
            syncMedia = true,
        )

    @Test
    fun policyChoosesP2pQuicWhenOnlyIrohAvailable() {
        val policy = SyncPolicy()
        val peer = p2pPeer()
        val irohOnly = TransportReachability(iroh = true)
        val chosen = policy.selectTransport(peer, null, false, irohOnly)
        assertTrue(chosen is TransportResult.Chosen)
        assertEquals(TransportKind.P2P_QUIC, (chosen as TransportResult.Chosen).transport)

        // Без сети/iroh транспорт недоступен.
        assertTrue(policy.selectTransport(peer, null, false, TransportReachability()) is TransportResult.Denied)
        // Без iroh_node_id пир не может использовать P2P.
        assertTrue(
            policy.selectTransport(peer.copy(transports = PeerTransports()), null, false, irohOnly) is
                TransportResult.Denied,
        )
        // Индивидуальный запрет транспорта в правилах устройства.
        val denied = peer.copy(allowedTransports = listOf(TransportKind.WIFI))
        assertTrue(policy.selectTransport(denied, null, false, irohOnly) is TransportResult.Denied)
        // Явный forced-выбор P2P.
        assertEquals(
            TransportKind.P2P_QUIC,
            (policy.selectTransport(peer, TransportKind.P2P_QUIC, false, irohOnly) as TransportResult.Chosen).transport,
        )
        assertTrue(
            policy.selectTransport(peer, TransportKind.P2P_QUIC, false, TransportReachability()) is
                TransportResult.Denied,
        )
    }

    @Test
    fun mediaOverP2pRequiresAllowMediaOverCellular() {
        val irohOnly = TransportReachability(iroh = true)
        val strict = SyncPolicy(policy = MobileDataPolicy(allowMediaOverCellular = false))
        val peer = p2pPeer()
        // KDBX по P2P разрешён (allowKdbxOverCellular = true по умолчанию).
        assertTrue(strict.selectTransport(peer, null, false, irohOnly) is TransportResult.Chosen)
        // Медиа по P2P (мобильный канал) по умолчанию запрещено.
        assertTrue(strict.selectTransport(peer, null, true, irohOnly) is TransportResult.Denied)
        assertTrue(strict.selectTransport(peer, TransportKind.P2P_QUIC, true, irohOnly) is TransportResult.Denied)

        val relaxed = SyncPolicy(policy = MobileDataPolicy(allowMediaOverCellular = true))
        val media = relaxed.selectTransport(peer, null, true, irohOnly)
        assertTrue(media is TransportResult.Chosen)
        assertEquals(TransportKind.P2P_QUIC, (media as TransportResult.Chosen).transport)
        // Даже с разрешённым медиа без сети P2P недоступен.
        assertTrue(relaxed.selectTransport(peer, null, true, TransportReachability()) is TransportResult.Denied)
    }

    @Test
    fun trustedPeerJsonRoundtripWithIrohNodeId() {
        val policy = SyncPolicy(mode = SyncMode.SELECTED)
        val peer =
            p2pPeer().copy(
                syncMedia = true,
                syncVaults = listOf("vault.kdbx"),
                allowedTransports = listOf(TransportKind.P2P_QUIC),
            )
        policy.upsertPeer(peer)
        val json = policy.toJson()
        assertTrue(json.contains("\"iroh_node_id\""))
        assertTrue(json.contains(nodeId))
        val parsed = SyncPolicy.fromJson(json)
        assertEquals(SyncMode.SELECTED, parsed.mode)
        assertEquals(1, parsed.peers.size)
        val restored = parsed.peers[0]
        assertEquals(nodeId, restored.transports.irohNodeId)
        assertEquals(listOf(TransportKind.P2P_QUIC), restored.allowedTransports)
        assertTrue(restored.syncMedia)
        // Пир без iroh_node_id остаётся null после roundtrip.
        val plain = SyncPolicy()
        plain.upsertPeer(TrustedPeer(deviceId = "bt-only", deviceName = "BT", platform = "android"))
        val plainParsed = SyncPolicy.fromJson(plain.toJson())
        assertNull(plainParsed.peers[0].transports.irohNodeId)
    }

    @Test
    fun irohWireHeadersRangeAndStatusParsing() {
        assertEquals("{}", IrohWire.headersJson(emptyMap()))
        val encoded = IrohWire.headersJson(linkedMapOf("If-None-Match" to "\"abc\"", "Range" to "bytes=0-9"))
        val decoded = IrohWire.parseHeadersJson(encoded)
        assertEquals("\"abc\"", decoded["If-None-Match"])
        assertEquals("bytes=0-9", decoded["Range"])
        assertEquals("\"abc\"", IrohWire.header(decoded, "if-none-match"))
        assertNull(IrohWire.header(decoded, "if-match"))
        assertTrue(IrohWire.parseHeadersJson("").isEmpty())

        assertEquals("bytes=0-1023", IrohWire.rangeHeader(0, 1023))
        assertEquals("bytes=2048-", IrohWire.rangeHeader(2048, -1))

        val status =
            IrohWire.parseStatus(
                """{"vault_uuid":"vault","etag_sha256":"${"ab".repeat(
                    32,
                )}","size_bytes":1234,"last_modified_utc":"2027-01-01T00:00:00Z","schema_version":3}""",
            )
        assertEquals("vault", status.vaultUuid)
        assertEquals("ab".repeat(32), status.etagSha256)
        assertEquals(1234L, status.sizeBytes)
        assertEquals("2027-01-01T00:00:00Z", status.lastModifiedUtc)
        assertEquals(3, status.schemaVersion)
        assertEquals(3, IrohWire.parseStatus("{}").schemaVersion)

        val pushOk =
            IrohWire.parsePush(
                200,
                mapOf("ETag" to "\"new-etag\""),
                """{"etag":"new-etag","status":"ok"}""",
            )
        assertEquals(200, pushOk.code)
        assertEquals("new-etag", pushOk.etag)
        assertNull(pushOk.currentEtag)
        assertEquals("""{"etag":"new-etag","status":"ok"}""", pushOk.body)

        val conflict =
            IrohWire.parsePush(
                409,
                mapOf("etag" to "\"cur\""),
                """{"error":"conflict","current_etag":"cur","etag":"cur"}""",
            )
        assertEquals(409, conflict.code)
        assertEquals("cur", conflict.etag)
        assertEquals("cur", conflict.currentEtag)
        assertTrue(conflict.body.contains("conflict"))
    }

    @Test
    fun irohWireParsesMediaManifest() {
        val manifest =
            IrohWire.parseManifest(
                """
                [
                  {"id":"m1","kind":"vcm","media_type":"video","size_bytes":4096,"sha256":"deadbeef","deleted_at":null},
                  {"id":"m2","kind":"vct","media_type":"preview","size_bytes":100,"sha256":"cafe","deleted_at":null},
                  {"id":"m3","kind":"vcm","media_type":"photo","size_bytes":0,"sha256":"","deleted_at":"2027-01-02T00:00:00Z"}
                ]
                """.trimIndent(),
            )
        assertEquals(3, manifest.size)
        assertEquals("m1", manifest[0].id)
        assertEquals("video", manifest[0].mediaType)
        assertEquals(4096L, manifest[0].sizeBytes)
        assertEquals("deadbeef", manifest[0].sha256)
        assertNull(manifest[0].deletedAt)
        assertEquals("preview", manifest[1].mediaType)
        assertEquals("2027-01-02T00:00:00Z", manifest[2].deletedAt)
        assertTrue(IrohWire.parseManifest("[]").isEmpty())
    }

    @Test
    fun irohIdentitySecretHexValidation() {
        assertTrue(IrohIdentity.isSecretHex("0123456789abcdef".repeat(4)))
        assertTrue(IrohIdentity.isSecretHex("ABCDEF0123456789".repeat(4)))
        assertFalse(IrohIdentity.isSecretHex(""))
        assertFalse(IrohIdentity.isSecretHex("ab".repeat(31)))
        assertFalse(IrohIdentity.isSecretHex("zz".repeat(32)))
        assertFalse(IrohIdentity.isSecretHex("ab".repeat(32) + " "))
    }
}
