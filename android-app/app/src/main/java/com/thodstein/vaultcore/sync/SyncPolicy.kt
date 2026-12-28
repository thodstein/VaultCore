package com.thodstein.vaultcore.sync

import org.json.JSONArray
import org.json.JSONObject

/** Транспорт синхронизации (SYNC_PROTOCOL.md §3). */
enum class TransportKind(
    val wire: String,
    val priority: Int,
) {
    WIFI("wifi", 1),
    BLUETOOTH("bluetooth", 2),
    MOBILE_VPN("mobile_vpn", 3),
    WEBDAV("webdav", 4),
    P2P_QUIC("p2p_quic", 5),
    USB_ADB("usb_adb", 6),
    FILE_WATCHER("file_watcher", 7),
    USB_OTG("usb_otg", 8),
    ;

    val isCellular: Boolean get() = this == MOBILE_VPN || this == WEBDAV || this == P2P_QUIC

    companion object {
        fun fromWire(w: String): TransportKind? = entries.firstOrNull { it.wire == w }
    }
}

enum class SyncMode(
    val wire: String,
) {
    ALL("all"),
    SELECTED("selected"),
}

data class MobileDataPolicy(
    val allowKdbxOverCellular: Boolean = true,
    val allowMediaOverCellular: Boolean = false,
    val allowMediaOverBluetooth: Boolean = false,
)

data class PeerTransports(
    val lanHosts: List<String> = emptyList(),
    val lanPort: Int = 18443,
    val btMac: String? = null,
    val vpnHost: String? = null,
    val vpnPort: Int? = 18443,
    val irohNodeId: String? = null,
)

data class TrustedPeer(
    val deviceId: String,
    val deviceName: String,
    val platform: String,
    val certSha256: String = "",
    val enabled: Boolean = true,
    val selected: Boolean = true,
    val transports: PeerTransports = PeerTransports(),
    val syncVaults: List<String> = emptyList(),
    val syncMedia: Boolean = false,
    val lastSyncUtc: String? = null,
    val allowedTransports: List<TransportKind> = emptyList(),
) {
    fun syncsVault(vaultName: String): Boolean = syncVaults.isEmpty() || syncVaults.contains(vaultName)

    fun allows(t: TransportKind): Boolean = allowedTransports.isEmpty() || allowedTransports.contains(t)
}

data class WebDavProfile(
    val id: String,
    val name: String,
    val url: String,
    val enabled: Boolean = true,
    val syncVaults: List<String> = emptyList(),
    val syncMedia: Boolean = false,
)

data class TransportReachability(
    val wifi: Boolean = false,
    val bluetooth: Boolean = false,
    val vpn: Boolean = false,
    val webdav: Boolean = false,
    val iroh: Boolean = false,
)

sealed class TransportResult {
    data class Chosen(
        val transport: TransportKind,
    ) : TransportResult()

    data class Denied(
        val reason: String,
    ) : TransportResult()
}

/**
 * Чистая логика выбора устройств и канала (портирована из core-rust/sync_peers.rs).
 * Smart Transport Fallback: Wi-Fi → Bluetooth → Мобильная сеть (VPN → WebDAV → P2P QUIC).
 */
data class SyncPolicy(
    var mode: SyncMode = SyncMode.ALL,
    var policy: MobileDataPolicy = MobileDataPolicy(),
    val peers: MutableList<TrustedPeer> = mutableListOf(),
    val webdavProfiles: MutableList<WebDavProfile> = mutableListOf(),
) {
    fun effectivePeers(): List<TrustedPeer> = peers.filter { it.enabled && (mode == SyncMode.ALL || it.selected) }

    fun upsertPeer(peer: TrustedPeer) {
        val idx = peers.indexOfFirst { it.deviceId == peer.deviceId }
        if (idx >= 0) peers[idx] = peer else peers.add(peer)
    }

    fun removePeer(deviceId: String): Boolean = peers.removeAll { it.deviceId == deviceId }

    fun setSelected(
        deviceId: String,
        selected: Boolean,
    ): Boolean {
        val idx = peers.indexOfFirst { it.deviceId == deviceId }
        if (idx < 0) return false
        peers[idx] = peers[idx].copy(selected = selected)
        return true
    }

    fun setRules(
        deviceId: String,
        syncVaults: List<String>,
        syncMedia: Boolean,
        allowed: List<TransportKind>? = null,
    ): Boolean {
        val idx = peers.indexOfFirst { it.deviceId == deviceId }
        if (idx < 0) return false
        val p = peers[idx]
        peers[idx] =
            p.copy(
                syncVaults = syncVaults,
                syncMedia = syncMedia,
                allowedTransports = allowed ?: p.allowedTransports,
            )
        return true
    }

    private fun reachable(
        peer: TrustedPeer,
        t: TransportKind,
        r: TransportReachability,
    ): Boolean =
        when (t) {
            TransportKind.WIFI -> r.wifi && peer.transports.lanHosts.isNotEmpty()
            TransportKind.BLUETOOTH -> r.bluetooth && !peer.transports.btMac.isNullOrBlank()
            TransportKind.MOBILE_VPN -> r.vpn && !peer.transports.vpnHost.isNullOrBlank()
            TransportKind.WEBDAV -> r.webdav && webdavProfiles.any { it.enabled && it.url.isNotBlank() }
            TransportKind.P2P_QUIC -> r.iroh && !peer.transports.irohNodeId.isNullOrBlank()
            TransportKind.USB_ADB, TransportKind.FILE_WATCHER, TransportKind.USB_OTG -> true
        }

    fun selectTransport(
        peer: TrustedPeer,
        forced: TransportKind? = null,
        wantMedia: Boolean = false,
        reach: TransportReachability,
    ): TransportResult {
        fun mediaAllowed(t: TransportKind): Boolean =
            when {
                !wantMedia -> true
                t == TransportKind.BLUETOOTH -> policy.allowMediaOverBluetooth
                t.isCellular -> policy.allowMediaOverCellular
                else -> true
            }
        if (forced != null) {
            if (!peer.allows(forced)) return TransportResult.Denied("транспорт ${forced.wire} запрещён для устройства")
            if (!mediaAllowed(forced)) return TransportResult.Denied("медиа по ${forced.wire} запрещено политикой")
            if (!reachable(peer, forced, reach)) return TransportResult.Denied("транспорт ${forced.wire} недоступен")
            return TransportResult.Chosen(forced)
        }
        if (peer.allows(TransportKind.WIFI) && reachable(peer, TransportKind.WIFI, reach)) {
            return TransportResult.Chosen(TransportKind.WIFI)
        }
        if (peer.allows(TransportKind.BLUETOOTH) &&
            mediaAllowed(TransportKind.BLUETOOTH) &&
            reachable(peer, TransportKind.BLUETOOTH, reach)
        ) {
            return TransportResult.Chosen(TransportKind.BLUETOOTH)
        }
        if (mediaAllowed(TransportKind.MOBILE_VPN)) {
            val webdavOk = webdavProfiles.any { it.enabled && it.url.isNotBlank() && (!wantMedia || it.syncMedia) }
            val candidates =
                listOf(
                    TransportKind.MOBILE_VPN to reachable(peer, TransportKind.MOBILE_VPN, reach),
                    TransportKind.WEBDAV to (reachable(peer, TransportKind.WEBDAV, reach) && webdavOk),
                    TransportKind.P2P_QUIC to reachable(peer, TransportKind.P2P_QUIC, reach),
                )
            candidates.firstOrNull { (t, ok) -> ok && peer.allows(t) }?.let { return TransportResult.Chosen(it.first) }
        }
        return TransportResult.Denied("нет доступного транспорта (media=$wantMedia)")
    }

    /** Сериализация в формат `trusted_peers.json` (SYNC_PROTOCOL.md §2). */
    fun toJson(): String {
        val root = JSONObject()
        root.put("sync_mode", mode.wire)
        root.put(
            "mobile_data_policy",
            JSONObject()
                .put("allow_kdbx_over_cellular", policy.allowKdbxOverCellular)
                .put("allow_media_over_cellular", policy.allowMediaOverCellular)
                .put("allow_media_over_bluetooth", policy.allowMediaOverBluetooth),
        )
        val peersArr = JSONArray()
        for (p in peers) {
            val t =
                JSONObject()
                    .put("lan_hosts", JSONArray(p.transports.lanHosts))
                    .put("lan_port", p.transports.lanPort)
            p.transports.btMac?.let { t.put("bt_mac", it) }
            p.transports.vpnHost?.let { t.put("vpn_host", it) }
            p.transports.vpnPort?.let { t.put("vpn_port", it) }
            p.transports.irohNodeId?.let { t.put("iroh_node_id", it) }
            val o =
                JSONObject()
                    .put("device_id", p.deviceId)
                    .put("device_name", p.deviceName)
                    .put("platform", p.platform)
                    .put("cert_sha256", p.certSha256)
                    .put("enabled", p.enabled)
                    .put("selected", p.selected)
                    .put("transports", t)
                    .put("sync_vaults", JSONArray(p.syncVaults))
                    .put("sync_media", p.syncMedia)
                    .put("allowed_transports", JSONArray(p.allowedTransports.map { it.wire }))
            p.lastSyncUtc?.let { o.put("last_sync_utc", it) }
            peersArr.put(o)
        }
        root.put("peers", peersArr)
        val davArr = JSONArray()
        for (d in webdavProfiles) {
            davArr.put(
                JSONObject()
                    .put("id", d.id)
                    .put("name", d.name)
                    .put("url", d.url)
                    .put("enabled", d.enabled)
                    .put("sync_vaults", JSONArray(d.syncVaults))
                    .put("sync_media", d.syncMedia),
            )
        }
        root.put("webdav_profiles", davArr)
        return root.toString(2)
    }

    companion object {
        fun fromJson(json: String): SyncPolicy {
            val root = JSONObject(json)
            val policyObj = root.optJSONObject("mobile_data_policy") ?: JSONObject()
            val policy =
                MobileDataPolicy(
                    allowKdbxOverCellular = policyObj.optBoolean("allow_kdbx_over_cellular", true),
                    allowMediaOverCellular = policyObj.optBoolean("allow_media_over_cellular", false),
                    allowMediaOverBluetooth = policyObj.optBoolean("allow_media_over_bluetooth", false),
                )
            val mode = if (root.optString("sync_mode", "all") == "selected") SyncMode.SELECTED else SyncMode.ALL
            val peers = mutableListOf<TrustedPeer>()
            root.optJSONArray("peers")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val t = o.optJSONObject("transports") ?: JSONObject()
                    val hosts = mutableListOf<String>()
                    t.optJSONArray("lan_hosts")?.let { h -> for (j in 0 until h.length()) hosts.add(h.getString(j)) }
                    val vaults = mutableListOf<String>()
                    o.optJSONArray("sync_vaults")?.let { v -> for (j in 0 until v.length()) vaults.add(v.getString(j)) }
                    val allowed = mutableListOf<TransportKind>()
                    o.optJSONArray("allowed_transports")?.let { a ->
                        for (j in 0 until a.length()) TransportKind.fromWire(a.getString(j))?.let { allowed.add(it) }
                    }
                    peers.add(
                        TrustedPeer(
                            deviceId = o.getString("device_id"),
                            deviceName = o.optString("device_name", o.getString("device_id")),
                            platform = o.optString("platform", "android"),
                            certSha256 = o.optString("cert_sha256", ""),
                            enabled = o.optBoolean("enabled", true),
                            selected = o.optBoolean("selected", true),
                            transports =
                                PeerTransports(
                                    lanHosts = hosts,
                                    lanPort = t.optInt("lan_port", 18443),
                                    btMac = if (t.has("bt_mac")) t.optString("bt_mac") else null,
                                    vpnHost = if (t.has("vpn_host")) t.optString("vpn_host") else null,
                                    vpnPort = if (t.has("vpn_port")) t.optInt("vpn_port", 18443) else null,
                                    irohNodeId = if (t.has("iroh_node_id")) t.optString("iroh_node_id") else null,
                                ),
                            syncVaults = vaults,
                            syncMedia = o.optBoolean("sync_media", false),
                            lastSyncUtc = if (o.has("last_sync_utc")) o.optString("last_sync_utc") else null,
                            allowedTransports = allowed,
                        ),
                    )
                }
            }
            val profiles = mutableListOf<WebDavProfile>()
            root.optJSONArray("webdav_profiles")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val vaults = mutableListOf<String>()
                    o.optJSONArray("sync_vaults")?.let { v -> for (j in 0 until v.length()) vaults.add(v.getString(j)) }
                    profiles.add(
                        WebDavProfile(
                            id = o.optString("id", "dav-$i"),
                            name = o.optString("name", "WebDAV"),
                            url = o.optString("url", ""),
                            enabled = o.optBoolean("enabled", true),
                            syncVaults = vaults,
                            syncMedia = o.optBoolean("sync_media", false),
                        ),
                    )
                }
            }
            return SyncPolicy(mode, policy, peers, profiles)
        }
    }
}
