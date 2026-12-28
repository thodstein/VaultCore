package com.thodstein.vaultcore.sync

import android.content.Context
import android.os.Build
import org.json.JSONObject
import java.io.IOException
import java.util.UUID

/**
 * QR-сопряжение с ПК (`SYNC_PROTOCOL.md` §2): несёт адреса LAN/VPN/Bluetooth,
 * cert_sha256 сервера и одноразовый pair_token (TTL 120 с). Android предъявляет
 * свой mTLS-сертификат (ClientIdentity), ПК регистрирует его отпечаток в trusted_peers.json.
 */
object Pairing {
    data class Payload(
        val version: Int,
        val deviceId: String,
        val deviceName: String,
        val platform: String,
        val lanHosts: List<String>,
        val vpnHost: String?,
        val port: Int,
        val btMac: String?,
        val certSha256: String,
        val pairToken: String,
        val vaultUuid: String,
    )

    fun localDeviceId(context: Context): String {
        val prefs = context.applicationContext.getSharedPreferences("vaultcore_device", Context.MODE_PRIVATE)
        prefs.getString("device_id", null)?.let { if (it.isNotBlank()) return it }
        val id = "android-${Build.MODEL.lowercase().replace(Regex("[^a-z0-9]+"), "-")}-${UUID.randomUUID().toString().take(8)}"
        prefs.edit().putString("device_id", id).apply()
        return id
    }

    fun localDeviceName(): String {
        val manufacturer = Build.MANUFACTURER?.takeIf { it.isNotBlank() && !it.equals("unknown", true) }
        val model = Build.MODEL ?: "Android"
        return if (manufacturer != null && !model.startsWith(manufacturer, true)) "$manufacturer $model" else model
    }

    fun parse(json: String): Payload {
        val o = JSONObject(json.trim())
        val hosts = ArrayList<String>()
        o.optJSONArray("lan_hosts")?.let { arr ->
            for (i in 0 until arr.length()) {
                val h = arr.optString(i).trim()
                if (h.isNotEmpty()) hosts.add(h)
            }
        }
        val cert = o.optString("cert_sha256").trim().lowercase()
        if (cert.length != 64) throw IllegalArgumentException("QR: некорректный cert_sha256")
        val token = o.optString("pair_token").trim()
        if (token.isEmpty()) throw IllegalArgumentException("QR: отсутствует pair_token")
        val port = o.optInt("port", 18443)
        if (port !in 1..65535) throw IllegalArgumentException("QR: некорректный порт")
        return Payload(
            version = o.optInt("v", 3),
            deviceId = o.optString("device_id", "windows-pc"),
            deviceName = o.optString("device_name", "Windows PC"),
            platform = o.optString("platform", "windows"),
            lanHosts = hosts,
            vpnHost = o.optString("vpn_host").trim().ifEmpty { null },
            port = port,
            btMac = o.optString("bt_mac").trim().ifEmpty { null },
            certSha256 = cert,
            pairToken = token,
            vaultUuid = o.optString("vault_uuid", "vault"),
        )
    }

    /** Выполнить сопряжение и вернуть запись TrustedPeer для trusted_peers.json. */
    suspend fun pair(
        context: Context,
        qrJson: String,
    ): TrustedPeer {
        val payload = parse(qrJson)
        val identity = ClientIdentity.loadOrCreate(context)
        val hosts = payload.lanHosts.ifEmpty { listOf("127.0.0.1") }
        var lastError: Exception? = null
        for (host in hosts) {
            try {
                val client = SyncHttpClient("https://$host:${payload.port}", payload.certSha256, identity)
                val resp =
                    client.pair(
                        token = payload.pairToken,
                        deviceId = localDeviceId(context),
                        deviceName = localDeviceName(),
                        platform = "android",
                        lanHosts = emptyList(),
                    )
                val serverDeviceId = resp.optString("device_id", payload.deviceId)
                return TrustedPeer(
                    deviceId = serverDeviceId,
                    deviceName = resp.optString("device_name", payload.deviceName),
                    platform = resp.optString("platform", payload.platform),
                    certSha256 = resp.optString("cert_sha256", payload.certSha256),
                    enabled = true,
                    selected = true,
                    transports =
                        PeerTransports(
                            lanHosts = hosts,
                            lanPort = payload.port,
                            btMac = payload.btMac,
                            vpnHost = payload.vpnHost,
                            vpnPort = payload.port,
                        ),
                    syncVaults = emptyList(),
                    syncMedia = true,
                )
            } catch (e: Exception) {
                lastError = e
            }
        }
        throw IOException("Сопряжение не удалось: ${lastError?.message ?: "нет доступных адресов"}")
    }
}
