package com.thodstein.vaultcore.sync

import android.Manifest
import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothServerSocket
import android.bluetooth.BluetoothSocket
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.ContextCompat
import java.io.InputStream
import java.io.OutputStream
import java.util.UUID

/**
 * Транспорт 2 — Bluetooth RFCOMM/SPP (работает без интернета и роутера, включая Huawei EMUI).
 * SPP UUID единый с Windows-реализацией (AF_BTH/BTHPROTO_RFCOMM) и core-rust::sync_bt_frame.
 */
class BtRfcommTransport(
    private val context: Context,
) {
    private var serverSocket: BluetoothServerSocket? = null
    private var clientSocket: BluetoothSocket? = null

    private fun adapter(): BluetoothAdapter? = (context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager)?.adapter

    fun hasPermissions(): Boolean =
        ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_CONNECT) == PackageManager.PERMISSION_GRANTED &&
            ContextCompat.checkSelfPermission(context, Manifest.permission.BLUETOOTH_SCAN) == PackageManager.PERMISSION_GRANTED

    @SuppressLint("MissingPermission")
    fun connect(
        macAddress: String,
        timeoutMs: Int = 10_000,
    ): BluetoothSocket? {
        if (!hasPermissions()) return null
        val device: BluetoothDevice = adapter()?.getRemoteDevice(macAddress) ?: return null
        val socket = device.createRfcommSocketToServiceRecord(SPP_UUID)
        clientSocket = socket
        try {
            adapter()?.cancelDiscovery()
            socket.connect()
            return socket
        } catch (_: Exception) {
            runCatching { socket.close() }
            clientSocket = null
            return null
        }
    }

    @SuppressLint("MissingPermission")
    fun listenOnce(timeoutMs: Int = 30_000): BluetoothSocket? {
        if (!hasPermissions()) return null
        val adapter = adapter() ?: return null
        val server = adapter.listenUsingRfcommWithServiceRecord(SERVICE_NAME, SPP_UUID)
        serverSocket = server
        return try {
            server.accept(timeoutMs)
        } catch (_: Exception) {
            null
        } finally {
            runCatching { server.close() }
            serverSocket = null
        }
    }

    fun close() {
        runCatching { serverSocket?.close() }
        runCatching { clientSocket?.close() }
        serverSocket = null
        clientSocket = null
    }

    companion object {
        /** Единый SPP Service UUID (SYNC_PROTOCOL.md §5). */
        val SPP_UUID: UUID = UUID.fromString("a7e3c901-8b42-4d19-9f50-76a4b12e8c01")
        const val SERVICE_NAME = "VaultCoreSync"
    }
}

/**
 * Минимальный VCBT-фрейминг на стороне Android (зеркало core-rust::sync_bt_frame).
 * Полное E2E-шифрование (X25519 + XChaCha20-Poly1305) выполняется в core-rust после
 * установления RFCOMM-соединения; транспорт передаёт только байты зашифрованных кадров.
 */
object VcbtCodec {
    const val MAGIC = "VCBT"
    const val VERSION = 1
    const val MAX_PAYLOAD = 32 * 1024

    enum class Opcode(
        val code: Int,
    ) {
        HELLO(1),
        PAIR(2),
        STATUS(3),
        PULL_REQ(4),
        PULL_CHUNK(5),
        PUSH_INIT(6),
        PUSH_CHUNK(7),
        PUSH_COMMIT(8),
        MEDIA_MANIFEST(9),
        MEDIA_BLOB_RANGE(10),
        ACK(11),
        ERR(12),
    }

    fun encode(
        opcode: Opcode,
        seq: Int,
        payload: ByteArray,
    ): ByteArray {
        require(payload.size <= MAX_PAYLOAD) { "payload > 32 KiB" }
        val out = ByteArray(14 + payload.size + 4)
        System.arraycopy(MAGIC.toByteArray(Charsets.US_ASCII), 0, out, 0, 4)
        out[4] = VERSION.toByte()
        out[5] = opcode.code.toByte()
        putIntBe(out, 6, seq)
        putIntBe(out, 10, payload.size)
        System.arraycopy(payload, 0, out, 14, payload.size)
        val crc = crc32(out, 0, 14 + payload.size)
        putIntBe(out, 14 + payload.size, crc)
        return out
    }

    fun crc32(
        data: ByteArray,
        offset: Int,
        length: Int,
    ): Int {
        var crc = -1
        for (i in offset until offset + length) {
            crc = crc xor (data[i].toInt() and 0xFF)
            for (bit in 0 until 8) {
                crc = if (crc and 1 != 0) (crc ushr 1) xor 0xEDB88320.toInt() else crc ushr 1
            }
        }
        return crc.inv()
    }

    fun putIntBe(
        buf: ByteArray,
        off: Int,
        v: Int,
    ) {
        buf[off] = (v ushr 24).toByte()
        buf[off + 1] = (v ushr 16).toByte()
        buf[off + 2] = (v ushr 8).toByte()
        buf[off + 3] = v.toByte()
    }

    fun getIntBe(
        buf: ByteArray,
        off: Int,
    ): Int =
        ((buf[off].toInt() and 0xFF) shl 24) or ((buf[off + 1].toInt() and 0xFF) shl 16) or
            ((buf[off + 2].toInt() and 0xFF) shl 8) or (buf[off + 3].toInt() and 0xFF)
}

/** Чтение/запись VCBT-кадров поверх RFCOMM-потоков. */
class VcbtStream(
    private val input: InputStream,
    private val output: OutputStream,
) {
    fun writeFrame(
        opcode: VcbtCodec.Opcode,
        seq: Int,
        payload: ByteArray,
    ) {
        val frame = VcbtCodec.encode(opcode, seq, payload)
        output.write(frame)
        output.flush()
    }

    fun readFrame(): Triple<VcbtCodec.Opcode, Int, ByteArray>? {
        val header = ByteArray(14)
        if (!readFully(header)) return null
        if (String(header, 0, 4, Charsets.US_ASCII) != VcbtCodec.MAGIC) return null
        val opcodeCode = header[5].toInt() and 0xFF
        val opcode = VcbtCodec.Opcode.entries.firstOrNull { it.code == opcodeCode } ?: return null
        val seq = VcbtCodec.getIntBe(header, 6)
        val len = VcbtCodec.getIntBe(header, 10)
        if (len < 0 || len > VcbtCodec.MAX_PAYLOAD) return null
        val payload = ByteArray(len)
        if (len > 0 && !readFully(payload)) return null
        val crcBuf = ByteArray(4)
        if (!readFully(crcBuf)) return null
        // CRC проверяется по header+payload.
        val full = ByteArray(14 + len)
        System.arraycopy(header, 0, full, 0, 14)
        System.arraycopy(payload, 0, full, 14, len)
        if (VcbtCodec.crc32(full, 0, full.size) != VcbtCodec.getIntBe(crcBuf, 0)) return null
        return Triple(opcode, seq, payload)
    }

    private fun readFully(buf: ByteArray): Boolean {
        var off = 0
        while (off < buf.size) {
            val n = input.read(buf, off, buf.size - off)
            if (n < 0) return false
            off += n
        }
        return true
    }
}
