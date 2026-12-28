package com.thodstein.vaultcore

import com.thodstein.vaultcore.sync.VcbtCodec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream

class VcbtCodecTest {
    @Test
    fun encodeMatchesCoreRustLayout() {
        val payload = "vault.kdbx".toByteArray()
        val frame = VcbtCodec.encode(VcbtCodec.Opcode.PULL_REQ, 42, payload)
        assertEquals("VCBT", String(frame, 0, 4, Charsets.US_ASCII))
        assertEquals(1, frame[4].toInt())
        assertEquals(4, frame[5].toInt())
        assertEquals(42, VcbtCodec.getIntBe(frame, 6))
        assertEquals(payload.size, VcbtCodec.getIntBe(frame, 10))
        assertEquals(14 + payload.size + 4, frame.size)
        val crc = VcbtCodec.crc32(frame, 0, 14 + payload.size)
        assertEquals(crc, VcbtCodec.getIntBe(frame, 14 + payload.size))
    }

    @Test
    fun streamRoundtripAndRejectsBadCrc() {
        val out = ByteArrayOutputStream()
        val stream =
            com.thodstein.vaultcore.sync
                .VcbtStream(ByteArrayInputStream(ByteArray(0)), out)
        stream.writeFrame(VcbtCodec.Opcode.HELLO, 1, "hi".toByteArray())
        stream.writeFrame(VcbtCodec.Opcode.ACK, 2, ByteArray(0))
        val reader =
            com.thodstein.vaultcore.sync
                .VcbtStream(ByteArrayInputStream(out.toByteArray()), ByteArrayOutputStream())
        val first = reader.readFrame()
        assertNotNull(first)
        assertEquals(VcbtCodec.Opcode.HELLO, first!!.first)
        assertEquals("hi", String(first.third))
        val second = reader.readFrame()
        assertEquals(VcbtCodec.Opcode.ACK, second!!.first)
        assertEquals(0, second.third.size)

        val corrupted = out.toByteArray().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        val badReader =
            com.thodstein.vaultcore.sync
                .VcbtStream(ByteArrayInputStream(corrupted), ByteArrayOutputStream())
        // Первый кадр (HELLO) не повреждён, второй (ACK) имеет битый CRC → отклоняется.
        assertEquals(VcbtCodec.Opcode.HELLO, badReader.readFrame()!!.first)
        assertEquals(null, badReader.readFrame())
    }

    @Test
    fun crc32KnownVector() {
        // CRC32("123456789") = 0xCBF43926
        assertEquals(0xCBF43926.toInt(), VcbtCodec.crc32("123456789".toByteArray(), 0, 9))
    }
}
