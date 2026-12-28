package com.thodstein.vaultcore.sync

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.X509Certificate
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Минимальный ASN.1 DER-кодировщик и генератор самоподписанного X.509 v3 сертификата
 * ECDSA P-256 для mTLS-клиента (без внешних зависимостей, совместим с Android 10+).
 */
object Der {
    fun tlv(
        tag: Int,
        content: ByteArray,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        val len = content.size
        when {
            len < 0x80 -> out.write(len)
            len <= 0xFF -> {
                out.write(0x81)
                out.write(len)
            }
            len <= 0xFFFF -> {
                out.write(0x82)
                out.write((len shr 8) and 0xFF)
                out.write(len and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((len shr 16) and 0xFF)
                out.write((len shr 8) and 0xFF)
                out.write(len and 0xFF)
            }
        }
        out.write(content)
        return out.toByteArray()
    }

    fun sequence(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return tlv(0x30, out.toByteArray())
    }

    fun set(vararg parts: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        for (p in parts) out.write(p)
        return tlv(0x31, out.toByteArray())
    }

    fun integer(value: BigInteger): ByteArray = tlv(0x02, value.toByteArray())

    fun integer(value: Int): ByteArray = integer(BigInteger.valueOf(value.toLong()))

    fun octetString(bytes: ByteArray): ByteArray = tlv(0x04, bytes)

    fun utf8String(text: String): ByteArray = tlv(0x0C, text.toByteArray(Charsets.UTF_8))

    fun bitString(
        bytes: ByteArray,
        unusedBits: Int = 0,
    ): ByteArray {
        val content = ByteArray(1 + bytes.size)
        content[0] = unusedBits.toByte()
        System.arraycopy(bytes, 0, content, 1, bytes.size)
        return tlv(0x03, content)
    }

    fun explicit(
        tagNumber: Int,
        content: ByteArray,
    ): ByteArray = tlv(0xA0 or tagNumber, content)

    fun oid(dotted: String): ByteArray {
        val arcs = dotted.split('.').map { it.toLong() }
        require(arcs.size >= 2)
        val out = ByteArrayOutputStream()
        out.write((arcs[0] * 40 + arcs[1]).toInt())
        for (i in 2 until arcs.size) {
            var v = arcs[i]
            if (v == 0L) {
                out.write(0)
                continue
            }
            val stack = ArrayList<Int>()
            while (v > 0) {
                stack.add((v and 0x7F).toInt())
                v = v shr 7
            }
            for (j in stack.indices.reversed()) {
                val b = stack[j] or if (j > 0) 0x80 else 0
                out.write(b)
            }
        }
        return tlv(0x06, out.toByteArray())
    }

    fun generalizedTime(date: Date): ByteArray {
        val fmt = SimpleDateFormat("yyyyMMddHHmmss'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return tlv(0x18, fmt.format(date).toByteArray(Charsets.US_ASCII))
    }

    fun name(commonName: String): ByteArray {
        val atv = sequence(oid("2.5.4.3"), utf8String(commonName))
        return sequence(set(atv))
    }

    fun algorithmIdentifier(
        oid: String,
        params: ByteArray? = null,
    ): ByteArray = if (params == null) sequence(oid(oid)) else sequence(oid(oid), params)

    /**
     * Собрать самоподписанный X.509 v3 сертификат для EC P-256 ключа.
     * @param publicPoint несжатая точка SEC1 (65 байт: 0x04 || X || Y)
     * @param signer подписывает TBS-часть (SHA256withECDSA) и возвращает DER-подпись
     */
    fun buildSelfSignedEcCert(
        commonName: String,
        publicPoint: ByteArray,
        serial: BigInteger,
        notBefore: Date,
        notAfter: Date,
        signer: (ByteArray) -> ByteArray,
    ): ByteArray {
        require(publicPoint.size == 65 && publicPoint[0].toInt() == 0x04) { "нужна несжатая P-256 точка (65 байт)" }
        val ecdsaSha256 = algorithmIdentifier("1.2.840.10045.4.3.2")
        val ecPublicKeyAlg =
            sequence(
                oid("1.2.840.10045.2.1"),
                oid("1.2.840.10045.3.1.7"),
            )
        val spki = sequence(ecPublicKeyAlg, bitString(publicPoint))
        val subject = name(commonName)
        val validity = sequence(generalizedTime(notBefore), generalizedTime(notAfter))
        val tbs =
            sequence(
                explicit(0, integer(2)), // v3
                integer(serial),
                ecdsaSha256,
                subject, // issuer == subject
                validity,
                subject,
                spki,
            )
        val signature = signer(tbs)
        return sequence(tbs, ecdsaSha256, bitString(signature))
    }

    fun signEcdsaSha256(
        privateKey: PrivateKey,
        data: ByteArray,
    ): ByteArray {
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(privateKey)
        sig.update(data)
        return sig.sign()
    }

    fun verifyEcdsaSha256(cert: X509Certificate): Boolean =
        try {
            cert.verify(cert.publicKey)
            true
        } catch (_: Exception) {
            false
        }
}
