package com.thodstein.vaultcore

import com.thodstein.vaultcore.sync.Der
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Date

class DerCertTest {
    @Test
    fun selfSignedEcdsaCertParsesAndVerifies() {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        val pair = gen.generateKeyPair()
        val pub = pair.public as java.security.interfaces.ECPublicKey

        fun fixed32(v: BigInteger): ByteArray {
            val raw = v.toByteArray()
            val out = ByteArray(32)
            if (raw.size == 32) return raw
            if (raw.size > 32) {
                System.arraycopy(raw, raw.size - 32, out, 0, 32)
            } else {
                System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
            }
            return out
        }
        val point = ByteArray(65)
        point[0] = 0x04
        System.arraycopy(fixed32(pub.w.affineX), 0, point, 1, 32)
        System.arraycopy(fixed32(pub.w.affineY), 0, point, 33, 32)
        val now = System.currentTimeMillis()
        val der =
            Der.buildSelfSignedEcCert(
                commonName = "VaultCore Android Client",
                publicPoint = point,
                serial = BigInteger.valueOf(123456789L),
                notBefore = Date(now - 1000),
                notAfter = Date(now + 86400_000L),
                signer = { tbs -> Der.signEcdsaSha256(pair.private, tbs) },
            )
        val cert =
            CertificateFactory
                .getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        cert.checkValidity()
        cert.verify(pair.public)
        assertEquals("CN=VaultCore Android Client", cert.subjectX500Principal.name)
        assertTrue(cert.subjectX500Principal == cert.issuerX500Principal)
        // ECDSA P-256 публичный ключ совпадает с исходной точкой.
        val certPub = cert.publicKey as java.security.interfaces.ECPublicKey
        assertEquals(pub.w, certPub.w)
        // SHA-256 отпечаток DER — 64 hex-символа.
        val fp = MessageDigest.getInstance("SHA-256").digest(der).joinToString("") { "%02x".format(it) }
        assertEquals(64, fp.length)
    }
}
