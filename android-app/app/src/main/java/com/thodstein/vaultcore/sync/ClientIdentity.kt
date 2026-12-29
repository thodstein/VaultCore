package com.thodstein.vaultcore.sync

import android.content.Context
import android.util.Base64
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Principal
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Date
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509ExtendedKeyManager
import javax.net.ssl.X509TrustManager

/**
 * Постоянная клиентская идентичность mTLS (ECDSA P-256, самоподписанный X.509):
 * приватный ключ и сертификат хранятся в приватном SharedPreferences приложения.
 * SHA-256 сертификата (`certSha256`) передаётся серверу при QR-сопряжении и
 * сверяется с `trusted_peers.json` на ПК (certificate pinning обеих сторон).
 */
class ClientIdentity private constructor(
    val certDer: ByteArray,
    val cert: X509Certificate,
    private val privateKey: PrivateKey,
) {
    val certSha256: String =
        MessageDigest.getInstance("SHA-256").digest(certDer).joinToString("") { "%02x".format(it) }

    private fun keyManager(): X509ExtendedKeyManager =
        object : X509ExtendedKeyManager() {
            private val alias = "vaultcore-client"

            override fun getClientAliases(
                keyType: String?,
                issuers: Array<out Principal>?,
            ): Array<String> = arrayOf(alias)

            override fun chooseClientAlias(
                keyType: Array<out String>?,
                issuers: Array<out Principal>?,
                socket: java.net.Socket?,
            ): String = alias

            override fun getServerAliases(
                keyType: String?,
                issuers: Array<out Principal>?,
            ): Array<String> = arrayOf(alias)

            override fun chooseServerAlias(
                keyType: String?,
                issuers: Array<out Principal>?,
                socket: java.net.Socket?,
            ): String = alias

            override fun getCertificateChain(alias: String?): Array<X509Certificate> = arrayOf(cert)

            override fun getPrivateKey(alias: String?): PrivateKey = privateKey
        }

    /** SSLContext с клиентским сертификатом (mTLS) и переданным TrustManager (pinning сервера). */
    fun sslContext(trustManager: X509TrustManager): SSLContext =
        SSLContext.getInstance("TLS").apply {
            init(arrayOf(keyManager()), arrayOf<TrustManager>(trustManager), SecureRandom())
        }

    /** SSLContext для серверного режима (телефон ↔ телефон): тот же ECDSA-сертификат. */
    fun serverSslContext(trustManager: X509TrustManager): SSLContext =
        SSLContext.getInstance("TLS").apply {
            init(arrayOf(keyManager()), arrayOf<TrustManager>(trustManager), SecureRandom())
        }

    companion object {
        private const val PREFS = "vaultcore_identity"
        private const val KEY_PKCS8 = "client_key_pkcs8"
        private const val KEY_CERT = "client_cert_der"

        fun loadOrCreate(context: Context): ClientIdentity {
            val prefs = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            val savedKey = prefs.getString(KEY_PKCS8, null)
            val savedCert = prefs.getString(KEY_CERT, null)
            if (savedKey != null && savedCert != null) {
                runCatching { return fromStored(savedKey, savedCert) }
            }
            return generateAndStore(prefs)
        }

        private fun fromStored(
            keyB64: String,
            certB64: String,
        ): ClientIdentity {
            val keyDer = Base64.decode(keyB64, Base64.NO_WRAP)
            val certDer = Base64.decode(certB64, Base64.NO_WRAP)
            val key = KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(keyDer))
            val cert =
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
            if (cert.notAfter.before(Date())) {
                throw IllegalStateException("клиентский сертификат истёк")
            }
            return ClientIdentity(certDer, cert, key)
        }

        private fun generateAndStore(prefs: android.content.SharedPreferences): ClientIdentity {
            val gen = KeyPairGenerator.getInstance("EC")
            gen.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
            val pair = gen.generateKeyPair()
            val ecPub = pair.public as java.security.interfaces.ECPublicKey
            val x = ecPub.w.affineX.toFixed32()
            val y = ecPub.w.affineY.toFixed32()
            val point = ByteArray(65)
            point[0] = 0x04
            System.arraycopy(x, 0, point, 1, 32)
            System.arraycopy(y, 0, point, 33, 32)
            val serialBytes = ByteArray(16)
            SecureRandom().nextBytes(serialBytes)
            val serial = BigInteger(1, serialBytes)
            val now = System.currentTimeMillis()
            val certDer =
                Der.buildSelfSignedEcCert(
                    commonName = "VaultCore Android Client",
                    publicPoint = point,
                    serial = serial,
                    notBefore = Date(now - 24L * 3600 * 1000),
                    notAfter = Date(now + 10L * 365 * 24 * 3600 * 1000),
                    signer = { tbs -> Der.signEcdsaSha256(pair.private, tbs) },
                )
            val cert =
                CertificateFactory
                    .getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
            prefs
                .edit()
                .putString(KEY_PKCS8, Base64.encodeToString(pair.private.encoded, Base64.NO_WRAP))
                .putString(KEY_CERT, Base64.encodeToString(certDer, Base64.NO_WRAP))
                .apply()
            return ClientIdentity(certDer, cert, pair.private)
        }

        private fun BigInteger.toFixed32(): ByteArray {
            val raw = toByteArray()
            val out = ByteArray(32)
            if (raw.size == 32) return raw
            if (raw.size > 32) {
                System.arraycopy(raw, raw.size - 32, out, 0, 32)
            } else {
                System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
            }
            return out
        }
    }
}
