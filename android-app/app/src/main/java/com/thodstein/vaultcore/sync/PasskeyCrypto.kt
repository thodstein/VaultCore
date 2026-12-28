package com.thodstein.vaultcore.sync

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * WebAuthn/Passkeys на P-256 для Android CredentialProviderService (KPEX_PASSKEY_*).
 * Формирует attestationObject (CBOR, fmt=none), COSE EC2 ключ, подписывает assertion
 * (ECDSA SHA-256, DER) по `authData || clientDataHash` (или SHA-256(clientDataJSON)).
 */
object PasskeyCrypto {
    data class CreatedCredential(
        val credentialId: String,
        val privateKeyPem: String,
        val clientDataJSON: String,
        val attestationObject: String,
        val responseJson: String,
    )

    private fun b64url(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    private fun b64urlDecode(s: String): ByteArray {
        val norm =
            s
                .trim()
                .replace('+', '-')
                .replace('/', '_')
                .trimEnd('=')
        return Base64.getUrlDecoder().decode(norm)
    }

    private fun normalizeChallenge(challenge: String): String {
        val bytes = b64urlDecode(challenge)
        return b64url(bytes)
    }

    private fun cborHead(
        major: Int,
        value: Long,
    ): ByteArray {
        val base = major shl 5
        return when {
            value < 24 -> byteArrayOf((base or value.toInt()).toByte())
            value <= 0xFF -> byteArrayOf((base or 24).toByte(), value.toByte())
            value <= 0xFFFF ->
                byteArrayOf(
                    (base or 25).toByte(),
                    ((value shr 8) and 0xFF).toByte(),
                    (value and 0xFF).toByte(),
                )
            value <= 0xFFFF_FFFFL ->
                byteArrayOf(
                    (base or 26).toByte(),
                    ((value shr 24) and 0xFF).toByte(),
                    ((value shr 16) and 0xFF).toByte(),
                    ((value shr 8) and 0xFF).toByte(),
                    (value and 0xFF).toByte(),
                )
            else -> {
                val out = ByteArray(9)
                out[0] = (base or 27).toByte()
                for (i in 0 until 8) out[1 + i] = ((value shr (56 - 8 * i)) and 0xFF).toByte()
                out
            }
        }
    }

    private fun cborUInt(v: Long): ByteArray = cborHead(0, v)

    private fun cborNeg(v: Long): ByteArray = cborHead(1, -1 - v)

    private fun cborBytes(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(cborHead(2, b.size.toLong()))
        out.write(b)
        return out.toByteArray()
    }

    private fun cborText(s: String): ByteArray {
        val b = s.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream()
        out.write(cborHead(3, b.size.toLong()))
        out.write(b)
        return out.toByteArray()
    }

    private fun cborMap(entries: List<Pair<ByteArray, ByteArray>>): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(cborHead(5, entries.size.toLong()))
        for ((k, v) in entries) {
            out.write(k)
            out.write(v)
        }
        return out.toByteArray()
    }

    private fun coseEc2P256Key(
        x: ByteArray,
        y: ByteArray,
    ): ByteArray =
        cborMap(
            listOf(
                cborUInt(1) to cborUInt(2), // kty EC2
                cborUInt(3) to cborNeg(7), // alg ES256
                cborNeg(-1) to cborUInt(1), // crv P-256
                cborNeg(-2) to cborBytes(x),
                cborNeg(-3) to cborBytes(y),
            ),
        )

    private fun toFixed32(v: BigInteger): ByteArray {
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

    private fun pemEncodePrivate(der: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(der)
        val sb = StringBuilder()
        sb.append("-----BEGIN PRIVATE KEY-----\n")
        var i = 0
        while (i < b64.length) {
            sb.append(b64, i, minOf(i + 64, b64.length)).append('\n')
            i += 64
        }
        sb.append("-----END PRIVATE KEY-----\n")
        return sb.toString()
    }

    private fun privateKeyFromPem(pem: String): PrivateKey {
        val body =
            pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("\\s".toRegex(), "")
        val der = Base64.getDecoder().decode(body)
        return KeyFactory.getInstance("EC").generatePrivate(PKCS8EncodedKeySpec(der))
    }

    private fun clientDataJson(
        type: String,
        challenge: String,
        origin: String,
    ): ByteArray =
        JSONObject()
            .put("type", type)
            .put("challenge", challenge)
            .put("origin", origin)
            .put("crossOrigin", false)
            .toString()
            .toByteArray(Charsets.UTF_8)

    private fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    fun createCredential(
        rpId: String,
        username: String,
        userHandleB64: String,
        challenge: String,
        origin: String,
    ): CreatedCredential {
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        val pair = gen.generateKeyPair()
        val pub = pair.public as ECPublicKey
        val x = toFixed32(pub.w.affineX)
        val y = toFixed32(pub.w.affineY)
        val credIdBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val credId = b64url(credIdBytes)
        val challengeNorm = normalizeChallenge(challenge)
        val clientData = clientDataJson("webauthn.create", challengeNorm, origin)
        val rpHash = sha256(rpId.toByteArray(Charsets.UTF_8))
        val cose = coseEc2P256Key(x, y)
        val authData = ByteArrayOutputStream()
        authData.write(rpHash)
        authData.write(0x45) // UP | UV | AT
        authData.write(byteArrayOf(0, 0, 0, 0)) // signCount
        authData.write(ByteArray(16)) // AAGUID
        authData.write(byteArrayOf((credIdBytes.size shr 8).toByte(), (credIdBytes.size and 0xFF).toByte()))
        authData.write(credIdBytes)
        authData.write(cose)
        val authBytes = authData.toByteArray()
        val attObj =
            cborMap(
                listOf(
                    cborText("fmt") to cborText("none"),
                    cborText("attStmt") to cborMap(emptyList()),
                    cborText("authData") to cborBytes(authBytes),
                ),
            )
        val clientDataB64 = b64url(clientData)
        val attB64 = b64url(attObj)
        val response =
            JSONObject()
                .put("id", credId)
                .put("rawId", credId)
                .put("type", "public-key")
                .put("authenticatorAttachment", "platform")
                .put(
                    "response",
                    JSONObject()
                        .put("clientDataJSON", clientDataB64)
                        .put("attestationObject", attB64),
                ).put("clientExtensionResults", JSONObject())
                .toString()
        return CreatedCredential(
            credentialId = credId,
            privateKeyPem = pemEncodePrivate(pair.private.encoded),
            clientDataJSON = clientDataB64,
            attestationObject = attB64,
            responseJson = response,
        )
    }

    /** Построить JSON-ответ assertion для Credential Manager (подпись ECDSA P-256 DER). */
    fun buildAssertionResponse(
        privateKeyPem: String,
        rpId: String,
        credentialId: String,
        challenge: String,
        origin: String,
        signCount: Int,
        userHandleB64: String?,
        clientDataHash: ByteArray? = null,
    ): String {
        val key = privateKeyFromPem(privateKeyPem)
        val challengeNorm = normalizeChallenge(challenge)
        val clientData = clientDataJson("webauthn.get", challengeNorm, origin)
        val authData = ByteArrayOutputStream()
        authData.write(sha256(rpId.toByteArray(Charsets.UTF_8)))
        authData.write(0x05) // UP | UV
        authData.write(
            byteArrayOf(
                ((signCount shr 24) and 0xFF).toByte(),
                ((signCount shr 16) and 0xFF).toByte(),
                ((signCount shr 8) and 0xFF).toByte(),
                (signCount and 0xFF).toByte(),
            ),
        )
        val authBytes = authData.toByteArray()
        val digest = if (clientDataHash != null && clientDataHash.isNotEmpty()) clientDataHash else sha256(clientData)
        val signed =
            ByteArrayOutputStream()
                .apply {
                    write(authBytes)
                    write(digest)
                }.toByteArray()
        val sig = Signature.getInstance("SHA256withECDSA")
        sig.initSign(key)
        sig.update(signed)
        val signature = sig.sign()
        val resp = JSONObject()
        resp.put("clientDataJSON", b64url(clientData))
        resp.put("authenticatorData", b64url(authBytes))
        resp.put("signature", b64url(signature))
        if (userHandleB64.isNullOrBlank()) resp.put("userHandle", JSONObject.NULL) else resp.put("userHandle", userHandleB64)
        return JSONObject()
            .put("id", credentialId)
            .put("rawId", credentialId)
            .put("type", "public-key")
            .put("authenticatorAttachment", "platform")
            .put("response", resp)
            .put("clientExtensionResults", JSONObject())
            .toString()
    }

    /** Тестовая/диагностическая проверка подписи: извлекает EC public key из PKCS#8 PEM. */
    fun publicKeyFromPrivatePem(privateKeyPem: String): ECPublicKey {
        val priv = privateKeyFromPem(privateKeyPem) as java.security.interfaces.ECPrivateKey
        // Восстановить публичный ключ из приватного без BouncyCastle нельзя стандартным JCA;
        // используем ECDSA-ключ через KeyFactory только для тестового вектора (передаётся SPKI).
        throw UnsupportedOperationException("используйте публичный ключ из attestationObject (COSE) или X509 SPKI")
    }

    fun publicKeyFromSpki(spki: ByteArray): ECPublicKey =
        KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey
}
