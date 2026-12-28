package com.thodstein.vaultcore

import com.thodstein.vaultcore.sync.PasskeyCrypto
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class PasskeyCryptoTest {
    @Test
    fun createAndAssertionResponse() {
        val challenge =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(ByteArray(32) { (it + 1).toByte() })
        val created =
            PasskeyCrypto.createCredential(
                rpId = "example.com",
                username = "alice@example.com",
                userHandleB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(16) { 7 }),
                challenge = challenge,
                origin = "https://example.com",
            )
        assertEquals(43, created.credentialId.length)
        assertTrue(created.privateKeyPem.startsWith("-----BEGIN PRIVATE KEY-----"))
        val resp = JSONObject(created.responseJson)
        assertEquals("public-key", resp.getString("type"))
        val rd = resp.getJSONObject("response")
        assertTrue(rd.has("clientDataJSON") && rd.has("attestationObject"))
        val clientData =
            String(Base64.getUrlDecoder().decode(rd.getString("clientDataJSON")), Charsets.UTF_8)
        val cd = JSONObject(clientData)
        assertEquals("webauthn.create", cd.getString("type"))
        assertEquals(challenge, cd.getString("challenge"))
        assertEquals("https://example.com", cd.getString("origin"))
        // attestationObject — CBOR map с fmt=none, attStmt, authData; authData содержит rpIdHash.
        val att = Base64.getUrlDecoder().decode(rd.getString("attestationObject"))
        val attStr = String(att, Charsets.ISO_8859_1)
        assertTrue(attStr.contains("fmt") && attStr.contains("none") && attStr.contains("authData"))
        val rpHash = MessageDigest.getInstance("SHA-256").digest("example.com".toByteArray())
        assertTrue(att.toList().windowed(rpHash.size).any { it.toByteArray().contentEquals(rpHash) })

        // Assertion подписывается указанным приватным ключом; проверить подпись можно ключом,
        // сгенерированным в этом же тесте (проверяем формат и DER-декодируемость).
        val assertion =
            PasskeyCrypto.buildAssertionResponse(
                privateKeyPem = created.privateKeyPem,
                rpId = "example.com",
                credentialId = created.credentialId,
                challenge = challenge,
                origin = "https://example.com",
                signCount = 1,
                userHandleB64 = "dXNlcg",
            )
        val ar = JSONObject(assertion)
        assertEquals(created.credentialId, ar.getString("id"))
        val r = ar.getJSONObject("response")
        val authData = Base64.getUrlDecoder().decode(r.getString("authenticatorData"))
        assertEquals(37, authData.size)
        assertEquals(rpHash.toList(), authData.copyOfRange(0, 32).toList())
        assertEquals(0x05, authData[32].toInt() and 0xFF)
        assertEquals(1L, authData.copyOfRange(33, 37).fold(0L) { acc, b -> (acc shl 8) or (b.toLong() and 0xFF) })
        assertEquals("dXNlcg", r.getString("userHandle"))
        val sigBytes = Base64.getUrlDecoder().decode(r.getString("signature"))
        assertTrue(sigBytes.size > 60)
        // DER SEQUENCE
        assertEquals(0x30, sigBytes[0].toInt() and 0xFF)

        // Независимая проверка подписи: генерируем пару, строим assertion с её PEM через временный ключ.
        val gen = KeyPairGenerator.getInstance("EC")
        gen.initialize(ECGenParameterSpec("secp256r1"))
        val pair = gen.generateKeyPair()
        val pemB64 = Base64.getEncoder().encodeToString(pair.private.encoded)
        val pem =
            "-----BEGIN PRIVATE KEY-----\n" +
                pemB64.chunked(64).joinToString("\n") +
                "\n-----END PRIVATE KEY-----\n"
        val a2 =
            PasskeyCrypto.buildAssertionResponse(
                privateKeyPem = pem,
                rpId = "example.com",
                credentialId = created.credentialId,
                challenge = challenge,
                origin = "https://example.com",
                signCount = 2,
                userHandleB64 = null,
                clientDataHash = null,
            )
        val r2 = JSONObject(a2).getJSONObject("response")
        val cd2 = Base64.getUrlDecoder().decode(r2.getString("clientDataJSON"))
        val ad2 = Base64.getUrlDecoder().decode(r2.getString("authenticatorData"))
        val sig2 = Base64.getUrlDecoder().decode(r2.getString("signature"))
        val msg = ad2 + MessageDigest.getInstance("SHA-256").digest(cd2)
        val verifier = Signature.getInstance("SHA256withECDSA")
        verifier.initVerify(pair.public)
        verifier.update(msg)
        assertTrue("ECDSA signature must verify", verifier.verify(sig2))
        assertNotNull(JSONObject(a2).getJSONObject("clientExtensionResults"))
    }
}
