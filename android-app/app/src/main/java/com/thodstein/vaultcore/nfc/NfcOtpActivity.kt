package com.thodstein.vaultcore.nfc
import android.nfc.tech.IsoDep
import kotlinx.coroutines.withContext


import android.app.PendingIntent
import android.content.Intent
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.lifecycle.lifecycleScope
import com.thodstein.vaultcore.data.VaultRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Чтение NFC-метки (YubiKey OTP в NDEF text/plain или любой NDEF-текст).
 * OTP проверяется в core-rust (modhex, AES-128-ECB, CRC-16).
 */
class NfcOtpActivity : ComponentActivity() {
    private var adapter: NfcAdapter? = null
    private lateinit var status: TextView
    private lateinit var otpView: TextView
    private lateinit var keyInput: EditText
    private lateinit var challengeInput: EditText
    private lateinit var hmacResult: TextView
    private var currentOtp: String = ""
    private var currentTag: Tag? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val root =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(32, 32, 32, 32)
            }
        val title =
            TextView(this).apply {
                text = "NFC / YubiKey OTP и HMAC-SHA1"
                textSize = 20f
            }
        status = TextView(this).apply { text = "Поднесите NFC-метку (YubiKey) к задней панели…" }
        otpView =
            TextView(this).apply {
                text = ""
                textSize = 15f
            }
        keyInput = EditText(this).apply { hint = "AES-128 ключ (32 hex, опционально)" }
        val decrypt =
            Button(this).apply {
                text = "Расшифровать и проверить OTP"
                setOnClickListener { decryptCurrent() }
            }
        challengeInput = EditText(this).apply { hint = "Challenge для HMAC-SHA1 (строка или hex, ≤64 байт)" }
        val hmacButton =
            Button(this).apply {
                text = "YubiKey HMAC-SHA1 (NFC APDU, composite key)"
                setOnClickListener { runHmacChallenge() }
            }
        hmacResult =
            TextView(this).apply {
                text = ""
                textSize = 12f
            }
        val close =
            Button(this).apply {
                text = "Закрыть"
                setOnClickListener { finish() }
            }
        root.addView(title)
        root.addView(status)
        root.addView(otpView)
        root.addView(keyInput)
        root.addView(decrypt)
        root.addView(challengeInput)
        root.addView(hmacButton)
        root.addView(hmacResult)
        root.addView(close)
        setContentView(ScrollView(this).apply { addView(root) })
        adapter = NfcAdapter.getDefaultAdapter(this)
        if (adapter == null) status.text = "NFC недоступен на устройстве"
    }

    override fun onResume() {
        super.onResume()
        val nfc = adapter ?: return
        val pending: PendingIntent =
            PendingIntent.getActivity(
                this,
                0,
                Intent(this, javaClass).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        runCatching {
            nfc.enableReaderMode(
                this,
                { tag -> handleTag(tag) },
                NfcAdapter.FLAG_READER_NFC_A or
                    NfcAdapter.FLAG_READER_NFC_B or
                    NfcAdapter.FLAG_READER_NFC_F or
                    NfcAdapter.FLAG_READER_NFC_V,
                null,
            )
        }
        pending.hashCode()
    }

    override fun onPause() {
        super.onPause()
        runCatching { adapter?.disableReaderMode(this) }
    }

    private fun handleTag(tag: Tag) {
        currentTag = tag
        val text = readNdefText(tag)
        runOnUiThread {
            if (text.isNullOrBlank()) {
                status.text = "Метка обнаружена (IsoDep: ${IsoDep.get(tag) != null}), NDEF-текст не прочитан — можно выполнить HMAC-SHA1"
                return@runOnUiThread
            }
            currentOtp = text.trim()
            otpView.text = currentOtp
            status.text = "Прочитано с NFC (${currentOtp.length} символов)"
            decryptCurrent()
        }
    }

    private fun runHmacChallenge() {
        val tag = currentTag
        if (tag == null) {
            hmacResult.text = "Сначала поднесите NFC-метку YubiKey"
            return
        }
        val rawChallenge = challengeInput.text.toString().trim()
        if (rawChallenge.isEmpty()) {
            hmacResult.text = "Введите challenge (строка или hex)"
            return
        }
        lifecycleScope.launch {
            val out =
                withContext(Dispatchers.IO) {
                    runCatching {
                        val challenge =
                            if (rawChallenge.length % 2 == 0 && rawChallenge.matches(Regex("[0-9a-fA-F]+"))) {
                                rawChallenge.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
                            } else {
                                rawChallenge.toByteArray(Charsets.UTF_8)
                            }
                        val iso = IsoDep.get(tag) ?: error("метка не поддерживает IsoDep/APDU")
                        iso.connect()
                        try {
                            iso.timeout = 6000
                            val selectResp = iso.transceive(VaultRepository.yubikeySelectApdu())
                            if (selectResp.size >= 2) {
                                val sw1 = selectResp[selectResp.size - 2].toInt() and 0xff
                                if (sw1 != 0x90 && sw1 != 0x61) {
                                    error("SELECT AID Yubico отклонён (SW=${"%02x%02x".format(sw1, selectResp.last().toInt() and 0xff)})")
                                }
                            }
                            val apdu = VaultRepository.yubikeyHmacApdu(challenge, 1).getOrThrow()
                            val resp = iso.transceive(apdu)
                            val hmac = VaultRepository.yubikeyParseHmacResponse(resp).getOrThrow()
                            val composite = VaultRepository.yubikeyCompositeComponent(hmac).getOrThrow()
                            "HMAC-SHA1: ${hmac.joinToString("") { "%02x".format(it) }}\nComposite SHA-256: $composite"
                        } finally {
                            runCatching { iso.close() }
                        }
                    }
                }
            hmacResult.text = out.getOrElse { "HMAC-SHA1 ошибка: ${it.message}" }
        }
    }

    private fun decryptCurrent() {
        val otp = currentOtp.trim()
        if (otp.isEmpty()) return
        val key = keyInput.text.toString().trim()
        lifecycleScope.launch {
            val result =
                withContext(Dispatchers.IO) {
                    if (key.length == 32) {
                        VaultRepository.yubikeyDecrypt(otp, key)
                    } else {
                        VaultRepository.yubikeyParse(otp)
                    }
                }
            status.text = result.getOrElse { "Ошибка: ${it.message}" }
        }
    }

    private fun readNdefText(tag: Tag): String? {
        val ndef = Ndef.get(tag) ?: return null
        return runCatching {
            ndef.connect()
            val msg = ndef.ndefMessage ?: return@runCatching null
            decodeNdef(msg)
        }.getOrNull().also { runCatching { ndef.close() } }
    }

    private fun decodeNdef(message: NdefMessage): String {
        val parts = ArrayList<String>()
        for (record in message.records) {
            when {
                record.tnf == NdefRecord.TNF_WELL_KNOWN && record.type.contentEquals(NdefRecord.RTD_TEXT) -> {
                    val payload = record.payload
                    if (payload.isNotEmpty()) {
                        val statusByte = payload[0].toInt() and 0xff
                        val langLen = statusByte and 0x3f
                        val encoding = if (statusByte and 0x80 != 0) Charsets.UTF_16 else Charsets.UTF_8
                        val start = 1 + langLen
                        if (start <= payload.size) parts.add(String(payload, start, payload.size - start, encoding))
                    }
                }
                record.tnf == NdefRecord.TNF_MIME_MEDIA && record.type.toString(Charsets.UTF_8).startsWith("text/") ->
                    parts.add(String(record.payload, Charsets.UTF_8))
                record.tnf == NdefRecord.TNF_WELL_KNOWN && record.type.contentEquals(NdefRecord.RTD_URI) ->
                    parts.add(String(record.payload, Charsets.UTF_8))
            }
        }
        return parts.joinToString("\n")
    }
}
