package com.thodstein.vaultcore.otp

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.provider.Telephony

/** Перехват входящих SMS и извлечение OTP-кода (v1.2+). */
class OtpSmsReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        if (intent.action != Telephony.Sms.Intents.SMS_RECEIVED_ACTION) return
        val messages =
            runCatching { Telephony.Sms.Intents.getMessagesFromIntent(intent) }.getOrNull()
                ?: return
        if (messages.isEmpty()) return
        val body = messages.joinToString(" ") { it.messageBody ?: "" }
        val sender = messages.firstOrNull()?.originatingAddress?.takeIf { it.isNotBlank() } ?: "SMS"
        val code = OtpParser.extract(body) ?: return
        OtpCodeStore.store(context, code, "sms:$sender")
        OtpCodeStore.notifyOtp(context, "VaultCore: SMS от $sender", code)
    }
}
