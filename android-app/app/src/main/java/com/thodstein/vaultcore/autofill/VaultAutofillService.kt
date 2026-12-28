package com.thodstein.vaultcore.autofill

import android.app.assist.AssistStructure
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import com.thodstein.vaultcore.R
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.util.DomainUtils
import uniffi.core_rust.FfiEntry

/**
 * Эшелон 1 автозаполнения: нативный AutofillService + Inline Suggestions (API 30+).
 * Работает без Google Play Services (Huawei EMUI / HarmonyOS).
 */
class VaultAutofillService : AutofillService() {
    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null || VaultRepository.entries.value.isEmpty()) {
            callback.onSuccess(null)
            return
        }
        val fields = parseStructure(structure)
        if (fields.passwordId == null) {
            callback.onSuccess(null)
            return
        }
        val pageDomain = fields.webDomain?.let { DomainUtils.registrableDomain(it) }.orEmpty()
        val entries =
            VaultRepository.entries.value
                .filter { it.entryType == "login" || it.entryType.isEmpty() }
                .filter { e -> pageDomain.isEmpty() || e.url.isBlank() || DomainUtils.domainMatches(e.url, "https://$pageDomain") }
                .take(8)
        if (entries.isEmpty()) {
            callback.onSuccess(null)
            return
        }
        val response = FillResponse.Builder()
        for (e in entries) {
            val presentation =
                RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, "${e.title} · ${e.username.ifBlank { "(без логина)" }}")
                }
            val dataset = buildDataset(e, fields, presentation)
            response.addDataset(dataset)
        }
        callback.onSuccess(response.build())
    }

        private fun buildDataset(
        e: FfiEntry,
        fields: ParsedFields,
        presentation: RemoteViews,
    ): Dataset {
        val builder = Dataset.Builder(presentation)
        fields.passwordId?.let { builder.setValue(it, AutofillValue.forText(e.password)) }
        fields.usernameId?.let { if (e.username.isNotEmpty()) builder.setValue(it, AutofillValue.forText(e.username)) }
        if (fields.otpId != null && e.otp.isNotBlank()) {
            // TOTP вычисляется в core-rust (UniFFI totpCode) синхронно на стороне автозаполнения.
            val code =
                runCatching {
                    uniffi.core_rust.totpCode(e.otp, (System.currentTimeMillis() / 1000).toULong())
                }.getOrNull()
            if (!code.isNullOrBlank()) {
                fields.otpId?.let { builder.setValue(it, AutofillValue.forText(code)) }
            }
        }
        return builder.build()
    }

    override fun onSaveRequest(
        request: SaveRequest,
        callback: SaveCallback,
    ) {
        // Автосохранение в браузере идёт через расширение или ручное создание записи;
        // здесь подтверждаем обработку без записи паролей в открытом виде на диск.
        callback.onSuccess()
    }

    data class ParsedFields(
        val usernameId: AutofillId?,
        val passwordId: AutofillId?,
        val otpId: AutofillId?,
        val webDomain: String?,
    )

    private fun parseStructure(structure: AssistStructure): ParsedFields {
        var usernameId: AutofillId? = null
        var passwordId: AutofillId? = null
        var otpId: AutofillId? = null
        var webDomain: String? = null
        for (i in 0 until structure.windowNodeCount) {
            val root = structure.getWindowNodeAt(i).rootViewNode
            webDomain = webDomain ?: root.webDomain
            traverse(root, structure) { node ->
                val id = node.autofillId ?: return@traverse
                val hints = node.autofillHints?.map { it.lowercase() }.orEmpty()
                val inputType = node.inputType
                val hintText = (node.hint + " " + (node.contentDescription?.toString() ?: "")).lowercase()
                val isPassword =
                    hints.any { it.contains("password") } ||
                        (inputType and android.text.InputType.TYPE_MASK_VARIATION) == android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        (inputType and android.text.InputType.TYPE_MASK_CLASS) == android.text.InputType.TYPE_CLASS_TEXT &&
                        (inputType and android.text.InputType.TYPE_MASK_VARIATION) ==
                        android.text.InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD
                val isOtp = Regex("totp|otp|2fa|one-time|authenticator|код").containsMatchIn(hintText + hints.joinToString(" "))
                when {
                    isPassword -> if (passwordId == null) passwordId = id
                    isOtp -> if (otpId == null) otpId = id
                    hints.any { it.contains("username") || it.contains("email") } ||
                        (node.className?.toString() == "android.widget.EditText" && usernameId == null) -> usernameId = id
                }
            }
        }
        return ParsedFields(usernameId, passwordId, otpId, webDomain)
    }

    private fun traverse(
        node: AssistStructure.ViewNode,
        structure: AssistStructure,
        visit: (AssistStructure.ViewNode) -> Unit,
    ) {
        visit(node)
        for (i in 0 until node.childCount) {
            traverse(node.getChildAt(i), structure, visit)
        }
    }
}
