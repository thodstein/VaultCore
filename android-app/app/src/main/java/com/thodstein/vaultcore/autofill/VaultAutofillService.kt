package com.thodstein.vaultcore.autofill
import com.thodstein.vaultcore.otp.OtpCodeStore


import android.app.assist.AssistStructure
import android.app.slice.Slice
import android.app.slice.SliceSpec
import android.net.Uri
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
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
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val fields = parseStructure(structure)
        if (fields.passwordId == null && fields.otpId == null) {
            callback.onSuccess(null)
            return
        }
        val appPackage = runCatching { structure.activityComponent?.packageName }.getOrNull()
        val associatedUuid = AppAssociations.forPackage(this, appPackage)
        val pageDomain = fields.webDomain?.let { DomainUtils.registrableDomain(it) }.orEmpty()
        val baseEntries =
            VaultRepository.entries.value
                .filter { it.entryType == "login" || it.entryType.isEmpty() }
                .filter { e -> pageDomain.isEmpty() || e.url.isBlank() || DomainUtils.domainMatches(e.url, "https://$pageDomain") }
        val orderedUuids = AppAssociations.prioritizeUuids(baseEntries.map { it.uuid }, associatedUuid)
        val entries = orderedUuids.mapNotNull { id -> baseEntries.firstOrNull { it.uuid == id } }.take(8)
        val inlineRequest: InlineSuggestionsRequest? =
            if (Build.VERSION.SDK_INT >= 30) {
                runCatching { request.inlineSuggestionsRequest }.getOrNull()
            } else {
                null
            }
        val response = FillResponse.Builder()
        var anyDataset = false
        // OTP из перехваченных SMS/Push (свежий код ≤ 2 минут).
        if (fields.otpId != null) {
            val recentOtp = OtpCodeStore.recent(this)
            if (recentOtp != null) {
                val label = "Код из ${if (recentOtp.source.startsWith("sms")) "SMS" else "Push"}: ${recentOtp.code}"
                val presentation =
                    RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                        setTextViewText(android.R.id.text1, label)
                    }
                val inline =
                    if (Build.VERSION.SDK_INT >= 30 && inlineRequest != null) {
                        buildInlinePresentation(inlineRequest, label, 900)
                    } else {
                        null
                    }
                val builder = Dataset.Builder(presentation)
                fields.otpId?.let {
                    setField(builder, it, AutofillValue.forText(recentOtp.code), presentation, inline)
                }
                response.addDataset(builder.build())
                anyDataset = true
            }
        }
        var entryIndex = 0
        for (e in entries) {
            val label = "${e.title} · ${e.username.ifBlank { "(без логина)" }}"
            val presentation =
                RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                    setTextViewText(android.R.id.text1, label)
                }
            val inline =
                if (Build.VERSION.SDK_INT >= 30 && inlineRequest != null) {
                    buildInlinePresentation(inlineRequest, label, entryIndex)
                } else {
                    null
                }
            val dataset = buildDataset(e, fields, presentation, inline)
            response.addDataset(dataset)
            entryIndex++
            anyDataset = true
        }
        callback.onSuccess(if (anyDataset) response.build() else null)
    }

    @android.annotation.TargetApi(30)
    private fun buildInlinePresentation(
        request: InlineSuggestionsRequest,
        label: String,
        index: Int,
    ): InlinePresentation? {
        val spec = request.inlinePresentationSpecs.firstOrNull() ?: return null
        return runCatching {
            val slice =
                Slice
                    .Builder(
                        Uri.parse("content://$packageName.autofill/inline/$index/${Uri.encode(label)}"),
                        SliceSpec("VaultCoreInline", 1),
                    ).addText(label, null, listOf(Slice.HINT_TITLE))
                    .build()
            InlinePresentation(slice, spec, false)
        }.getOrNull()
    }

    private fun setField(
        builder: Dataset.Builder,
        id: AutofillId,
        value: AutofillValue,
        presentation: RemoteViews,
        inline: InlinePresentation?,
    ) {
        if (Build.VERSION.SDK_INT >= 30 && inline != null) {
            builder.setValue(id, value, presentation, inline)
        } else {
            builder.setValue(id, value)
        }
    }

    private fun buildDataset(
        e: FfiEntry,
        fields: ParsedFields,
        presentation: RemoteViews,
        inline: InlinePresentation? = null,
    ): Dataset {
        val builder = Dataset.Builder(presentation)
        fields.passwordId?.let { setField(builder, it, AutofillValue.forText(e.password), presentation, inline) }
        fields.usernameId?.let {
            if (e.username.isNotEmpty()) setField(builder, it, AutofillValue.forText(e.username), presentation, inline)
        }
        if (fields.otpId != null && e.otp.isNotBlank()) {
            // TOTP вычисляется в core-rust (UniFFI totpCode) синхронно на стороне автозаполнения.
            val code =
                runCatching {
                    uniffi.core_rust.totpCode(e.otp, (System.currentTimeMillis() / 1000).toULong())
                }.getOrNull()
            if (!code.isNullOrBlank()) {
                fields.otpId?.let { setField(builder, it, AutofillValue.forText(code), presentation, inline) }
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
