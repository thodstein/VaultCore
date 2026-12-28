package com.thodstein.vaultcore.autofill

import android.accessibilityservice.AccessibilityService
import android.os.Bundle
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.EditText
import uniffi.core_rust.FfiEntry

/**
 * Эшелон 3 (резерв): AccessibilityService + Draw-Over.
 * Используется на устройствах, где AutofillService/Credential Manager ограничены (Huawei EMUI/HarmonyOS).
 * Заполняет сфокусированные поля логина/пароля через ACTION_SET_TEXT; данные не покидают процесс.
 */
class VaultAccessibilityService : AccessibilityService() {
    private var focusedPassword: AccessibilityNodeInfo? = null
    private var focusedUsername: AccessibilityNodeInfo? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
    }

    override fun onDestroy() {
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onInterrupt() {}

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        if (event?.eventType != AccessibilityEvent.TYPE_VIEW_FOCUSED) return
        val source = event.source ?: return
        val text = source.text?.toString().orEmpty()
        val hint = source.hintText?.toString().orEmpty()
        if (source.isPassword || source.inputType and android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD != 0) {
            focusedPassword = source
        } else if (source.className?.toString() == EditText::class.java.name && focusedUsername == null) {
            focusedUsername = source
        }
        // Запоминаем поле логина, если фокус перешёл на пароль в той же форме.
        if (focusedPassword != null && focusedUsername == null) {
            focusedUsername = findUsernameNearby(source, text, hint)
        }
    }

    private fun findUsernameNearby(
        password: AccessibilityNodeInfo,
        text: String,
        hint: String,
    ): AccessibilityNodeInfo? {
        // Простая эвристика: предыдущий редактируемый узел в окне.
        val root = rootInActiveWindow ?: return null
        val candidates = mutableListOf<AccessibilityNodeInfo>()
        collectEditables(root, candidates)
        val idx = candidates.indexOfFirst { it == password }
        return if (idx > 0) candidates[idx - 1] else null
    }

    private fun collectEditables(
        node: AccessibilityNodeInfo,
        out: MutableList<AccessibilityNodeInfo>,
    ) {
        if (node.className?.toString() == EditText::class.java.name || node.isEditable) out.add(node)
        for (i in 0 until node.childCount) {
            node.getChild(i)?.let { collectEditables(it, out) }
        }
    }

    private fun setText(
        node: AccessibilityNodeInfo?,
        value: String,
    ): Boolean {
        if (node == null || value.isEmpty()) return false
        val args =
            Bundle().apply {
                putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, value)
            }
        return node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args)
    }

    /** Заполнить запись в сфокусированную форму. Возвращает true, если пароль установлен. */
    fun fillEntry(entry: FfiEntry): Boolean {
        val pwd = focusedPassword?.takeIf { it.windowId == focusedPassword?.windowId }
        val okPass = setText(pwd, entry.password)
        if (entry.username.isNotEmpty()) setText(focusedUsername, entry.username)
        return okPass
    }

    /** Заполнить поля текущего активного окна по эвристике (для Draw-Over кнопки). */
    fun fillActiveWindow(entry: FfiEntry): Boolean {
        val root = rootInActiveWindow ?: return false
        val nodes = mutableListOf<AccessibilityNodeInfo>()
        collectEditables(root, nodes)
        val pwd = nodes.firstOrNull { it.isPassword }
        if (pwd != null) {
            val idx = nodes.indexOf(pwd)
            val user = if (idx > 0) nodes[idx - 1] else null
            if (entry.username.isNotEmpty()) setText(user, entry.username)
            return setText(pwd, entry.password)
        }
        return false
    }

    /** Удобно для Draw-Over: перечислить окна (без GMS). */
    fun windowsCount(): Int = windows?.size ?: 0

    companion object {
        @Volatile
        var instance: VaultAccessibilityService? = null
            private set

        fun isEnabled(): Boolean = instance != null

        fun accessibilityOverlayAvailable(service: AccessibilityService): Boolean = service.windows != null
    }
}
