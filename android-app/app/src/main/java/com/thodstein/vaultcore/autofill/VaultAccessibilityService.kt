package com.thodstein.vaultcore.autofill

import android.accessibilityservice.AccessibilityService
import android.content.Context
import android.graphics.Color
import android.graphics.PixelFormat
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.Gravity
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import com.thodstein.vaultcore.data.VaultRepository
import uniffi.core_rust.FfiEntry

/**
 * Эшелон 3 (резерв): AccessibilityService + Draw-Over оверлей.
 * Используется на устройствах, где AutofillService/Credential Manager ограничены (Huawei EMUI/HarmonyOS).
 * При фокусе на поле пароля показывает поверх чужого приложения компактный оверлей
 * (TYPE_APPLICATION_OVERLAY) со списком записей; заполнение идёт через ACTION_SET_TEXT.
 * Данные не покидают процесс.
 */
class VaultAccessibilityService : AccessibilityService() {
    private var focusedPassword: AccessibilityNodeInfo? = null
    private var focusedUsername: AccessibilityNodeInfo? = null
    private var overlayView: View? = null
    private var windowManager: WindowManager? = null

    override fun onServiceConnected() {
        super.onServiceConnected()
        instance = this
        windowManager = getSystemService(Context.WINDOW_SERVICE) as? WindowManager
    }

    override fun onDestroy() {
        hideOverlay()
        if (instance === this) instance = null
        super.onDestroy()
    }

    override fun onInterrupt() {
        hideOverlay()
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        when (event?.eventType) {
            AccessibilityEvent.TYPE_WINDOW_STATE_CHANGED -> {
                focusedPassword = null
                focusedUsername = null
                hideOverlay()
            }
            AccessibilityEvent.TYPE_VIEW_FOCUSED -> {
                val source = event.source ?: return
                val text = source.text?.toString().orEmpty()
                val hint = source.hintText?.toString().orEmpty()
                val isPassword =
                    source.isPassword ||
                        (
                            source.inputType and android.text.InputType.TYPE_MASK_VARIATION ==
                                android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
                        ) ||
                        (source.inputType and android.text.InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) != 0
                if (isPassword) {
                    focusedPassword = source
                    if (focusedUsername == null) focusedUsername = findUsernameNearby(source, text, hint)
                    if (canShowOverlay() && VaultRepository.entries.value.isNotEmpty()) {
                        showOverlay()
                    }
                } else {
                    if (source.className?.toString() == EditText::class.java.name && focusedUsername == null) {
                        focusedUsername = source
                    }
                    // Ушли с пароля на другое поле — оверлей больше не нужен.
                    if (focusedPassword != null) {
                        focusedPassword = null
                        hideOverlay()
                    }
                }
            }
        }
    }

    private fun canShowOverlay(): Boolean = Build.VERSION.SDK_INT >= 23 && Settings.canDrawOverlays(this)

    private fun findUsernameNearby(
        password: AccessibilityNodeInfo,
        text: String,
        hint: String,
    ): AccessibilityNodeInfo? {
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
        val okPass = setText(focusedPassword, entry.password)
        if (entry.username.isNotEmpty()) setText(focusedUsername, entry.username)
        return okPass
    }

    /** Заполнить поля текущего активного окна по эвристике (для Draw-Over оверлея). */
    fun fillActiveWindow(entry: FfiEntry): Boolean {
        val root = rootInActiveWindow ?: return false
        val nodes = mutableListOf<AccessibilityNodeInfo>()
        collectEditables(root, nodes)
        val pwd =
            nodes.firstOrNull {
                it.isPassword ||
                    (it.inputType and android.text.InputType.TYPE_MASK_VARIATION == android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD)
            } ?: return false
        val idx = nodes.indexOf(pwd)
        val user = if (idx > 0) nodes[idx - 1] else focusedUsername
        if (entry.username.isNotEmpty()) setText(user, entry.username)
        val ok = setText(pwd, entry.password)
        if (ok) {
            focusedUsername = null
            focusedPassword = null
        }
        return ok
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun showOverlay() {
        val wm = windowManager ?: return
        hideOverlay()
        val entries =
            VaultRepository.entries.value
                .filter { it.entryType == "login" || it.entryType.isEmpty() }
                .take(5)
        if (entries.isEmpty()) return
        val root =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(10), dp(8), dp(10), dp(8))
                background =
                    GradientDrawable().apply {
                        cornerRadius = dp(14).toFloat()
                        setColor(Color.rgb(24, 27, 36))
                        setStroke(dp(1), Color.rgb(70, 80, 110))
                    }
            }
        val header =
            TextView(this).apply {
                text = "VaultCore · автозаполнение"
                textSize = 12f
                setTextColor(Color.rgb(160, 170, 195))
                setPadding(0, 0, 0, dp(4))
            }
        root.addView(header)
        for (e in entries) {
            val btn =
                Button(this).apply {
                    text = "${e.title.ifBlank { "Без названия" }} · ${e.username.ifBlank { "—" }}"
                    textSize = 13f
                    isAllCaps = false
                    setTextColor(Color.WHITE)
                    background =
                        GradientDrawable().apply {
                            cornerRadius = dp(8).toFloat()
                            setColor(Color.rgb(52, 120, 246))
                        }
                    layoutParams =
                        LinearLayout.LayoutParams(dp(220), dp(42)).apply {
                            setMargins(0, dp(2), 0, dp(2))
                        }
                    setOnClickListener {
                        val ok = fillActiveWindow(e)
                        if (ok) hideOverlay()
                    }
                }
            root.addView(btn)
        }
        val close =
            Button(this).apply {
                text = "Скрыть"
                textSize = 12f
                isAllCaps = false
                setTextColor(Color.rgb(200, 205, 220))
                background =
                    GradientDrawable().apply {
                        cornerRadius = dp(8).toFloat()
                        setColor(Color.rgb(45, 50, 62))
                    }
                layoutParams =
                    LinearLayout.LayoutParams(dp(220), dp(38)).apply {
                        setMargins(0, dp(4), 0, 0)
                    }
                setOnClickListener { hideOverlay() }
            }
        root.addView(close)
        val params =
            WindowManager.LayoutParams(
                WindowManager.LayoutParams.WRAP_CONTENT,
                WindowManager.LayoutParams.WRAP_CONTENT,
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY
                } else {
                    @Suppress("DEPRECATION")
                    WindowManager.LayoutParams.TYPE_PHONE
                },
                WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                    WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN,
                PixelFormat.TRANSLUCENT,
            )
        params.gravity = Gravity.TOP or Gravity.END
        params.x = dp(8)
        params.y = dp(180)
        runCatching {
            wm.addView(root, params)
            overlayView = root
        }
    }

    private fun hideOverlay() {
        val view = overlayView ?: return
        overlayView = null
        runCatching { windowManager?.removeView(view) }
    }

    /** Удобно для Draw-Over: перечислить окна (без GMS). */
    fun windowsCount(): Int = windows?.size ?: 0

    companion object {
        @Volatile
        var instance: VaultAccessibilityService? = null
            private set

        fun isEnabled(): Boolean = instance != null

        fun accessibilityOverlayAvailable(service: AccessibilityService): Boolean =
            service.windows != null && Settings.canDrawOverlays(service)
    }
}
