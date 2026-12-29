package com.thodstein.vaultcore.input

import android.graphics.Color
import android.graphics.drawable.GradientDrawable
import android.inputmethodservice.InputMethodService
import android.view.Gravity
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/**
 * Защищённая клавиатура VaultCore (Magikeyboard-аналог):
 * собственный InputMethodService без предиктивного набора, словаря и облачных подсказок.
 * Раскладка ЙЦУКЕН/EN, цифры/символы, Shift, Backspace, Enter, пробел.
 */
class VaultKeyboardService : InputMethodService() {
    private var shift = false
    private var symbols = false
    private var layoutCache: View? = null

    override fun onCreateInputView(): View = buildKeyboard().also { layoutCache = it }

    override fun onStartInputView(
        info: EditorInfo?,
        restarting: Boolean,
    ) {
        super.onStartInputView(info, restarting)
        shift = false
        symbols = false
        layoutCache = buildKeyboard()
        setInputView(layoutCache)
    }

    override fun onEvaluateInputViewShown(): Boolean = true

    override fun onEvaluateFullscreenMode(): Boolean = false

    override fun onFinishInput() {
        super.onFinishInput()
        shift = false
        symbols = false
    }

    private fun dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

    private fun keyButton(
        label: String,
        weight: Float = 1f,
        accent: Boolean = false,
        onClick: () -> Unit,
    ): Button =
        Button(this).apply {
            text = label
            textSize = 17f
            isAllCaps = false
            setTextColor(if (accent) Color.WHITE else Color.rgb(232, 234, 240))
            background =
                GradientDrawable().apply {
                    cornerRadius = dp(8).toFloat()
                    setColor(if (accent) Color.rgb(52, 120, 246) else Color.rgb(38, 42, 52))
                }
            layoutParams =
                LinearLayout.LayoutParams(0, dp(52), weight).apply {
                    setMargins(dp(3), dp(3), dp(3), dp(3))
                }
            setOnClickListener {
                onClick()
                refreshLayout()
            }
        }

    private fun commit(text: String) {
        val ic: InputConnection = currentInputConnection ?: return
        ic.commitText(text, 1)
    }

    private fun charKey(
        ch: Char,
        weight: Float = 1f,
    ): Button {
        val out =
            when {
                ch.isLetter() && shift -> ch.uppercaseChar().toString()
                else -> ch.toString()
            }
        return keyButton(out, weight) {
            commit(out)
            if (shift) shift = false
        }
    }

    private fun refreshLayout() {
        layoutCache = buildKeyboard()
        setInputView(layoutCache)
    }

    private fun buildKeyboard(): View {
        val root =
            LinearLayout(this).apply {
                orientation = LinearLayout.VERTICAL
                setBackgroundColor(Color.rgb(18, 20, 26))
                setPadding(dp(4), dp(6), dp(4), dp(10))
            }
        val title =
            TextView(this).apply {
                text = if (symbols) "VaultCore Keyboard · символы" else "VaultCore Keyboard · без предиктива"
                textSize = 11f
                setTextColor(Color.rgb(150, 156, 170))
                gravity = Gravity.CENTER
                layoutParams = LinearLayout.LayoutParams(LinearLayout.LayoutParams.MATCH_PARENT, dp(20))
            }
        root.addView(title)

        if (symbols) {
            val rows =
                listOf(
                    "1234567890",
                    "!@#$%^&*()",
                    "-_=+[]{}\\|",
                    ":;\"'<>,.?/",
                )
            for (row in rows) addCharRow(root, row)
            addBottomRow(root, left = "АБВ", leftAction = { symbols = false }, showSpace = true)
        } else {
            val rows =
                if (shift) {
                    listOf("ЙЦУКЕНГШЩЗХЪ", "ФЫВАПРОЛДЖЭ", "ЯЧСМИТЬБЮЁ")
                } else {
                    listOf("йцукенгшщзхъ", "фывапролджэ", "ячсмитьбюё")
                }
            for (row in rows) addCharRow(root, row)
            // Ряд Shift + пробел/управление + Backspace/Enter.
            val controlRow =
                LinearLayout(this).apply {
                    orientation = LinearLayout.HORIZONTAL
                }
            controlRow.addView(
                keyButton(if (shift) "⇧ ВКЛ" else "⇧", 1.2f, accent = shift) {
                    shift = !shift
                },
            )
            controlRow.addView(keyButton("?123", 1.1f) { symbols = true })
            controlRow.addView(
                keyButton(",", 0.7f) {
                    commit(",")
                },
            )
            controlRow.addView(
                keyButton(" ", 2.4f) {
                    commit(" ")
                },
            )
            controlRow.addView(
                keyButton(".", 0.7f) {
                    commit(".")
                },
            )
            controlRow.addView(
                keyButton("⌫", 1.1f) {
                    currentInputConnection?.deleteSurroundingText(1, 0)
                },
            )
            controlRow.addView(
                keyButton("↵", 1.1f, accent = true) {
                    val ic = currentInputConnection
                    val handled = ic?.performEditorAction(EditorInfo.IME_ACTION_DONE) == true
                    if (!handled) ic?.commitText("\n", 1)
                },
            )
            root.addView(controlRow)
        }
        return root
    }

    private fun addCharRow(
        root: LinearLayout,
        chars: String,
    ) {
        val row =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
            }
        for (ch in chars) row.addView(charKey(ch))
        root.addView(row)
    }

    private fun addBottomRow(
        root: LinearLayout,
        left: String,
        leftAction: () -> Unit,
        showSpace: Boolean,
    ) {
        val row =
            LinearLayout(this).apply {
                orientation = LinearLayout.HORIZONTAL
            }
        row.addView(keyButton(left, 1.3f) { leftAction() })
        row.addView(
            keyButton("⇧", 1f, accent = shift) {
                shift = !shift
            },
        )
        if (showSpace) {
            row.addView(
                keyButton(" ", 3f) {
                    commit(" ")
                },
            )
        }
        row.addView(
            keyButton("⌫", 1.2f) {
                currentInputConnection?.deleteSurroundingText(1, 0)
            },
        )
        row.addView(
            keyButton("↵", 1.2f, accent = true) {
                val ic = currentInputConnection
                val handled = ic?.performEditorAction(EditorInfo.IME_ACTION_DONE) == true
                if (!handled) ic?.commitText("\n", 1)
            },
        )
        root.addView(row)
    }
}
