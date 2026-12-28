package com.thodstein.vaultcore

import android.content.Intent
import android.graphics.BitmapFactory
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import com.thodstein.vaultcore.ocr.OcrEngine
import com.thodstein.vaultcore.ui.theme.ThemeMode
import com.thodstein.vaultcore.ui.theme.VaultCoreTheme
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Системное меню «Поделиться» (ACTION_SEND / ACTION_SEND_MULTIPLE):
 * диалог выбора «Распознать поля (OCR)» или «Сохранить в Медиа-сейф».
 */
class ShareReceiverActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val uris = extractUris(intent)
        setContent {
            VaultCoreTheme(mode = ThemeMode.DARK) {
                var busy by remember { mutableStateOf(false) }
                var status by remember { mutableStateOf("") }
                AlertDialog(
                    onDismissRequest = { finish() },
                    title = { Text("VaultCore") },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Получено файлов: ${uris.size}")
                            Text(
                                "Выберите действие. Данные обрабатываются только на устройстве.",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            if (status.isNotEmpty()) Text(status, style = MaterialTheme.typography.bodySmall)
                        }
                    },
                    confirmButton = {
                        Column(modifier = Modifier.fillMaxWidth().padding(top = 4.dp)) {
                            Button(
                                enabled = !busy && uris.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                                onClick = {
                                    busy = true
                                    status = "Распознавание (офлайн)…"
                                    lifecycleScope.launch {
                                        val text = withContext(Dispatchers.IO) { recognizeFirst(uris.first()) }
                                        busy = false
                                        val out =
                                            Intent(this@ShareReceiverActivity, MainActivity::class.java).apply {
                                                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                                                putExtra(MainActivity.EXTRA_OCR_TEXT, text)
                                            }
                                        startActivity(out)
                                        finish()
                                    }
                                },
                            ) { Text("Распознать поля (OCR)") }
                        }
                    },
                    dismissButton = {
                        Column {
                            OutlinedButton(
                                enabled = !busy && uris.isNotEmpty(),
                                modifier = Modifier.fillMaxWidth(),
                                onClick = {
                                    val out =
                                        Intent(this@ShareReceiverActivity, MainActivity::class.java).apply {
                                            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                                            putExtra(MainActivity.EXTRA_SHARE_MEDIA, ArrayList(uris.map { it.toString() }))
                                        }
                                    startActivity(out)
                                    finish()
                                },
                            ) { Text("Сохранить в Медиа-сейф") }
                            TextButton(modifier = Modifier.fillMaxWidth(), onClick = { finish() }) { Text("Отмена") }
                        }
                    },
                )
            }
        }
    }

    private fun recognizeFirst(uri: Uri): String {
        return runCatching {
            val bmp =
                contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                    ?: return "Не удалось открыть изображение"
            val text = OcrEngine(applicationContext).recognize(bmp)
            bmp.recycle()
            text
        }.getOrElse { "OCR недоступен: ${it.message}" }
    }

    private fun extractUris(intent: Intent?): List<Uri> {
        if (intent == null) return emptyList()
        val list = ArrayList<Uri>()
        val single =
            if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM) as? Uri
            }
        if (single != null) list.add(single)
        val multiple =
            if (Build.VERSION.SDK_INT >= 33) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra<Uri>(Intent.EXTRA_STREAM)
            }
        multiple?.let { list.addAll(it) }
        return list
    }
}
