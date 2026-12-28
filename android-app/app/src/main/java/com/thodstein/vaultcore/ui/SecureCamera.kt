package com.thodstein.vaultcore.ui

import android.os.ParcelFileDescriptor
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.video.FileDescriptorOutputOptions
import androidx.camera.video.Quality
import androidx.camera.video.QualitySelector
import androidx.camera.video.Recording
import androidx.camera.video.VideoRecordEvent
import androidx.camera.view.LifecycleCameraController
import androidx.camera.view.PreviewView
import androidx.camera.view.video.AudioConfig
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.core.util.Consumer
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.media.MediaImporter
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.UUID

/**
 * Встроенная защищённая камера: фото и видео шифруются сразу в `.vcm`
 * (фото — WebP в RAM → `mediaEncryptBytes`; видео — `ParcelFileDescriptor` pipe →
 * `mediaWriterStart`/`append`), минуя `/DCIM`, галерею и облачную синхронизацию.
 */
@Composable
fun SecureCameraDialog(
    onDismiss: () -> Unit,
    onSaved: (String) -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val appContext = context.applicationContext
    var mode by remember { mutableStateOf("photo") }
    var status by remember { mutableStateOf("Готово к съёмке") }
    var busy by remember { mutableStateOf(false) }
    var recording by remember { mutableStateOf<Recording?>(null) }

    val controller =
        remember {
            LifecycleCameraController(context).apply {
                cameraSelector = CameraSelector.DEFAULT_BACK_CAMERA
                setEnabledUseCases(
                    androidx.camera.view.CameraController.IMAGE_CAPTURE or androidx.camera.view.CameraController.VIDEO_CAPTURE,
                )
                setVideoCaptureQualitySelector(QualitySelector.from(Quality.HD))
            }
        }

    DisposableEffect(Unit) {
        onDispose {
            runCatching { recording?.stop() }
            runCatching { recording?.close() }
            runCatching { controller.unbind() }
        }
    }

    fun takePhoto() {
        if (busy || recording != null) return
        busy = true
        status = "Съёмка фото (RAM → WebP → .vcm)…"
        controller.takePicture(
            ContextCompat.getMainExecutor(context),
            object : ImageCapture.OnImageCapturedCallback() {
                override fun onCaptureSuccess(image: ImageProxy) {
                    val bitmap = runCatching { image.toBitmap() }.getOrNull()
                    image.close()
                    if (bitmap == null) {
                        busy = false
                        status = "Не удалось получить кадр"
                        return
                    }
                    scope.launch {
                        val res =
                            runCatching {
                                withContext(Dispatchers.IO) {
                                    MediaImporter.encryptBitmapAsPhoto(appContext, UUID.randomUUID().toString(), bitmap)
                                }
                            }
                        busy = false
                        res
                            .onSuccess {
                                status = "Фото сохранено в .vcm (${it.meta.originalSize} байт)"
                                onSaved(status)
                            }.onFailure {
                                status = "Ошибка: ${it.message}"
                            }
                    }
                }

                override fun onError(exception: ImageCaptureException) {
                    busy = false
                    status = "Ошибка камеры: ${exception.message}"
                }
            },
        )
    }

    fun toggleVideo() {
        if (busy) return
        val active = recording
        if (active != null) {
            runCatching { active.stop() }
            status = "Завершение записи…"
            return
        }
        val id = UUID.randomUUID().toString()
        try {
            val pipe = ParcelFileDescriptor.createPipe()
            val readPfd = pipe[0]
            val writePfd = pipe[1]
            val writer = VaultRepository.mediaWriterStart(appContext, id, "video")
            val output = FileDescriptorOutputOptions.Builder(writePfd).build()
            val input = ParcelFileDescriptor.AutoCloseInputStream(readPfd)
            var finalized = false
            status = "Запись видео → .vcm…"
            val pump =
                scope.launch(Dispatchers.IO) {
                    try {
                        input.use { stream ->
                            val buf = ByteArray(1024 * 1024)
                            while (true) {
                                val n = stream.read(buf)
                                if (n < 0) break
                                if (n > 0) writer.append(buf.copyOf(n))
                            }
                        }
                        val meta = writer.finish()
                        withContext(Dispatchers.Main) {
                            status = "Видео сохранено в .vcm (${meta.originalSize} байт)"
                            onSaved(status)
                        }
                    } catch (e: Exception) {
                        runCatching { writer.close() }
                        withContext(Dispatchers.Main) {
                            status = "Ошибка записи: ${e.message}"
                        }
                    } finally {
                        runCatching { writePfd.close() }
                    }
                }
            pump.invokeOnCompletion {
                if (!finalized) runCatching { writePfd.close() }
            }
            recording =
                controller.startRecording(
                    output,
                    AudioConfig.AUDIO_DISABLED,
                    ContextCompat.getMainExecutor(context),
                    object : Consumer<VideoRecordEvent> {
                        override fun accept(event: VideoRecordEvent) {
                            when (event) {
                                is VideoRecordEvent.Start -> status = "Идёт запись… нажмите «Стоп»"
                                is VideoRecordEvent.Finalize -> {
                                    finalized = true
                                    runCatching { writePfd.close() }
                                    recording = null
                                    if (event.hasError()) {
                                        runCatching { writer.close() }
                                        status = "Ошибка камеры: код ${event.error}"
                                    } else {
                                        status = "Сохранение видео в Медиа-сейф…"
                                    }
                                }
                            }
                        }
                    },
                )
        } catch (e: Exception) {
            status = "Не удалось начать запись: ${e.message}"
        }
    }

    AlertDialog(
        onDismissRequest = {
            runCatching { recording?.stop() }
            onDismiss()
        },
        title = { Text("Защищённая камера") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                AndroidView(
                    modifier = Modifier.fillMaxWidth().height(280.dp),
                    factory = { ctx ->
                        PreviewView(ctx).apply {
                            this.controller = controller
                            controller.bindToLifecycle(lifecycleOwner)
                        }
                    },
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AssistChip(
                        onClick = { if (recording == null) mode = "photo" },
                        label = { Text((if (mode == "photo") "● " else "○ ") + "Фото") },
                    )
                    AssistChip(
                        onClick = { if (recording == null) mode = "video" },
                        label = { Text((if (mode == "video") "● " else "○ ") + "Видео") },
                    )
                }
                Text(status, style = MaterialTheme.typography.bodySmall)
                Text(
                    "Кадры и видео шифруются сразу в .vcm; файлы не создаются в /DCIM и галерее.",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = {
            if (mode == "photo") {
                Button(enabled = !busy && recording == null, onClick = { takePhoto() }) { Text("Снять фото") }
            } else {
                Button(enabled = !busy, onClick = { toggleVideo() }) {
                    Text(if (recording == null) "Начать видео" else "Стоп")
                }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Закрыть") } },
    )
}
