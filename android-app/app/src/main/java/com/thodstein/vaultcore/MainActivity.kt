package com.thodstein.vaultcore

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.viewModels
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.thodstein.vaultcore.ui.VaultApp
import com.thodstein.vaultcore.ui.VaultViewModel

/**
 * Единственная Activity приложения (singleTop):
 * - FLAG_SECURE (анти-скриншоты и защита в списке задач);
 * - мгновенная блокировка при сворачивании (onStop), выключении экрана (ACTION_SCREEN_OFF)
 *   и Flip-to-Lock (переворот экраном вниз по акселерометру);
 * - приём OCR-текста и медиа из ShareReceiverActivity.
 */
class MainActivity :
    FragmentActivity(),
    SensorEventListener {
    private val viewModel: VaultViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = VaultViewModel(application) as T
        }
    }

    private var sensorManager: SensorManager? = null
    private var faceDownCount = 0

    private val screenReceiver =
        object : BroadcastReceiver() {
            override fun onReceive(
                context: Context?,
                intent: Intent?,
            ) {
                if (intent?.action == Intent.ACTION_SCREEN_OFF) viewModel.session.lockNow()
            }
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Анти-захват экрана: FLAG_SECURE на всё окно приложения.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        @Suppress("DEPRECATION")
        registerReceiver(screenReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF))
        sensorManager = getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        sensorManager?.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)?.let {
            sensorManager?.registerListener(this, it, SensorManager.SENSOR_DELAY_UI)
        }
        handleIntent(intent)
        setContent { VaultApp(viewModel, this) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        if (intent == null) return
        intent.getStringExtra(EXTRA_OCR_TEXT)?.let { text ->
            if (text.isNotBlank()) viewModel.setPendingOcrText(text)
        }
        intent.getStringArrayListExtra(EXTRA_SHARE_MEDIA)?.let { uris ->
            if (uris.isNotEmpty()) viewModel.setPendingMediaUris(uris)
        }
    }

    override fun onStop() {
        super.onStop()
        // Мгновенная безусловная блокировка при сворачивании/уходе в фон.
        if (!isChangingConfigurations) viewModel.session.lockNow()
    }

    override fun onDestroy() {
        runCatching { unregisterReceiver(screenReceiver) }
        sensorManager?.unregisterListener(this)
        super.onDestroy()
    }

    /** Flip-to-Lock: экран перевёрнут вниз (z ≈ -9.8) в течение 2 последовательных событий. */
    override fun onSensorChanged(event: SensorEvent?) {
        val z = event?.values?.getOrNull(2) ?: return
        if (z < -9.0f) {
            faceDownCount++
            if (faceDownCount >= 2) {
                faceDownCount = 0
                viewModel.session.lockNow()
            }
        } else {
            faceDownCount = 0
        }
    }

    override fun onAccuracyChanged(
        sensor: Sensor?,
        accuracy: Int,
    ) {}

    companion object {
        const val EXTRA_OCR_TEXT = "vc_ocr_text"
        const val EXTRA_SHARE_MEDIA = "vc_share_media"
    }
}
