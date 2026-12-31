package com.thodstein.vaultcore.otp

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.thodstein.vaultcore.MainActivity
import com.thodstein.vaultcore.R

/** Локальный кэш последнего перехваченного OTP (SMS/Push) — живёт 2 минуты. */
object OtpCodeStore {
    private const val PREFS = "vaultcore_otp_cache"
    private const val KEY_CODE = "code"
    private const val KEY_SOURCE = "source"
    private const val KEY_AT = "at_ms"

    data class Entry(
        val code: String,
        val source: String,
        val atMs: Long,
    )

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun store(
        context: Context,
        code: String,
        source: String,
        atMs: Long = System.currentTimeMillis(),
    ) {
        prefs(context)
            .edit()
            .putString(KEY_CODE, code)
            .putString(KEY_SOURCE, source)
            .putLong(KEY_AT, atMs)
            .apply()
    }

    fun recent(
        context: Context,
        maxAgeMs: Long = 120_000,
        nowMs: Long = System.currentTimeMillis(),
    ): Entry? {
        val p = prefs(context)
        val code = p.getString(KEY_CODE, null) ?: return null
        val at = p.getLong(KEY_AT, 0)
        if (code.isBlank() || at <= 0 || nowMs - at > maxAgeMs || at > nowMs + 10_000) return null
        return Entry(code, p.getString(KEY_SOURCE, "otp") ?: "otp", at)
    }

    fun clear(context: Context) {
        prefs(context).edit().clear().apply()
    }

    private const val CHANNEL_ID = "vaultcore_otp_codes"

    fun notifyOtp(
        context: Context,
        title: String,
        code: String,
    ) {
        if (Build.VERSION.SDK_INT >= 33) {
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) !=
                PackageManager.PERMISSION_GRANTED
            ) {
                return
            }
        }
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "VaultCore: коды подтверждения", NotificationManager.IMPORTANCE_HIGH).apply {
                        description = "Коды из SMS и push-уведомлений для автозаполнения"
                    },
                )
            }
        }
        val intent =
            Intent(context, MainActivity::class.java).apply {
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
        val pi =
            PendingIntent.getActivity(
                context,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        val notification =
            NotificationCompat
                .Builder(context, CHANNEL_ID)
                .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
                .setContentTitle(title)
                .setContentText("Код: $code (нажмите для копирования в VaultCore)")
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setContentIntent(pi)
                .setAutoCancel(true)
                .build()
        runCatching { NotificationManagerCompat.from(context).notify(CHANNEL_ID.hashCode(), notification) }
    }
}
