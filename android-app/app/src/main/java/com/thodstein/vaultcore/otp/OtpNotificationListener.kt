package com.thodstein.vaultcore.otp

import android.app.Notification
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/** Перехват push-уведомлений с одноразовыми кодами (v1.2+). */
class OtpNotificationListener : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val notification = sbn ?: return
        if (notification.packageName == packageName) return
        val extras = notification.notification?.extras ?: return
        val title = extras.getCharSequence(Notification.EXTRA_TITLE)?.toString().orEmpty()
        val text = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString().orEmpty()
        val big = extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString().orEmpty()
        val lines =
            extras
                .getCharSequenceArray(Notification.EXTRA_TEXT_LINES)
                ?.joinToString(" ") { it?.toString().orEmpty() }
                .orEmpty()
        val combined = listOf(title, text, big, lines).filter { it.isNotBlank() }.joinToString(" ")
        val code = OtpParser.extract(combined) ?: return
        OtpCodeStore.store(this, code, "push:${notification.packageName}")
    }
}
