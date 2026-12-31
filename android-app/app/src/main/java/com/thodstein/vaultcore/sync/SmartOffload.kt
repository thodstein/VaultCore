package com.thodstein.vaultcore.sync

import android.content.Context

/**
 * Smart Offload (v1.2+): видео Медиа-сейфа хранится на ПК, на смартфоне остаётся
 * зашифрованное превью `.vct`. Реестр offloaded id — в приватном SharedPreferences.
 * Чистая функция remoteMatches используется в SyncEngine и тестах.
 */
object SmartOffload {
    private const val PREFS = "vaultcore_offload"
    private const val KEY_IDS = "offloaded_ids"

    private fun prefs(context: Context) = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun offloadedIds(context: Context): Set<String> = prefs(context).getStringSet(KEY_IDS, emptySet())?.toSet() ?: emptySet()

    fun isOffloaded(
        context: Context,
        id: String,
    ): Boolean = offloadedIds(context).contains(id)

    fun markOffloaded(
        context: Context,
        id: String,
    ) {
        val set = offloadedIds(context).toMutableSet()
        set.add(id)
        prefs(context).edit().putStringSet(KEY_IDS, set).apply()
    }

    fun clearOffloaded(
        context: Context,
        id: String,
    ) {
        val set = offloadedIds(context).toMutableSet()
        set.remove(id)
        prefs(context).edit().putStringSet(KEY_IDS, set).apply()
    }

    /** Можно ли удалить локальный видео-блоб: на ПК есть тот же SHA-256 и нет tombstone. */
    fun remoteMatches(
        localSha256: String,
        remoteSha256: String?,
        remoteDeletedAt: String?,
    ): Boolean =
        !localSha256.isBlank() &&
            remoteDeletedAt == null &&
            remoteSha256?.equals(localSha256, ignoreCase = true) == true
}
