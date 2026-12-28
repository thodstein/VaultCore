package com.thodstein.vaultcore.security

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch

/**
 * Умная пауза автоблокировки (SPEC.md §4.3):
 * - таймер бездействия ставится на паузу при просмотре видео, пакетном импорте/шифровании медиа,
 *   активной синхронизации и работе с буфером обмена;
 * - при сворачивании приложения, выключении экрана или Flip-to-Lock блокировка и zeroize
 *   срабатывают мгновенно и безусловно.
 */
class VaultSession(
    private val onLock: () -> Unit,
) {
    private val _locked = MutableStateFlow(true)
    val locked: StateFlow<Boolean> = _locked

    private val _pausedReasons = MutableStateFlow<Set<String>>(emptySet())
    val pausedReasons: StateFlow<Set<String>> = _pausedReasons

    var autoLockSeconds: Int = 120
    private var lastActivityMs: Long = System.currentTimeMillis()
    private var ticker: Job? = null

    val isPaused: Boolean get() = _pausedReasons.value.isNotEmpty()

    fun unlock() {
        _locked.value = false
        _pausedReasons.value = emptySet()
        touch()
    }

    /** Мгновенная безусловная блокировка (сворачивание, экран, Flip-to-Lock). */
    fun lockNow() {
        _pausedReasons.value = emptySet()
        if (!_locked.value) {
            _locked.value = true
            runCatching { onLock() }
        }
    }

    fun touch() {
        lastActivityMs = System.currentTimeMillis()
    }

    /** Поставить автоблокировку на паузу (например, "video", "media_import", "sync", "clipboard"). */
    fun pause(reason: String) {
        _pausedReasons.value = _pausedReasons.value + reason
    }

    fun resume(reason: String) {
        _pausedReasons.value = _pausedReasons.value - reason
        touch()
    }

    fun start(scope: CoroutineScope) {
        if (ticker != null) return
        ticker =
            scope.launch {
                while (true) {
                    delay(1000)
                    if (_locked.value) continue
                    if (isPaused) {
                        touch()
                        continue
                    }
                    val idle = (System.currentTimeMillis() - lastActivityMs) / 1000
                    if (idle >= autoLockSeconds) {
                        lockNow()
                    }
                }
            }
    }

    fun stop() {
        ticker?.cancel()
        ticker = null
    }
}
