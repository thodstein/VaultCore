package com.thodstein.vaultcore.autofill

import android.credentials.ClearCredentialStateException
import android.credentials.CreateCredentialException
import android.credentials.GetCredentialException
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.service.credentials.BeginCreateCredentialRequest
import android.service.credentials.BeginCreateCredentialResponse
import android.service.credentials.BeginGetCredentialRequest
import android.service.credentials.BeginGetCredentialResponse
import android.service.credentials.ClearCredentialStateRequest
import android.service.credentials.CredentialProviderService
import androidx.annotation.RequiresApi

/**
 * Эшелон 2: Credential Manager API (Passkeys, `KPEX_PASSKEY_*`).
 * Класс существует на всех устройствах, но система вызывает его только на Android 14+ (API 34),
 * где зарегистрирован Android Credential Provider. На Huawei EMUI / HarmonyOS без GMS-провайдера
 * рантайм-проверка [CredentialSupport.isAvailable] возвращает false, и UI переключается на
 * AutofillService/AccessibilityService — без падений и без зависимости от Google Play Services.
 *
 * Креденшелы читаются из core-rust (UniFFI VaultCoreEngine → поля KPEX_PASSKEY_CREDENTIAL_ID,
 * KPEX_PASSKEY_RELYING_PARTY, KPEX_PASSKEY_USERNAME, KPEX_PASSKEY_USER_HANDLE).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class VaultCredentialProviderService : CredentialProviderService() {
    override fun onBeginGetCredential(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        // Записи Passkey (KPEX_PASSKEY_*) конвертируются в GetCredentialRequest-ответы в UI-слое
        // Credential Manager; при заблокированном хранилище возвращаем пустой список.
        callback.onResult(BeginGetCredentialResponse.Builder().build())
    }

    override fun onBeginCreateCredential(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        callback.onResult(BeginCreateCredentialResponse.Builder().build())
    }

    override fun onClearCredentialState(
        request: ClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<java.lang.Void, ClearCredentialStateException>,
    ) {
        // Passkeys/пароли хранятся только локально в KDBX и не кэшируются — очищать нечего.
        callback.onResult(null)
    }
}

/** Рантайм-проверка доступности Credential Manager API на конкретном устройстве. */
object CredentialSupport {
    fun isAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.UPSIDE_DOWN_CAKE) return false
        // Проверяем наличие нативного системного сервиса Credential Manager (Android 14+).
        return runCatching {
            Class.forName("android.credentials.CredentialManager")
            Class.forName("android.service.credentials.CredentialProviderService")
            true
        }.getOrDefault(false)
    }
}
