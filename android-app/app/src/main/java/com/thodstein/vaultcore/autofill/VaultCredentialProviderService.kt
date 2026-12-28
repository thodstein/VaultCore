package com.thodstein.vaultcore.autofill

import android.app.PendingIntent
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import com.thodstein.vaultcore.MainActivity
import com.thodstein.vaultcore.PasskeyActivity
import com.thodstein.vaultcore.data.VaultRepository
import java.util.concurrent.atomic.AtomicInteger

/**
 * Эшелон 2: Android Credential Manager API (Passkeys, KPEX_PASSKEY_*), Android 14+.
 * Реализация на androidx.credentials.provider: находит passkey-записи VaultCore по rpId,
 * отдаёт PublicKeyCredentialEntry с PendingIntent на [PasskeyActivity] (подпись P-256),
 * а для регистрации новых passkey — CreateEntry. На Huawei EMUI/HarmonyOS без GMS
 * рантайм-проверка [CredentialSupport.isAvailable] переключает UI на Autofill/Accessibility.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class VaultCredentialProviderService : CredentialProviderService() {
    private val requestCode = AtomicInteger(100)

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val builder = BeginGetCredentialResponse.Builder()
        val entries = VaultRepository.entries.value
        if (entries.isEmpty()) {
            // Хранилище заблокировано: показываем действие «Разблокировать VaultCore».
            val unlock =
                Intent(this, MainActivity::class.java).apply {
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                }
            val pi =
                PendingIntent.getActivity(
                    this,
                    requestCode.incrementAndGet(),
                    unlock,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
            builder.addAuthenticationAction(AuthenticationAction("Разблокировать VaultCore", pi))
            callback.onResult(builder.build())
            return
        }
        for (option in request.beginGetCredentialOptions) {
            if (option !is BeginGetPublicKeyCredentialOption) continue
            val parsed = runCatching { PasskeyRequestParser.parseGet(option.requestJson) }.getOrNull() ?: continue
            if (parsed.rpId.isBlank()) continue
            val matching =
                entries
                    .filter { e ->
                        val cred = e.fields["KPEX_PASSKEY_CREDENTIAL_ID"] ?: return@filter false
                        val pem = e.fields["KPEX_PASSKEY_PRIVATE_KEY_PEM"] ?: return@filter false
                        if (pem.isBlank()) return@filter false
                        val rp = e.fields["KPEX_PASSKEY_RELYING_PARTY"].orEmpty()
                        val rpOk = rp.equals(parsed.rpId, ignoreCase = true)
                        val allowed = parsed.allowCredentialIds.isEmpty() || parsed.allowCredentialIds.contains(cred)
                        rpOk && allowed
                    }.take(5)
            for (e in matching) {
                val intent =
                    Intent(this, PasskeyActivity::class.java).apply {
                        putExtra(PasskeyActivity.EXTRA_MODE, PasskeyActivity.MODE_GET)
                        putExtra(PasskeyActivity.EXTRA_ENTRY_UUID, e.uuid)
                        putExtra(PasskeyActivity.EXTRA_RP_ID, parsed.rpId)
                        putExtra(PasskeyActivity.EXTRA_CHALLENGE, parsed.challenge)
                        putExtra(PasskeyActivity.EXTRA_ORIGIN, parsed.origin)
                        putExtra(PasskeyActivity.EXTRA_CLIENT_DATA_HASH, option.clientDataHash)
                    }
                val pi =
                    PendingIntent.getActivity(
                        this,
                        requestCode.incrementAndGet(),
                        intent,
                        PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT,
                    )
                val username =
                    e.fields["KPEX_PASSKEY_USERNAME"]
                        .orEmpty()
                        .ifEmpty { e.username }
                        .ifEmpty { e.title }
                val entry =
                    PublicKeyCredentialEntry
                        .Builder(this, username, pi, option)
                        .setDisplayName(e.title)
                        .build()
                builder.addCredentialEntry(entry)
            }
        }
        callback.onResult(builder.build())
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        val response = BeginCreateCredentialResponse.Builder()
        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onResult(response.build())
            return
        }
        val parsed = runCatching { PasskeyRequestParser.parseCreate(request.requestJson) }.getOrNull()
        if (parsed == null || parsed.rpId.isBlank() || parsed.challenge.isBlank()) {
            callback.onResult(response.build())
            return
        }
        if (!VaultRepository.isOpen.value) {
            callback.onError(
                CreateCredentialUnknownException("Хранилище VaultCore заблокировано — откройте приложение для сохранения passkey"),
            )
            return
        }
        val intent =
            Intent(this, PasskeyActivity::class.java).apply {
                putExtra(PasskeyActivity.EXTRA_MODE, PasskeyActivity.MODE_CREATE)
                putExtra(PasskeyActivity.EXTRA_RP_ID, parsed.rpId)
                putExtra(PasskeyActivity.EXTRA_CHALLENGE, parsed.challenge)
                putExtra(PasskeyActivity.EXTRA_ORIGIN, parsed.origin)
                putExtra(PasskeyActivity.EXTRA_USERNAME, parsed.username)
                putExtra(PasskeyActivity.EXTRA_USER_HANDLE, parsed.userHandle)
                putExtra(PasskeyActivity.EXTRA_DISPLAY_NAME, parsed.displayName)
                putExtra(PasskeyActivity.EXTRA_CLIENT_DATA_HASH, request.clientDataHash)
            }
        val pi =
            PendingIntent.getActivity(
                this,
                requestCode.incrementAndGet(),
                intent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT,
            )
        val entry =
            CreateEntry
                .Builder(parsed.username.ifBlank { parsed.displayName }, pi)
                .setDescription("Passkey VaultCore для ${parsed.rpId}")
                .setPublicKeyCredentialCount(1)
                .setPasswordCredentialCount(0)
                .setTotalCredentialCount(1)
                .build()
        response.addCreateEntry(entry)
        callback.onResult(response.build())
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Passkeys хранятся исключительно локально в KDBX и не кэшируются.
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
