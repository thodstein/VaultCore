package com.thodstein.vaultcore

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.provider.PendingIntentHandler
import androidx.lifecycle.lifecycleScope
import com.thodstein.vaultcore.data.VaultRepository
import com.thodstein.vaultcore.sync.PasskeyCrypto
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Прозрачная Activity для Passkeys Credential Provider: создаёт/подписывает WebAuthn-ответ
 * и возвращает его через `PendingIntentHandler` (ответ собирается в RAM, экран защищён FLAG_SECURE).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class PasskeyActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        val mode = intent.getStringExtra(EXTRA_MODE) ?: MODE_GET
        val resultIntent = Intent()
        lifecycleScope.launch {
            try {
                if (!VaultRepository.isOpen.value) error("Хранилище VaultCore заблокировано")
                when (mode) {
                    MODE_CREATE -> {
                        val rpId = intent.getStringExtra(EXTRA_RP_ID).orEmpty()
                        val challenge = intent.getStringExtra(EXTRA_CHALLENGE).orEmpty()
                        val origin = intent.getStringExtra(EXTRA_ORIGIN) ?: "https://$rpId"
                        val username = intent.getStringExtra(EXTRA_USERNAME).orEmpty()
                        val userHandle = intent.getStringExtra(EXTRA_USER_HANDLE).orEmpty()
                        val created =
                            withContext(Dispatchers.Default) {
                                PasskeyCrypto.createCredential(rpId, username, userHandle, challenge, origin)
                            }
                        val fields =
                            mapOf(
                                "Title" to rpId,
                                "UserName" to username,
                                "URL" to "https://$rpId",
                                "KPEX_PASSKEY_CREDENTIAL_ID" to created.credentialId,
                                "KPEX_PASSKEY_PRIVATE_KEY_PEM" to created.privateKeyPem,
                                "KPEX_PASSKEY_RELYING_PARTY" to rpId,
                                "KPEX_PASSKEY_USERNAME" to username,
                                "KPEX_PASSKEY_USER_HANDLE" to userHandle,
                                "KPEX_PASSKEY_SIGN_COUNT" to "0",
                            )
                        VaultRepository.createEntryWithFields(fields, "login", listOf("Passkeys")).getOrThrow()
                        PendingIntentHandler.setCreateCredentialResponse(
                            resultIntent,
                            CreatePublicKeyCredentialResponse(created.responseJson),
                        )
                    }
                    else -> {
                        val uuid = intent.getStringExtra(EXTRA_ENTRY_UUID).orEmpty()
                        val rpId = intent.getStringExtra(EXTRA_RP_ID).orEmpty()
                        val challenge = intent.getStringExtra(EXTRA_CHALLENGE).orEmpty()
                        val origin = intent.getStringExtra(EXTRA_ORIGIN) ?: "https://$rpId"
                        val clientDataHash: ByteArray? = intent.getByteArrayExtra(EXTRA_CLIENT_DATA_HASH)
                        val entry =
                            VaultRepository.entries.value.firstOrNull { it.uuid == uuid }
                                ?: error("passkey-запись не найдена")
                        val pem = entry.fields["KPEX_PASSKEY_PRIVATE_KEY_PEM"].orEmpty()
                        if (pem.isBlank()) error("в записи нет приватного ключа passkey")
                        val credId = entry.fields["KPEX_PASSKEY_CREDENTIAL_ID"].orEmpty()
                        val userHandle = entry.fields["KPEX_PASSKEY_USER_HANDLE"]
                        val signCount = (entry.fields["KPEX_PASSKEY_SIGN_COUNT"]?.toIntOrNull() ?: 0) + 1
                        val responseJson =
                            withContext(Dispatchers.Default) {
                                PasskeyCrypto.buildAssertionResponse(
                                    privateKeyPem = pem,
                                    rpId = rpId,
                                    credentialId = credId,
                                    challenge = challenge,
                                    origin = origin,
                                    signCount = signCount,
                                    userHandleB64 = userHandle,
                                    clientDataHash = clientDataHash,
                                )
                            }
                        PendingIntentHandler.setGetCredentialResponse(
                            resultIntent,
                            GetCredentialResponse(PublicKeyCredential(responseJson)),
                        )
                    }
                }
            } catch (e: Exception) {
                val message = e.message ?: "ошибка passkey"
                if (mode == MODE_CREATE) {
                    PendingIntentHandler.setCreateCredentialException(
                        resultIntent,
                        CreateCredentialProviderConfigurationException(message),
                    )
                } else {
                    PendingIntentHandler.setGetCredentialException(
                        resultIntent,
                        GetCredentialProviderConfigurationException(message),
                    )
                }
            }
            setResult(RESULT_OK, resultIntent)
            finish()
        }
    }

    companion object {
        const val EXTRA_MODE = "vc_passkey_mode"
        const val MODE_GET = "get"
        const val MODE_CREATE = "create"
        const val EXTRA_ENTRY_UUID = "vc_entry_uuid"
        const val EXTRA_RP_ID = "vc_rp_id"
        const val EXTRA_CHALLENGE = "vc_challenge"
        const val EXTRA_ORIGIN = "vc_origin"
        const val EXTRA_USERNAME = "vc_username"
        const val EXTRA_USER_HANDLE = "vc_user_handle"
        const val EXTRA_DISPLAY_NAME = "vc_display_name"
        const val EXTRA_CLIENT_DATA_HASH = "vc_client_data_hash"
    }
}
