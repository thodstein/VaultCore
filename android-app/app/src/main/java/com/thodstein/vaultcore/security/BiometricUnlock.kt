package com.thodstein.vaultcore.security

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Биометрия: BiometricPrompt + AndroidKeyStore (CryptoObject) для быстрой разблокировки < 200 мс.
 * Мастер-пароль шифруется AES-256-GCM ключом, требующим подтверждения биометрией
 * (setUserAuthenticationRequired(true), Class 3 / BIOMETRIC_STRONG).
 * Быстрый PIN реализован через PIN мастера/приложения на экране блокировки.
 */
object BiometricUnlock {
    private const val PREFS = "vaultcore_biometric"
    private const val KEY_ALIAS = "vaultcore_biometric_unlock_key"
    private const val PREF_CIPHERTEXT = "ciphertext"
    private const val PREF_IV = "iv"
    private const val PREF_PATH = "vault_path"

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun prefs(context: Context): SharedPreferences = context.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** Доступна ли биометрия класса STRONG (или устройство без железа → false). */
    fun canUseBiometric(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        val result = manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
        return result == BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isEnrolled(context: Context): Boolean = prefs(context).contains(PREF_CIPHERTEXT)

    fun disable(context: Context) {
        prefs(context).edit().clear().apply()
        runCatching { keyStore().deleteEntry(KEY_ALIAS) }
    }

    private fun getOrCreateKey(): SecretKey {
        val ks = keyStore()
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec =
            KeyGenParameterSpec
                .Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun initCipherForEncrypt(): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        return cipher
    }

    private fun initCipherForDecrypt(context: Context): Cipher {
        val p = prefs(context)
        val iv = Base64.decode(p.getString(PREF_IV, "") ?: "", Base64.NO_WRAP)
        val key = keyStore().getKey(KEY_ALIAS, null) as SecretKey
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher
    }

    /** Включить быструю разблокировку: шифрует мастер-пароль биометрически защищённым ключом. */
    fun enroll(
        activity: FragmentActivity,
        vaultPath: String,
        password: String,
        onDone: (Result<Unit>) -> Unit,
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val cipher =
            try {
                initCipherForEncrypt()
            } catch (e: Exception) {
                onDone(Result.failure(e))
                return
            }
        val prompt =
            BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val usedCipher = result.cryptoObject?.cipher ?: cipher
                            val encrypted = usedCipher.doFinal(password.toByteArray(Charsets.UTF_8))
                            prefs(activity)
                                .edit()
                                .putString(PREF_CIPHERTEXT, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                                .putString(PREF_IV, Base64.encodeToString(usedCipher.iv, Base64.NO_WRAP))
                                .putString(PREF_PATH, vaultPath)
                                .apply()
                            onDone(Result.success(Unit))
                        } catch (e: Exception) {
                            onDone(Result.failure(e))
                        }
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        onDone(Result.failure(IllegalStateException("Биометрия: $errString ($errorCode)")))
                    }
                },
            )
        val info =
            BiometricPrompt.PromptInfo
                .Builder()
                .setTitle("VaultCore — быстрая разблокировка")
                .setSubtitle("Подтвердите личность для расшифровки мастер-пароля")
                .setNegativeButtonText("Использовать мастер-пароль")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(false)
                .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    /** Разблокировать: BiometricPrompt с CryptoObject → расшифрованный мастер-пароль (в RAM). */
    fun unlock(
        activity: FragmentActivity,
        onDone: (Result<Pair<String, String>>) -> Unit,
    ) {
        val p = prefs(activity)
        val path = p.getString(PREF_PATH, null)
        if (path == null || !p.contains(PREF_CIPHERTEXT)) {
            onDone(Result.failure(IllegalStateException("Быстрая разблокировка не настроена")))
            return
        }
        val executor = ContextCompat.getMainExecutor(activity)
        val cipher =
            try {
                initCipherForDecrypt(activity)
            } catch (e: Exception) {
                onDone(Result.failure(e))
                return
            }
        val prompt =
            BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        try {
                            val usedCipher = result.cryptoObject?.cipher ?: cipher
                            val encrypted = Base64.decode(p.getString(PREF_CIPHERTEXT, "") ?: "", Base64.NO_WRAP)
                            val plain = usedCipher.doFinal(encrypted).toString(Charsets.UTF_8)
                            onDone(Result.success(path to plain))
                        } catch (e: Exception) {
                            onDone(Result.failure(e))
                        }
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        onDone(Result.failure(IllegalStateException("Биометрия: $errString ($errorCode)")))
                    }
                },
            )
        val info =
            BiometricPrompt.PromptInfo
                .Builder()
                .setTitle("VaultCore — разблокировка")
                .setSubtitle("Приложите палец или посмотрите в камеру")
                .setNegativeButtonText("Мастер-пароль")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setConfirmationRequired(false)
                .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
