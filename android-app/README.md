# VaultCore Android (`android-app/`)

`applicationId = com.thodstein.vaultcore`, `minSdk = 29`, Kotlin 2.0 + Jetpack Compose (Material 3),
**0 зависимостей от Google Play Services** (совместимо с Huawei EMUI / HarmonyOS).

## Структура

| Путь                                                                     | Назначение                                                                                                                                           |
| ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `app/src/main/java/uniffi/core_rust/core_rust.kt`                        | Сгенерированные **Mozilla UniFFI** Kotlin-биндинги к `core-rust` (генерируются `uniffi-bindgen`, не редактировать вручную)                           |
| `app/src/main/java/com/thodstein/vaultcore/data/VaultRepository.kt`      | Репозиторий: KDBX CRUD, 2FA, генератор, OCR-парсер, Медиа-сейф (`.vcm`) через UniFFI                                                                 |
| `security/BiometricUnlock.kt`                                            | `BiometricPrompt` + `AndroidKeyStore` (`CryptoObject`, AES-256-GCM, `setUserAuthenticationRequired(true)`)                                           |
| `security/VaultSession.kt`                                               | Умная автоблокировка: пауза при видео/импорте/синке, мгновенная блокировка при сворачивании/экране/Flip-to-Lock                                      |
| `ui/VaultApp.kt`, `ui/Panels.kt`, `ui/VaultViewModel.kt`                 | Compose UI: темы (светлая/тёмная/AMOLED), подсветка паролей, Large Type, Swipe Actions, мастер прав EMUI, Медиа-сейф, синхронизация, OCR, обновления |
| `autofill/VaultAutofillService.kt`                                       | Эшелон 1: `AutofillService` + `RemoteViews` датасеты (логин/пароль/TOTP)                                                                             |
| `autofill/VaultCredentialProviderService.kt`                             | Эшелон 2: Credential Manager / Passkeys (`KPEX_PASSKEY_*`) + рантайм-проверка доступности (`CredentialSupport.isAvailable`)                          |
| `autofill/VaultAccessibilityService.kt`                                  | Эшелон 3: резервный `AccessibilityService` + Draw-Over                                                                                               |
| `media/EncryptedVcmDataSource.kt`                                        | Кастомный Media3 `DataSource` для потокового воспроизведения `.vcm` без записи на диск                                                               |
| `ocr/OcrEngine.kt`, `ocr/OcrAnalyzer.kt`                                 | Офлайн-OCR: ONNX Runtime Mobile (`PP-OCRv4` из `assets/ocr/`) + zxing-core; CameraX `ImageAnalysis` 2–4 FPS, только RAM                              |
| `sync/SyncPolicy.kt`, `sync/BtRfcommClient.kt`, `sync/SyncHttpClient.kt` | Модель мульти-устройств/Smart Fallback, Bluetooth RFCOMM SPP `a7e3c901-…` + VCBT-фрейминг, HTTPS-клиент с Certificate Pinning                        |
| `update/Updater.kt`                                                      | GitHub Releases `latest.json` → `platforms["android-universal"]`, SHA-256, бэкап `vault.kdbx`, FileProvider-установка                                |
| `ShareReceiverActivity.kt`                                               | `ACTION_SEND` / `ACTION_SEND_MULTIPLE`: диалог «Распознать поля (OCR)» / «Сохранить в Медиа-сейф»                                                    |
| `scripts/fetch-ocr-models.ps1`                                           | Скачивание открытых ONNX-моделей PP-OCRv4 в `assets/ocr/` (PowerShell + проверка SHA-256)                                                             |

## Сборка

```powershell
$env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk"   # Android SDK + NDK 28.x
$env:JAVA_HOME = "D:\tools\jdk-21"

# 1. Rust .so для трёх ABI (или CI делает это сам перед Gradle)
cd ..\core-rust
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 29 -o ..\android-app\app\src\main\jniLibs build --release

# 2. Kotlin-биндинги UniFFI
cargo run --release --features cli --bin uniffi-bindgen -- generate --library target/release/core_rust.dll --language kotlin --out-dir ..\android-app\app\src\main\java

# 3. Gradle
cd ..\android-app
.\gradlew.bat lint testDebugUnitTest assembleRelease --no-daemon
```

Release-подпись читается из переменных окружения (совместимо с `.github/workflows/release.yml`):
`ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`.
Без них `assembleRelease` собирает неподписанный APK (для локальной проверки).

## Офлайн-OCR модели

`assets/ocr/` содержит README и место для `rec_cyrillic.onnx` / `rec_latin.onnx` / `ppocr_keys_*.txt`
(~12–15 МБ). Скрипт `scripts/fetch-ocr-models.ps1` скачивает открытые ONNX-модели PP-OCRv4 (RapidOCR/PaddleOCR, Apache-2.0).
Без моделей APK собирается и работает: QR/штрихкоды (zxing-core) и ручной ввод текста OCR доступны, а распознавание
изображения показывает понятную ошибку `OcrUnavailableException`.

## Проверки (unit-тесты JVM)

- `DomainUtilsTest` — eTLD+1, анти-фишинг, Punycode.
- `PasswordStrengthTest` — оценка/энтропия/подсветка паролей.
- `SyncPolicyTest` — Smart Transport Fallback, политика мобильного трафика, режимы all/selected, JSON `trusted_peers.json`.
- `VcbtCodecTest` — VCBT-фрейминг, CRC32, потоковое чтение/запись (совместимо с `core-rust::sync_bt_frame`).
