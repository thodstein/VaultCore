# VaultCore

Автономный (offline-first) менеджер паролей, Passkeys, 2FA, документов РФ, офлайн-OCR и зашифрованного Медиа-сейфа (до 4 ГБ на файл) для **Android** (включая Huawei EMUI / HarmonyOS, 0 зависимостей от Google Play Services) и **Windows 10/11**.

- Формат базы: **KDBX 4.1** (чтение KDBX 4.0), совместимость с KeePassXC и KeePassDX.
- Стек: **Rust** (`core-rust`, UniFFI, Tauri 2), **Kotlin + Jetpack Compose** (`android-app`), **TypeScript** (`desktop-win` UI, `browser-ext` MV3), **Go** (`browser-importer`, опциональный внешний модуль).
- **0 секретов в Git.** Ключи подписи — только в GitHub Secrets (`RELEASING_SECRETS.md`); Python разрешён для служебных скриптов, инструментов и CI/CD.

## Структура монорепозитория

| Путь                 | Назначение                                                                                                                                        |
| :------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------ |
| `core-rust/`         | Единое Rust-ядро: KDBX 4.1, крипто, 2FA, генератор, аудит, merge, OCR-парсер, Media Vault `.vcm`, sync-фрейминг BT, доверенные устройства, iroh P2P-клиент, SSH/GPG-агенты, UniFFI |
| `desktop-win/`       | Tauri 2 (Rust backend + React/TypeScript UI), Windows Hello, WinRT OCR, Media loopback, синхронизация                                             |
| `android-app/`       | Kotlin + Jetpack Compose, UniFFI, CameraX + PP-OCRv4, Media3 `EncryptedVcmDataSource`, Autofill/Credential Manager/Accessibility                  |
| `browser-ext/`       | Расширение Manifest V3 (Chromium + Firefox) + нативный прокси `vaultcore-proxy`                                                                   |
| `browser-importer/`  | Опциональный Go-модуль `vaultcore-browser-pull.exe` (Уровень 1B, не входит в MSI)                                                                 |
| `scripts/`           | PowerShell / Bash / Python. `setup-release-keys.ps1` — генерация 6 секретов подписи                                                                |
| `tools/upstream/`    | Служебный манифест внешних источников (закреплённые ревизии, SHA-256), скрипт обновления и патчи `sync_upstream.py`                                |
| `.github/workflows/` | `ci.yml` (policy-guard, Rust, Android, Windows, Ext, Go) и `release.yml` (APK + MSI/NSIS + `latest.json`)                                         |
| `.opencode/skills/`  | Инженерные навыки VaultCore (инварианты ядра, синхронизация, релиз, проверки)                                                                     |
| `tests/fixtures/`    | Тестовая база `test_vault.kdbx` (10 фейковых записей), генерируется Rust-утилитой                                                                 |

## Документация

- `docs/STAGE_STATUS.md` — статус выполнения этапов 0–6 (что реализовано и проверено)
- `docs/ENGINEERING_CONVENTIONS.md` — инженерные соглашения проекта
- `tools/upstream/README.md` — процедура обновления внешних источников и патчей
- `docs/AGENTS-MEMORY.md` — выученные факты и ловушки
- `SPEC.md` — полное ТЗ
- `KDBX_SCHEMA.md` — схема полей KDBX 4.1
- `SYNC_PROTOCOL.md` — мульти-транспортная синхронизация
- `OCR_AND_MEDIA_VAULT_SPEC.md` — офлайн-OCR и Медиа-сейф
- `RELEASING_SECRETS.md` — ключи подписи и релиз

## Быстрые команды

```powershell
# Ядро
cd core-rust
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features

# Тестовая база (10 фейковых записей)
cargo run --bin gen_test_vault -- --out ../tests/fixtures/test_vault.kdbx

# Go-импортер
cd browser-importer; go vet ./...; go test ./...; go build ./...

# Android (нужны ANDROID_HOME, JAVA_HOME и .so из cargo ndk)
cd android-app; ./gradlew.bat lint testDebugUnitTest assembleRelease --no-daemon

# Desktop (Tauri 2)
cd desktop-win; pnpm install --frozen-lockfile; pnpm typecheck; pnpm lint; pnpm build
cd src-tauri; cargo clippy --all-targets -- -D warnings; cargo test

# Расширение + native proxy
cd browser-ext; pnpm typecheck; pnpm lint; pnpm build
cd native-proxy; cargo clippy --all-targets -- -D warnings; cargo test

# OCR-модели PP-OCRv4 (уже вшиты в APK; повторная загрузка с проверкой SHA-256)
powershell -ExecutionPolicy Bypass -File scripts/fetch-ocr-models.ps1

# Проверка закреплённых внешних источников и патчей
python tools/upstream/sync_upstream.py --check

# Тесты расширения (эвристика нового пароля)
cd browser-ext; pnpm test
```

## Ключевые возможности (реализовано)

- **KDBX 4.1** (AES-256-CBC/ChaCha20 + HMAC-SHA256, Argon2id, Keyfile, `<DeletedObjects>`, `<History>`), атомарная запись + бэкапы, 3-устройственный merge.
- **Офлайн-OCR**: вшитые в APK `det_ppocrv4.onnx` + `rec_cyrillic.onnx` + `rec_latin.onnx` (DBNet + CTC, 22.7 МБ), семантический парсер документов РФ/карт/MRZ/Wi-Fi/recovery-кодов, QR через zxing-core; Windows `Windows.Media.Ocr`.
- **Медиа-сейф `.vcm`**: XChaCha20-Poly1305 чанками 1 МиБ до 4 ГиБ, Random-Access Seek, Media3 `EncryptedVcmDataSource`, loopback HTTP 206 на Windows, EXIF/GPS-очистка через WebP, потоковый `mediaWriterStart`, защищённая камера мимо DCIM, Duress-изоляция `media-decoy`.
- **Синхронизация**: HTTPS/mTLS сервер 18443 + mDNS `_vaultcore._tcp.local.` + QR-сопряжение; Android-клиент (mTLS-сертификат ECDSA P-256, pinning, 409→merge, медиа Range/докачка) и сервер-режим Android (телефон ↔ телефон); Bluetooth RFCOMM SPP UUID `a7e3c901-…` с Win32 `AF_BTH` сервером и E2E X25519/XChaCha20; WebDAV; P2P QUIC `iroh` (desktop); FileWatcher, `adb reverse`, OTG/Syncthing-бэкап; фоновая синхронизация WorkManager.
- **Браузеры**: MV3-расширение (автозаполнение, TOTP, сохранение форм и новый пароль при смене по 2/3 полям, проверка видимости, анти-фишинг) + `vaultcore-proxy.exe` (X25519/XSalsa20, WebAuthn Passkeys P-256 create/get); Go-импортер 29 браузеров (Chromium v10/v11/v20 AES-GCM, таблица `credit_cards`, Firefox NSS `key4.db`/`logins.json`/`logins.db` с Primary Password).
- **v1.1 (2026-12-30)**: Windows — рабочее автообновление с бэкапом, `ExcludeClipboardContentFromMonitorProcessing`, foreground для Windows Hello, OCR-снайпер + `ocrs` fallback + QR с экрана, WebP-превью/EXIF-очистка/альбомы/теги/массовый экспорт, вложения KDBX, глобальные `Ctrl+Shift+Space`/`Ctrl+Shift+A` Auto-Type, встроенный Firefox NSS (`key4.db`/`logins.json`/`logins.db`), HIBP, Shamir 2-из-3; Android — Inline Suggestions, Draw-Over оверлей, защищённая клавиатура `VaultKeyboardService`, фоновая синхронизация WorkManager (ключ в AndroidKeyStore), аудит/HIBP/Shamir, вложения, TOTP QR в редакторе, подтверждение BT-медиа, HTTPS-сервер телефон↔телефон 18443, изолированный WebView, brute-force throttling.
- **v1.2 (2027-01-01)**: Multi-Vault (список/переключение баз + правила `sync_vaults`), Smart Offload видео на ПК (SHA-256 проверка, превью остаётся), автоматический mesh-обмен по расписанию (WorkManager 15/30/60/120 мин), NFC/YubiKey OTP и APDU HMAC-SHA1 (AID/APDU/SHA-256 composite), Emergency Kit PDF (+QR долей), перехват SMS/Push OTP и автозаполнение, Share Once, Change-Password Helper, App Association Manager (с проверкой подписи APK), шаблоны документов РФ, фавиконки.
- **v1.3**: P2P QUIC `iroh`-клиент на Android (нативная кросс-компиляция под 3 ABI + UniFFI + UI/политики трафика), локальные SSH- и GPG-агенты на Windows named pipes (протокол `ssh-agent` с RSA SHA-2 и Ed25519/ECDSA/RSA; Assuan `gpg-agent`: SETKEY/SETHASH/PKSIGN/PKDECRYPT/HAVEKEY/KEYINFO/GETINFO, keygrip по каноническому S-выражению libgcrypt) и Unix-сокеты для POSIX; поддержка `TimeOtp-*` (KeePass 2.47+); режимы сопоставления URL (domain/host/starts-with/exact/regex/never); health-score паролей 0–100 с учётом срока действия и дубликатов; усиленная SSRF-защита фавиконок (DNS→global IP, запрет редиректов на приватные адреса); импорт банковских карт из Chromium; эвристика нового пароля в расширении; служебный `tools/upstream` для воспроизводимого обновления внешних источников.
- **Релиз**: актуальный [v1.3.0](https://github.com/thodstein/VaultCore/releases/tag/v1.3.0) (и предыдущие [v1.2.0](https://github.com/thodstein/VaultCore/releases/tag/v1.2.0), [v1.1.0](https://github.com/thodstein/VaultCore/releases/tag/v1.1.0), [v1.0.0](https://github.com/thodstein/VaultCore/releases/tag/v1.0.0)) опубликованы: подписанные Android APK + Windows MSI/NSIS + ZIP расширения + `latest.json`/`SHA256SUMS.txt`; 6 секретов настроены (`scripts/setup-release-keys.ps1`), `release.yml` повторяет сборку по любому тегу `v*.*.*`.

## Политики

- **Python разрешён** для служебных скриптов, инструментов и CI/CD (включая `tools/upstream/sync_upstream.py`).
- **Секреты запрещены** в коде и истории Git (`.kdbx` вне `tests/fixtures/`, `.vcm`, `.vct`, `.jks`, `.key`, `.env`, сертификаты, бэкапы ключей).
- Тяжёлые фото/видео не попадают в `vault.kdbx` — только в изолированный `media-vault/` (`.vcm`).
