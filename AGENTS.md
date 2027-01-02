# AGENTS.md — Жесткие правила разработки VaultCore (v5)

Этот файл является обязательным контрактом для всех AI-агентов (Cursor, OpenCode, Antigravity, Codex, DeepSeek) при работе с репозиторием **VaultCore**.

## 1. Стек и ограничения

- **Python разрешён** в любом виде — скрипты, инструменты, проверки, генераторы, OCR/ML-пайплайны, CI/CD, вспомогательные утилиты: главное, чтобы всё работало и было проверено. Правило «0 Python» отменено; job `policy-guard` в `.github/workflows/ci.yml` проверяет только отсутствие секретов в Git.
- **Разрешённый стек:**
  - `core-rust/` — **Rust** (KDBX 4.1, криптография, TOTP, аудит, merge с `<DeletedObjects>`, парсер OCR-полей, потоковый движок Медиа-сейфа XChaCha20-Poly1305, протокол фрейминга и E2E-шифрования для Bluetooth/Wi-Fi/Mobile Sync, P2P QUIC iroh, SSH/GPG-агенты).
  - `android-app/` — **Kotlin + Jetpack Compose** (подключение ядра строго через **Mozilla UniFFI** + `cargo-ndk`, без ручного unsafe JNI; CameraX + вшитые в APK модели `PP-OCRv4` через ONNX Runtime/NCNN + `zxing-cpp`; Jetpack Media3 для потокового видео; Android `BluetoothSocket` RFCOMM + mTLS Wi-Fi/Mobile Sync + iroh P2P).
  - `desktop-win/` — **Tauri 2** (Rust backend подключает `core-rust` напрямую как crate без FFI + TypeScript/React UI; `Windows.Media.Ocr` / Rust `ocrs`; Win32 Winsock `AF_BTH`/`BTHPROTO_RFCOMM` Bluetooth сервер + локальный mTLS HTTPS-сервер + named-pipe SSH/GPG-агенты).
  - `browser-ext/` — **TypeScript**, Manifest V3 (Chromium + Firefox).
  - `browser-importer/` — **Go** (отдельный опциональный внешний модуль `vaultcore-browser-pull.exe`, не включаемый в основной MSI-инсталлятор).
  - Скрипты и CI/CD — **Bash / PowerShell / Python / Cargo / Gradle / pnpm / GitHub Actions** (`scripts/setup-release-keys.ps1`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`).
  - `tools/upstream/` — служебный манифест источников с закреплёнными ревизиями и скрипт синхронизации/переприменения патчей (Python).

## 2. Публичный репозиторий и нулевая утечка секретов

- Репозиторий на GitHub **ПУБЛИЧНЫЙ** (`https://github.com/thodstein/VaultCore`).
- **СТРОГО 0 СЕКРЕТОВ В КОДЕ И ИСТОРИИ GIT:** никаких ключей подписи `.jks`, паролей keystore, приватных ключей Tauri Updater, личных баз `.kdbx`, медиа-файлов `.vcm`, токенов API или IP-адресов в коммитах.
- Все 6 ключей подписи хранятся **исключительно в GitHub Secrets** (см. `RELEASING_SECRETS.md` и `scripts/setup-release-keys.ps1`).

## 3. Строгая совместимость со стандартом KDBX 4.1 и изоляция Медиа-сейфа

- Формат хранилища паролей: **KDBX 4.1** (чтение KDBX 4.0), строго **AES-256-CBC** или **ChaCha20** + блочный **HMAC-SHA256**, KDF **Argon2id**, обязательная поддержка `<DeletedObjects>`.
- **ЗАПРЕЩЕНО складывать тяжелые фото/видео внутрь `vault.kdbx`:** в KDBX хранятся только мелкие вложения до 10 МБ и 32-байтный ключ `VaultCore.MediaVault.MasterKey`. Все фото и видео Медиа-сейфа (до 4 ГБ на файл) хранятся в изолированном каталоге `media-vault/` в формате чанкового потокового шифрования (`.vcm`, XChaCha20-Poly1305 чанками по 1 МБ) согласно `OCR_AND_MEDIA_VAULT_SPEC.md`.
- **Duress Password + Медиа-сейф:** при вводе ложного мастер-пароля реальный `media-vault/` обязан быть полностью скрыт.
- Точные имена полей и префиксов — строго по `KDBX_SCHEMA.md` (включая SSH- и GPG-ключи для локальных агентов).

## 4. Синхронизация: Телефон ↔ ПК, 3 транспорта и Мульти-устройства

- Обязательна поддержка **трех основных каналов синхронизации** с автоматическим выбором самого быстрого доступного транспорта (`SYNC_PROTOCOL.md`):
  1. **Wi-Fi (LAN mDNS / Wi-Fi Direct / Hotspot)** — HTTPS + mTLS;
  2. **Bluetooth (RFCOMM / SPP)** — прямой обмен без интернета и роутера с прикладным E2E-шифрованием поверх RFCOMM;
  3. **Мобильная сеть (4G/5G)** — Zero-Knowledge синхронизация через VPN-туннель (WireGuard/AmneziaWG/Tailscale), асинхронный WebDAV и/или P2P QUIC (`iroh`), с раздельными переключателями мобильного трафика для KDBX (вкл.) и Медиа-сейфа (выкл. по умолчанию).
- Обязательна поддержка **мульти-устройств** (неограниченное число телефонов, планшетов, ПК): два режима в UI — **«На все устройства»** и **«По выбору (отмеченные устройства + индивидуальные правила баз/медиа)»**.

## 5. Приоритет платформ и аппаратные ограничения

- Целевые платформы: **Android** (`applicationId = com.thodstein.vaultcore`, `minSdk = 29`, 0 зависимостей от Google Play Services, полная поддержка Huawei EMUI / HarmonyOS) и **Windows 10/11**.
- **Правило приоритета:** При системных ограничениях Windows фокус и полнота фич не тормозятся и переносятся на Android, а для Windows сохраняется стабильный рабочий набор.
- **Huawei / EMUI защита:** рантайм-проверка `CredentialProviderService`, 0 зависимостей от ML Kit / GMS (модели `PP-OCRv4` вшиваются в APK), экран первичной настройки прав **Onboarding Checklist** (включая Bluetooth-разрешения `BLUETOOTH_CONNECT`/`BLUETOOTH_SCAN` и ручное управление запуском EMUI).

## 6. Безопасность памяти, диска и обновлений

- Принудительный `zeroize` для всех ключей, паролей и буферов расшифровки (включая чанки Медиа-сейфа) в Rust.
- **Zero-Trace Media & OCR:** запрещено сохранять расшифрованные фото, видео или кадры OCR на диск в открытом виде.
- **Умная пауза автоблокировки:** пауза таймера при просмотре видео, пакетном шифровании или синхронизации; мгновенная блокировка при сворачивании, выключении экрана или Flip-to-Lock.
- **Atomic Write:** запись `vault.kdbx` строго через `.tmp` → проверка заголовка и HMAC → атомарный rename + ротация бэкапов.
- Защита экрана (`FLAG_SECURE` / `WDA_EXCLUDEFROMCAPTURE`) и умный буфер обмена (`EXTRA_IS_SENSITIVE` / `ExcludeClipboardContentFromMonitorProcessing`).
- **Автообновление без потери данных:** публичный GitHub Releases + единый `latest.json` (`.github/workflows/release.yml`), проверка SHA-256 и цифровой подписи, бэкап `vault.kdbx` до установки.

## 7. Порядок работы и ворота качества (Quality Gates)

1. На Шаге 0 изучи `https://github.com/thodstein/BodyBuildHealth` и перенеси полезные скилы, правила и CI/CD-паттерны.
2. Готовые `.github/workflows/ci.yml`, `.github/workflows/release.yml` и `scripts/setup-release-keys.ps1` уже лежат в комплекте — сохрани их в репозитории.
3. Двигайся строго по этапам из `STAGE_PROMPTS.md` и границам релизов из `SPEC.md` (сначала полностью рабочий **MVP v1.0** без заглушек, затем v1.1 и v1.2+).
4. Перед завершением каждого этапа прогоняй `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `./gradlew lint testDebugUnitTest`, `pnpm typecheck && pnpm lint && pnpm build`, `go vet ./... && go test ./...`, `python tools/upstream/sync_upstream.py --check`.
