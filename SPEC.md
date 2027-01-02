# SPEC.md — Полное техническое задание: Личный менеджер паролей «VaultCore» (v5)

## 1. Концепция и жесткие ограничения

- **Назначение:** Персональный автономный (offline-first) менеджер паролей, Passkeys, 2FA-кодов, банковских карт, документов РФ, офлайн-OCR сканер (камера/фото/скриншоты) и защищенный Медиа-сейф для фото и видео (до 4 ГБ на файл) для **Android** (включая Huawei EMUI / HarmonyOS без Google Play Services) и **Windows 10/11**.
- **Модель безопасности:** Zero-Knowledge, без обязательных сторонних облаков, без подписок, без телеметрии и crash-репортов наружу.
- **Формат базы:** Открытый стандарт **KDBX 4.1** (чтение KDBX 4.0) — 100% совместимость с KeePassXC и KeePassDX + изолированный Sidecar **Media Vault (`media-vault/`)** для тяжелых фото и видео.
- **Статус репозитория:** **ПУБЛИЧНЫЙ** репозиторий на GitHub (`VaultCore`), строго 0 секретов в коде; ключи подписи только в GitHub Secrets (`scripts/setup-release-keys.ps1` + `RELEASING_SECRETS.md`).
- **Стек:** Rust, Kotlin (Jetpack Compose), TypeScript (Tauri 2 + React + Manifest V3), Go (опциональный внешний импортер); Python разрешён для служебных скриптов, инструментов и CI/CD.
- **Приоритет платформ:** Android и Windows. При системных барьерах на Windows фокус и полнота функционала не тормозятся и переносятся на Android.

---

## 2. Матрица Open-Source источников

| Источник (GitHub)                                                                                                                                                                                  | Стек / Лицензия                             | Заимствуемые модули и паттерны                                                                                                                                                                                                                |
| :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------ | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [BigToEstDev/kdbx-core](https://github.com/BigToEstDev/kdbx-core) + [sseemayer/keepass-rs](https://github.com/sseemayer/keepass-rs)                                                             | Rust (GPL-3.0 / MIT)                        | Чистое Rust-ядро KDBX 4.0/4.1 (`keepass-rs` как базовый/резервный парсер XML и HMAC-SHA256), Argon2id, `zeroize`, merge с `<DeletedObjects>`, биндинги через **Mozilla UniFFI**.                                                              |
| [keepassxreboot/keepassxc](https://github.com/keepassxreboot/keepassxc)                                                                                                                         | C++ / Qt (GPL-3.0)                          | Windows Hello Quick Unlock (TPM/DPAPI), глобальный Auto-Type, локальный IPC-сервер `BrowserServer`, Keyfile, SSH-Agent.                                                                                                                       |
| [keepassxreboot/keepassxc-browser](https://github.com/keepassxreboot/keepassxc-browser)                                                                                                         | TypeScript / JS (GPL-3.0)                   | Расширение Manifest V3 (Chrome, Edge, Яндекс.Браузер, Brave, Opera, Vivaldi, Firefox), Native Messaging Host, автозаполнение, автосохранение, Passkeys (WebAuthn).                                                                            |
| [moonD4rk/HackBrowserData](https://github.com/moond4rk/HackBrowserData)                                                                                                                         | Go (MIT)                                    | Опциональный внешний модуль Уровень 1B (`vaultcore-browser-pull.exe`): поиск профилей 29 браузеров на Windows, теневое чтение БД без закрытия браузера, обход Chrome 127+ App-Bound Encryption, вывод JSON в stdout без записи на диск.       |
| [kunzisoft/KeePassDX](https://github.com/kunzisoft/KeePassDX)                                                                                                                                   | Kotlin / Java (GPL-3.0)                     | Android `AutofillService`, Inline Suggestions, Credential Manager API (`KPEX_PASSKEY_*`) с рантайм-проверкой для Huawei/EMUI, защищенная клавиатура (Magikeyboard), `BiometricPrompt` + `AndroidKeyStore`.                                    |
| [bitwarden/android](https://github.com/bitwarden/android) + [bitwarden/clients](https://github.com/bitwarden/clients)                                                                           | Kotlin + TypeScript (GPL-3.0 / Apache-2.0)  | Резервное автозаполнение Android через `AccessibilityService` + `Draw-Over`, аудит паролей (повторы, слабые, HIBP k-anonymity), UX карточек.                                                                                                  |
| [protonpass/proton-pass-common](https://github.com/protonpass/proton-pass-common)                                                                                                               | Rust (GPL-3.0)                              | Сопоставление доменов (`eTLD+1`), генератор паролей и пассфраз, движок TOTP/HOTP/Steam Guard, алиасы.                                                                                                                                         |
| [PaddlePaddle/PaddleOCR](https://github.com/PaddlePaddle/PaddleOCR) + [robertknight/ocrs](https://github.com/robertknight/ocrs) + [zxing-cpp/zxing-cpp](https://github.com/zxing-cpp/zxing-cpp) | ONNX / NCNN / Rust / C++ (Apache-2.0 / MIT) | 100% офлайн OCR (RU + EN) без Google Play Services: вшитые в APK модели `PP-OCRv4` (~12–15 МБ) через ONNX Runtime / NCNN на Android, `Windows.Media.Ocr` / `ocrs` на Windows, чтение QR/штрихкодов в реальном времени с камеры и изображений. |
| [cryptomator/cryptomator](https://github.com/cryptomator/cryptomator) + [ente-io/ente](https://github.com/ente-io/ente)                                                                         | Java / Rust / Go / TS (GPL-3.0 / AGPL-3.0)  | Паттерны потокового блочного шифрования (chunked AEAD, XChaCha20-Poly1305 чанками по 1 МБ) для изолированного Медиа-сейфа: файлы до 4 ГБ, произвольный доступ (seek) и стриминг видео без расшифровки на диск.                                |
| [n0-computer/iroh](https://github.com/n0-computer/iroh) + [dani-garcia/vaultwarden](https://github.com/dani-garcia/vaultwarden)                                                                 | Rust (MIT / Apache-2.0 / AGPL-3.0)          | Референсы для P2P NAT-traversal через мобильную сеть (QUIC без проброса портов, v1.2+) и опциональной self-hosted серверной синхронизации.                                                                                                    |

---

## 3. Структура монорепозитория

```text
VaultCore/
├── AGENTS.md
├── SPEC.md
├── KDBX_SCHEMA.md
├── SYNC_PROTOCOL.md
├── OCR_AND_MEDIA_VAULT_SPEC.md
├── STAGE_PROMPTS.md
├── RELEASING_SECRETS.md
├── core-rust/             # Единое Rust-ядро (KDBX 4.1, крипто, TOTP, аудит, merge, OCR-парсер, MediaVault AEAD, Sync Engine, UniFFI)
├── desktop-win/           # Tauri 2 (прямое подключение core-rust crate + React/TS UI + WinRT OCR + Media loopback + Wi-Fi/BT/Mobile Sync Server)
├── android-app/           # Kotlin + Jetpack Compose + UniFFI (.so через cargo-ndk) + CameraX OCR + Media3 + Wi-Fi/BT/Mobile Sync Client
├── browser-ext/           # Расширение Manifest V3 (Chromium + Firefox)
├── browser-importer/      # Опциональный внешний Go-модуль (Уровень 1B)
├── scripts/
│   └── setup-release-keys.ps1  # Разовая генерация ключей подписи и экспорт в GitHub Secrets
└── .github/workflows/
    ├── ci.yml             # CI: Zero-Secrets guard, Rust, Android, Windows, Ext, Go
    └── release.yml        # Release: подписанный APK + MSI/NSIS + единый latest.json по тегу v*.*.*
```

---

## 4. Функциональные требования

### 4.1. Криптография и защита памяти

- **Контейнер паролей:** KDBX 4.1 (чтение KDBX 4.0).
- **Шифры KDBX:** строго **AES-256-CBC** или **ChaCha20** + блочный **HMAC-SHA256**.
- **KDF:** Argon2id (настраиваемые параметры памяти/итераций/параллелизма).
- **Составной ключ:** Мастер-пароль + опциональный Keyfile (XML 2.0 / 32-byte binary).
- **RAM:** принудительный `zeroize` всех ключей и буферов при блокировке и завершении операций.
- **Анти-захват экрана:** `FLAG_SECURE` (Android) и `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` (Windows).
- **Умный буфер обмена:** автоочистка через 15–30 сек + `ExcludeClipboardContentFromMonitorProcessing` (Windows) / `EXTRA_IS_SENSITIVE` (Android).

### 4.2. Автоподтягивание паролей из браузеров (2 контура)

- **Контур 1 — Импорт существующих паролей (Windows, 2 уровня):**
  - _Уровень 1A (вшит в Tauri, 100% чистый для антивирусов):_ импорт CSV/JSON из Chrome, Edge, Яндекс.Браузера, Brave, Opera, Vivaldi, Firefox + прямое чтение открытых баз Firefox (`key4.db`/`logins.json`).
  - _Уровень 1B (отдельный опциональный Go-бинарник `vaultcore-browser-pull.exe`):_ логика `HackBrowserData` (29 браузеров, теневая копия, DPAPI, Chrome 127+ App-Bound Encryption), передача JSON в Tauri через stdin/stdout pipe без сброса на диск.
  - Дедупликация по `(domain_eTLD+1, username)`.
- **Контур 2 — Живой перехват и автозаполнение (расширение Manifest V3):**
  - Native Messaging Host (`vaultcore-proxy.exe`) по протоколу `keepassxc-browser` (X25519 + XSalsa20-Poly1305).
  - Автоподстановка логина, пароля, TOTP; перехват отправки форм с предложением сохранить/обновить запись; поддержка WebAuthn / Passkeys.

### 4.3. Биометрия и разблокировка

- **Windows:** Windows Hello (лицо/палец/PIN) + DPAPI/TPM + принудительный вывод окна на передний план.
- **Android:** `BiometricPrompt` + `AndroidKeyStore` (`CryptoObject`) + быстрый PIN.
- **Умная пауза автоблокировки:** таймер бездействия ставится на паузу во время непрерывного просмотра видео, пакетного шифрования/импорта медиа или активной синхронизации. При сворачивании приложения, блокировке экрана или перевороте экраном вниз (Flip-to-Lock) блокировка и `zeroize` срабатывают мгновенно и безусловно.

### 4.4. Автозаполнение на Android (3 эшелона) + Мастер прав EMUI

1. **Основной:** нативный `AutofillService` + Inline Suggestions в клавиатуре.
2. **Passkeys:** `Credential Manager API` (Android 14+) с **рантайм-проверкой `CredentialProviderService`** (безопасно для Huawei EMUI/HarmonyOS); хранение по стандарту `KPEX_PASSKEY_*`.
3. **Резервный:** `AccessibilityService` + `Draw-Over` + защищенная клавиатура (Magikeyboard).
4. **Мастер первичной настройки прав (Onboarding Checklist для Android / Huawei EMUI):** единый экран при первом запуске с индикаторами статуса и прямыми переходами в системные настройки: Autofill → Accessibility → Draw-Over → Исключение из оптимизации батареи + **Ручное управление запуском** (EMUI/HarmonyOS) → Установка неизвестных APK (`REQUEST_INSTALL_PACKAGES`) → Разрешения Bluetooth (`BLUETOOTH_CONNECT` / `BLUETOOTH_SCAN`) для локальной BT-синхронизации.

### 4.5. Хранение данных, вложения, 2FA и аудит

- Типы карточек и точные поля — см. `KDBX_SCHEMA.md`.
- **Мелкие вложения в KDBX:** лимит **10 МБ на файл**, предупреждение при базе **> 25 МБ**, опциональное сжатие сканов в WebP, ленивая подгрузка в RAM.
- **2FA:** TOTP, HOTP, Steam Guard; сканер QR камерой (Android) и с экрана (Windows); автокопирование TOTP после автозаполнения пароля.
- **Генератор:** пароли + Diceware-пассфразы (RU + EN).
- **Аудит:** `zxcvbn`, дубли, устаревшие пароли, опционально HIBP k-anonymity.

### 4.6. Синхронизация: Телефон ↔ ПК, 3 транспорта и Мульти-устройства

Подробная техническая спецификация — в **`SYNC_PROTOCOL.md`**.

- **Мульти-устройства (по выбору или на все):**
  - Неограниченное количество сопряженных устройств (смартфоны Android, планшеты, ПК/ноутбуки Windows) в реестре `trusted_peers.json`.
  - Два режима синхронизации в UI:
    1. **«На все устройства» (`sync_mode = "all"`):** автоматическая синхронизация со всеми доступными доверенными устройствами.
    2. **«Выбрать устройства» (`sync_mode = "selected"`):** галочки выбора конкретных устройств + индивидуальные правила, какие базы (Multi-Vault) и нужно ли синхронизировать Медиа-сейф с каждым устройством.
  - Бесконфликтная сходимость (Multi-Peer Convergence) благодаря детерминированному entry-level merge в `core-rust` (UUID + `LastModificationTime` + `<DeletedObjects>` + сохранение конкурирующих версий в `<History>`).
- **Три основных канала связи с умным автопереключением (`Wi-Fi → Bluetooth → Мобильная сеть`):**
  1. **Wi-Fi (LAN mDNS / Wi-Fi Direct / Hotspot):** локальный HTTPS-сервер на порту `18443` (`_vaultcore._tcp.local.`), mTLS + Certificate Pinning, максимальная скорость для KDBX и больших видео Медиа-сейфа.
  2. **Bluetooth (RFCOMM / SPP — полностью без интернета и роутера):** прямой радиоканал между телефоном (Android `BluetoothSocket`) и ПК (Windows Win32 Winsock `AF_BTH`/`BTHPROTO_RFCOMM` в Rust) по единому SPP UUID `a7e3c901-8b42-4d19-9f50-76a4b12e8c01` с **прикладным E2E-шифрованием** поверх RFCOMM. По умолчанию передает `vault.kdbx` и WebP-превью (`.vct`); для тяжелых видео `.vcm` запрашивает подтверждение или откладывает до Wi-Fi.
  3. **Мобильная сеть (4G/5G / Интернет — удаленная работа через NAT/CGNAT):** 3 Zero-Knowledge режима (передаются строго зашифрованные `.kdbx` и `.vcm`):
     - _Режим A (VPN / Mesh):_ прямое mTLS-подключение к ПК по его адресу в WireGuard / AmneziaWG / Tailscale;
     - _Режим B (Асинхронный WebDAV / Relay):_ Nextcloud, роутер с диском/DDNS, Яндекс.Диск WebDAV — работает даже когда ПК выключен;
     - _Режим C (P2P QUIC NAT-traversal, v1.2+):_ прямое пробитие NAT через Rust `iroh` без проброса портов.
     - Раздельные тумблеры мобильного трафика: **«Пароли (KDBX) по мобильной сети» (ВКЛ по умолчанию)** и **«Медиа-сейф по мобильной сети» (ВЫКЛ по умолчанию)**.
- **Резервные каналы и бэкапы:** USB (`adb reverse`), Syncthing / локальный `FileWatcher`, автобэкап на доверенный USB/OTG и ротация локальных копий `vault_YYYYMMDD_HHMMSS.kdbx`.

### 4.7. Автообновление без потери данных (GitHub Releases)

- Кнопка «Проверить обновления» + опциональная фоновая проверка в Android и Windows.
- Источник: публичный репозиторий GitHub → **Releases** + единый манифест `latest.json` (генерируется `.github/workflows/release.yml` на `jq`).
- Верификация **SHA-256** + цифровой подписи + локальный бэкап `vault.kdbx` до установки.
- Первичная генерация ключей подписи и загрузка в GitHub Secrets выполняются скриптом `scripts/setup-release-keys.ps1` (см. `RELEASING_SECRETS.md`).

### 4.8. Офлайн-OCR: фото, скриншоты, меню «Поделиться» и камера «онлайн»

- Подробная спецификация — в **`OCR_AND_MEDIA_VAULT_SPEC.md`**.
- **Источники:** живая камера в реальном времени (Android CameraX `ImageAnalysis`), фото/скриншот из галереи, системное меню **«Поделиться в VaultCore» (`ACTION_SEND` и `ACTION_SEND_MULTIPLE`)**, захват области экрана / `Ctrl+V` / Drag & Drop на Windows.
- **100% локально из коробки:** на Android модели **`PP-OCRv4` (~12–15 МБ) вшиваются непосредственно в APK** (`assets/ocr/`), + `zxing-cpp`; на Windows — `Windows.Media.Ocr` + резерв `ocrs` (Rust).
- **Семантический парсер в `core-rust`:** банковские карты (Луна), паспорт РФ/MRZ, СНИЛС/ИНН (контрольные суммы), ВУ, реквизиты, Wi-Fi наклейки, логины/пароли, recovery-коды 2FA.

### 4.9. Зашифрованный Медиа-сейф (фото и видео с большим лимитом)

- Подробная спецификация — в **`OCR_AND_MEDIA_VAULT_SPEC.md`**.
- **Архитектура:** изолированный каталог `media-vault/` рядом с `vault.kdbx`, файлы **до 4 ГБ**, потоковый **XChaCha20-Poly1305** чанками по 1 МБ (`.vcm`), просмотр и перемотка видео без записи на диск (Android Media3 `DataSource` / Windows loopback `Range`), защищенная камера мимо DCIM, Duress-изоляция и Storage Dashboard (Smart Offload).

---

## 5. UX/UI и стандарты качества работы

- **Темы:** светлая, темная, **чисто-черная AMOLED** (Material You / Fluent Design).
- **Цветовая подсветка паролей**, **Режим «Крупный текст» (Large Type)**, **Фавиконки**, **Навигация одной рукой**.
- **Метрики производительности:** холодный старт UI **< 300 мс**, биометрическая разблокировка **< 200 мс** (через аппаратный `CompositeKey`; Argon2id только при ручном вводе мастер-пароля).
- **Атомарная запись:** `vault.kdbx.tmp` → проверка заголовка и HMAC → атомарный rename.
- **Анти-кэш клавиатуры:** `TYPE_TEXT_FLAG_NO_SUGGESTIONS`.

---

## 6. Разделение релизов (MVP v1.0 vs v1.1 vs v1.2+)

| Релиз        | Состав функционала                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Definition of Done                                                                                                                                                                                                           |
| :----------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **MVP v1.0** | `core-rust` (KDBX 4.1, Argon2id, AES-256-CBC/ChaCha20 + HMAC-SHA256, `zeroize`, `<DeletedObjects>`, TOTP, генератор, аудит `zxcvbn`, UniFFI); Android (Compose UI, AMOLED, `BiometricPrompt`, `AutofillService`, рантайм-проверка `CredentialProviderService`, Onboarding Checklist EMUI, QR-сканер, `FLAG_SECURE`, автообновление через GitHub Releases); Windows (Tauri 2, Windows Hello, защита буфера/экрана, импорт Уровень 1A CSV/JSON + Firefox, Tauri Updater); Расширение MV3 + `vaultcore-proxy.exe`; атомарная запись + бэкапы; готовые `.github/workflows/ci.yml`, `.github/workflows/release.yml` + `scripts/setup-release-keys.ps1`.                                                                                                                                                                                                                              | Подписанные APK и MSI в GitHub Releases. База открывается в KeePassXC и KeePassDX. Работает сквозной цикл: сохранение в браузере → слияние → автозаполнение на Android.                                                      |
| **v1.1**     | **Мульти-девайс и Мульти-транспорт синхронизация телефон ↔ ПК** («На все устройства» или «По выбору»): **Wi-Fi (LAN/Hotspot mTLS)** + **Bluetooth (RFCOMM/SPP с прикладным E2E)** + **Мобильная сеть (VPN-туннель + WebDAV)** с раздельным контролем мобильного трафика; **Офлайн-OCR** (живая камера «онлайн», фото, скриншоты, меню «Поделиться», вшитые `PP-OCRv4`, Windows OCR); **Базовый Медиа-сейф** (чанковый XChaCha20-Poly1305 до 4 ГБ/файл, потоковый видеоплеер без записи на диск, защищенная камера, альбомы, EXIF, Storage Dashboard, умная пауза автоблокировки); Multi-Vault, Go-импортер Уровень 1B, Spotlight-оверлей Windows, Magikeyboard + Accessibility, шаблоны документов РФ, фавиконки, Fuzzy Search + раскладка, Swipe Actions, Custom Auto-Type, Security Score Dashboard, Brute-Force Throttling, Пауза скриншота 30 сек, App Association Manager. | Синхронизация между телефоном, ПК и дополнительными устройствами работает по Wi-Fi, Bluetooth (без роутера) и мобильной сети с выбором «все или конкретные устройства»; OCR и Медиа-сейф до 4 ГБ работают офлайн из коробки. |
| **v1.2+**    | **P2P NAT-traversal по мобильной сети (`iroh` / QUIC без проброса портов)** и автоматический mesh-обмен по расписанию; **Инкрементальная дельта-синхронизация Медиа-сейфа** (HTTP `Range` докачка + Smart Offload видео на ПК с сохранением превью на смартфоне); Duress Vault (связка с фейковым Медиа-сейфом); схема Шамира (2-из-3 QR), NFC/YubiKey HMAC-SHA1, Emergency Kit PDF, перехват SMS/Push OTP, SSH/GPG-агент, In-App Isolated WebView, USB/ADB sync, Auto-USB Vault Mirror, Share Once, HIBP k-anonymity, Password Reuse Map, Change-Password Helper.                                                                                                                                                                                                                                                                                                              | Полная автономность в полевых условиях, докачка гигабайтных архивов, прямое P2P-соединение в 4G/5G и аппаратная криптозащита.                                                                                                |
