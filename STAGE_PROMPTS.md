# STAGE_PROMPTS.md — Пошаговые промпты для AI-агента (VaultCore v5)

Запускай этапы последовательно. Не переходи к следующему этапу, пока не выполнены все пункты **Критериев приемки (DoD)** текущего этапа.

---

## ЭТАП 0 — Подготовка, перенос навыков из BodyBuildHealth и публичный GitHub-репозиторий

```text
Ты — Senior Systems & Security Architect (Rust, Kotlin, TypeScript, Go). Прочитай файлы AGENTS.md, SPEC.md, KDBX_SCHEMA.md, SYNC_PROTOCOL.md, OCR_AND_MEDIA_VAULT_SPEC.md и RELEASING_SECRETS.md в корне проекта.

Выполни Этап 0:
1. Изучи мой репозиторий https://github.com/thodstein/BodyBuildHealth: забери оттуда все полезные скилы (skills), правила, инженерные соглашения и CI/CD-паттерны, адаптировав их под требования безопасности VaultCore.
2. Проведи аудит текущего рабочего окружения (rustup, targets для Windows и Android, cargo-ndk, cargo-audit, Android SDK/NDK, JDK 17/21, Gradle, Go 1.23+, Node.js LTS, pnpm, @tauri-apps/cli v2, git, gh). Установи недостающие инструменты/скилы (или выдай точный список команд, если нужны права администратора).
3. Создай ПУБЛИЧНЫЙ репозиторий VaultCore на GitHub (`gh repo create VaultCore --public`), настрой .gitignore (исключив любые .kdbx, .vcm, .vct, .jks, .key, .env, приватные сертификаты и папку бэкапа ключей), сохрани готовые файлы комплекта (`scripts/setup-release-keys.ps1`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`) и сгенерируй базовую структуру монорепозитория:
   - core-rust/
   - desktop-win/
   - android-app/
   - browser-ext/
   - browser-importer/
   - scripts/ (строго Bash / PowerShell, 0 Python)
   - .github/workflows/ (УЖЕ ГОТОВЫ `ci.yml` и `release.yml` в этом комплекте — оставь их в репозитории, не добавляй Python и используй 6 секретов из RELEASING_SECRETS.md)
4. Создай тестовый генератор (на Rust) для создания тестовой базы `test_vault.kdbx` в `tests/fixtures/` (10 фейковых записей: логины, TOTP, карта, документ РФ, Wi-Fi, заметка).

КРИТЕРИИ ПРИЕМКИ (DoD):
- В репозитории 0 строк Python и 0 секретов.
- Публичный репозиторий создан на GitHub, первый коммит запушен, `.github/workflows/ci.yml` отработал зелено (`policy-guard` PASSED).
```

---

## ЭТАП 1 — Единое Rust-ядро (`core-rust/`) + Mozilla UniFFI

```text
Выполни Этап 1 согласно SPEC.md, KDBX_SCHEMA.md, SYNC_PROTOCOL.md и OCR_AND_MEDIA_VAULT_SPEC.md: реализуй библиотеку `core-rust/`.

Требования:
1. Формат KDBX 4.1 (чтение KDBX 4.0) на базе проверенного крейта `keepass` (`sseemayer/keepass-rs`) и/или паттернов `BigToEstDev/kdbx-core`: строго AES-256-CBC или ChaCha20 + блочный HMAC-SHA256, KDF Argon2id, поддержка Master Password + Keyfile.
2. Безопасность памяти: `Zeroizing` / `ZeroizeOnDrop` для ключей, паролей и чанков медиа.
3. Полный CRUD по схеме `KDBX_SCHEMA.md`, атомарная запись (`vault.kdbx.tmp` → проверка HMAC → rename) + ротация локальных бэкапов.
4. Движок 2FA (TOTP, HOTP, Steam Guard), генератор паролей и Diceware-пассфраз (RU + EN), сопоставление доменов (`eTLD+1`), Fuzzy Search + исправление раскладки RU/EN, локальный аудит (`zxcvbn`).
5. Бесконфликтное слияние баз (`merge_vaults`) по `SYNC_PROTOCOL.md` с `<DeletedObjects>`, сохранением конфликтующих ревизий в `<History>` и unit-тестом сходимости на 3 устройствах (Multi-Peer Convergence).
6. Модуль реестра устройств и бинарного фрейминга для Bluetooth RFCOMM (`sync_peers.rs`, `sync_bt_frame.rs` с `VCBT` кадрами, CRC32 и прикладным E2E-шифрованием поверх потока).
7. Модуль семантического парсинга OCR (`ocr_parser.rs`): разбор сырого текста в поля `KDBX_SCHEMA` для карт (алгоритм Луна), паспорта РФ/MRZ, СНИЛС/ИНН (контрольные суммы), ВУ, Wi-Fi наклеек, логинов/URL/паролей и 2FA recovery-кодов.
8. Потоковый криптодвижок Медиа-сейфа (`media_vault.rs`): формат `.vcm` с чанковым XChaCha20-Poly1305 (1 МБ чанки, до 4 ГБ, Random-Access Seek `read_range(offset, len)` без записи на диск) + статистика для Storage Dashboard и изоляция Duress-каталогов.
9. Биндинги **Mozilla UniFFI** для чистого Kotlin API.

КРИТЕРИИ ПРИЕМКИ (DoD):
- `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test` — 100% зеленые (включая тесты 3-устройственного merge, BT-фрейминга, OCR-парсера и Seek-расшифровки `.vcm`).
- Успешная кросс-компиляция `cargo ndk -t arm64-v8a build --release` и генерация Kotlin-биндингов UniFFI.
```

---

## ЭТАП 2 — Десктоп Windows (`desktop-win/` — Tauri 2)

```text
Выполни Этап 2 согласно SPEC.md и OCR_AND_MEDIA_VAULT_SPEC.md: создай десктопное приложение Windows на Tauri 2 (прямое подключение `core-rust` + React/TypeScript UI).

Требования:
1. Минималистичный UI (Fluent Design, темы: светлая, темная, AMOLED), цветовая подсветка паролей, Large Type, карточки по `KDBX_SCHEMA.md`, Избранное/Недавние, теги, папки, мультивыбор, 2FA.
2. Windows Hello Quick Unlock (TPM/DPAPI + принудительный вывод на передний план), `WDA_EXCLUDEFROMCAPTURE`, умный буфер обмена + таймер очистки в трее, глобальный быстрый поиск (`Ctrl+Shift+Space`), умная пауза автоблокировки при просмотре видео/импорте/синхронизации.
3. Импорт Уровень 1A (CSV/JSON из браузеров + открытые профили Firefox + Bitwarden/KeePass XML).
4. Офлайн-OCR на Windows: захват области экрана (скриншот-сниппер), вставка из буфера (`Ctrl+V`) и Drag & Drop изображений → `Windows.Media.Ocr` (резерв `ocrs`) → `core-rust::ocr_parser` → автозаполнение полей карточки с предпросмотром.
5. Раздел «Медиа-сейф» на Windows: галерея с зашифрованными WebP-превью, импорт фото/видео до 4 ГБ, просмотр фото и потоковое воспроизведение видео через защищенный локальный loopback `Range`-сервер без записи на диск, Storage Dashboard, альбомы/теги, массовый экспорт.
6. Автообновление через `tauri-plugin-updater` по публичному GitHub Releases (`latest.json`, `bundle.createUpdaterArtifacts: true`, публичный ключ из `RELEASING_SECRETS.md`) с бэкапом `vault.kdbx`.

КРИТЕРИИ ПРИЕМКИ (DoD):
- `pnpm typecheck && pnpm lint && cargo clippy -- -D warnings && pnpm tauri build` проходят без ошибок.
```

---

## ЭТАП 3 — Опциональный внешний импортер браузеров (`browser-importer/` — Go, Уровень 1B)

```text
Выполни Этап 3 (релиз v1.1 / опциональный отдельный модуль): реализуй внешний Go-модуль `browser-importer/` (`vaultcore-browser-pull.exe`) на базе `moonD4rk/HackBrowserData`.

Требования:
1. Собирается отдельно и НЕ включается в основной MSI-инсталлятор (0 срабатываний антивирусов у основного клиента).
2. Поиск профилей 29 браузеров, теневое копирование БД с затиранием, расшифровка и вывод JSON строго в `stdout` без записи на диск.
3. Подключение по кнопке в `desktop-win` через защищенный pipe + дедупликация в `core-rust`.

КРИТЕРИИ ПРИЕМКИ (DoD):
- `go vet ./... && go test ./... && go build` проходят чисто; на диске не остается незашифрованных файлов.
```

---

## ЭТАП 4 — Браузерное расширение Manifest V3 + Native Messaging (`browser-ext/`)

```text
Выполни Этап 4 согласно SPEC.md: реализуй расширение Manifest V3 и нативный прокси `vaultcore-proxy.exe` (Rust) по протоколу `keepassxc-browser`.

Требования:
1. Единая сборка TypeScript MV3 для Chromium-браузеров и Firefox.
2. Native Messaging + шифрование X25519 + XSalsa20-Poly1305 + авторегистрация в реестре Windows.
3. Автозаполнение логина/пароля/TOTP, автосохранение/обновление при отправке формы, Passkeys (`KPEX_PASSKEY_*`), защита от фишинга/Punycode.

КРИТЕРИИ ПРИЕМКИ (DoD):
- `pnpm build` чисто, автозаполнение и сохранение работают в связке с `desktop-win`.
```

---

## ЭТАП 5 — Мобильное приложение Android (`android-app/` — Kotlin + Jetpack Compose)

```text
Выполни Этап 5 (главный приоритет!): реализуй нативное Android-приложение на Kotlin + Jetpack Compose (`applicationId = com.thodstein.vaultcore`, `minSdk = 29`, 0 зависимостей от Google Play Services, полная совместимость с Huawei EMUI / HarmonyOS).

Требования:
1. Подключение `core-rust` через UniFFI Kotlin-биндинги (`arm64-v8a`, `armeabi-v7a`, `x86_64`) и чтение signingConfig из переменных окружения `ANDROID_KEYSTORE_PATH`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD` (совместимость с `.github/workflows/release.yml`).
2. UI (Material You, темы: светлая, темная, AMOLED), нижняя навигация одной рукой, подсветка паролей, Large Type, Swipe Actions, карточки по `KDBX_SCHEMA.md`.
3. **Мастер первичной настройки прав (Onboarding Checklist для Android / Huawei EMUI):** единый экран с индикаторами статуса и прямыми переходами в настройки (Autofill → Accessibility → Draw-Over → Исключение из оптимизации батареи / Ручное управление запуском EMUI → Установка неизвестных APK → Bluetooth-разрешения `BLUETOOTH_CONNECT`/`BLUETOOTH_SCAN`).
4. Биометрия: `BiometricPrompt` + `AndroidKeyStore` (`CryptoObject`) с разблокировкой < 200 мс + быстрый PIN; `FLAG_SECURE`, `EXTRA_IS_SENSITIVE`, `TYPE_TEXT_FLAG_NO_SUGGESTIONS`, умная пауза автоблокировки при длительных задачах (видео/импорт/синк) с мгновенной блокировкой при сворачивании/экране/Flip-to-Lock.
5. 3 эшелона автозаполнения: `AutofillService` + Inline Suggestions; Credential Manager API (`KPEX_PASSKEY_*`) с **рантайм-проверкой `CredentialProviderService`**; резервный `AccessibilityService` + `Draw-Over` + Magikeyboard.
6. Офлайн-OCR (камера «онлайн» + фото + скриншоты + системное меню «Поделиться»): Android CameraX `ImageAnalysis` + **вшитые прямо в APK модели `PP-OCRv4` (~12–15 МБ)** через ONNX Runtime / NCNN + `zxing-cpp`; Intent-фильтры `ACTION_SEND` и `ACTION_SEND_MULTIPLE` с диалогом выбора *«Распознать поля (OCR)»* или *«Сохранить в Медиа-сейф»*.
7. Отдел «Медиа-сейф»: галерея с зашифрованными WebP-превью, импорт фото/видео до 4 ГБ (очистка EXIF/GPS, опция удаления оригинала), встроенная защищенная камера (съемка сразу в `.vcm` минуя DCIM), потоковый видеоплеер на **Jetpack Media3 (ExoPlayer)** с кастомным `EncryptedVcmDataSource`, **Storage Dashboard** (шкала памяти + очистка кэша превью) и полная изоляция реального `media-vault/` при вводе Duress Password.
8. Автообновление без потери данных через публичный GitHub Releases (`latest.json` → `platforms["android-universal"]`, проверка SHA-256, бэкап `vault.kdbx`, `REQUEST_INSTALL_PACKAGES` + `FileProvider`).

КРИТЕРИИ ПРИЕМКИ (DoD):
- `./gradlew lint testDebugUnitTest assembleRelease` проходят чисто.
- Холодный старт UI < 300 мс, биометрия < 200 мс, 0 зависимостей от GMS, OCR работает в авиарежиме из коробки, видео воспроизводится с перемоткой без создания временных файлов на диске.
```

---

## ЭТАП 6 — Мульти-транспортная синхронизация (Wi-Fi, Bluetooth, Мобильная сеть), Мульти-устройства и выпуск релиза

```text
Выполни Этап 6 согласно SYNC_PROTOCOL.md, RELEASING_SECRETS.md и SPEC.md:

Требования:
1. **Экран управления устройствами и режимы выбора (Android + Windows):**
   - Реестр доверенных устройств (`trusted_peers.json`) с неограниченным числом сопряженных телефонов, планшетов и ПК.
   - Переключатель режима: **«Синхронизировать со всеми устройствами»** vs **«Выбрать конкретные устройства»** (чекбоксы по устройствам + выбор баз Multi-Vault и флаг синхронизации Медиа-сейфа на каждый узел).
   - Умный выбор канала (Smart Transport Fallback): `Wi-Fi → Bluetooth → Мобильная сеть (VPN / WebDAV / P2P)` + возможность принудительно выбрать конкретный канал вручную.
2. **Транспорт 1 — Wi-Fi (LAN mDNS / Hotspot / Wi-Fi Direct):**
   - Локальный HTTPS-сервер в `desktop-win` (и опциональный сервер-режим на Android для синхронизации телефон ↔ телефон), mDNS `_vaultcore._tcp.local.`, порт `18443`, mTLS, QR-сопряжение с Certificate Pinning, `/status`, `/pull`, `/push` + 409 Conflict merge.
   - Дельта-синхронизация Медиа-сейфа (`/api/v1/media/manifest`, `/blob/{id}` с HTTP `Range` докачкой, сверкой SHA-256 и Smart Offload).
3. **Транспорт 2 — Bluetooth (RFCOMM / SPP — полностью без интернета и роутера):**
   - Единый SPP Service UUID `a7e3c901-8b42-4d19-9f50-76a4b12e8c01`: на Android `BluetoothServerSocket`/`BluetoothSocket`, на Windows — Win32 Winsock `AF_BTH`/`BTHPROTO_RFCOMM` в Rust.
   - Бинарный фрейминг `core-rust::sync_bt_frame` + прикладное E2E-шифрование поверх RFCOMM с проверкой `cert_sha256`.
   - По умолчанию синхронизирует `vault.kdbx` и `.vct` превью; для тяжелых `.vcm` видео запрашивает подтверждение.
4. **Транспорт 3 — Мобильная сеть (4G/5G / Интернет):**
   - Поддержка маршрутизации по VPN-адресу ПК (`vpn_host:18443` через WireGuard / AmneziaWG / Tailscale), асинхронный WebDAV-клиент (работает при выключенном ПК) и подготовка адаптера P2P QUIC (`iroh`, v1.2+).
   - Раздельные тумблеры мобильного трафика: для `vault.kdbx` (вкл. по умолчанию) и для Медиа-сейфа (выкл. по умолчанию).
5. **Резервные каналы и проверка релиза:**
   - `FileWatcher` (Syncthing) + `adb reverse` USB + холодный бэкап на USB/OTG.
   - Проверка `.github/workflows/release.yml` на тестовом теге `v1.0.0-rc.1`: сборка подписанных APK + MSI/NSIS, `SHA256SUMS.txt` и валидный `latest.json` во вкладке Releases.

КРИТЕРИИ ПРИЕМКИ (DoD):
- Сквозной тест 1 (Wi-Fi): синхронизация KDBX + видео с докачкой между телефоном и ПК.
- Сквозной тест 2 (Bluetooth): при выключенном Wi-Fi и мобильном интернете база `vault.kdbx` синхронизируется телефон ↔ ПК за секунды по RFCOMM с E2E-шифрованием.
- Сквозной тест 3 (Мобильная сеть + 3 устройства): редактирование на Телефоне 1 (4G/5G) и Ноутбуке → синхронизация «На все» и «По выбору» → полная сходимость без зомби-записей и без утечки мобильного трафика на тяжелые видео.
```
