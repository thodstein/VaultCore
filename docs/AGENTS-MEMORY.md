# AGENTS-MEMORY — выученные факты VaultCore

Формат: `- [area] факт. Источник: path:line / команда / URL.`
Секреты, реальные пароли и приватные ключи сюда не попадают.

## core / kdbx

- [kdbx] `keepass 0.18.11` пишет только KDBX 4.x (`Database::save`), читает 4.0/4.1; `DeletedObjects` — публичное поле `Database.deleted_objects: HashMap<Uuid, Option<NaiveDateTime>>`. Источник: `core-rust/src/kdbx.rs`, `keepass-0.18.11/src/db/types/mod.rs`.
- [kdbx] KDF-параметры задаются через `KdfConfig::Argon2id { iterations, memory (байты!), parallelism, version: argon2::Version::Version13 }`; тип `argon2::Version` приходит из крейта `rust-argon2`, а не `argon2` (конфликт имён). Источник: `core-rust/Cargo.toml`, `core-rust/src/kdbx.rs::create`.
- [kdbx] `Entry::parent()` есть только у `EntryRef`/`GroupRef`; у `EntryMut`/`GroupMut`/`Group`/`Entry` его нет — родителя получают из `target.entry(eid).parent().id()` до мутабельного заимствования. Источник: `core-rust/src/merge.rs`.
- [tests] KDBX хранит время с точностью до секунды: для детерминированных тестов merge использовать `Vault::set_clock_override`, `create_entry_at`, `update_entry_at`. Источник: `core-rust/src/kdbx.rs`, `core-rust/src/merge.rs` tests.

## ocr

- [ocr] Строка MRZ TD3 должна иметь 44 символа, добитые `<`, а не пробелами: парсер снимает пробелы и требует длину 44. Источник: `core-rust/src/ocr_parser.rs::parse_mrz`, тест `td3_lines`.
- [ocr] Регулярка держателя карты должна ограничивать пробелы одной строкой `[ \t]+`, иначе жадный матч захватывает следующую строку `CVV` и отбрасывается фильтром. Источник: `core-rust/src/ocr_parser.rs::parse_card`.

## sync / bt

- [sync] Неудачный `select_transport` для медиа по BT/мобильной сети — это политика по умолчанию (`allow_media_over_bluetooth=false`, `allow_media_over_cellular=false`), а не баг. Источник: `core-rust/src/sync_peers.rs::tests::media_over_bt_and_cellular_blocked_by_default`.
- [sync] В `BtSecureChannel::seal_frame` префикс nonce зависит от роли (инициатор `VA2B`, ответчик `VB2A`), а ключи — от направления; иначе ответные кадры не расшифровываются. Источник: `core-rust/src/sync_bt_frame.rs`.

## media

- [media] Заголовок `.vcm` — 128 байт: AAD обёртки ключа = `header[0..24] || base_nonce(16) || created_at(8)`; AAD чанка = `"VCM1" || index u64 BE || is_last`. Источник: `core-rust/src/media_vault.rs::header_aad`, `chunk_aad`.
- [media] В тестах маршрутов `assert_eq!` для `Path` и `PathBuf` требует `to_path_buf()`/`.as_path()` с одной стороны. Источник: `core-rust/src/media_vault.rs` tests.

## process / ci

- [process] В окружении Windows локальные `ANDROID_HOME`/`NDK_HOME` не заданы; SDK — `C:\Users\<user>\AppData\Local\Android\Sdk`, NDK 28.2.13676358 / 30.0.16248370, build-tools 35.0.0/36.0.0, `JAVA_HOME=D:\tools\jdk-21`. Источник: аудит окружения Этапа 0.
- [process] `cargo clippy --all-targets --all-features -- -D warnings` включает UniFFI `cli`-фичу; бинарь `uniffi-bindgen` собирается только с `--features cli`. Источник: `core-rust/Cargo.toml`.
- [process] Powershell `Get-Content` без `-Encoding UTF8` портит кириллицу в regex-скриптах — читать/писать файлы через `[IO.File]::ReadAllText(..., UTF8)`. Источник: инцидент при дедупликации Diceware-списков.

## android

- [android] `CredentialProviderService` (API 34+) требует реализации `onBeginGetCredential`, `onBeginCreateCredential`, `onClearCredentialState`; типы запроса — `android.service.credentials.*`, исключения — `android.credentials.*` (`ClearCredentialStateRequest` лежит в `android.service.credentials`, а `ClearCredentialStateException` — в `android.credentials`). Источник: `javap android.service.credentials.CredentialProviderService`, `android-app/.../VaultCredentialProviderService.kt`.
- [android] В платформенных стилях compileSdk 35 нет `Theme.Material.Translucent` / `Theme.Material.Translucent.NoTitleBar`; для прозрачной Activity использовать `@android:style/Theme.Translucent.NoTitleBar`. Источник: ошибка AAPT при `processDebugResources`.
- [android] В UniFFI Kotlin `u64` → `ULong`, `u32` → `UInt`: `totpCode(uri, unixTime.toULong())`, `mediaReadRange(..., offset.toULong(), len.toUInt())`; `FfiMediaMeta.originalSize` тип `ULong`. Источник: сгенерированный `uniffi/core_rust/core_rust.kt`.
- [android] ONNX Runtime `OrtSession.Result` для выхода `[1,T,C]` отдаёт `Array<Array<FloatArray>>`: `first[0] as Array<FloatArray>` — это шаги, каждый `FloatArray` — логиты классов. Источник: `android-app/.../ocr/OcrEngine.kt`.

## ci / desktop

- [ci] `taiki-e/install-action@cargo-ndk` — невалидная ссылка (action не резолвится даже при `if: false` и валит job); правильно: `uses: taiki-e/install-action@v2` + `with: tool: cargo-ndk`. Источник: failed run 52286524968.
- [ci] `rustsec/audit-check@v2` падает при предупреждениях (unmaintained) без права `checks: write`; надёжнее `cargo-audit` CLI + `.cargo/audit.toml` (`[advisories] ignore = [...]`). Источник: `.github/workflows/ci.yml`, `.cargo/audit.toml`.
- [desktop] Tauri `tauri build` с `createUpdaterArtifacts` требует валидный base64 `plugins.updater.pubkey` и `TAURI_SIGNING_PRIVATE_KEY` в окружении; placeholder-строка в pubkey валит этап подписи уже после сборки MSI/NSIS. Источник: `desktop-win/src-tauri/tauri.conf.json`.

## sync / desktop / android (2026-12-28, remainder closure)

- [sync] Windows `listener.set_nonblocking(true)` + `accept()` наследует nonblocking accepted socket → rustls `StreamOwned` падает с WSAEWOULDBLOCK (10035); в `handle_connection` обязательно `stream.set_nonblocking(false)`. Источник: `desktop-win/src-tauri/src/sync_server.rs`.
- [bt] SDP Data Element header = `(type << 3) | sizeDescriptor` (SEQUENCE=6 → 0x35/0x36, UUID16=0x19, UUID128=0x1C, TEXT=4 → 0x25); `WSASetServiceW` для BTH требует `Win32_System_Com` feature (BLOB) и `CSADDR_INFO`/`SOCKADDR_BTH` packed(1). Источник: `desktop-win/src-tauri/src/bt_rfcomm.rs`.
- [sync] Общий HTTP-роутер синхронизации — `core_rust::sync_http::handle_http(HttpRequestLite) -> HttpResponseLite`; медиа-manifest несёт `media_type` (`photo`/`video`/`preview`/`other`), `media_put_blob` принимает kind `photo`/`video`/`vct`/`vcm`. Источник: `core-rust/src/sync_http.rs`.
- [android] CameraX `LifecycleCameraController.startRecording(FileDescriptorOutputOptions, AudioConfig, ...)` не принимает null — нужен `AudioConfig.AUDIO_DISABLED`; `FileDescriptorOutputOptions.Builder(ParcelFileDescriptor)` + pipe `ParcelFileDescriptor.createPipe()` позволяют писать видео сразу в `.vcm` через `mediaWriterStart`. Источник: `SecureCamera.kt`.
- [android] `androidx.credentials:credentials:1.3.0` содержит `androidx.credentials.provider.*` (CredentialProviderService, PublicKeyCredentialEntry, PendingIntentHandler); платформенный `android.credentials.GetPublicKeyCredentialOption` в SDK 35 отсутствует — использовать androidx. Ответ на PendingIntent возвращается через `PendingIntentHandler.setGetCredentialResponse`/`setCreateCredentialResponse` и `setResult(RESULT_OK, intent)`. Источник: javap классов AAR.
- [android] `PasskeyCrypto`: WebAuthn assertion подписывается ECDSA SHA-256 (DER) по `authData || clientDataHash` (или SHA-256(clientDataJSON)); create — CBOR `{fmt:"none",attStmt:{},authData}` с COSE EC2 (1:2, 3:-7, -1:1, -2:x, -3:y). Источник: `sync/PasskeyCrypto.kt`, `PasskeyCryptoTest`.
- [browser] Chromium Login Data v10/v11/v20 пароли НЕ содержат 32-байтный SHA-256(host_key) (он только у cookies). v20 = AES-256-GCM с ключом из `os_crypt.app_bound_encrypted_key` (`APPB` + COM `IElevator::DecryptData`); vtable slot: Chrome/Brave/Chromium 5, Edge 8; `IElevator2Chrome` IID `{1BF5208B-...}`, Edge `IElevator3Edge` `{12B23868-...}`. Валидация пути вызывающего процесса в elevation service может отклонить внешний процесс (нужен in-browser injector как в HackBrowserData). Источник: research report / Chromium `elevation_service_idl.idl`.
- [firefox] NSS `key4.db`: `nssPasswordKey = SHA384(globalSalt||pw)` при 48-байтном salt, иначе SHA1; `password-check` и `nssPrivate.a11` — PKCS#12 PBE SHA1+3DES-CBC (OID 1.2.840.113549.1.12.5.1.3) или PBES2/PBKDF2/AES-256-CBC; IV в PBES2 DER хранится 14 байт, реальный IV = `04 0e || iv14`; `a102 == F8 00..01` (SDR key id), Firefox 144+ ключ `a3='as-logins-key'` + `logins.db` JWE `{"alg":"dir","enc":"A256GCM"}` (AAD = base64url header, nonce/ct/tag). Источник: `browser-importer/firefox.go`, `firefox_nss_test.go`.
- [ocr] RapidOCR ONNX моделей в GitHub Releases больше нет: качать с ModelScope `RapidAI/RapidOCR` revision `v3.10.0` (`onnx/PP-OCRv4/det/ch_PP-OCRv4_det_mobile.onnx`, `rec/cyrillic_PP-OCRv3_rec_mobile.onnx`, `rec/latin_PP-OCRv3_rec_mobile.onnx`); dict = `[""] + lines + [" "]` (C=165/187); det: BGR, `(v/255-0.5)/0.5`, min-side>=736, multiple 32, thresh 0.3/box 0.5/unclip 1.6; rec: height 48, width>=320, pad zeros. Источник: scripts/fetch-ocr-models.ps1, OcrEngine.kt.
- [process] Параллельные edit-вызовы к ОДНОМУ файлу перезаписывают друг друга (last-write-wins) — правки одного файла делать последовательно. Источник: инцидент с импортами Panels.kt/SecureCamera.kt.
- [release] `scripts/setup-release-keys.ps1` под Windows PowerShell 5.1 требует UTF-8 BOM + CRLF (иначе here-string ломается на кириллице); ключи созданы, 6 секретов загружены, `tauri.conf.json` pubkey обновлён.

- [sync] iroh 1.7 минимально собирается с `default-features = false, features = ["tls-ring"]`; `Endpoint::builder(presets::N0).secret_key(key).alpns(vec![...]).bind()`, `EndpointAddr::new(public)` (или `from_parts(id, [TransportAddr::Ip(addr)])`), `conn.open_bi()/accept_bi()`, `RecvStream::read` возвращает `Result<Option<usize>, _>`, `SendStream::finish()` без await. Источник: desktop-win/src-tauri/src/p2p_iroh.rs.

## release (2026-12-29)

- [release] `gh release create ... --generate-notes` в job без `actions/checkout` падает `fatal: not a git repository`; в publish-release добавлен checkout (фикс в `.github/workflows/release.yml`).
- [android] В `build.gradle.kts` внутри `signingConfigs.create("release")` локальные `val keyAlias/keyPassword` перекрываются свойствами receiver → `keyAlias = keyAlias` был самоприсваиванием (null) и `packageRelease` падал «missing required property keyPassword»; переименованы в `envKeyAlias/envKeyPassword/envKeystorePassword/envKeystorePath`.
- [release] `keytool -storetype PKCS12` игнорирует отдельный `-keypass` (ключ получает store-пароль); скрипт `setup-release-keys.ps1` исправлен на `$androidKeyPass = $androidStorePass`, секрет `ANDROID_KEY_PASSWORD` обновлён.
- [release] Итог `v1.0.0-rc.1` (run 52315289762): APK 188 003 762 Б, MSI 10 379 264 Б, NSIS 7 092 149 Б, ZIP 28 317 Б, `latest.json` + `SHA256SUMS.txt` опубликованы; локальный `pnpm tauri build` с production-парой из backup: MSI 9.89 MiB + NSIS 6.76 MiB + `.sig`; локальный `assembleRelease` с production keystore: `app-release.apk` 186.7 MiB, apksigner v2 verified, CN=VaultCore Personal.

## release v1.0.0 (2026-12-29)

- [release] Финальный тег `v1.0.0` (commit `5cfa402`) прошёл workflow `release.yml` (run 52362843550): APK 188 003 754 Б, MSI 10 379 264 Б, NSIS 7 096 044 Б, ZIP 28 317 Б, `latest.json` version `1.0.0` (совпадает с `tauri.conf.json`/Android `versionName`), `SHA256SUMS.txt`; CI run 52362834189 success.
- [release] Публикация `latest.json`/`gh release create` требует checkout в publish-job; формат `SHA256SUMS`/`latest.json` стабилен между rc и финалом.

## v1.1 hardening (2026-12-30)

- [desktop] `ExcludeClipboardContentFromMonitorProcessing` добавляется через Win32 `RegisterClipboardFormatW` + `SetClipboardData` после `arboard.set_text` (не вызывать `EmptyClipboard` после вставки!). `GlobalFree` живёт в `Win32::Foundation`, не в `System::Memory`.
- [desktop] `tauri-plugin-global-shortcut` v2: `.with_shortcuts([...])?.with_handler(fn).build()`, сравнение `Shortcut` через `FromStr` + PartialEq; Auto-Type через `SendInput` с `KEYEVENTF_UNICODE` (Tab/Enter — VK с KEYUP).
- [desktop] `ocrs 0.14` + `rten 0.28` (`default-features=false, features=["onnx"]`) используют `rten::Model::load_static_slice(include_bytes!(...))`; модели `text-detection.onnx` (2.5 МБ) + `text-recognition.onnx` (9.7 МБ) лежат в `src-tauri/resources/ocrs/`.
- [desktop] Firefox NSS: `key4.db` открывается через `rusqlite` (read-only); PBES2 IV в DER 14 байт требует префикс `04 0e`; `logins.db` JWE = `base64url(header)..base64url(nonce).base64url(ct).base64url(tag)` с AAD = ASCII header-сегмента.
- [desktop] `image 0.25` `ImageDecoder::orientation()` + `apply_orientation` удаляет EXIF при перекодировании; `webp::Encoder::from_rgba(...).encode(q)` даёт lossy WebP.
- [core] `.vmi` (альбом/теги) шифруется XChaCha20-Poly1305 ключом `SHA-256(master_key || "VMI-labels-v1")`; `VcmMeta`/FFI-структуры не менялись — метки отдельными функциями.
- [core] FFI `update_entry` теперь клонирует текущие `fields`, сохраняя OTP/карты/документы; добавлен `update_entry_with_fields` с merge-семантикой.
- [android] `InlinePresentation` — это `android.service.autofill.InlinePresentation(Slice, InlinePresentationSpec, bool)` (Slice из `android.app.slice`), а не `android.view.inputmethod`; Inline request берётся из `FillRequest.inlineSuggestionsRequest` (API 30+).
- [android] WorkManager Worker в том же процессе, что UI: если `VaultRepository.isOpen.value == true`, не закрывать engine после синхронизации (иначе UI «заблокируется»). Мастер-пароль для фоновой синхронизации — только AES-GCM в AndroidKeyStore (opt-in).
- [android] Draw-Over: `TYPE_APPLICATION_OVERLAY` + `SYSTEM_ALERT_WINDOW`; `Settings.canDrawOverlays`. Кастомная клавиатура — `InputMethodService` + `res/xml/method.xml`, Enter через `performEditorAction(EditorInfo.IME_ACTION_DONE)`.
- [android] Сервер 18443: `ClientIdentity.serverSslContext(trustAll)`, `needClientAuth=true`, pinning по SHA-256 клиентского сертификата из `SSLSession`; `/api/v1/pair` одноразовый токен TTL 120 с; push требует разблокированного engine для merge.
- [process] Не запускать несколько `edit` к одному файлу в одном параллельном батче — инструменты могут перетереть друг друга (терялись блоки import). Редактировать один файл последовательно.
- [process] Gradle на этой машине иногда падает DNS на repo.maven.apache.org; помогает `GRADLE_OPTS="-Djava.net.preferIPv4Stack=true"`.

## release v1.1.0 (2026-12-30)

- [release] Тег `v1.1.0` (commit c807c4d) прошёл `release.yml` (run 52588938042): APK 189 399 645 Б, MSI 25 477 120 Б, NSIS 21 127 553 Б, ZIP 28 316 Б, `latest.json` version `1.1.0`; CI 52586880355 на c807c4d success.
- [ci] Windows Tauri CI с `ocrs/rten/rusqlite/webp` занял ~9m23s (в пределах лимита); release-сборка Windows ~11m10s.

## v1.2 (2027-01-01)

- [core] YubiKey PC/SC APDU (`00 A4 04 00 07 A0000005272001`; HMAC `00 01 30|38 00 40` + 64B challenge с padLen; ответ 20B + SW 9000; composite = SHA-256(response)); OTP 16B = uid[6] + useCounter u16 LE + timestamp[3] + session u8 + random u16 + crc16 (CRC-16/CCITT reflected poly 0x8408 init 0xFFFF residual 0xF0B8); App Association = package + SHA-256 сертификата подписи; Emergency Kit PDF с QR на каждую долю; Share Once журнал хранит только SHA-256 id.
- [core] `share_once.rs` (`vcso1.` токен, XChaCha20-Poly1305, TTL, SHA-256-журнал), `templates.rs` (7 шаблонов РФ), `yubikey.rs` (modhex/OTP/CRC/APDU/HMAC/composite). FFI: `share_once_create/open`, `entry_templates_json`, `yubikey_parse_otp/decrypt_otp/select_apdu/hmac_apdu/parse_hmac_response/composite_component`.
- [desktop] Tauri commands: `share_once_*`, `entry_templates`, `yubikey_*`, `open_external`, `export_emergency_kit` (genpdf + Arial), `fetch_favicon` (https only, IP/localhost blocked, 256КБ, magic bytes, cache). UI: Multi-Vault chips, шаблоны в EntryEditor, Change-Password Helper, Share Once, Emergency Kit PDF, YubiKey, фавиконки, sync_vaults на устройство.
- [android] Multi-Vault savedVaultPaths, SmartOffload + `SyncEngine.smartOffloadToPc`, BackgroundSync интервал 15..720 мин, EmergencyKit PdfDocument + QR долей, OtpParser/Store/SmsReceiver/NotificationListener, AppAssociations с SHA-256 подписи, FaviconLoader, NfcOtpActivity (NDEF + IsoDep APDU HMAC-SHA1), Change-Password Helper, шаблоны. Тесты: 36.
- [process] `edit` может терять ранее добавленные импорты при серии правок файла; после массовых правок проверять `^import` одним проходом. PowerShell `-replace '^(package ...)'` без `\n` склеивает package и import — проверять первые строки.

## release v1.2.0 (2027-01-01)

- [release] Тег `v1.2.0` (commit 7eff32e) прошёл `release.yml` (run 53059077907): APK 189 842 385 Б (sha256 00293f3c…), MSI 26 157 056 Б (933964a6…), NSIS 21 665 356 Б (c821caae…), ZIP 28 317 Б, latest.json version `1.2.0`; CI 53058102598 на 7eff32e success.
- [core] v1.2-блокеры закрыты в v1.3: iroh-клиент на Android (нативная сборка 3 ABI, UniFFI `p2p_*`, Kotlin `IrohClient`/`SyncEngine` ветка `P2P_QUIC`), SSH/GPG-агенты (named pipes Windows + Unix-сокеты POSIX). NFC/YubiKey APDU HMAC-SHA1 протокол покрыт unit-тестами без физического ключа.


## v1.3 (2027-01-02)

- [core] `p2p_client.rs`: iroh 1.7 клиент для Android/UniFFI (`p2p_generate_secret`, `p2p_node_id`, `p2p_client_open/request/close`); кадры как в desktop `p2p_iroh.rs`, но ответ дополнительно принимается в внешнем кадре `[u32 len][payload]`; loopback-тест на `presets::Minimal` + `127.0.0.1:0` (без выхода в интернет). Источник: `core-rust/src/p2p_client.rs`.
- [core] `ssh_agent.rs`: протокол `ssh-agent` (11/12/13/14, RSA SHA-256/512 флаги 0x02/0x04, Ed25519/ECDSA/RSA, зашифрованные OpenSSH-ключи через bcrypt-pbkdf); `gpg_agent.rs`: Assuan (SETKEY/SETHASH/PKSIGN/PKDECRYPT/HAVEKEY/KEYINFO/GETINFO), keygrip RSA = SHA1(std_mpi(n)), Ed25519 = SHA1((1:p32:..)(1:a1:01)(1:b32:..)(1:g65:04||gx||gy)(1:n32:..)(1:q32:..)) — сверено с GnuPG 2.4.9 (векторы в тестах). D-строки INQUIRE обрабатываются как байты (не через UTF-8), иначе бинарный шифротекст портится.
- [desktop] `agent_server.rs`: Win32 named pipes (`CreateNamedPipeW`/`ConnectNamedPipe`/`ReadFile`/`WriteFile`), SSH pipe `\\.\pipe\openssh-ssh-agent` с fallback `vaultcore-ssh-agent`, GPG pipe `vaultcore-gpg-agent`; `AppState.vault` стал `Arc<Mutex<Option<VaultState>>>`; команды `agents_status/start/stop`; тесты поднимают реальные pipe.
- [android] `IrohClient.kt` (обёртка FFI, `IrohWire` чистые функции), `SyncEngine` ветка `P2P_QUIC` (`syncVaultIroh`, `syncMediaIroh`), поле `iroh_node_id` в SyncPanel, `BackgroundSync` учитывает iroh при online/allowMobile; секрет iroh в приватном `SharedPreferences("vaultcore_p2p")`.
- [core] `TimeOtp-*` (KeePass 2.47+) синтезируют `otpauth://` в `EntryView.otp` при пустом `otp`; `EntryView.expires/expiry` из `Times`; аудит: `health` (0..100, reuse −15/повтор, потолок 74, expiry 0/≤70), `expired`, `duplicates` (логин+пароль); `domain.rs`: `UriMatchMode` (domain/host/starts_with/exact/regex/never, поля `VaultCore.UriMatch*`), `URL_n`, `is_global_ip`/`url_host_is_public`/`resolve_public_host`.
- [desktop/android] `fetch_favicon`/`FaviconLoader`: только https, проверка literal-IP/localhost/.local, DNS-резолв всех адресов на глобальность, редиректы запрещены (desktop `.redirects(0)`, Android `instanceFollowRedirects=false`).
- [ext/importer] Эвристика нового пароля (`browser-ext/src/new_password.ts` + `pnpm test`, 2/3 поля и `autocomplete=new-password`, проверка rect/visibility); Go-импортёр извлекает `credit_cards` из `Web Data` (Chromium) в `cards`/`total_cards`, SchemaVersion 4.
- [process] Python разрешён для служебных скриптов и CI/CD; `policy-guard` проверяет только 0 секретов. `tools/upstream/sync_upstream.py --check` сверяет 16 внешних источников (закреплённые SHA, 33 артефакта) и патчи через `git -c core.autocrlf=false apply` (на Windows без `-c core.autocrlf=false` git apply меняет LF на CRLF). `tools/upstream/.cache/` в `.gitignore`; эталонный `core-rust/tests/fixtures/rsa_test_key.pem` — исключение из `*.pem`.

## release v1.3.0 (2027-01-02)

- [release] Тег `v1.3.0` (commit `569d2e7`) прошёл `release.yml` (run 53237973180): APK 235 209 653 Б (sha256 `4fb4fb0c…`), MSI 26 652 672 Б (`cebad626…`), NSIS setup 22 019 794 Б (`d928bcb9…`), ZIP 28 730 Б, `latest.json` version `1.3.0`; CI run 53236436338 на 569d2e7 success (все 6 job'ов).
- [ci] iroh 1.7 собирается как cdylib: `cargo ndk` копирует в `jniLibs` ещё `libiroh.so` и `libiroh_relay.so` (~12 МБ на ABI). В `ci.yml`/`release.yml` добавлена очистка `find ../android-app/app/src/main/jniLibs -name '*.so' ! -name 'libcore_rust.so' -delete` — в APK только `libcore_rust.so` (31 471 784 / 23 456 992 / 31 194 896 Б по ABI; APK 1.3.0 = 235 209 653 Б).
- [ci] На Linux/Android компилируется `#[cfg(unix)]`-код агентов: `gpg_agent.rs` требует `use std::io::ErrorKind` под `#[cfg(unix)]`; серверы Unix-сокетов SSH/GPG обрабатывают соединение в отдельном потоке (accept-loop не должен блокироваться на клиенте — иначе тест/агент зависает и CI job висит до таймаута).
- [ci] `cargo test --all-features` на Ubuntu с iroh+uniffi_bindgen — самый долгий job (~10–12 мин); Android job (cargo-ndk 3 ABI + Gradle) ~12–15 мин; Windows desktop ~12–15 мин. Локальная машина с 8 ГБ RAM: сборки запускать по одной, `CARGO_BUILD_JOBS=1..2`; rustc может падать 0xc0000409 при нехватке памяти/commit — повторить после освобождения памяти.
- [ci] При обновлении `core-rust/Cargo.toml` (фичи) Cargo пересобирает граф фич: убрали `features=["cli"]` у зависимости `uniffi` (осталась `[features] cli = ["uniffi/cli"]`) — обычные `cargo test`/`cargo clippy` без `--features cli` больше не компилируют тяжёлый `uniffi_bindgen`.
