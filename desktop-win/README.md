# VaultCore Desktop (Windows) — Tauri 2 + React/TypeScript

## Команды

```powershell
pnpm install --frozen-lockfile
pnpm run typecheck      # tsgo --noEmit (fallback: pnpm run typecheck:tsc)
pnpm run lint           # eslint --max-warnings 0
pnpm run build          # tsc --noEmit && vite build
pnpm run tauri dev      # запуск приложения
pnpm run tauri build    # MSI + NSIS + updater .sig (нужен TAURI_SIGNING_PRIVATE_KEY в окружении)

cd src-tauri
cargo clippy --all-targets -- -D warnings
cargo test
```

## Что реализовано

- **UI (React/TS, `src/App.tsx`)**: Fluent-подобный минимализм, темы светлая/тёмная/AMOLED, цветовая подсветка паролей
  (hue по энтропии), Large Type, карточки по `KDBX_SCHEMA.md`, Избранное/Недавние, теги, папки, мультивыбор + массовое удаление,
  TOTP-таймер, история версий, генератор паролей и Diceware-пассфраз (RU/EN), аудит zxcvbn, импорт, OCR, Медиа-сейф,
  реестр устройств, настройки.
- **`src-tauri/src/lib.rs`** — команды Tauri: `vault_create/open/lock/status/info`, CRUD записей, поиск, `totp_code`,
  `generate_password/passphrase`, `audit_vault`, `merge_vault`, `import_files`, `parse_ocr`, `ocr_image`, `quick_unlock_*`,
  `secure_window`, `copy_sensitive`, `media_*`, `peers_*`.
- **`security.rs`** — Windows Hello (`Security.Credentials.UI.UserConsentVerifier::RequestVerificationAsync`) + DPAPI-шифрование
  мастер-пароля в `%LOCALAPPDATA%\VaultCore\quick-unlock.dat`; `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`;
  буфер обмена `arboard` с автоочисткой (если значение не изменилось); офлайн-OCR через `Windows.Media.Ocr`
  (`BitmapDecoder → SoftwareBitmap → OcrEngine.RecognizeAsync`, русский/английский движок).
- **`loopback.rs`** — защищённый `127.0.0.1:<random>` HTTP 206 Range-сервер (`tiny_http`) с одноразовым Bearer-токеном:
  отдаёт расшифрованные чанки `.vcm` для `<video>` без записи на диск.
- **`importer.rs`** — импорт Уровень 1A: CSV (Chrome/Edge/Яндекс/Brave/Opera/Vivaldi/Bitwarden), Bitwarden JSON,
  KeePass XML, Firefox `logins.json` (открытые поля; NSS-секреты не расшифровываются встроенным импортом), дедупликация
  по `(eTLD+1, username)`.

## Автообновление и подпись

`tauri.conf.json`: `bundle.createUpdaterArtifacts: true`, `plugins.updater.endpoints = .../latest.json`.
Ключ подписи Ed25519 — только в GitHub Secrets (`TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`),
публичный ключ — в `tauri.conf.json`. Текущее значение `pubkey` соответствует временной локальной паре, созданной для
проверки сборки; для production запустите `scripts/setup-release-keys.ps1 -Repo thodstein/VaultCore` и вставьте
выведенный публичный ключ.

Локальная проверка `pnpm tauri build` без секрета падает на подписи updater-артефактов — это нормально:

```powershell
$env:TAURI_SIGNING_PRIVATE_KEY = "$env:TEMP\vc-tauri-signing\tauri.key"
$env:TAURI_SIGNING_PRIVATE_KEY_PASSWORD = "VaultCore-Local-Only-Pass-2026"
pnpm tauri build
```

## Ограничения (см. `docs/STAGE_STATUS.md`)

- WinRT OCR требует установленного языкового пакета OCR (русский и/или английский) в Windows; при отсутствии возвращается ошибка.
- Полноценный Wi-Fi mTLS-сервер на 18443 + mDNS-объявление не подняты; серверная семантика `/status`/`/pull`/`/push`
  (включая 409 → merge) реализована и протестирована в `core-rust::sync_http`, реестр устройств — в UI и `sync_peers.rs`.
- Добавление произвольных полей карточек (Card/Doc/Wifi) в редакторе UI пока ограничено стандартными полями + предустановками.
