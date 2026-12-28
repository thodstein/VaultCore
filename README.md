# VaultCore

Автономный (offline-first) менеджер паролей, Passkeys, 2FA, документов РФ, офлайн-OCR и зашифрованного Медиа-сейфа (до 4 ГБ на файл) для **Android** (включая Huawei EMUI / HarmonyOS, 0 зависимостей от Google Play Services) и **Windows 10/11**.

- Формат базы: **KDBX 4.1** (чтение KDBX 4.0), совместимость с KeePassXC и KeePassDX.
- Стек: **Rust** (`core-rust`, UniFFI, Tauri 2), **Kotlin + Jetpack Compose** (`android-app`), **TypeScript** (`desktop-win` UI, `browser-ext` MV3), **Go** (`browser-importer`, опциональный внешний модуль).
- **0 строк Python. 0 секретов в Git.** Ключи подписи — только в GitHub Secrets (`RELEASING_SECRETS.md`).

## Структура монорепозитория

| Путь                 | Назначение                                                                                                                                        |
| :------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------ |
| `core-rust/`         | Единое Rust-ядро: KDBX 4.1, крипто, 2FA, генератор, аудит, merge, OCR-парсер, Media Vault `.vcm`, sync-фрейминг BT, доверенные устройства, UniFFI |
| `desktop-win/`       | Tauri 2 (Rust backend + React/TypeScript UI), Windows Hello, WinRT OCR, Media loopback, синхронизация                                             |
| `android-app/`       | Kotlin + Jetpack Compose, UniFFI, CameraX + PP-OCRv4, Media3 `EncryptedVcmDataSource`, Autofill/Credential Manager/Accessibility                  |
| `browser-ext/`       | Расширение Manifest V3 (Chromium + Firefox) + нативный прокси `vaultcore-proxy`                                                                   |
| `browser-importer/`  | Опциональный Go-модуль `vaultcore-browser-pull.exe` (Уровень 1B, не входит в MSI)                                                                 |
| `scripts/`           | Только PowerShell / Bash. `setup-release-keys.ps1` — генерация 6 секретов подписи                                                                 |
| `.github/workflows/` | `ci.yml` (policy-guard, Rust, Android, Windows, Ext, Go) и `release.yml` (APK + MSI/NSIS + `latest.json`)                                         |
| `.opencode/skills/`  | Инженерные навыки, адаптированные из BodyBuildHealth под безопасность VaultCore                                                                   |
| `tests/fixtures/`    | Тестовая база `test_vault.kdbx` (10 фейковых записей), генерируется Rust-утилитой                                                                 |

## Документация

- `docs/STAGE_STATUS.md` — статус выполнения этапов 0–6 (что реализовано и проверено)
- `docs/ENGINEERING_CONVENTIONS.md` — соглашения, перенесённые из BodyBuildHealth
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
```

## Политики

- **Python запрещён** (проверяется `policy-guard` в CI).
- **Секреты запрещены** в коде и истории Git (`.kdbx` вне `tests/fixtures/`, `.vcm`, `.vct`, `.jks`, `.key`, `.env`, сертификаты, бэкапы ключей).
- Тяжёлые фото/видео не попадают в `vault.kdbx` — только в изолированный `media-vault/` (`.vcm`).
