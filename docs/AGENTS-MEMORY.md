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
