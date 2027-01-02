//! # VaultCore Core
//!
//! Единое Rust-ядро VaultCore:
//! - KDBX 4.1 (чтение 4.0) на базе `keepass`, Argon2id, AES-256-CBC/ChaCha20 + HMAC-SHA256;
//! - CRUD по `KDBX_SCHEMA.md`, атомарная запись и ротация бэкапов;
//! - 2FA (TOTP/HOTP/Steam Guard), генератор паролей и Diceware-пассфраз (RU/EN);
//! - eTLD+1, Fuzzy Search + раскладка RU/EN, аудит zxcvbn;
//! - бесконфликтное слияние `merge_vaults` с `<DeletedObjects>` и `<History>`;
//! - реестр доверенных устройств и Bluetooth RFCOMM-фрейминг `VCBT` + E2E;
//! - семантический OCR-парсер (карты, паспорт РФ/MRZ, СНИЛС, ИНН, ВУ, реквизиты, Wi-Fi, логины, 2FA);
//! - потоковый Медиа-сейф `.vcm` (XChaCha20-Poly1305, чанки 1 МиБ, seek, Duress-изоляция);
//! - биндинги Mozilla UniFFI для Kotlin.

pub mod audit;
pub mod crypto;
pub mod domain;
pub mod error;
pub mod generator;
pub mod gpg_agent;
pub mod kdbx;
pub mod media_vault;
pub mod merge;
pub mod ocr_parser;
pub mod p2p_client;
pub mod schema;
pub mod search;
pub mod shamir;
pub mod share_once;
pub mod ssh_agent;
pub mod sync_backup;
pub mod sync_bt_frame;
pub mod sync_bt_session;
pub mod sync_http;
pub mod sync_peers;
pub mod templates;
pub mod totp;
pub mod uniffi_api;
pub mod yubikey;

pub use error::{CoreError, CoreResult};

uniffi::setup_scaffolding!();

/// Версия ядра (для UI «О программе» и проверки совместимости).
pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Версия схемы KDBX-атрибутов VaultCore.
pub const SCHEMA_VERSION: u32 = 3;
