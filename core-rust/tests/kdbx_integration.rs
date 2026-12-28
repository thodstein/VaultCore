//! Интеграционные тесты KDBX 4.1: фикстура, keyfile, ChaCha20, атомарная запись,
//! бэкапы, ProtectInMemory, <DeletedObjects> и <History> после переоткрытия.

use core_rust::crypto::generate_keyfile_xml;
use core_rust::kdbx::{Argon2Params, CipherChoice, EntryInput, Vault};
use core_rust::schema::*;
use std::fs;
use tempfile::tempdir;

const FIXTURE: &str = "../tests/fixtures/test_vault.kdbx";
const FIXTURE_PASSWORD: &str = "VaultCore-Test-Fixture-2026!";

#[test]
fn fixture_opens_and_contains_ten_fake_entries() {
    let vault = Vault::open(FIXTURE, FIXTURE_PASSWORD, None).expect("fixture must open");
    let info = vault.info();
    assert_eq!(
        info.entry_count, 10,
        "fixture must contain exactly 10 entries"
    );
    assert_eq!(info.cipher, "AES-256-CBC");
    assert_eq!(info.kdf, "Argon2id");
    let entries = vault.list_entries();
    assert!(entries
        .iter()
        .any(|e| e.title == "GitHub" && e.otp.starts_with("otpauth://totp/")));
    assert!(entries.iter().any(|e| e.otp.starts_with("steam://")));
    assert!(entries.iter().any(|e| e.entry_type == "card"));
    assert!(entries.iter().any(|e| e.entry_type == "wifi"));
    assert!(entries.iter().any(|e| e.entry_type == "note"));
    assert!(entries.iter().any(|e| e.entry_type == "document"
        && e.fields.get(F_DOC_SUBTYPE).map(String::as_str) == Some("passport_rf")));
    assert!(entries.iter().any(|e| e.favorite && e.title == "GitHub"));
    // Поиск по раскладке находит GitHub.
    assert_eq!(
        vault.search("пшерги").first().map(|e| e.title.as_str()),
        Some("GitHub")
    );
    // TOTP из фикстуры вычисляется.
    let gh = entries.iter().find(|e| e.title == "GitHub").unwrap();
    let otp = core_rust::totp::parse_otpauth(&gh.otp).unwrap();
    let code = otp.code_at(1_700_000_000).unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.chars().all(|c| c.is_ascii_digit()));
}

#[test]
fn fixture_rejects_wrong_password_and_is_not_plaintext() {
    assert!(Vault::open(FIXTURE, "wrong-password", None).is_err());
    let raw = fs::read(FIXTURE).unwrap();
    // Внутри зашифрованного KDBX не должно быть открытых заголовков записей.
    assert!(!raw.windows(8).any(|w| w == b"VaultCor"));
    assert!(!raw.windows(11).any(|w| w == b"VaultCore-T"));
    assert_eq!(&raw[..4], &[0x03, 0xD9, 0xA2, 0x9A]);
}

#[test]
fn keyfile_xml_plus_password_roundtrip() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let xml = generate_keyfile_xml().unwrap();
    let kf = xml.as_bytes();
    let mut vault = Vault::create(
        &path,
        "master-pw",
        Some(kf),
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    vault
        .create_entry(&EntryInput::new("Keyfile entry").field("Password", "s3cret"))
        .unwrap();
    vault.save_atomic().unwrap();
    // Открывается с паролем + keyfile.
    let reopened = Vault::open(&path, "master-pw", Some(kf)).unwrap();
    assert_eq!(reopened.list_entries().len(), 1);
    assert_eq!(reopened.list_entries()[0].password, "s3cret");
    // Без keyfile — ошибка.
    assert!(Vault::open(&path, "master-pw", None).is_err());
    // Неверный keyfile — ошибка.
    let other = generate_keyfile_xml().unwrap();
    assert!(Vault::open(&path, "master-pw", Some(other.as_bytes())).is_err());
    // Только keyfile без пароля тоже допустим.
    let path2 = dir.path().join("vault2.kdbx");
    let v2 = Vault::create(
        &path2,
        "",
        Some(kf),
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    v2.save_atomic().unwrap();
    assert!(Vault::open(&path2, "", Some(kf)).is_ok());
    assert!(Vault::open(&path2, "", None).is_err());
}

#[test]
fn chacha20_cipher_supported_and_written() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("chacha.kdbx");
    let mut vault = Vault::create(
        &path,
        "pw",
        None,
        CipherChoice::ChaCha20,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    vault
        .create_entry(&EntryInput::new("ChaCha entry").field("Password", "p"))
        .unwrap();
    vault.save_atomic().unwrap();
    let reopened = Vault::open(&path, "pw", None).unwrap();
    assert_eq!(reopened.info().cipher, "ChaCha20");
    assert_eq!(reopened.info().kdf, "Argon2id");
    assert_eq!(reopened.list_entries()[0].title, "ChaCha entry");
}

#[test]
fn atomic_save_rotates_local_backups() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let mut vault = Vault::create(
        &path,
        "pw",
        None,
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    vault.create_entry(&EntryInput::new("E1")).unwrap();
    for i in 0..8 {
        vault.set_clock_override(None);
        vault.save_atomic().unwrap();
        let _ = i;
        // Небольшая задержка не нужна: имена бэкапов получают суффикс при коллизии.
    }
    let backups = vault.list_backups();
    assert!(
        backups.len() <= 5,
        "backup rotation must keep at most 5, got {}",
        backups.len()
    );
    assert!(
        backups.len() >= 2,
        "backups should exist after repeated saves"
    );
    // Временный файл не остаётся.
    assert!(!dir.path().join("vault.kdbx.tmp").exists());
    // Бэкапы — валидные KDBX, открываются тем же паролем.
    let b = Vault::open(&backups[0], "pw", None).unwrap();
    assert_eq!(b.list_entries().len(), 1);
    // Родительский каталог бэкапов называется vault-backups.
    assert!(vault.backup_dir().ends_with("vault-backups"));
}

#[test]
fn deleted_objects_and_history_persist_after_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let mut vault = Vault::create(
        &path,
        "pw",
        None,
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    let e = vault
        .create_entry(
            &EntryInput::new("Login")
                .field("UserName", "u1")
                .field("Password", "old"),
        )
        .unwrap();
    let updated = vault
        .update_entry(
            &e.uuid,
            &EntryInput::new("Login")
                .field("UserName", "u1")
                .field("Password", "new"),
        )
        .unwrap();
    assert_eq!(updated.history_count, 1);
    assert_eq!(updated.password, "new");
    let doomed = vault.create_entry(&EntryInput::new("Doomed")).unwrap();
    vault.delete_entry(&doomed.uuid).unwrap();
    vault.save_atomic().unwrap();

    let reopened = Vault::open(&path, "pw", None).unwrap();
    let entries = reopened.list_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].history_count, 1);
    assert_eq!(reopened.info().deleted_count, 1);
    assert!(reopened
        .database()
        .deleted_objects
        .contains_key(&uuid::Uuid::parse_str(&doomed.uuid).unwrap()));
    // Повторное открытие и изменение: история растёт.
    let mut reopened = reopened;
    let again = reopened
        .update_entry(
            &entries[0].uuid,
            &EntryInput::new("Login").field("Password", "newer"),
        )
        .unwrap();
    assert_eq!(again.history_count, 2);
}

#[test]
fn protect_in_memory_flags_follow_schema() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let mut vault = Vault::create(
        &path,
        "pw",
        None,
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    let mut input = EntryInput::new("Card").entry_type(EntryType::Card);
    input
        .fields
        .insert(F_CARD_NUMBER.into(), "4111111111111111".into());
    input.fields.insert(F_CARD_CVV.into(), "123".into());
    input
        .fields
        .insert(F_CARD_HOLDER.into(), "IVAN PETROV".into());
    input.fields.insert(
        F_OTP.into(),
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP".into(),
    );
    let view = vault.create_entry(&input).unwrap();
    let raw_input = EntryInput::new("Plain login")
        .field("UserName", "user")
        .field("Password", "pw");
    vault.create_entry(&raw_input).unwrap();
    vault.save_atomic().unwrap();

    let reopened = Vault::open(&path, "pw", None).unwrap();
    let id = uuid::Uuid::parse_str(&view.uuid).unwrap();
    let entry = reopened
        .database()
        .entry(keepass::db::EntryId::from_uuid(id))
        .unwrap();
    for f in [F_CARD_NUMBER, F_CARD_CVV, F_OTP] {
        assert!(
            entry
                .fields
                .get(f)
                .map(|v| v.is_protected())
                .unwrap_or(false),
            "{f} must be ProtectInMemory"
        );
    }
    assert!(!entry.fields.get(F_CARD_HOLDER).unwrap().is_protected());
    // Пароль обычной записи защищён, а UserName — нет.
    let login = reopened
        .list_entries()
        .into_iter()
        .find(|e| e.title == "Plain login")
        .unwrap();
    let login_entry = reopened
        .database()
        .entry(keepass::db::EntryId::from_uuid(
            uuid::Uuid::parse_str(&login.uuid).unwrap(),
        ))
        .unwrap();
    assert!(login_entry.fields.get(F_PASSWORD).unwrap().is_protected());
    assert!(!login_entry.fields.get(F_USERNAME).unwrap().is_protected());
}

#[test]
fn groups_crud_and_media_vault_config_entry() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("vault.kdbx");
    let mut vault = Vault::create(
        &path,
        "pw",
        None,
        CipherChoice::Aes256Cbc,
        Argon2Params {
            memory_bytes: 1024 * 1024,
            iterations: 2,
            parallelism: 1,
        },
    )
    .unwrap();
    let g = vault
        .ensure_group(&["Work".into(), "Servers".into()])
        .unwrap();
    vault
        .create_entry(
            &EntryInput::new("Root SSH")
                .group(&["Work", "Servers"])
                .field("Password", "x"),
        )
        .unwrap();
    let groups = vault.list_groups();
    assert!(groups
        .iter()
        .any(|x| x.uuid == g && x.path == "Work/Servers"));
    let key = [7u8; 32];
    let cfg = vault.ensure_media_vault_config(&key).unwrap();
    assert_eq!(cfg.entry_type, "media_vault_config");
    assert_eq!(
        cfg.fields.get(F_MEDIA_MASTER_KEY).map(String::as_str),
        Some(hex::encode(key).as_str())
    );
    assert_eq!(
        cfg.fields.get(F_MEDIA_MAX_FILE_SIZE_MB).map(String::as_str),
        Some("4096")
    );
    // Повторный вызов обновляет существующую служебную запись, а не плодит дубли.
    let key2 = [8u8; 32];
    let cfg2 = vault.ensure_media_vault_config(&key2).unwrap();
    assert_eq!(cfg.uuid, cfg2.uuid);
    assert_eq!(
        vault
            .list_entries()
            .iter()
            .filter(|e| e.entry_type == "media_vault_config")
            .count(),
        1
    );
    vault.save_atomic().unwrap();
    let reopened = Vault::open(&path, "pw", None).unwrap();
    let cfg = reopened
        .list_entries()
        .into_iter()
        .find(|e| e.entry_type == "media_vault_config")
        .unwrap();
    assert_eq!(
        cfg.fields.get(F_MEDIA_MASTER_KEY).map(String::as_str),
        Some(hex::encode(key2).as_str())
    );
    let raw = reopened
        .database()
        .entry(keepass::db::EntryId::from_uuid(
            uuid::Uuid::parse_str(&cfg.uuid).unwrap(),
        ))
        .unwrap();
    assert!(raw.fields.get(F_MEDIA_MASTER_KEY).unwrap().is_protected());
}

#[test]
fn attachments_limit_10mb_enforced() {
    let mut vault = Vault::new_in_memory("pw").unwrap();
    let e = vault
        .create_entry(&EntryInput::new("With attachment"))
        .unwrap();
    let id = uuid::Uuid::parse_str(&e.uuid).unwrap();
    core_rust::kdbx::add_attachment(vault.database_mut(), &e.uuid, "note.txt", b"hello").unwrap();
    let got = core_rust::kdbx::get_attachment(vault.database(), &e.uuid, "note.txt").unwrap();
    assert_eq!(got, b"hello");
    let big = vec![0u8; MAX_KDBX_ATTACHMENT_BYTES + 1];
    assert!(
        core_rust::kdbx::add_attachment(vault.database_mut(), &e.uuid, "big.bin", &big).is_err()
    );
    let _ = id;
}
