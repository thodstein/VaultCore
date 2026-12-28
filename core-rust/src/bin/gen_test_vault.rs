//! Генератор тестовой базы `tests/fixtures/test_vault.kdbx` (10 фейковых записей).
//!
//! Использование:
//!   cargo run --bin gen_test_vault -- --out ../tests/fixtures/test_vault.kdbx
//! Пароль по умолчанию: `VaultCore-Test-Fixture-2026!` (только для фикстур и тестов!).

use core_rust::kdbx::{CipherChoice, EntryInput, Vault};
use core_rust::schema::*;
use std::collections::BTreeMap;
use std::path::PathBuf;

const DEFAULT_PASSWORD: &str = "VaultCore-Test-Fixture-2026!";

fn main() {
    if let Err(e) = run() {
        eprintln!("gen_test_vault: ошибка: {e}");
        std::process::exit(1);
    }
}

fn run() -> core_rust::CoreResult<()> {
    let mut out = PathBuf::from("tests/fixtures/test_vault.kdbx");
    let mut password = DEFAULT_PASSWORD.to_string();
    let mut keyfile_path: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" | "-o" => {
                out = PathBuf::from(args.next().unwrap_or_else(|| {
                    eprintln!("--out требует путь");
                    std::process::exit(2);
                }))
            }
            "--password" => {
                password = args.next().unwrap_or_else(|| {
                    eprintln!("--password требует значение");
                    std::process::exit(2);
                })
            }
            "--keyfile" => {
                keyfile_path = Some(PathBuf::from(args.next().unwrap_or_else(|| {
                    eprintln!("--keyfile требует путь");
                    std::process::exit(2);
                })))
            }
            "--help" | "-h" => {
                println!("gen_test_vault [--out PATH] [--password PW] [--keyfile PATH]");
                return Ok(());
            }
            other => {
                eprintln!("неизвестный аргумент: {other}");
                std::process::exit(2);
            }
        }
    }

    let keyfile_bytes = match &keyfile_path {
        Some(p) => Some(std::fs::read(p)?),
        None => None,
    };
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Удаляем старую фикстуру, чтобы не сработала ротация бэкапов.
    if out.exists() {
        std::fs::remove_file(&out)?;
    }
    let mut vault = Vault::create(
        &out,
        &password,
        keyfile_bytes.as_deref(),
        CipherChoice::Aes256Cbc,
        Default::default(),
    )?;

    let accounts = ["Accounts"];
    let cards = ["Cards"];
    let docs = ["Documents"];
    let wifi = ["Wi-Fi"];
    let notes = ["Notes"];

    // 1. GitHub — логин + TOTP.
    let mut e = EntryInput::new("GitHub")
        .field(F_USERNAME, "demo-octocat")
        .field(F_PASSWORD, "GitHub-Fake-Pass-2026!")
        .field(F_URL, "https://github.com")
        .field(F_OTP, "otpauth://totp/GitHub:demo-octocat?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA1&digits=6&period=30")
        .field(F_NOTES, "Фейковая запись для тестов VaultCore")
        .group(&accounts)
        .tag("dev");
    e.favorite = true;
    vault.create_entry(&e)?;

    // 2. Google — логин + TOTP (SHA256).
    vault.create_entry(
        &EntryInput::new("Google")
            .field(F_USERNAME, "demo.user@gmail.com")
            .field(F_PASSWORD, "Google-Fake-Pass-2026!")
            .field(F_URL, "https://accounts.google.com")
            .field(F_OTP, "otpauth://totp/Google:demo.user@gmail.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Google&algorithm=SHA256&digits=6&period=30")
            .group(&accounts)
            .tag("personal"),
    )?;

    // 3. Steam — логин + Steam Guard.
    vault.create_entry(
        &EntryInput::new("Steam")
            .field(F_USERNAME, "demo_steam")
            .field(F_PASSWORD, "Steam-Fake-Pass-2026!")
            .field(F_URL, "https://store.steampowered.com")
            .field(F_OTP, "steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
            .group(&accounts)
            .tag("games"),
    )?;

    // 4. Банковская карта (Luhn-валидный тестовый номер).
    vault.create_entry(
        &EntryInput::new("Карта (тестовая)")
            .entry_type(EntryType::Card)
            .field(F_CARD_NUMBER, "4111111111111111")
            .field(F_CARD_HOLDER, "IVAN PETROV")
            .field(F_CARD_EXP_MONTH, "12")
            .field(F_CARD_EXP_YEAR, "2029")
            .field(F_CARD_CVV, "123")
            .field(F_CARD_PIN, "4321")
            .field(F_CARD_BANK, "Тестовый банк")
            .group(&cards)
            .tag("finance"),
    )?;

    // 5. Паспорт РФ (документ).
    vault.create_entry(
        &EntryInput::new("Паспорт РФ")
            .entry_type(EntryType::Document)
            .field(F_DOC_SUBTYPE, "passport_rf")
            .field(F_DOC_SERIES, "4508")
            .field(F_DOC_NUMBER, "123456")
            .field(F_DOC_ISSUE_DATE, "2018-03-15")
            .field(F_DOC_ISSUER_CODE, "770-001")
            .field(F_DOC_ISSUER_NAME, "ГУ МВД России по г. Москве")
            .field(F_DOC_FULL_NAME, "Иванов Иван Иванович")
            .group(&docs)
            .tag("identity"),
    )?;

    // 6. СНИЛС.
    vault.create_entry(
        &EntryInput::new("СНИЛС")
            .entry_type(EntryType::Document)
            .field(F_DOC_SUBTYPE, "snils")
            .field(F_DOC_NUMBER, "112-233-445 95")
            .field(F_DOC_FULL_NAME, "Иванов Иван Иванович")
            .group(&docs)
            .tag("identity"),
    )?;

    // 7. ИНН.
    vault.create_entry(
        &EntryInput::new("ИНН")
            .entry_type(EntryType::Document)
            .field(F_DOC_SUBTYPE, "inn")
            .field(F_DOC_NUMBER, "7707083893")
            .group(&docs)
            .tag("identity"),
    )?;

    // 8. Wi-Fi.
    vault.create_entry(
        &EntryInput::new("Домашний Wi-Fi")
            .entry_type(EntryType::Wifi)
            .field(F_WIFI_SSID, "VaultCore-Test-5G")
            .field(F_PASSWORD, "Fake-WiFi-Password-2026")
            .field(F_WIFI_AUTH_TYPE, "WPA3")
            .field(F_WIFI_HIDDEN, "false")
            .group(&wifi)
            .tag("home"),
    )?;

    // 9. Защищенная заметка с recovery-кодами.
    vault.create_entry(
        &EntryInput::new("2FA Recovery Codes (demo)")
            .entry_type(EntryType::Note)
            .field(F_NOTE_SUBTYPE, "recovery_codes")
            .field(F_NOTES, "AAAA-BBBB\nCCCC-DDDD\nEEEE-FFFF\nGGGG-HHHH")
            .group(&notes)
            .tag("2fa"),
    )?;

    // 10. Банковские реквизиты (документ).
    let mut extra = BTreeMap::new();
    extra.insert("bik", "044525225");
    extra.insert("account", "40702810938000012345");
    extra.insert("kpp", "770701001");
    let extra_json = serde_json::to_string(&extra).unwrap_or_default();
    vault.create_entry(
        &EntryInput::new("Реквизиты (тестовые)")
            .entry_type(EntryType::Document)
            .field(F_DOC_SUBTYPE, "bank_requisites")
            .field(F_DOC_NUMBER, "40702810938000012345")
            .field(F_DOC_EXTRA_JSON, &extra_json)
            .group(&docs)
            .tag("finance"),
    )?;

    vault.save_atomic()?;
    let info = vault.info();
    println!(
        "OK: создана тестовая база {} ({} записей, {} групп, шифр {}, KDF {}, {} байт)",
        out.display(),
        info.entry_count,
        info.group_count,
        info.cipher,
        info.kdf,
        info.size_bytes
    );
    println!("Пароль фикстуры по умолчанию: {DEFAULT_PASSWORD}");
    Ok(())
}
