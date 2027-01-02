//! Константы и правила схемы полей KDBX 4.1 (см. `KDBX_SCHEMA.md`).

use std::collections::BTreeMap;

/// Тип записи (поле `VaultCore.Type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EntryType {
    Login,
    Card,
    Document,
    Wifi,
    SshKey,
    GpgKey,
    Note,
    Passkey,
    MediaVaultConfig,
}

impl EntryType {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntryType::Login => "login",
            EntryType::Card => "card",
            EntryType::Document => "document",
            EntryType::Wifi => "wifi",
            EntryType::SshKey => "ssh_key",
            EntryType::GpgKey => "gpg_key",
            EntryType::Note => "note",
            EntryType::Passkey => "passkey",
            EntryType::MediaVaultConfig => "media_vault_config",
        }
    }

    pub fn from_code(s: &str) -> Self {
        match s {
            "card" => EntryType::Card,
            "document" => EntryType::Document,
            "wifi" => EntryType::Wifi,
            "ssh_key" => EntryType::SshKey,
            "gpg_key" => EntryType::GpgKey,
            "note" => EntryType::Note,
            "passkey" => EntryType::Passkey,
            "media_vault_config" => EntryType::MediaVaultConfig,
            _ => EntryType::Login,
        }
    }
}

pub const F_TITLE: &str = "Title";
pub const F_USERNAME: &str = "UserName";
pub const F_PASSWORD: &str = "Password";
pub const F_URL: &str = "URL";
pub const F_NOTES: &str = "Notes";
pub const F_OTP: &str = "otp";
pub const F_ANDROID_APP: &str = "AndroidApp";
pub const F_TYPE: &str = "VaultCore.Type";
pub const F_PINNED: &str = "VaultCore.Pinned";
pub const F_PASSWORD_RULES: &str = "VaultCore.PasswordRules";
pub const F_CHANGE_PASSWORD_URL: &str = "VaultCore.ChangePasswordUrl";
pub const F_LAST_USED: &str = "VaultCore.LastUsed";

pub const F_PASSKEY_CREDENTIAL_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
pub const F_PASSKEY_PRIVATE_KEY_PEM: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
pub const F_PASSKEY_RELYING_PARTY: &str = "KPEX_PASSKEY_RELYING_PARTY";
pub const F_PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
pub const F_PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";

pub const F_CARD_NUMBER: &str = "VaultCore.Card.Number";
pub const F_CARD_HOLDER: &str = "VaultCore.Card.Holder";
pub const F_CARD_EXP_MONTH: &str = "VaultCore.Card.ExpMonth";
pub const F_CARD_EXP_YEAR: &str = "VaultCore.Card.ExpYear";
pub const F_CARD_CVV: &str = "VaultCore.Card.CVV";
pub const F_CARD_PIN: &str = "VaultCore.Card.PIN";
pub const F_CARD_BANK: &str = "VaultCore.Card.Bank";

pub const F_DOC_SUBTYPE: &str = "VaultCore.Doc.SubType";
pub const F_DOC_SERIES: &str = "VaultCore.Doc.Series";
pub const F_DOC_NUMBER: &str = "VaultCore.Doc.Number";
pub const F_DOC_ISSUE_DATE: &str = "VaultCore.Doc.IssueDate";
pub const F_DOC_ISSUER_CODE: &str = "VaultCore.Doc.IssuerCode";
pub const F_DOC_ISSUER_NAME: &str = "VaultCore.Doc.IssuerName";
pub const F_DOC_FULL_NAME: &str = "VaultCore.Doc.FullName";
pub const F_DOC_EXTRA_JSON: &str = "VaultCore.Doc.ExtraJson";

pub const F_WIFI_SSID: &str = "VaultCore.Wifi.SSID";
pub const F_WIFI_AUTH_TYPE: &str = "VaultCore.Wifi.AuthType";
pub const F_WIFI_HIDDEN: &str = "VaultCore.Wifi.Hidden";

pub const F_SSH_PUBLIC_KEY: &str = "VaultCore.SSH.PublicKey";
pub const F_SSH_PRIVATE_KEY: &str = "VaultCore.SSH.PrivateKey";
pub const F_SSH_PASSPHRASE: &str = "VaultCore.SSH.Passphrase";
pub const F_SSH_AUTOLOAD: &str = "VaultCore.SSH.AutoLoad";

pub const F_GPG_PUBLIC_KEY: &str = "VaultCore.GPG.PublicKey";
pub const F_GPG_PRIVATE_KEY: &str = "VaultCore.GPG.PrivateKey";
pub const F_GPG_PASSPHRASE: &str = "VaultCore.GPG.Passphrase";
pub const F_GPG_KEYGRIP: &str = "VaultCore.GPG.Keygrip";
pub const F_GPG_AUTOLOAD: &str = "VaultCore.GPG.AutoLoad";

pub const F_NOTE_SUBTYPE: &str = "VaultCore.Note.SubType";
pub const F_NOTE_SEED_PHRASE: &str = "VaultCore.Note.SeedPhrase";

pub const F_MEDIA_ID: &str = "VaultCore.MediaVault.Id";
pub const F_MEDIA_MASTER_KEY: &str = "VaultCore.MediaVault.MasterKey";
pub const F_MEDIA_INDEX_REF: &str = "VaultCore.MediaVault.IndexRef";
pub const F_MEDIA_MAX_FILE_SIZE_MB: &str = "VaultCore.MediaVault.MaxFileSizeMb";
pub const F_MEDIA_QUOTA_GB: &str = "VaultCore.MediaVault.QuotaGb";

/// Служебная группа для `media_vault_config`.
pub const SYSTEM_GROUP: &str = "VaultCore System";

/// Список полей, которые ОБЯЗАНЫ храниться с `ProtectInMemory="True"`.
pub const PROTECTED_FIELDS: &[&str] = &[
    F_PASSWORD,
    F_OTP,
    F_PASSKEY_PRIVATE_KEY_PEM,
    F_CARD_NUMBER,
    F_CARD_CVV,
    F_CARD_PIN,
    F_SSH_PRIVATE_KEY,
    F_SSH_PASSPHRASE,
    F_GPG_PRIVATE_KEY,
    F_GPG_PASSPHRASE,
    F_NOTE_SEED_PHRASE,
    F_MEDIA_MASTER_KEY,
    F_DOC_NUMBER,
    F_DOC_EXTRA_JSON,
];

/// Должно ли поле шифроваться внутри KDBX (`ProtectInMemory`).
pub fn is_protected_field(name: &str) -> bool {
    PROTECTED_FIELDS.contains(&name) || name.ends_with(".Secret")
}

/// Лимит мелкого вложения в KDBX (10 МБ).
pub const MAX_KDBX_ATTACHMENT_BYTES: usize = 10 * 1024 * 1024;
/// Предупреждение о размере базы (> 25 МБ).
pub const KDBX_SIZE_WARNING_BYTES: u64 = 25 * 1024 * 1024;
/// Лимит файла Медиа-сейфа (4 ГБ).
pub const MAX_MEDIA_FILE_BYTES: u64 = 4096 * 1024 * 1024;

/// Проверка соответствия набора полей типу записи и обязательная защита секретов.
pub fn validate_entry_fields(
    entry_type: EntryType,
    fields: &BTreeMap<String, String>,
) -> Vec<String> {
    let mut warnings = Vec::new();
    match entry_type {
        EntryType::Card => {
            if let Some(num) = fields.get(F_CARD_NUMBER) {
                let digits: String = num.chars().filter(|c| c.is_ascii_digit()).collect();
                if !crate::ocr_parser::luhn_valid(&digits) {
                    warnings.push("номер карты не проходит алгоритм Луна".to_string());
                }
            }
            if let Some(m) = fields.get(F_CARD_EXP_MONTH) {
                if !matches!(
                    m.as_str(),
                    "01" | "02"
                        | "03"
                        | "04"
                        | "05"
                        | "06"
                        | "07"
                        | "08"
                        | "09"
                        | "10"
                        | "11"
                        | "12"
                ) {
                    warnings.push("месяц окончания карты должен быть 01–12".to_string());
                }
            }
            if let Some(cvv) = fields.get(F_CARD_CVV) {
                if cvv.len() != 3 && cvv.len() != 4 {
                    warnings.push("CVV должен содержать 3 или 4 цифры".to_string());
                }
            }
        }
        EntryType::Wifi => {
            if fields
                .get(F_WIFI_SSID)
                .map(|s| s.is_empty())
                .unwrap_or(true)
            {
                warnings.push("не указан SSID".to_string());
            }
        }
        EntryType::Document => {
            let sub = fields.get(F_DOC_SUBTYPE).map(String::as_str).unwrap_or("");
            const ALLOWED: &[&str] = &[
                "passport_rf",
                "intl_passport",
                "snils",
                "inn",
                "oms",
                "driver_license",
                "bank_requisites",
                "custom",
            ];
            if !sub.is_empty() && !ALLOWED.contains(&sub) {
                warnings.push(format!("неизвестный подтип документа: {sub}"));
            }
        }
        _ => {}
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_fields_cover_schema() {
        for f in [
            F_PASSWORD,
            F_OTP,
            F_PASSKEY_PRIVATE_KEY_PEM,
            F_CARD_NUMBER,
            F_CARD_CVV,
            F_CARD_PIN,
            F_SSH_PRIVATE_KEY,
            F_SSH_PASSPHRASE,
            F_GPG_PRIVATE_KEY,
            F_GPG_PASSPHRASE,
            F_NOTE_SEED_PHRASE,
            F_MEDIA_MASTER_KEY,
        ] {
            assert!(is_protected_field(f), "{f} must be protected");
        }
        assert!(!is_protected_field(F_TITLE));
        assert!(!is_protected_field(F_USERNAME));
        assert!(!is_protected_field(F_GPG_KEYGRIP));
        assert_eq!(EntryType::from_code("gpg_key"), EntryType::GpgKey);
        assert_eq!(EntryType::GpgKey.as_str(), "gpg_key");
    }

    #[test]
    fn card_validation_warns_on_bad_luhn() {
        let mut fields = BTreeMap::new();
        fields.insert(F_CARD_NUMBER.into(), "4111111111111112".into());
        fields.insert(F_CARD_EXP_MONTH.into(), "13".into());
        let warnings = validate_entry_fields(EntryType::Card, &fields);
        assert_eq!(warnings.len(), 2);
    }
}
