//! Mozilla UniFFI API для чистого Kotlin (Android) и других платформ.
//! Экспортируется объект `VaultCoreEngine` с методами хранилища, генератора, 2FA, OCR и аудита.

use crate::audit::audit_vault;
use crate::error::CoreError;
use crate::generator::{
    generate_passphrase, generate_password, PassphraseLanguage, PassphraseOptions, PasswordOptions,
};
use crate::kdbx::{EntryInput, EntryView, Vault};
use crate::ocr_parser::parse_ocr_text;
use crate::schema::*;
use crate::totp::parse_otpauth;
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

/// Ошибка, пересекающая FFI-границу.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum FfiError {
    #[error("{message}")]
    Message { message: String },
}

impl From<CoreError> for FfiError {
    fn from(e: CoreError) -> Self {
        FfiError::Message {
            message: e.to_string(),
        }
    }
}

impl From<std::io::Error> for FfiError {
    fn from(e: std::io::Error) -> Self {
        FfiError::Message {
            message: e.to_string(),
        }
    }
}

/// Запись хранилища для Kotlin UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiEntry {
    pub uuid: String,
    pub group_uuid: String,
    pub group_path: String,
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub otp: String,
    pub entry_type: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub fields: HashMap<String, String>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub history_count: u32,
}

impl From<EntryView> for FfiEntry {
    fn from(v: EntryView) -> Self {
        Self {
            uuid: v.uuid,
            group_uuid: v.group_uuid,
            group_path: v.group_path,
            title: v.title,
            username: v.username,
            password: v.password,
            url: v.url,
            notes: v.notes,
            otp: v.otp,
            entry_type: v.entry_type,
            tags: v.tags,
            favorite: v.favorite,
            fields: v.fields.into_iter().collect(),
            created: v.created,
            modified: v.modified,
            history_count: v.history_count as u32,
        }
    }
}

/// Группа хранилища для Kotlin UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiGroup {
    pub uuid: String,
    pub parent_uuid: Option<String>,
    pub name: String,
    pub path: String,
}

/// Кандидат распознавания OCR.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiOcrCandidate {
    pub doc_type: String,
    pub confidence: String,
    pub title: String,
    pub entry_type: String,
    pub fields: HashMap<String, String>,
    pub warnings: Vec<String>,
}

/// Информация о хранилище.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiVaultInfo {
    pub version: String,
    pub cipher: String,
    pub kdf: String,
    pub entry_count: u32,
    pub group_count: u32,
    pub deleted_count: u32,
    pub size_bytes: u64,
}

/// Результат слияния.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMergeStats {
    pub entries_added: u32,
    pub entries_updated: u32,
    pub entries_removed_zombie: u32,
    pub conflicts_preserved: u32,
    pub groups_added: u32,
    pub deleted_objects: u32,
}

fn doc_type_name(t: crate::ocr_parser::OcrDocType) -> String {
    serde_json::to_value(t)
        .ok()
        .and_then(|v| v.as_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "unknown".into())
}

/// Главный объект ядра для UniFFI.
#[derive(uniffi::Object)]
pub struct VaultCoreEngine {
    inner: Mutex<Option<Vault>>,
}

impl Default for VaultCoreEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[uniffi::export]
impl VaultCoreEngine {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(None),
        }
    }

    /// Версия ядра.
    pub fn core_version(&self) -> String {
        crate::CORE_VERSION.to_string()
    }

    /// Создать новую базу и сохранить её на диск.
    pub fn create_vault(
        &self,
        path: String,
        password: String,
        keyfile: Option<String>,
    ) -> Result<(), FfiError> {
        let kf = match &keyfile {
            Some(p) if !p.is_empty() => Some(std::fs::read(p)?),
            _ => None,
        };
        let vault = Vault::create(
            &path,
            &password,
            kf.as_deref(),
            crate::kdbx::CipherChoice::Aes256Cbc,
            crate::kdbx::Argon2Params::default(),
        )
        .map_err(FfiError::from)?;
        vault.save_atomic().map_err(FfiError::from)?;
        let reopened = Vault::open(&path, &password, kf.as_deref()).map_err(FfiError::from)?;
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        *guard = Some(reopened);
        Ok(())
    }

    /// Открыть существующую базу.
    pub fn open_vault(
        &self,
        path: String,
        password: String,
        keyfile: Option<String>,
    ) -> Result<(), FfiError> {
        let kf = match &keyfile {
            Some(p) if !p.is_empty() => Some(std::fs::read(p)?),
            _ => None,
        };
        let vault = Vault::open(&path, &password, kf.as_deref()).map_err(FfiError::from)?;
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        *guard = Some(vault);
        Ok(())
    }

    /// Заблокировать хранилище (ключи затираются Zeroizing/ZeroizeOnDrop).
    pub fn close_vault(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
    }

    pub fn is_open(&self) -> bool {
        self.inner.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Список записей.
    pub fn list_entries(&self) -> Result<Vec<FfiEntry>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        Ok(vault
            .list_entries()
            .into_iter()
            .map(FfiEntry::from)
            .collect())
    }

    pub fn list_groups(&self) -> Result<Vec<FfiGroup>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        Ok(vault
            .list_groups()
            .into_iter()
            .map(|g| FfiGroup {
                uuid: g.uuid,
                parent_uuid: g.parent_uuid,
                name: g.name,
                path: g.path,
            })
            .collect())
    }

    /// Создать запись; возвращает UUID.
    #[allow(clippy::too_many_arguments)]
    pub fn create_entry(
        &self,
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        entry_type: Option<String>,
        group_path: Vec<String>,
    ) -> Result<String, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let mut input = EntryInput {
            fields: BTreeMap::new(),
            tags: Vec::new(),
            group_path,
            group_uuid: None,
            uuid: None,
            entry_type: entry_type.clone(),
            favorite: false,
        };
        input.fields.insert(F_TITLE.into(), title);
        if !username.is_empty() {
            input.fields.insert(F_USERNAME.into(), username);
        }
        if !password.is_empty() {
            input.fields.insert(F_PASSWORD.into(), password);
        }
        if !url.is_empty() {
            input.fields.insert(F_URL.into(), url);
        }
        if !notes.is_empty() {
            input.fields.insert(F_NOTES.into(), notes);
        }
        let view = vault.create_entry(&input).map_err(FfiError::from)?;
        Ok(view.uuid)
    }

    /// Обновить стандартные поля записи; возвращает true, если что-то изменилось.
    #[allow(clippy::too_many_arguments)]
    pub fn update_entry(
        &self,
        uuid: String,
        title: String,
        username: String,
        password: String,
        url: String,
        notes: String,
        entry_type: Option<String>,
    ) -> Result<bool, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let current = vault.get_entry(&uuid).map_err(FfiError::from)?;
        let mut fields = BTreeMap::new();
        fields.insert(F_TITLE.into(), title);
        fields.insert(F_USERNAME.into(), username);
        fields.insert(F_PASSWORD.into(), password);
        fields.insert(F_URL.into(), url);
        fields.insert(F_NOTES.into(), notes);
        let input = EntryInput {
            fields,
            tags: current.tags.clone(),
            group_path: Vec::new(),
            group_uuid: Some(current.group_uuid.clone()),
            uuid: Some(uuid.clone()),
            entry_type: entry_type.or(Some(current.entry_type.clone())),
            favorite: current.favorite,
        };
        let before = (
            current.title.clone(),
            current.username.clone(),
            current.password.clone(),
            current.url.clone(),
            current.notes.clone(),
        );
        let view = vault.update_entry(&uuid, &input).map_err(FfiError::from)?;
        let after = (
            view.title,
            view.username,
            view.password,
            view.url,
            view.notes,
        );
        Ok(before != after)
    }

    /// Безопасное удаление записи с записью в `<DeletedObjects>`.
    pub fn delete_entry(&self, uuid: String) -> Result<(), FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        vault.delete_entry(&uuid).map_err(FfiError::from)?;
        vault.save_atomic().map_err(FfiError::from)?;
        Ok(())
    }

    /// Поиск с исправлением раскладки и нечётким совпадением.
    pub fn search(&self, query: String) -> Result<Vec<FfiEntry>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        Ok(vault
            .search(&query)
            .into_iter()
            .map(FfiEntry::from)
            .collect())
    }

    /// Атомарно сохранить базу.
    pub fn save(&self) -> Result<(), FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        vault.save_atomic().map_err(FfiError::from)
    }

    pub fn vault_info(&self) -> Result<FfiVaultInfo, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let i = vault.info();
        Ok(FfiVaultInfo {
            version: i.version,
            cipher: i.cipher,
            kdf: i.kdf,
            entry_count: i.entry_count as u32,
            group_count: i.group_count as u32,
            deleted_count: i.deleted_count as u32,
            size_bytes: i.size_bytes,
        })
    }

    /// Слить другую KDBX-базу в открытую и сохранить.
    pub fn merge_from_file(
        &self,
        path: String,
        password: String,
    ) -> Result<FfiMergeStats, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let stats = vault
            .merge_file(&path, &password, None)
            .map_err(FfiError::from)?;
        vault.save_atomic().map_err(FfiError::from)?;
        Ok(FfiMergeStats {
            entries_added: stats.entries_added as u32,
            entries_updated: stats.entries_updated as u32,
            entries_removed_zombie: stats.entries_removed_zombie as u32,
            conflicts_preserved: stats.conflicts_preserved as u32,
            groups_added: stats.groups_added as u32,
            deleted_objects: stats.deleted_objects as u32,
        })
    }

    /// Генератор паролей.
    pub fn generate_password(
        &self,
        length: u32,
        symbols: bool,
        digits: bool,
    ) -> Result<String, FfiError> {
        let opts = PasswordOptions {
            length: length.clamp(4, 256) as usize,
            symbols,
            digits,
            ..Default::default()
        };
        let p = generate_password(&opts).map_err(FfiError::from)?;
        Ok(p.to_string())
    }

    /// Генератор Diceware-пассфраз (RU/EN).
    pub fn generate_passphrase(&self, words: u32, russian: bool) -> Result<String, FfiError> {
        let opts = PassphraseOptions {
            words: words.clamp(3, 24) as usize,
            language: if russian {
                PassphraseLanguage::Russian
            } else {
                PassphraseLanguage::English
            },
            ..Default::default()
        };
        let p = generate_passphrase(&opts).map_err(FfiError::from)?;
        Ok(p.to_string())
    }

    /// Текущий OTP-код по `otpauth://` / `steam://` URI.
    pub fn totp_current(&self, otpauth_uri: String, unix_time: u64) -> Result<String, FfiError> {
        let auth = parse_otpauth(&otpauth_uri).map_err(FfiError::from)?;
        auth.code_at(unix_time).map_err(FfiError::from)
    }

    /// Оставшиеся секунды действия TOTP-кода.
    pub fn totp_remaining(&self, otpauth_uri: String, unix_time: u64) -> Result<u64, FfiError> {
        let auth = parse_otpauth(&otpauth_uri).map_err(FfiError::from)?;
        Ok(auth.remaining_seconds(unix_time))
    }

    /// Семантический разбор OCR-текста.
    pub fn parse_ocr(&self, text: String) -> Vec<FfiOcrCandidate> {
        parse_ocr_text(&text)
            .candidates
            .into_iter()
            .map(|c| FfiOcrCandidate {
                doc_type: doc_type_name(c.doc_type),
                confidence: match c.confidence {
                    crate::ocr_parser::Confidence::Validated => "validated".into(),
                    crate::ocr_parser::Confidence::NeedsReview => "needs_review".into(),
                },
                title: c.title,
                entry_type: c.entry_type,
                fields: c.fields.into_iter().collect(),
                warnings: c.warnings,
            })
            .collect()
    }

    /// JSON-отчёт аудита открытого хранилища (zxcvbn, дубли, устаревшие).
    pub fn audit_json(&self) -> Result<String, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let entries = vault.list_entries();
        let report = audit_vault(&entries, crate::audit::now_naive_utc());
        serde_json::to_string(&report).map_err(|e| FfiError::Message {
            message: e.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_create_crud_save_reopen_via_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let engine = VaultCoreEngine::new();
        assert!(!engine.is_open());
        engine
            .create_vault(
                path.to_string_lossy().to_string(),
                "Master-Pw-123!".into(),
                None,
            )
            .unwrap();
        assert!(engine.is_open());
        let uuid = engine
            .create_entry(
                "GitHub".into(),
                "octocat".into(),
                "ghP_secret".into(),
                "https://github.com".into(),
                "note".into(),
                Some("login".into()),
                vec!["Accounts".into()],
            )
            .unwrap();
        engine.save().unwrap();
        let entries = engine.list_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].fields.get("Password").map(String::as_str),
            Some("ghP_secret")
        );
        assert!(!entries[0].fields.contains_key("x"));
        // Поиск с раскладкой.
        let found = engine.search("пшерги".into()).unwrap();
        assert_eq!(found.len(), 1);
        // Генераторы и OTP.
        assert_eq!(
            engine
                .generate_password(16, true, true)
                .unwrap()
                .chars()
                .count(),
            16
        );
        assert_eq!(
            engine
                .generate_passphrase(5, true)
                .unwrap()
                .split('-')
                .count(),
            5
        );
        let code = engine
            .totp_current(
                "otpauth://totp/T?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8".into(),
                59,
            )
            .unwrap();
        assert_eq!(code, "94287082");
        let ocr = engine.parse_ocr("SSID: Home\nPassword: 12345678\nWPA2".into());
        assert_eq!(ocr.len(), 1);
        assert_eq!(ocr[0].doc_type, "wifi");
        let info = engine.vault_info().unwrap();
        assert_eq!(info.entry_count, 1);
        assert_eq!(info.cipher, "AES-256-CBC");
        assert_eq!(info.kdf, "Argon2id");
        // Обновление.
        let changed = engine
            .update_entry(
                uuid.clone(),
                "GitHub".into(),
                "octocat".into(),
                "new-pass".into(),
                "https://github.com".into(),
                "note".into(),
                Some("login".into()),
            )
            .unwrap();
        assert!(changed);
        assert_eq!(engine.list_entries().unwrap()[0].password, "new-pass");
        engine.save().unwrap();
        // Закрытие и повторное открытие.
        engine.close_vault();
        assert!(!engine.is_open());
        engine
            .open_vault(
                path.to_string_lossy().to_string(),
                "Master-Pw-123!".into(),
                None,
            )
            .unwrap();
        assert_eq!(engine.list_entries().unwrap()[0].password, "new-pass");
        // Удаление.
        engine.delete_entry(uuid).unwrap();
        assert!(engine.list_entries().unwrap().is_empty());
        assert!(engine.audit_json().is_ok());
    }

    #[test]
    fn engine_reports_errors_instead_of_panicking() {
        let engine = VaultCoreEngine::new();
        assert!(engine.list_entries().is_err());
        assert!(engine
            .open_vault("Z:/no/such/file.kdbx".into(), "x".into(), None)
            .is_err());
        assert!(engine.totp_current("not-a-uri".into(), 0).is_err());
    }
}
