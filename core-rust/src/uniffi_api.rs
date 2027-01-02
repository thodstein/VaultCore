//! Mozilla UniFFI API для чистого Kotlin (Android) и других платформ.
//! Экспортируется объект `VaultCoreEngine` с методами хранилища, генератора, 2FA, OCR и аудита.

use crate::audit::audit_vault;
use crate::error::CoreError;
use crate::generator::{
    generate_passphrase, generate_password, PassphraseLanguage, PassphraseOptions, PasswordOptions,
};
use crate::kdbx::{decoy_path_for, EntryInput, EntryView, Vault};
use crate::media_vault::{MediaVault, VcmStreamWriter};
use crate::ocr_parser::parse_ocr_text;
use crate::schema::*;
use crate::sync_bt_frame::{BtIdentity, BtSecureChannel, InitiatorHandshake, Opcode};
use crate::totp::parse_otpauth;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
    /// true, если открыта ложная (Duress) база — реальный Медиа-сейф скрыт.
    pub is_decoy: bool,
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
    real_path: Mutex<Option<String>>,
    requested_path: Mutex<Option<String>>,
    decoy: AtomicBool,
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
            real_path: Mutex::new(None),
            requested_path: Mutex::new(None),
            decoy: AtomicBool::new(false),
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
        if let Ok(mut p) = self.real_path.lock() {
            *p = Some(path.clone());
        }
        if let Ok(mut p) = self.requested_path.lock() {
            *p = Some(path);
        }
        self.decoy.store(false, Ordering::SeqCst);
        Ok(())
    }

    /// Открыть существующую базу. Если пароль не подходит к основной базе,
    /// проверяется ложная (Duress) база `<name>-decoy.kdbx` рядом: её пароль открывает
    /// изолированное хранилище, а реальный `media-vault/` остаётся скрыт (`is_decoy=true`).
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
        let (vault, opened_path, is_decoy) = match Vault::open(&path, &password, kf.as_deref()) {
            Ok(v) => (v, path.clone(), false),
            Err(real_err) => {
                let decoy_path = decoy_path_for(std::path::Path::new(&path));
                if decoy_path.is_file() {
                    match Vault::open(&decoy_path, &password, kf.as_deref()) {
                        Ok(v) => (v, decoy_path.to_string_lossy().to_string(), true),
                        Err(_) => return Err(FfiError::from(real_err)),
                    }
                } else {
                    return Err(FfiError::from(real_err));
                }
            }
        };
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        *guard = Some(vault);
        if let Ok(mut p) = self.real_path.lock() {
            *p = Some(opened_path);
        }
        if let Ok(mut p) = self.requested_path.lock() {
            *p = Some(path);
        }
        self.decoy.store(is_decoy, Ordering::SeqCst);
        Ok(())
    }

    /// Заблокировать хранилище (ключи затираются Zeroizing/ZeroizeOnDrop).
    pub fn close_vault(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            *guard = None;
        }
        if let Ok(mut p) = self.real_path.lock() {
            *p = None;
        }
        if let Ok(mut p) = self.requested_path.lock() {
            *p = None;
        }
        self.decoy.store(false, Ordering::SeqCst);
    }

    pub fn is_open(&self) -> bool {
        self.inner.lock().map(|g| g.is_some()).unwrap_or(false)
    }

    /// Открыта ли ложная (Duress) база.
    pub fn is_decoy(&self) -> bool {
        self.decoy.load(Ordering::SeqCst)
    }

    /// Создать ложную базу `vault-decoy.kdbx` рядом с основной (для Duress Password).
    /// Возвращает путь к созданному файлу.
    pub fn create_decoy_vault(&self, decoy_password: String) -> Result<String, FfiError> {
        if decoy_password.is_empty() {
            return Err(FfiError::Message {
                message: "пароль ложной базы не может быть пустым".into(),
            });
        }
        if self.is_decoy() {
            return Err(FfiError::Message {
                message: "нельзя создать ложную базу из ложной базы".into(),
            });
        }
        let real = self
            .requested_path
            .lock()
            .map_err(|_| FfiError::Message {
                message: "блокировка состояния ядра".into(),
            })?
            .clone()
            .ok_or_else(|| FfiError::Message {
                message: "сначала откройте основную базу".into(),
            })?;
        let decoy_path = decoy_path_for(std::path::Path::new(&real));
        let vault = Vault::create(
            &decoy_path,
            &decoy_password,
            None,
            crate::kdbx::CipherChoice::Aes256Cbc,
            crate::kdbx::Argon2Params::default(),
        )
        .map_err(FfiError::from)?;
        vault.save_atomic().map_err(FfiError::from)?;
        Ok(decoy_path.to_string_lossy().to_string())
    }

    /// Удалить ложную базу (если она есть).
    pub fn remove_decoy_vault(&self) -> Result<bool, FfiError> {
        let real = self
            .requested_path
            .lock()
            .map_err(|_| FfiError::Message {
                message: "блокировка состояния ядра".into(),
            })?
            .clone()
            .ok_or_else(|| FfiError::Message {
                message: "сначала откройте основную базу".into(),
            })?;
        let decoy_path = decoy_path_for(std::path::Path::new(&real));
        if decoy_path.is_file() {
            std::fs::remove_file(&decoy_path)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Слить другую KDBX-базу из байтов в открытую (pull/409 → merge), затем атомарно сохранить.
    pub fn merge_bytes(&self, other_kdbx: Vec<u8>) -> Result<FfiMergeStats, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let stats = vault.merge_bytes(&other_kdbx).map_err(FfiError::from)?;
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

    /// Получить текущую базу в виде KDBX-байтов (для push без чтения файла в Kotlin).
    pub fn export_bytes(&self) -> Result<Vec<u8>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        Ok(vault.to_kdbx_bytes().map_err(FfiError::from)?.to_vec())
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

    /// Обновить запись произвольными полями `KDBX_SCHEMA` (сохраняя остальные поля, теги и группу).
    pub fn update_entry_with_fields(
        &self,
        uuid: String,
        fields: HashMap<String, String>,
        entry_type: Option<String>,
    ) -> Result<bool, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let current = vault.get_entry(&uuid).map_err(FfiError::from)?;
        let mut merged: BTreeMap<String, String> = current.fields.clone().into_iter().collect();
        for (k, v) in fields {
            if v.is_empty() {
                merged.remove(&k);
            } else {
                merged.insert(k, v);
            }
        }
        let input = EntryInput {
            fields: merged,
            tags: current.tags.clone(),
            group_path: Vec::new(),
            group_uuid: Some(current.group_uuid.clone()),
            uuid: Some(uuid.clone()),
            entry_type: entry_type.or(Some(current.entry_type.clone())),
            favorite: current.favorite,
        };
        let before = current.fields;
        let view = vault.update_entry(&uuid, &input).map_err(FfiError::from)?;
        if view.fields != before {
            vault.save_atomic().map_err(FfiError::from)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Создать запись с произвольным набором полей `KDBX_SCHEMA` (карты, документы, passkeys).
    pub fn create_entry_with_fields(
        &self,
        fields: HashMap<String, String>,
        entry_type: Option<String>,
        group_path: Vec<String>,
    ) -> Result<String, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        let input = EntryInput {
            fields: fields.into_iter().collect(),
            tags: Vec::new(),
            group_path,
            group_uuid: None,
            uuid: None,
            entry_type,
            favorite: false,
        };
        let view = vault.create_entry(&input).map_err(FfiError::from)?;
        vault.save_atomic().map_err(FfiError::from)?;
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
        // Сохраняем OTP и произвольные поля схемы (карты, документы, Passkeys).
        let mut fields = current.fields.clone();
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
            is_decoy: self.decoy.load(Ordering::SeqCst),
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

    /// Список вложений записи (имя + размер, без содержимого).
    pub fn list_attachments(&self, uuid: String) -> Result<Vec<FfiAttachmentInfo>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        Ok(vault
            .list_attachments(&uuid)
            .map_err(FfiError::from)?
            .into_iter()
            .map(|a| FfiAttachmentInfo {
                name: a.name,
                size: a.size,
            })
            .collect())
    }

    /// Добавить/заменить вложение записи (лимит 10 МиБ проверяет ядро).
    pub fn add_attachment(
        &self,
        uuid: String,
        name: String,
        data: Vec<u8>,
    ) -> Result<(), FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        vault
            .add_attachment(&uuid, &name, &data)
            .map_err(FfiError::from)
    }

    /// Прочитать вложение записи (байты возвращаются в RAM, не пишутся на диск).
    pub fn get_attachment(&self, uuid: String, name: String) -> Result<Vec<u8>, FfiError> {
        let guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_ref().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        vault.get_attachment(&uuid, &name).map_err(FfiError::from)
    }

    /// Удалить вложение записи.
    pub fn remove_attachment(&self, uuid: String, name: String) -> Result<(), FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка состояния ядра".into(),
        })?;
        let vault = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "хранилище не открыто".into(),
        })?;
        vault
            .remove_attachment(&uuid, &name)
            .map_err(FfiError::from)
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

// ===================== Медиа-сейф для Kotlin (Media3 EncryptedVcmDataSource) =====================

/// Информация о вложении записи KDBX для UI.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAttachmentInfo {
    pub name: String,
    pub size: u64,
}

/// Метки медиа-блоба (альбом + теги).
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMediaLabels {
    pub id: String,
    pub album: String,
    pub tags: Vec<String>,
}

/// Метаданные медиа-блоба `.vcm` для Kotlin.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiMediaMeta {
    pub id: String,
    pub kind: String,
    pub original_size: u64,
    pub chunk_count: u32,
    pub file_size: u64,
    pub created_at: u64,
}

fn parse_master_key(hex_key: &str) -> Result<[u8; 32], FfiError> {
    let bytes = hex::decode(hex_key.trim()).map_err(|e| FfiError::Message {
        message: format!("hex ключа Медиа-сейфа: {e}"),
    })?;
    if bytes.len() != 32 {
        return Err(FfiError::Message {
            message: "ключ Медиа-сейфа должен быть 32 байта (64 hex-символа)".into(),
        });
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn open_media(root: &str, master_key_hex: &str, profile: &str) -> Result<MediaVault, FfiError> {
    let key = parse_master_key(master_key_hex)?;
    let profile = if profile.trim().is_empty() {
        "real"
    } else {
        profile.trim()
    };
    MediaVault::open_profile(root, profile, key).map_err(FfiError::from)
}

fn parse_media_kind(kind: &str) -> crate::media_vault::MediaKind {
    match kind {
        "photo" => crate::media_vault::MediaKind::Photo,
        "video" => crate::media_vault::MediaKind::Video,
        _ => crate::media_vault::MediaKind::Other,
    }
}

/// Список медиа-блобов в каталоге профиля (`profile="real"` → `root/media-vault`,
/// иной профиль → изолированный `root/media-decoy-<profile>`).
#[uniffi::export]
pub fn media_list(
    root: String,
    master_key_hex: String,
    profile: String,
) -> Result<Vec<FfiMediaMeta>, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let mut out = Vec::new();
    for m in vault.list_media().map_err(FfiError::from)? {
        let kind = if vault.root().join(format!("{}.photo.vcm", m.id)).exists() {
            "photo"
        } else if vault.root().join(format!("{}.video.vcm", m.id)).exists() {
            "video"
        } else {
            "other"
        };
        out.push(FfiMediaMeta {
            id: m.id,
            kind: kind.to_string(),
            original_size: m.original_size,
            chunk_count: m.chunk_count,
            file_size: m.file_size,
            created_at: m.created_at,
        });
    }
    Ok(out)
}

/// Сохранить альбом и теги медиа-блоба (зашифрованный `.vmi`).
#[uniffi::export]
pub fn media_set_labels(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    album: String,
    tags: Vec<String>,
) -> Result<FfiMediaLabels, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let saved = vault
        .set_labels(&id, &album, &tags)
        .map_err(FfiError::from)?;
    Ok(FfiMediaLabels {
        id,
        album: saved.album,
        tags: saved.tags,
    })
}

/// Прочитать альбом и теги медиа-блоба.
#[uniffi::export]
pub fn media_get_labels(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
) -> Result<FfiMediaLabels, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let labels = vault.get_labels(&id).map_err(FfiError::from)?;
    Ok(FfiMediaLabels {
        id,
        album: labels.album,
        tags: labels.tags,
    })
}

/// Random-Access Seek: расшифровать `len` байт с `offset` (только нужные чанки, без записи на диск).
#[uniffi::export]
pub fn media_read_range(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    offset: u64,
    len: u32,
) -> Result<Vec<u8>, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let data = vault
        .read_range(&id, offset, len as usize)
        .map_err(FfiError::from)?;
    Ok(data.to_vec())
}

/// Зашифровать файл в `.vcm` (до 4 ГиБ, потоково, чанки 1 МиБ).
#[uniffi::export]
pub fn media_encrypt_file(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    kind: String,
    source_path: String,
) -> Result<FfiMediaMeta, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let meta = crate::media_vault::import_file(
        &vault,
        &id,
        parse_media_kind(&kind),
        std::path::Path::new(&source_path),
    )
    .map_err(FfiError::from)?;
    Ok(FfiMediaMeta {
        id: meta.id,
        kind,
        original_size: meta.original_size,
        chunk_count: meta.chunk_count,
        file_size: meta.file_size,
        created_at: meta.created_at,
    })
}

/// Зашифровать буфер в памяти (защищённая камера: кадр сразу в `.vcm`).
#[uniffi::export]
pub fn media_encrypt_bytes(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    kind: String,
    data: Vec<u8>,
) -> Result<FfiMediaMeta, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let meta = vault
        .encrypt_bytes(&id, parse_media_kind(&kind), &data)
        .map_err(FfiError::from)?;
    Ok(FfiMediaMeta {
        id: meta.id,
        kind,
        original_size: meta.original_size,
        chunk_count: meta.chunk_count,
        file_size: meta.file_size,
        created_at: meta.created_at,
    })
}

/// Сохранить зашифрованное превью `.vct` (WebP 320×320).
#[uniffi::export]
pub fn media_put_preview(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    webp_bytes: Vec<u8>,
) -> Result<(), FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    vault.put_preview(&id, &webp_bytes).map_err(FfiError::from)
}

/// Расшифровать превью `.vct` в RAM.
#[uniffi::export]
pub fn media_get_preview(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
) -> Result<Vec<u8>, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let data = vault.get_preview(&id).map_err(FfiError::from)?;
    Ok(data.to_vec())
}

/// Очистить кэш превью; возвращает число удалённых файлов.
#[uniffi::export]
pub fn media_clear_previews(
    root: String,
    master_key_hex: String,
    profile: String,
) -> Result<u32, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    vault
        .clear_previews()
        .map(|n| n as u32)
        .map_err(FfiError::from)
}

/// Статистика Storage Dashboard (JSON).
#[uniffi::export]
pub fn media_storage_stats_json(
    root: String,
    master_key_hex: String,
    profile: String,
) -> Result<String, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let stats = vault.storage_stats().map_err(FfiError::from)?;
    serde_json::to_string(&stats).map_err(|e| FfiError::Message {
        message: e.to_string(),
    })
}

/// Удалить медиа-блоб.
#[uniffi::export]
pub fn media_remove(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
) -> Result<(), FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    vault.remove(&id).map_err(FfiError::from)
}

/// Потоковый писатель `.vcm` для защищённой камеры/видеозаписи (UniFFI Object).
#[derive(uniffi::Object)]
pub struct FfiMediaWriter {
    state: Mutex<Option<VcmStreamWriter>>,
    kind: String,
}

#[uniffi::export]
impl FfiMediaWriter {
    /// Добавить порцию открытых данных (кадр/пакет видео) — шифруется чанками по 1 МиБ.
    pub fn append(&self, data: Vec<u8>) -> Result<(), FfiError> {
        let mut guard = self.state.lock().map_err(|_| FfiError::Message {
            message: "блокировка писателя .vcm".into(),
        })?;
        let writer = guard.as_mut().ok_or_else(|| FfiError::Message {
            message: "поток .vcm уже завершён".into(),
        })?;
        writer.push(&data).map_err(FfiError::from)
    }

    /// Завершить запись, опубликовать `.vcm` и вернуть метаданные.
    pub fn finish(&self) -> Result<FfiMediaMeta, FfiError> {
        let mut guard = self.state.lock().map_err(|_| FfiError::Message {
            message: "блокировка писателя .vcm".into(),
        })?;
        let writer = guard.take().ok_or_else(|| FfiError::Message {
            message: "поток .vcm уже завершён".into(),
        })?;
        let meta = writer.finish().map_err(FfiError::from)?;
        Ok(FfiMediaMeta {
            id: meta.id,
            kind: self.kind.clone(),
            original_size: meta.original_size,
            chunk_count: meta.chunk_count,
            file_size: meta.file_size,
            created_at: meta.created_at,
        })
    }
}

/// Начать потоковую запись `.vcm` (защищённая камера: кадры/видео сразу в шифрованный поток).
#[uniffi::export]
pub fn media_writer_start(
    root: String,
    master_key_hex: String,
    profile: String,
    id: String,
    kind: String,
) -> Result<Arc<FfiMediaWriter>, FfiError> {
    let vault = open_media(&root, &master_key_hex, &profile)?;
    let writer = vault
        .start_stream(&id, parse_media_kind(&kind))
        .map_err(FfiError::from)?;
    Ok(Arc::new(FfiMediaWriter {
        state: Mutex::new(Some(writer)),
        kind,
    }))
}

/// Создать одноразовый секрет Share Once (токен `vcso1.…`, TTL в секундах).
#[uniffi::export]
pub fn share_once_create(
    secret: String,
    ttl_seconds: u64,
    now_unix: u64,
) -> Result<String, FfiError> {
    crate::share_once::create_share_once(&secret, ttl_seconds, now_unix).map_err(FfiError::from)
}

/// Открыть Share Once с фиксацией использования в журнале каталога хранилища.
#[uniffi::export]
pub fn share_once_open(
    vault_dir: String,
    token: String,
    now_unix: u64,
) -> Result<String, FfiError> {
    let ledger = std::path::Path::new(&vault_dir).join("share-once-used.json");
    crate::share_once::open_share_once(&ledger, &token, now_unix).map_err(FfiError::from)
}

/// Список шаблонов документов РФ (JSON).
#[uniffi::export]
pub fn entry_templates_json() -> Result<String, FfiError> {
    serde_json::to_string(&crate::templates::document_templates()).map_err(|e| FfiError::Message {
        message: e.to_string(),
    })
}

/// Разобрать YubiKey OTP без AES-ключа (public ID + валидация modhex).
#[uniffi::export]
pub fn yubikey_parse_otp(otp: String) -> Result<String, FfiError> {
    let info = crate::yubikey::parse_yubikey_otp_public(&otp).map_err(FfiError::from)?;
    serde_json::to_string(&info).map_err(|e| FfiError::Message {
        message: e.to_string(),
    })
}

/// APDU SELECT приложения Yubico (для NFC IsoDep/PCSC).
#[uniffi::export]
pub fn yubikey_select_apdu() -> Vec<u8> {
    crate::yubikey::select_apdu()
}

/// APDU HMAC-SHA1 challenge-response (slot 1/2, challenge ≤ 64 байт).
#[uniffi::export]
pub fn yubikey_hmac_apdu(challenge: Vec<u8>, slot: u8) -> Result<Vec<u8>, FfiError> {
    crate::yubikey::hmac_apdu(&challenge, slot).map_err(FfiError::from)
}

/// Ответ APDU YubiKey -> 20 байт HMAC-SHA1 (проверяет статус 0x9000).
#[uniffi::export]
pub fn yubikey_parse_hmac_response(response: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    crate::yubikey::parse_hmac_response(&response).map_err(FfiError::from)
}

/// SHA-256(ответ HMAC-SHA1) — компонент composite key для KDBX.
#[uniffi::export]
pub fn yubikey_composite_component(hmac_response: Vec<u8>) -> Result<String, FfiError> {
    crate::yubikey::composite_component(&hmac_response)
        .map(hex::encode)
        .map_err(FfiError::from)
}

/// Расшифровать и проверить YubiKey OTP указанным AES-128 ключом (32 hex-символа).
#[uniffi::export]
pub fn yubikey_decrypt_otp(otp: String, aes_key_hex: String) -> Result<String, FfiError> {
    let info = crate::yubikey::decrypt_yubikey_otp(&otp, &aes_key_hex).map_err(FfiError::from)?;
    serde_json::to_string(&info).map_err(|e| FfiError::Message {
        message: e.to_string(),
    })
}

/// Разделить секрет восстановления по схеме Шамира 2-из-3 (3 текстовые доли для QR).
#[uniffi::export]
pub fn shamir_split_2_of_3(secret: String) -> Result<Vec<String>, FfiError> {
    crate::shamir::split_text_2_of_3(&secret).map_err(FfiError::from)
}

/// Восстановить секрет по любым 2 долям Шамира (2-из-3).
#[uniffi::export]
pub fn shamir_combine(shares: Vec<String>) -> Result<String, FfiError> {
    crate::shamir::combine_text(&shares).map_err(FfiError::from)
}

/// Текущий OTP-код из полей записи (без парсинга URI на стороне Kotlin).
#[uniffi::export]
pub fn totp_code(otpauth_uri: String, unix_time: u64) -> Result<String, FfiError> {
    parse_otpauth(&otpauth_uri)
        .and_then(|a| a.code_at(unix_time))
        .map_err(FfiError::from)
}

// ===================== Bluetooth E2E (VCBT/VCE1) для Kotlin-клиента =====================

/// Расшифрованный VCBT-кадр для Kotlin.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiBtFrame {
    pub opcode: u8,
    pub seq: u32,
    pub payload: Vec<u8>,
}

/// Зашифрованный E2E-канал поверх RFCOMM (обёртка над `BtSecureChannel`).
#[derive(uniffi::Object)]
pub struct FfiBtChannel {
    inner: Mutex<BtSecureChannel>,
}

#[uniffi::export]
impl FfiBtChannel {
    /// Зашифровать VCBT-кадр в конверт `VCE1` (далее 4-байтный BE префикс длины + конверт).
    pub fn seal(&self, opcode: u8, seq: u32, payload: Vec<u8>) -> Result<Vec<u8>, FfiError> {
        let op = Opcode::from_u8(opcode).map_err(FfiError::from)?;
        let frame = crate::sync_bt_frame::BtFrame::new(op, seq, payload);
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка BT-канала".into(),
        })?;
        guard.seal_frame(&frame).map_err(FfiError::from)
    }

    /// Расшифровать и проверить конверт `VCE1`; возвращает VCBT-кадр.
    pub fn open(&self, blob: Vec<u8>) -> Result<FfiBtFrame, FfiError> {
        let mut guard = self.inner.lock().map_err(|_| FfiError::Message {
            message: "блокировка BT-канала".into(),
        })?;
        let frame = guard.open_frame(&blob).map_err(FfiError::from)?;
        Ok(FfiBtFrame {
            opcode: frame.opcode.as_u8(),
            seq: frame.seq_no,
            payload: frame.payload,
        })
    }
}

/// Ответ серверной стороны рукопожатия (reply + канал).
#[derive(uniffi::Record)]
pub struct FfiBtAccept {
    pub reply: Vec<u8>,
    pub channel: Arc<FfiBtChannel>,
}

fn parse_secret_hex(secret_hex: &str) -> Result<BtIdentity, FfiError> {
    let bytes = hex::decode(secret_hex.trim()).map_err(|e| FfiError::Message {
        message: format!("hex приватного ключа BT: {e}"),
    })?;
    if bytes.len() != 32 {
        return Err(FfiError::Message {
            message: "приватный ключ BT должен быть 32 байта (64 hex-символа)".into(),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(BtIdentity::from_secret_bytes(arr))
}

fn parse_nonce16(nonce: &[u8]) -> Result<[u8; 16], FfiError> {
    if nonce.len() != 16 {
        return Err(FfiError::Message {
            message: "nonce рукопожатия должен быть 16 байт".into(),
        });
    }
    let mut n = [0u8; 16];
    n.copy_from_slice(nonce);
    Ok(n)
}

/// Сгенерировать статическую X25519-идентичность BT (hex приватного ключа).
#[uniffi::export]
pub fn bt_generate_identity() -> Result<String, FfiError> {
    let id = BtIdentity::generate().map_err(FfiError::from)?;
    Ok(hex::encode(id.secret_bytes().as_ref()))
}

/// Публичный ключ X25519 по приватному (hex).
#[uniffi::export]
pub fn bt_public_key(secret_hex: String) -> Result<Vec<u8>, FfiError> {
    Ok(parse_secret_hex(&secret_hex)?.public_key().to_vec())
}

/// SHA-256 отпечаток публичного ключа (`cert_sha256` для pinning).
#[uniffi::export]
pub fn bt_fingerprint(public_key: Vec<u8>) -> Result<String, FfiError> {
    if public_key.len() != 32 {
        return Err(FfiError::Message {
            message: "публичный ключ BT должен быть 32 байта".into(),
        });
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&public_key);
    Ok(crate::sync_bt_session::fingerprint_of_public_key(&arr))
}

/// Собрать 56-байтное приветствие `VCHE` с явным nonce.
#[uniffi::export]
pub fn bt_encode_hello(public_key: Vec<u8>, nonce: Vec<u8>) -> Result<Vec<u8>, FfiError> {
    if public_key.len() != 32 {
        return Err(FfiError::Message {
            message: "публичный ключ BT должен быть 32 байта".into(),
        });
    }
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&public_key);
    let n = parse_nonce16(&nonce)?;
    Ok(crate::sync_bt_session::make_hello_with_nonce(pk, n))
}

/// Инициатор (телефон): завершить рукопожатие по 56-байтному ответу сервера.
#[uniffi::export]
pub fn bt_initiator_channel(
    secret_hex: String,
    nonce: Vec<u8>,
    expected_peer_fp: String,
    reply_bytes: Vec<u8>,
) -> Result<Arc<FfiBtChannel>, FfiError> {
    let identity = parse_secret_hex(&secret_hex)?;
    let n = parse_nonce16(&nonce)?;
    let (handshake, _hello) = InitiatorHandshake::start_with_nonce(identity, n, &expected_peer_fp)
        .map_err(FfiError::from)?;
    let channel = handshake.finish(&reply_bytes).map_err(FfiError::from)?;
    Ok(Arc::new(FfiBtChannel {
        inner: Mutex::new(channel),
    }))
}

/// Ответчик (сервер): принять 56-байтный hello клиента и получить reply + канал.
#[uniffi::export]
pub fn bt_responder_accept(
    secret_hex: String,
    nonce: Vec<u8>,
    expected_peer_fp: String,
    hello_bytes: Vec<u8>,
) -> Result<FfiBtAccept, FfiError> {
    let identity = parse_secret_hex(&secret_hex)?;
    let n = parse_nonce16(&nonce)?;
    let handshake = crate::sync_bt_frame::ResponderHandshake::accept_with_nonce(
        identity,
        &expected_peer_fp,
        &hello_bytes,
        n,
    )
    .map_err(FfiError::from)?;
    let reply = handshake.reply_bytes().to_vec();
    let channel = handshake.into_channel();
    Ok(FfiBtAccept {
        reply,
        channel: Arc::new(FfiBtChannel {
            inner: Mutex::new(channel),
        }),
    })
}

// ===================== P2P QUIC (iroh) для Kotlin =====================

/// Ответ P2P-запроса для Kotlin: статус, заголовки (JSON-объект `{"Name":"value"}`) и тело.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiP2pResponse {
    pub status: u32,
    pub headers_json: String,
    pub body: Vec<u8>,
}

/// Разобрать заголовки запроса из JSON-объекта `{"Name":"value"}`.
fn parse_p2p_headers_json(headers_json: &str) -> Result<BTreeMap<String, String>, FfiError> {
    let trimmed = headers_json.trim();
    if trimmed.is_empty() {
        return Ok(BTreeMap::new());
    }
    serde_json::from_str::<BTreeMap<String, String>>(trimmed).map_err(|e| FfiError::Message {
        message: format!("заголовки P2P (ожидается JSON-объект): {e}"),
    })
}

/// Сериализовать заголовки ответа в JSON-объект `{"Name":"value"}`.
fn p2p_headers_to_json(headers: Vec<(String, String)>) -> Result<String, FfiError> {
    let mut map = BTreeMap::new();
    for (k, v) in headers {
        map.insert(k, v);
    }
    serde_json::to_string(&map).map_err(|e| FfiError::Message {
        message: format!("заголовки P2P: {e}"),
    })
}

/// Сгенерировать Ed25519-секрет iroh (64 hex-символа).
#[uniffi::export]
pub fn p2p_generate_secret() -> String {
    crate::p2p_client::generate_secret_hex()
}

/// Публичный `node_id` iroh по hex-секрету.
#[uniffi::export]
pub fn p2p_node_id(secret_hex: String) -> Result<String, FfiError> {
    crate::p2p_client::node_id_from_secret(&secret_hex)
        .map_err(|m| FfiError::Message { message: m })
}

/// Открыть P2P-клиент к пиру (`node_id` или `node_id@ip:port,...`); возвращает handle.
#[uniffi::export]
pub fn p2p_client_open(secret_hex: String, peer: String) -> Result<u64, FfiError> {
    crate::p2p_client::client_open(&secret_hex, &peer).map_err(|m| FfiError::Message { message: m })
}

/// Выполнить `/api/v1/*` запрос по P2P-каналу; `headers_json` — JSON-объект `{"Name":"value"}`.
/// В ответе заголовки также JSON-объект (имена в том виде, как их вернул сервер).
#[uniffi::export]
pub fn p2p_client_request(
    handle: u64,
    method: String,
    target: String,
    headers_json: String,
    body: Vec<u8>,
) -> Result<FfiP2pResponse, FfiError> {
    let headers = parse_p2p_headers_json(&headers_json)?;
    let resp = crate::p2p_client::client_request(handle, &method, &target, headers, body)
        .map_err(|m| FfiError::Message { message: m })?;
    Ok(FfiP2pResponse {
        status: resp.status as u32,
        headers_json: p2p_headers_to_json(resp.headers)?,
        body: resp.body,
    })
}

/// Закрыть P2P-клиент по handle (идемпотентно, несуществующий handle игнорируется).
#[uniffi::export]
pub fn p2p_client_close(handle: u64) {
    crate::p2p_client::client_close(handle);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_ffi_functions_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_string_lossy().to_string();
        let key = "aa".repeat(32);
        let id = uuid::Uuid::new_v4().to_string();
        let meta = media_encrypt_bytes(
            root.clone(),
            key.clone(),
            "real".into(),
            id.clone(),
            "photo".into(),
            b"hello media ffi".to_vec(),
        )
        .unwrap();
        assert_eq!(meta.original_size, 15);
        assert_eq!(meta.kind, "photo");
        let range =
            media_read_range(root.clone(), key.clone(), "real".into(), id.clone(), 6, 5).unwrap();
        assert_eq!(range, b"media");
        let list = media_list(root.clone(), key.clone(), "real".into()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].kind, "photo");
        media_put_preview(
            root.clone(),
            key.clone(),
            "real".into(),
            id.clone(),
            b"webp-preview".to_vec(),
        )
        .unwrap();
        assert_eq!(
            media_get_preview(root.clone(), key.clone(), "real".into(), id.clone()).unwrap(),
            b"webp-preview"
        );
        let saved_labels = media_set_labels(
            root.clone(),
            key.clone(),
            "real".into(),
            id.clone(),
            "Отпуск".into(),
            vec!["море".into(), "семья".into()],
        )
        .unwrap();
        assert_eq!(saved_labels.album, "Отпуск");
        let loaded_labels =
            media_get_labels(root.clone(), key.clone(), "real".into(), id.clone()).unwrap();
        assert_eq!(
            loaded_labels.tags,
            vec!["море".to_string(), "семья".to_string()]
        );
        let stats: serde_json::Value = serde_json::from_str(
            &media_storage_stats_json(root.clone(), key.clone(), "real".into()).unwrap(),
        )
        .unwrap();
        assert_eq!(stats["photo_files"], 1);
        // Потоковый писатель .vcm (защищённая камера).
        let stream_id = uuid::Uuid::new_v4().to_string();
        let writer = media_writer_start(
            root.clone(),
            key.clone(),
            "real".into(),
            stream_id.clone(),
            "video".into(),
        )
        .unwrap();
        writer.append(vec![1u8; 600_000]).unwrap();
        writer.append(vec![2u8; 600_000]).unwrap();
        let stream_meta = writer.finish().unwrap();
        assert_eq!(stream_meta.original_size, 1_200_000);
        assert_eq!(stream_meta.chunk_count, 2);
        let got = media_read_range(
            root.clone(),
            key.clone(),
            "real".into(),
            stream_id.clone(),
            600_000,
            4,
        )
        .unwrap();
        assert_eq!(got, vec![2u8; 4]);
        // Профиль decoy полностью изолирован от real.
        let decoy_list = media_list(root.clone(), key.clone(), "decoy".into()).unwrap();
        assert!(decoy_list.is_empty());
        assert_eq!(
            media_clear_previews(root.clone(), key.clone(), "real".into()).unwrap(),
            1
        );
        media_remove(root.clone(), key.clone(), "real".into(), id.clone()).unwrap();
        media_remove(root, key, "real".into(), stream_id).unwrap();
        // Неверный ключ / ключ неверной длины.
        assert!(media_list(
            dir.path().to_string_lossy().to_string(),
            "zz".into(),
            "real".into()
        )
        .is_err());
    }

    #[test]
    fn engine_merge_bytes_duress_and_bt_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let a_path = dir.path().join("vault.kdbx");
        let b_path = dir.path().join("other.kdbx");
        let engine = VaultCoreEngine::new();
        engine
            .create_vault(
                a_path.to_string_lossy().to_string(),
                "Real-Master-Pw-1".into(),
                None,
            )
            .unwrap();
        engine
            .create_entry(
                "A".into(),
                "u".into(),
                "p".into(),
                "".into(),
                "".into(),
                None,
                vec![],
            )
            .unwrap();
        engine.save().unwrap();
        // Создаём вторую базу тем же паролем и добавляем запись B.
        let other = Vault::create(
            &b_path,
            "Real-Master-Pw-1",
            None,
            crate::kdbx::CipherChoice::Aes256Cbc,
            crate::kdbx::Argon2Params {
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        other.save_atomic().unwrap();
        drop(other);
        let eng2 = VaultCoreEngine::new();
        eng2.open_vault(
            b_path.to_string_lossy().to_string(),
            "Real-Master-Pw-1".into(),
            None,
        )
        .unwrap();
        eng2.create_entry(
            "B".into(),
            "u".into(),
            "p".into(),
            "".into(),
            "".into(),
            None,
            vec![],
        )
        .unwrap();
        eng2.save().unwrap();
        let remote = eng2.export_bytes().unwrap();
        let stats = engine.merge_bytes(remote).unwrap();
        assert_eq!(stats.entries_added, 1);
        let titles: Vec<String> = engine
            .list_entries()
            .unwrap()
            .into_iter()
            .map(|e| e.title)
            .collect();
        assert!(titles.contains(&"A".to_string()));
        assert!(titles.contains(&"B".to_string()));

        // Duress: создаём ложную базу и открываем её паролем.
        let decoy_path = engine.create_decoy_vault("Decoy-Pw-2".into()).unwrap();
        assert!(std::path::Path::new(&decoy_path).is_file());
        let decoy_engine = VaultCoreEngine::new();
        decoy_engine
            .open_vault(
                a_path.to_string_lossy().to_string(),
                "Decoy-Pw-2".into(),
                None,
            )
            .unwrap();
        assert!(decoy_engine.is_decoy());
        assert!(decoy_engine.list_entries().unwrap().is_empty());
        assert!(decoy_engine.vault_info().unwrap().is_decoy);
        assert!(decoy_engine.remove_decoy_vault().unwrap());

        // BT FFI: рукопожатие и обмен кадром.
        let sec_a = bt_generate_identity().unwrap();
        let sec_b = bt_generate_identity().unwrap();
        let pub_a = bt_public_key(sec_a.clone()).unwrap();
        let pub_b = bt_public_key(sec_b.clone()).unwrap();
        let fp_a = bt_fingerprint(pub_a.clone()).unwrap();
        let fp_b = bt_fingerprint(pub_b.clone()).unwrap();
        let hello_a = bt_encode_hello(pub_a.clone(), vec![1u8; 16]).unwrap();
        let accept = bt_responder_accept(sec_b, vec![2u8; 16], fp_a, hello_a).unwrap();
        let chan_a =
            bt_initiator_channel(sec_a, vec![1u8; 16], fp_b, accept.reply.clone()).unwrap();
        let sealed = chan_a.seal(1, 7, b"hello".to_vec()).unwrap();
        let opened = accept.channel.open(sealed).unwrap();
        assert_eq!(opened.opcode, 1);
        assert_eq!(opened.seq, 7);
        assert_eq!(opened.payload, b"hello");
    }

    #[test]
    fn p2p_ffi_secret_node_id_and_missing_handle() {
        let secret = p2p_generate_secret();
        assert_eq!(secret.len(), 64);
        assert!(hex::decode(&secret).map(|b| b.len() == 32).unwrap_or(false));
        let id = p2p_node_id(secret.clone()).unwrap();
        assert!(!id.is_empty());
        assert_eq!(id, p2p_node_id(secret.clone()).unwrap());
        assert!(p2p_node_id("zz".into()).is_err());
        assert!(p2p_node_id("00".repeat(31)).is_err());

        // Несуществующий handle не паникует: Err; close идемпотентен.
        let err = p2p_client_request(
            999_999,
            "GET".into(),
            "/api/v1/status?vault=vault.kdbx".into(),
            "{}".into(),
            vec![],
        )
        .unwrap_err();
        assert!(err.to_string().contains("не найден"), "{err}");
        p2p_client_close(999_999);
        p2p_client_close(999_999);

        // Невалидный peer и невалидный headers_json -> Err.
        assert!(p2p_client_open(secret, "not-a-node-id".into()).is_err());
        assert!(
            p2p_client_request(999_999, "GET".into(), "/".into(), "[]".into(), vec![]).is_err()
        );

        // Заголовки: JSON-объект на входе и выходе.
        let parsed = parse_p2p_headers_json(
            r#"{"If-Match":"abc","Content-Type":"application/octet-stream"}"#,
        )
        .unwrap();
        assert_eq!(parsed.get("If-Match").map(String::as_str), Some("abc"));
        assert!(parse_p2p_headers_json("not-json").is_err());
        assert!(parse_p2p_headers_json("").unwrap().is_empty());
        let json = p2p_headers_to_json(vec![
            ("ETag".into(), "\"x\"".into()),
            ("Content-Range".into(), "bytes 0-9/10".into()),
        ])
        .unwrap();
        assert_eq!(json, r#"{"Content-Range":"bytes 0-9/10","ETag":"\"x\""}"#);
    }

    #[test]
    fn totp_free_function() {
        let code = totp_code(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8".into(),
            59,
        )
        .unwrap();
        assert_eq!(code, "94287082");
    }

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
    fn engine_attachments_update_fields_and_shamir_ffi() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.kdbx");
        let engine = VaultCoreEngine::new();
        engine
            .create_vault(
                path.to_string_lossy().to_string(),
                "Master-Pw-123!".into(),
                None,
            )
            .unwrap();
        let uuid = engine
            .create_entry(
                "Doc".into(),
                "user".into(),
                "pass".into(),
                "https://example.com".into(),
                "".into(),
                Some("document".into()),
                vec![],
            )
            .unwrap();
        // Вложение: добавление, список, чтение, удаление.
        assert!(engine
            .add_attachment(uuid.clone(), "scan.pdf".into(), vec![1u8; 100])
            .is_ok());
        let list = engine.list_attachments(uuid.clone()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "scan.pdf");
        assert_eq!(list[0].size, 100);
        assert_eq!(
            engine
                .get_attachment(uuid.clone(), "scan.pdf".into())
                .unwrap(),
            vec![1u8; 100]
        );
        engine.save().unwrap();
        engine
            .remove_attachment(uuid.clone(), "scan.pdf".into())
            .unwrap();
        assert!(engine.list_attachments(uuid.clone()).unwrap().is_empty());
        // Произвольные поля (OTP/схема) сохраняются при обновлении.
        let mut fields = HashMap::new();
        fields.insert(
            "otp".into(),
            "otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP".into(),
        );
        fields.insert("VaultCore.Doc.Number".into(), "123456".into());
        engine
            .update_entry_with_fields(uuid.clone(), fields, None)
            .unwrap();
        let got = engine.list_entries().unwrap();
        assert_eq!(
            got[0].fields.get("otp").map(String::as_str),
            Some("otpauth://totp/Test?secret=JBSWY3DPEHPK3PXP")
        );
        assert_eq!(
            got[0]
                .fields
                .get("VaultCore.Doc.Number")
                .map(String::as_str),
            Some("123456")
        );
        // Стандартное обновление не теряет OTP и поля схемы.
        engine
            .update_entry(
                uuid.clone(),
                "Doc2".into(),
                "user2".into(),
                "pass2".into(),
                "https://example.org".into(),
                "note".into(),
                Some("document".into()),
            )
            .unwrap();
        let got = engine.list_entries().unwrap();
        assert_eq!(got[0].title, "Doc2");
        assert!(got[0].fields.contains_key("otp"));
        assert!(got[0].fields.contains_key("VaultCore.Doc.Number"));
        // Шамир 2-из-3 через FFI.
        let shares = shamir_split_2_of_3("секрет восстановления".into()).unwrap();
        assert_eq!(shares.len(), 3);
        let restored = shamir_combine(vec![shares[0].clone(), shares[2].clone()]).unwrap();
        assert_eq!(restored, "секрет восстановления");
        assert!(shamir_combine(vec![shares[0].clone()]).is_err());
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
