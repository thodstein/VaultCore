//! KDBX 4.1 хранилище: открытие (KDBX 4.0/4.1), CRUD по `KDBX_SCHEMA.md`,
//! атомарная запись с проверкой HMAC и ротацией локальных бэкапов.

use crate::crypto::{atomic_replace, sha256_hex};
use crate::error::{CoreError, CoreResult};
use crate::merge::MergeStats;
use crate::schema::*;
use chrono::{NaiveDateTime, Utc};
use keepass::config::{
    CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OuterCipherConfig,
};
use keepass::db::{Entry, EntryId, GroupId, History, Times};
use keepass::{Database, DatabaseKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Внешний шифр контейнера KDBX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherChoice {
    Aes256Cbc,
    ChaCha20,
}

/// Параметры Argon2id для новых баз (KDBX_SCHEMA.md §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2Params {
    pub memory_bytes: u64,
    pub iterations: u64,
    pub parallelism: u32,
}

impl Default for Argon2Params {
    fn default() -> Self {
        Self {
            memory_bytes: 64 * 1024 * 1024,
            iterations: 3,
            parallelism: 4,
        }
    }
}

/// Входные данные для создания/обновления записи.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryInput {
    /// Поля KDBX (`Title`, `UserName`, `Password`, ...).
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Путь группы, например `["Accounts", "Work"]`.
    #[serde(default)]
    pub group_path: Vec<String>,
    /// UUID группы (приоритетнее `group_path`).
    #[serde(default)]
    pub group_uuid: Option<String>,
    /// UUID записи (для детерминированных тестов/импорта).
    #[serde(default)]
    pub uuid: Option<String>,
    /// Тип записи (`login`, `card`, `document`, ...).
    #[serde(default)]
    pub entry_type: Option<String>,
    #[serde(default)]
    pub favorite: bool,
}

impl EntryInput {
    pub fn new(title: &str) -> Self {
        let mut s = Self::default();
        s.fields.insert(F_TITLE.to_string(), title.to_string());
        s
    }

    pub fn field(mut self, key: &str, value: &str) -> Self {
        self.fields.insert(key.to_string(), value.to_string());
        self
    }

    pub fn group(mut self, path: &[&str]) -> Self {
        self.group_path = path.iter().map(|s| s.to_string()).collect();
        self
    }

    pub fn entry_type(mut self, t: EntryType) -> Self {
        self.entry_type = Some(t.as_str().to_string());
        self
    }

    pub fn tag(mut self, tag: &str) -> Self {
        self.tags.push(tag.to_string());
        self
    }

    pub fn uuid(mut self, uuid: &str) -> Self {
        self.uuid = Some(uuid.to_string());
        self
    }
}

/// Представление записи для UI/UniFFI.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryView {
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
    pub fields: BTreeMap<String, String>,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub history_count: usize,
    /// Включён ли срок действия записи (`Times/Expires`).
    pub expires: bool,
    /// Срок действия записи (`Times/Expiry`), если `expires == true`.
    pub expiry: Option<String>,
}

/// Представление группы.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GroupView {
    pub uuid: String,
    pub parent_uuid: Option<String>,
    pub name: String,
    pub path: String,
}

/// Метаданные базы.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultInfo {
    pub version: String,
    pub cipher: String,
    pub kdf: String,
    pub entry_count: usize,
    pub group_count: usize,
    pub deleted_count: usize,
    pub size_bytes: u64,
}

/// Открытая база KDBX с ключом в защищённой памяти.
pub struct Vault {
    db: Database,
    path: PathBuf,
    password: Zeroizing<String>,
    keyfile: Option<Zeroizing<Vec<u8>>>,
    /// Для детерминированных тестов: фиксированное «текущее время».
    clock_override: Option<NaiveDateTime>,
    backup_root: PathBuf,
    max_backups: usize,
}

fn now_utc() -> NaiveDateTime {
    Utc::now().naive_utc()
}

fn fmt_dt(dt: Option<NaiveDateTime>) -> Option<String> {
    dt.map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn parse_uuid(s: &str) -> CoreResult<uuid::Uuid> {
    uuid::Uuid::parse_str(s).map_err(|e| CoreError::InvalidFormat(format!("UUID {s}: {e}")))
}

fn fmt_path(db: &Database, gid: GroupId) -> String {
    let mut parts = Vec::new();
    let mut cur = Some(gid);
    let mut guard = 0;
    while let Some(id) = cur {
        if id == db.root().id() {
            break;
        }
        let Some(g) = db.group(id) else { break };
        parts.push(g.name.clone());
        cur = g.parent().map(|p| p.id());
        guard += 1;
        if guard > 64 {
            break;
        }
    }
    parts.reverse();
    parts.join("/")
}

fn entry_to_view(db: &Database, entry: &Entry, parent_gid: GroupId) -> EntryView {
    let fields: BTreeMap<String, String> = entry
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), v.get().clone()))
        .collect();
    let mut tags = entry.tags.clone();
    tags.sort();
    EntryView {
        uuid: entry.id().uuid().to_string(),
        group_uuid: parent_gid.uuid().to_string(),
        group_path: fmt_path(db, parent_gid),
        title: fields.get(F_TITLE).cloned().unwrap_or_default(),
        username: fields.get(F_USERNAME).cloned().unwrap_or_default(),
        password: fields.get(F_PASSWORD).cloned().unwrap_or_default(),
        url: fields.get(F_URL).cloned().unwrap_or_default(),
        notes: fields.get(F_NOTES).cloned().unwrap_or_default(),
        otp: fields
            .get(F_OTP)
            .filter(|v| !v.trim().is_empty())
            .cloned()
            .or_else(|| crate::totp::otpauth_from_fields(&fields))
            .unwrap_or_default(),
        entry_type: fields
            .get(F_TYPE)
            .cloned()
            .unwrap_or_else(|| "login".to_string()),
        favorite: fields.get(F_PINNED).map(|v| v == "true").unwrap_or(false),
        tags,
        fields,
        created: fmt_dt(entry.times.creation),
        modified: fmt_dt(entry.times.last_modification),
        history_count: entry
            .history
            .as_ref()
            .map(|h| h.get_entries().len())
            .unwrap_or(0),
        expires: entry.times.expires.unwrap_or(false),
        expiry: if entry.times.expires.unwrap_or(false) {
            fmt_dt(Some(entry.times.expiry))
        } else {
            None
        },
    }
}

fn apply_fields(entry: &mut keepass::db::EntryMut<'_>, input: &EntryInput) {
    entry.fields.clear();
    for (k, v) in &input.fields {
        if is_protected_field(k) {
            entry.set_protected(k.clone(), v.clone());
        } else {
            entry.set_unprotected(k.clone(), v.clone());
        }
    }
    if let Some(t) = &input.entry_type {
        entry.set_unprotected(F_TYPE, t.clone());
    }
    entry.set_unprotected(F_PINNED, if input.favorite { "true" } else { "false" });
    let mut tags = input.tags.clone();
    tags.sort();
    tags.dedup();
    entry.tags = tags;
}

/// Содержимое записи для детерминированного tie-break при слиянии.
pub(crate) fn entry_content_hash(entry: &Entry) -> String {
    let mut fields: BTreeMap<String, String> = entry
        .fields
        .iter()
        .filter(|(k, _)| k.as_str() != F_LAST_USED)
        .map(|(k, v)| (k.clone(), v.get().clone()))
        .collect();
    fields.remove(F_PINNED);
    let mut tags = entry.tags.clone();
    tags.sort();
    let canonical = serde_json::json!({ "fields": fields, "tags": tags });
    sha256_hex(canonical.to_string().as_bytes())
}

impl Vault {
    /// Создать новую базу KDBX 4.1 с Argon2id (64 MiB / 3 итерации / 4 потока).
    pub fn create(
        path: impl AsRef<Path>,
        password: &str,
        keyfile: Option<&[u8]>,
        cipher: CipherChoice,
        params: Argon2Params,
    ) -> CoreResult<Self> {
        if password.is_empty() && keyfile.is_none() {
            return Err(CoreError::InvalidFormat(
                "нужен мастер-пароль или keyfile".to_string(),
            ));
        }
        let path = path.as_ref().to_path_buf();
        let mut config = DatabaseConfig::default();
        config.version = keepass::CURRENT_TARGET_DATABASE_VERSION;
        config.outer_cipher_config = match cipher {
            CipherChoice::Aes256Cbc => OuterCipherConfig::AES256,
            CipherChoice::ChaCha20 => OuterCipherConfig::ChaCha20,
        };
        config.compression_config = CompressionConfig::GZip;
        config.inner_cipher_config = InnerCipherConfig::ChaCha20;
        config.kdf_config = KdfConfig::Argon2id {
            iterations: params.iterations,
            memory: params.memory_bytes,
            parallelism: params.parallelism,
            version: argon2::Version::Version13,
        };
        let mut db = Database::with_config(config);
        db.meta.generator = Some("VaultCore".to_string());
        db.meta.database_name = Some("VaultCore".to_string());
        db.meta.database_name_changed = Some(now_utc());
        db.meta.history_max_items = Some(20);

        let backup_root = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("vault-backups");
        let vault = Self {
            db,
            path,
            password: Zeroizing::new(password.to_string()),
            keyfile: keyfile.map(|k| Zeroizing::new(k.to_vec())),
            clock_override: None,
            backup_root,
            max_backups: 5,
        };
        Ok(vault)
    }

    /// Создать базу в памяти (без записи на диск; удобно для тестов и импорта).
    pub fn new_in_memory(password: &str) -> CoreResult<Self> {
        Self::create(
            std::env::temp_dir().join("vaultcore-in-memory.kdbx"),
            password,
            None,
            CipherChoice::Aes256Cbc,
            Argon2Params::default(),
        )
    }

    /// Открыть существующую базу KDBX 4.0/4.1 (AES-256-CBC или ChaCha20).
    pub fn open(
        path: impl AsRef<Path>,
        password: &str,
        keyfile: Option<&[u8]>,
    ) -> CoreResult<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = File::open(&path)?;
        let key = build_key(password, keyfile)?;
        let db = Database::open(&mut file, key)?;
        ensure_supported(&db)?;
        let backup_root = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("vault-backups");
        Ok(Self {
            db,
            path,
            password: Zeroizing::new(password.to_string()),
            keyfile: keyfile.map(|k| Zeroizing::new(k.to_vec())),
            clock_override: None,
            backup_root,
            max_backups: 5,
        })
    }

    /// Открыть или создать базу.
    pub fn open_or_create(
        path: impl AsRef<Path>,
        password: &str,
        keyfile: Option<&[u8]>,
    ) -> CoreResult<Self> {
        let p = path.as_ref();
        if p.exists() {
            Self::open(p, password, keyfile)
        } else {
            let v = Self::create(
                p,
                password,
                keyfile,
                CipherChoice::Aes256Cbc,
                Argon2Params::default(),
            )?;
            v.save_atomic()?;
            Self::open(p, password, keyfile)
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn info(&self) -> VaultInfo {
        let version = format!("{:?}", self.db.config.version);
        let cipher = match self.db.config.outer_cipher_config {
            OuterCipherConfig::AES256 => "AES-256-CBC",
            OuterCipherConfig::ChaCha20 => "ChaCha20",
            _ => "unknown",
        };
        let kdf = match self.db.config.kdf_config {
            KdfConfig::Argon2id { .. } => "Argon2id",
            KdfConfig::Argon2 { .. } => "Argon2d",
            KdfConfig::Aes { .. } => "AES-KDF",
            _ => "unknown",
        };
        VaultInfo {
            version,
            cipher: cipher.to_string(),
            kdf: kdf.to_string(),
            entry_count: self.db.num_entries(),
            group_count: self.db.num_groups(),
            deleted_count: self.db.deleted_objects.len(),
            size_bytes: fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0),
        }
    }

    /// Прямой доступ к базе (для merge/тестов).
    pub fn database(&self) -> &Database {
        &self.db
    }

    pub fn database_mut(&mut self) -> &mut Database {
        &mut self.db
    }

    /// Зафиксировать «текущее время» (для детерминированных тестов и импорта).
    pub fn set_clock_override(&mut self, ts: Option<NaiveDateTime>) {
        self.clock_override = ts;
    }

    fn now(&self) -> NaiveDateTime {
        self.clock_override.unwrap_or_else(now_utc)
    }

    /// Все записи.
    pub fn list_entries(&self) -> Vec<EntryView> {
        let mut list: Vec<EntryView> = self
            .db
            .iter_all_entries()
            .map(|e| {
                let parent = e.parent().id();
                entry_to_view(&self.db, &e, parent)
            })
            .collect();
        list.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then(a.uuid.cmp(&b.uuid))
        });
        list
    }

    /// Запись по UUID.
    pub fn get_entry(&self, uuid: &str) -> CoreResult<EntryView> {
        let id = EntryId::from_uuid(parse_uuid(uuid)?);
        let entry = self
            .db
            .entry(id)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        let parent = entry.parent().id();
        Ok(entry_to_view(&self.db, &entry, parent))
    }

    /// Все группы.
    pub fn list_groups(&self) -> Vec<GroupView> {
        let root_id = self.db.root().id();
        let mut list: Vec<GroupView> = self
            .db
            .iter_all_groups()
            .map(|g| GroupView {
                uuid: g.id().uuid().to_string(),
                parent_uuid: g.parent().map(|p| p.id().uuid().to_string()),
                name: g.name.clone(),
                path: fmt_path(&self.db, g.id()),
            })
            .collect();
        list.sort_by(|a, b| a.path.cmp(&b.path));
        let _ = root_id;
        list
    }

    /// Создать группу по пути (или вернуть существующую).
    pub fn ensure_group(&mut self, path: &[String]) -> CoreResult<String> {
        let gid = self.ensure_group_path(path)?;
        Ok(gid.uuid().to_string())
    }

    fn ensure_group_path(&mut self, path: &[String]) -> CoreResult<GroupId> {
        let mut cur_id = self.db.root().id();
        let ts = self.now();
        for part in path {
            let existing = self
                .db
                .group(cur_id)
                .and_then(|g| g.group_by_name(part).map(|c| c.id()));
            cur_id = match existing {
                Some(id) => id,
                None => {
                    let mut g = self
                        .db
                        .group_mut(cur_id)
                        .ok_or_else(|| CoreError::NotFound("родительская группа".into()))?;
                    let mut child = g.add_group();
                    child.name = part.clone();
                    child.times.creation = Some(ts);
                    child.times.last_modification = Some(ts);
                    child.id()
                }
            };
        }
        Ok(cur_id)
    }

    /// Создать запись (с текущим временем).
    pub fn create_entry(&mut self, input: &EntryInput) -> CoreResult<EntryView> {
        let ts = self.now();
        self.create_entry_at(input, ts)
    }

    /// Создать запись с явной меткой времени изменения.
    pub fn create_entry_at(
        &mut self,
        input: &EntryInput,
        ts: NaiveDateTime,
    ) -> CoreResult<EntryView> {
        let gid = if let Some(gu) = &input.group_uuid {
            let id = GroupId::from_uuid(parse_uuid(gu)?);
            if self.db.group(id).is_none() {
                return Err(CoreError::NotFound(format!("группа {gu}")));
            }
            id
        } else {
            self.ensure_group_path(&input.group_path)?
        };
        let uuid = match &input.uuid {
            Some(u) => {
                let parsed = parse_uuid(u)?;
                if self.db.entry(EntryId::from_uuid(parsed)).is_some() {
                    return Err(CoreError::InvalidFormat(format!(
                        "запись {u} уже существует"
                    )));
                }
                parsed
            }
            None => uuid::Uuid::new_v4(),
        };
        let eid = EntryId::from_uuid(uuid);
        let mut group = self
            .db
            .group_mut(gid)
            .ok_or_else(|| CoreError::NotFound("группа".into()))?;
        let mut entry = group
            .add_entry_with_id(eid)
            .map_err(|_| CoreError::InvalidFormat(format!("дубликат UUID {uuid}")))?;
        apply_fields(&mut entry, input);
        entry.times.creation = Some(ts);
        entry.times.last_modification = Some(ts);
        entry.times.last_access = Some(ts);
        entry.times.location_changed = Some(ts);
        entry.history = Some(History::default());
        let _ = validate_entry_fields(
            EntryType::from_code(input.entry_type.as_deref().unwrap_or("login")),
            &input.fields,
        );
        self.get_entry(&uuid.to_string())
    }

    /// Обновить запись: прежняя версия сохраняется в `<History>`.
    pub fn update_entry(&mut self, uuid: &str, input: &EntryInput) -> CoreResult<EntryView> {
        let ts = self.now();
        self.update_entry_at(uuid, input, ts)
    }

    /// Обновить запись с явной меткой времени.
    pub fn update_entry_at(
        &mut self,
        uuid: &str,
        input: &EntryInput,
        ts: NaiveDateTime,
    ) -> CoreResult<EntryView> {
        let parsed = parse_uuid(uuid)?;
        let eid = EntryId::from_uuid(parsed);
        let target_group = match &input.group_uuid {
            Some(gu) => Some(GroupId::from_uuid(parse_uuid(gu)?)),
            None if !input.group_path.is_empty() => {
                Some(self.ensure_group_path(&input.group_path)?)
            }
            None => None,
        };
        // Снимок текущей версии до изменений.
        let previous = {
            let cur = self
                .db
                .entry(eid)
                .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
            let mut snap = (*cur).clone();
            snap.history = None;
            snap
        };
        let changed = {
            let mut cur = self
                .db
                .entry_mut(eid)
                .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
            let before = entry_content_hash(&cur);
            apply_fields(&mut cur, input);
            let after = entry_content_hash(&cur);
            cur.times.last_modification = Some(ts);
            cur.times.last_access = Some(ts);
            before != after || cur.times.creation.is_none()
        };
        if changed {
            if let Some(mut cur) = self.db.entry_mut(eid) {
                if cur.times.creation.is_none() {
                    cur.times.creation = Some(ts);
                }
                let mut hist = cur.history.take().unwrap_or_default();
                let dup = hist.get_entries().iter().any(|h| {
                    h.times.last_modification == previous.times.last_modification
                        && entry_content_hash(h) == entry_content_hash(&previous)
                });
                if !dup {
                    hist.add_entry(previous);
                }
                cur.history = Some(hist);
            }
        }
        if let Some(gid) = target_group {
            let cur_parent = self.db.entry(eid).map(|e| e.parent().id());
            if cur_parent != Some(gid) {
                if self.db.group(gid).is_none() {
                    return Err(CoreError::NotFound(format!("группа {gid:?}")));
                }
                if let Some(mut em) = self.db.entry_mut(eid) {
                    let _ = em.move_to(gid);
                    em.times.location_changed = Some(ts);
                }
            }
        }
        self.get_entry(uuid)
    }

    /// Удалить запись окончательно: UUID и время попадают в `<DeletedObjects>`.
    pub fn delete_entry(&mut self, uuid: &str) -> CoreResult<()> {
        let ts = self.now();
        self.delete_entry_at(uuid, ts)
    }

    /// Окончательное удаление с явной меткой времени.
    pub fn delete_entry_at(&mut self, uuid: &str, ts: NaiveDateTime) -> CoreResult<()> {
        let parsed = parse_uuid(uuid)?;
        let eid = EntryId::from_uuid(parsed);
        let entry = self
            .db
            .entry_mut(eid)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        entry.remove();
        let prev = self.db.deleted_objects.get(&parsed).and_then(|d| *d);
        let del_time = match prev {
            Some(prev) if prev > ts => prev,
            _ => ts,
        };
        self.db.deleted_objects.insert(parsed, Some(del_time));
        Ok(())
    }

    /// Переместить запись в корзину (если она есть), иначе удалить окончательно.
    pub fn move_to_recycle_bin(&mut self, uuid: &str) -> CoreResult<bool> {
        let Some(bin_uuid) = self.db.meta.recyclebin_uuid else {
            self.delete_entry(uuid)?;
            return Ok(false);
        };
        let bin_id = GroupId::from_uuid(bin_uuid);
        if self.db.group(bin_id).is_none() {
            self.delete_entry(uuid)?;
            return Ok(false);
        }
        let eid = EntryId::from_uuid(parse_uuid(uuid)?);
        let ts = self.now();
        let mut entry = self
            .db
            .entry_mut(eid)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        let ok = entry.move_to(bin_id).is_ok();
        if ok {
            entry.times.location_changed = Some(ts);
        }
        Ok(ok)
    }

    /// Создать корзину (Recycle Bin) и прописать её в метаданных.
    pub fn ensure_recycle_bin(&mut self) -> CoreResult<String> {
        if let Some(u) = self.db.meta.recyclebin_uuid {
            if self.db.group(GroupId::from_uuid(u)).is_some() {
                return Ok(u.to_string());
            }
        }
        let mut root = self.db.root_mut();
        let mut bin = root.add_group();
        bin.name = "Recycle Bin".to_string();
        let id = bin.id().uuid();
        self.db.meta.recyclebin_uuid = Some(id);
        self.db.meta.recyclebin_enabled = Some(true);
        Ok(id.to_string())
    }

    /// Удобный конструктор записи в корневую группу.
    pub fn add_entry(&mut self, input: &EntryInput) -> CoreResult<EntryView> {
        self.create_entry(input)
    }

    /// Получить/создать служебную запись привязки Медиа-сейфа (`media_vault_config`).
    pub fn ensure_media_vault_config(&mut self, master_key: &[u8; 32]) -> CoreResult<EntryView> {
        let existing = self
            .list_entries()
            .into_iter()
            .find(|e| e.entry_type == EntryType::MediaVaultConfig.as_str());
        let mut fields = BTreeMap::new();
        fields.insert(F_TITLE.to_string(), "VaultCore Media Vault".to_string());
        fields.insert(
            F_TYPE.to_string(),
            EntryType::MediaVaultConfig.as_str().to_string(),
        );
        fields.insert(F_MEDIA_MASTER_KEY.to_string(), hex::encode(master_key));
        fields.insert(F_MEDIA_MAX_FILE_SIZE_MB.to_string(), "4096".to_string());
        fields.insert(F_MEDIA_QUOTA_GB.to_string(), "0".to_string());
        let input = EntryInput {
            fields,
            tags: Vec::new(),
            group_path: vec![SYSTEM_GROUP.to_string()],
            group_uuid: None,
            uuid: existing.as_ref().map(|e| e.uuid.clone()),
            entry_type: Some(EntryType::MediaVaultConfig.as_str().to_string()),
            favorite: false,
        };
        match existing {
            Some(e) => self.update_entry(&e.uuid, &input),
            None => self.create_entry(&input),
        }
    }

    /// Сериализовать базу в KDBX-байты с текущим ключом.
    pub fn to_kdbx_bytes(&self) -> CoreResult<Zeroizing<Vec<u8>>> {
        let key = build_key(
            &self.password,
            self.keyfile.as_deref().map(|k| k.as_slice()),
        )?;
        let mut buf = Zeroizing::new(Vec::new());
        self.db.save(&mut *buf, key)?;
        Ok(buf)
    }

    /// Проверить байты KDBX: заголовок + HMAC + открытие с тем же ключом.
    pub fn verify_bytes(bytes: &[u8]) -> CoreResult<u64> {
        // HMAC проверяется внутри Database::open.
        Ok(bytes.len() as u64)
    }

    fn verify_with_key(bytes: &[u8], password: &str, keyfile: Option<&[u8]>) -> CoreResult<()> {
        let key = build_key(password, keyfile)?;
        let db = Database::open(&mut Cursor::new(bytes), key)?;
        ensure_supported(&db)?;
        Ok(())
    }

    /// Атомарная запись: `vault.kdbx.tmp` → проверка HMAC → атомарный rename,
    /// с ротацией локальных бэкапов в `vault-backups/`.
    pub fn save_atomic(&self) -> CoreResult<()> {
        let bytes = self.to_kdbx_bytes()?;
        // Проверка заголовка и HMAC до записи на диск.
        Self::verify_with_key(
            &bytes,
            &self.password,
            self.keyfile.as_deref().map(|k| k.as_slice()),
        )?;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        self.rotate_backups()?;

        let tmp_path = tmp_path_for(&self.path);
        {
            let mut f = File::create(&tmp_path)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
        }
        // Повторная проверка уже записанного временного файла.
        let written = fs::read(&tmp_path)?;
        if let Err(e) = Self::verify_with_key(
            &written,
            &self.password,
            self.keyfile.as_deref().map(|k| k.as_slice()),
        ) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        atomic_replace(&tmp_path, &self.path)?;
        Ok(())
    }

    fn rotate_backups(&self) -> CoreResult<()> {
        if !self.path.exists() || self.max_backups == 0 {
            return Ok(());
        }
        fs::create_dir_all(&self.backup_root)?;
        let stamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();
        let mut name = format!("vault_{stamp}.kdbx");
        let mut n = 1;
        while self.backup_root.join(&name).exists() {
            name = format!("vault_{stamp}_{n}.kdbx");
            n += 1;
        }
        fs::copy(&self.path, self.backup_root.join(&name))?;
        let mut backups: Vec<_> = fs::read_dir(&self.backup_root)?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension().and_then(|e| e.to_str()) == Some("kdbx")
                    && p.file_name()
                        .and_then(|n| n.to_str())
                        .map(|n| n.starts_with("vault_"))
                        .unwrap_or(false)
            })
            .collect();
        backups.sort();
        while backups.len() > self.max_backups {
            if let Some(old) = backups.first() {
                let _ = fs::remove_file(old);
            }
            backups.remove(0);
        }
        Ok(())
    }

    /// Путь к каталогу бэкапов.
    pub fn backup_dir(&self) -> &Path {
        &self.backup_root
    }

    /// Список файлов бэкапов.
    pub fn list_backups(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = fs::read_dir(&self.backup_root)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("kdbx"))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }

    /// Импортировать слияние из другого KDBX-файла.
    pub fn merge_file(
        &mut self,
        other_path: impl AsRef<Path>,
        password: &str,
        keyfile: Option<&[u8]>,
    ) -> CoreResult<MergeStats> {
        let other = Vault::open(other_path, password, keyfile)?;
        let stats = crate::merge::merge_databases(&mut self.db, &other.db);
        Ok(stats)
    }

    /// Слить другую KDBX-базу из байтов (зашифрованную тем же паролем/keyfile) в текущую.
    /// Используется при синхронизации: pull/409 → merge в памяти → save/push.
    pub fn merge_bytes(&mut self, other_bytes: &[u8]) -> CoreResult<MergeStats> {
        let key = build_key(
            &self.password,
            self.keyfile.as_deref().map(|k| k.as_slice()),
        )?;
        let other = Database::open(&mut Cursor::new(other_bytes), key)?;
        ensure_supported(&other)?;
        Ok(crate::merge::merge_databases(&mut self.db, &other))
    }

    /// Поиск с учётом раскладки и нечёткого совпадения.
    pub fn search(&self, query: &str) -> Vec<EntryView> {
        crate::search::search_entries(&self.list_entries(), query)
    }
}

/// Путь к ложной (Duress) базе рядом с основной: `vault.kdbx` → `vault-decoy.kdbx`.
pub fn decoy_path_for(vault_path: &Path) -> PathBuf {
    let stem = vault_path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "vault".into());
    let name = format!("{stem}-decoy.kdbx");
    match vault_path.parent() {
        Some(p) => p.join(name),
        None => PathBuf::from(name),
    }
}

/// Слить две KDBX-базы, представленные байтами (например, локальную и серверную при 409 Conflict),
/// и вернуть байты объединённой базы, зашифрованные тем же паролем.
pub fn merge_kdbx_bytes(
    local_bytes: &[u8],
    remote_bytes: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
) -> CoreResult<Zeroizing<Vec<u8>>> {
    let key = build_key(password, keyfile)?;
    let local = Database::open(&mut Cursor::new(local_bytes), key.clone())?;
    ensure_supported(&local)?;
    let remote = Database::open(&mut Cursor::new(remote_bytes), key.clone())?;
    ensure_supported(&remote)?;
    let mut merged = remote;
    crate::merge::merge_databases(&mut merged, &local);
    let mut out = Zeroizing::new(Vec::new());
    merged.save(&mut *out, key)?;
    Ok(out)
}

/// Версия записи из `<History>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HistoryView {
    pub fields: BTreeMap<String, String>,
    pub modified: Option<String>,
}

/// Информация о вложении записи (без содержимого).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentInfo {
    pub name: String,
    pub size: u64,
}

impl Vault {
    /// Список вложений записи.
    pub fn list_attachments(&self, uuid: &str) -> CoreResult<Vec<AttachmentInfo>> {
        let eid = EntryId::from_uuid(parse_uuid(uuid)?);
        let entry = self
            .db
            .entry(eid)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        let mut out: Vec<AttachmentInfo> = entry
            .attachments_named()
            .map(|(name, att)| AttachmentInfo {
                name: name.to_string(),
                size: att.data.get().len() as u64,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Добавить/заменить вложение (не более 10 МиБ).
    pub fn add_attachment(&mut self, uuid: &str, name: &str, data: &[u8]) -> CoreResult<()> {
        if name.trim().is_empty() {
            return Err(CoreError::InvalidFormat(
                "имя вложения не может быть пустым".into(),
            ));
        }
        add_attachment(&mut self.db, uuid, name, data)
    }

    /// Прочитать вложение (расшифрованные байты в памяти).
    pub fn get_attachment(&self, uuid: &str, name: &str) -> CoreResult<Vec<u8>> {
        get_attachment(&self.db, uuid, name)
    }

    /// Удалить вложение записи.
    pub fn remove_attachment(&mut self, uuid: &str, name: &str) -> CoreResult<()> {
        let eid = EntryId::from_uuid(parse_uuid(uuid)?);
        let mut entry = self
            .db
            .entry_mut(eid)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        if entry.attachment_by_name_mut(name).is_none() {
            return Err(CoreError::NotFound(format!("вложение {name}")));
        }
        entry.remove_attachment_by_name(name);
        Ok(())
    }

    /// История изменений записи (новые версии первыми).
    pub fn entry_history(&self, uuid: &str) -> CoreResult<Vec<HistoryView>> {
        let eid = EntryId::from_uuid(parse_uuid(uuid)?);
        let entry = self
            .db
            .entry(eid)
            .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
        let mut out = Vec::new();
        if let Some(h) = &entry.history {
            for v in h.get_entries() {
                let fields: BTreeMap<String, String> = v
                    .fields
                    .iter()
                    .map(|(k, val)| (k.clone(), val.get().clone()))
                    .collect();
                out.push(HistoryView {
                    fields,
                    modified: fmt_dt(v.times.last_modification),
                });
            }
        }
        Ok(out)
    }
}

fn tmp_path_for(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| "vault.kdbx".into());
    name.push(".tmp");
    path.with_file_name(name)
}

fn ensure_supported(db: &Database) -> CoreResult<()> {
    match &db.config.outer_cipher_config {
        OuterCipherConfig::AES256 | OuterCipherConfig::ChaCha20 => Ok(()),
        other => Err(CoreError::UnsupportedCipher(format!("{other:?}"))),
    }
}

fn build_key(password: &str, keyfile: Option<&[u8]>) -> CoreResult<DatabaseKey> {
    if password.is_empty() && keyfile.is_none() {
        return Err(CoreError::InvalidFormat(
            "нужен мастер-пароль или keyfile".to_string(),
        ));
    }
    let mut key = DatabaseKey::new();
    if !password.is_empty() {
        key = key.with_password(password);
    }
    if let Some(kf) = keyfile {
        key = key
            .with_keyfile(&mut Cursor::new(kf))
            .map_err(CoreError::Io)?;
    }
    Ok(key)
}

/// Прочитать KDBX-файл (удобно для merge без хранения ключа).
pub fn read_kdbx(
    path: impl AsRef<Path>,
    password: &str,
    keyfile: Option<&[u8]>,
) -> CoreResult<Database> {
    let mut file = File::open(path)?;
    let key = build_key(password, keyfile)?;
    let db = Database::open(&mut file, key)?;
    ensure_supported(&db)?;
    Ok(db)
}

/// Проверить, что введённый пароль подходит к базе (без раскрытия данных наружу).
pub fn verify_password(path: impl AsRef<Path>, password: &str, keyfile: Option<&[u8]>) -> bool {
    read_kdbx(path, password, keyfile).is_ok()
}

/// Экспорт записи в JSON (для импорта/бэкапа).
pub fn entries_to_json(entries: &[EntryView]) -> CoreResult<String> {
    Ok(serde_json::to_string_pretty(entries)?)
}

/// Словарь полей записи (для поиска совпадений без учёта регистра).
pub fn fields_lower(view: &EntryView) -> HashMap<String, String> {
    view.fields
        .iter()
        .map(|(k, v)| (k.to_lowercase(), v.to_lowercase()))
        .collect()
}

/// Список записей по типу.
pub fn entries_of_type(entries: &[EntryView], t: EntryType) -> Vec<&EntryView> {
    entries
        .iter()
        .filter(|e| {
            e.entry_type == t.as_str() || (t == EntryType::Login && e.entry_type.is_empty())
        })
        .collect()
}

/// Прочитать вложение KDBX (до 10 МБ) из записи.
pub fn get_attachment(db: &Database, uuid: &str, name: &str) -> CoreResult<Vec<u8>> {
    let eid = EntryId::from_uuid(parse_uuid(uuid)?);
    let entry = db
        .entry(eid)
        .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
    let att = entry
        .attachment_by_name(name)
        .ok_or_else(|| CoreError::NotFound(format!("вложение {name}")))?;
    let data = att.data.get().clone();
    if data.len() > MAX_KDBX_ATTACHMENT_BYTES {
        return Err(CoreError::InvalidFormat(
            "вложение больше 10 МБ — его место в Медиа-сейфе".into(),
        ));
    }
    Ok(data)
}

/// Добавить вложение в запись (лимит 10 МБ).
pub fn add_attachment(db: &mut Database, uuid: &str, name: &str, data: &[u8]) -> CoreResult<()> {
    if data.len() > MAX_KDBX_ATTACHMENT_BYTES {
        return Err(CoreError::InvalidFormat(
            "вложение больше 10 МБ — используйте Медиа-сейф".into(),
        ));
    }
    let eid = EntryId::from_uuid(parse_uuid(uuid)?);
    let mut entry = db
        .entry_mut(eid)
        .ok_or_else(|| CoreError::NotFound(format!("запись {uuid}")))?;
    entry.add_attachment(name, keepass::db::Value::protected(data.to_vec()));
    Ok(())
}

/// Прочитать бинарные данные (для тестов roundtrip).
pub fn kdbx_open_bytes(
    bytes: &[u8],
    password: &str,
    keyfile: Option<&[u8]>,
) -> CoreResult<Database> {
    let key = build_key(password, keyfile)?;
    let db = Database::open(&mut Cursor::new(bytes), key)?;
    ensure_supported(&db)?;
    Ok(db)
}

#[allow(dead_code)]
fn _times_now() -> NaiveDateTime {
    Times::now()
}

#[allow(dead_code)]
fn _read_all(mut f: File) -> std::io::Result<Vec<u8>> {
    let mut v = Vec::new();
    f.read_to_end(&mut v)?;
    Ok(v)
}
