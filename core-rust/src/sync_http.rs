//! Транспорт Wi-Fi / VPN (SYNC_PROTOCOL.md §4): семантика REST-контура KDBX и Медиа-сейфа.
//! Модуль не привязан к HTTP-серверу: он реализует операции `/status`, `/pull` (304),
//! `/push` (409 Conflict → merge → retry), `/api/v1/media/manifest`, Range-выдачу блобов,
//! докачку `PUT` с `Content-Range`/`Upload-Offset`, сверку SHA-256 и tombstone-удаление.
//! Транспортный слой (mTLS + Certificate Pinning на 18443) подключает эти операции к HTTPS.

use crate::crypto::{atomic_replace, sha256_hex};
use crate::error::{CoreError, CoreResult};
use crate::media_vault::MediaVault;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

/// Метаданные базы (`GET /api/v1/status`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncStatus {
    pub vault_uuid: String,
    pub etag_sha256: String,
    pub size_bytes: u64,
    pub last_modified_utc: String,
    pub schema_version: u32,
}

/// Результат `GET /api/v1/pull`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PullResult {
    NotModified { etag: String },
    Ok { etag: String, data: Vec<u8> },
}

/// Результат `POST /api/v1/push`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushResult {
    Ok {
        new_etag: String,
    },
    Conflict {
        current_etag: String,
        current_data: Vec<u8>,
    },
}

/// Описание блоба Медиа-сейфа (`GET /api/v1/media/manifest`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MediaBlobInfo {
    pub id: String,
    pub kind: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub deleted_at: Option<String>,
}

fn sanitize_vault_name(vault: &str) -> CoreResult<String> {
    let name = vault.trim();
    if name.is_empty()
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains(':')
    {
        return Err(CoreError::InvalidFormat(format!(
            "недопустимое имя базы: {vault}"
        )));
    }
    Ok(if name.ends_with(".kdbx") {
        name.to_string()
    } else {
        format!("{name}.kdbx")
    })
}

fn iso_now() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Хранилище синхронизируемых баз и медиа-блобов на стороне сервера (ПК).
#[derive(Debug, Clone)]
pub struct VaultSyncStore {
    pub root: PathBuf,
    pub schema_version: u32,
}

impl VaultSyncStore {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
            schema_version: 3,
        }
    }

    pub fn vault_path(&self, vault: &str) -> CoreResult<PathBuf> {
        Ok(self.root.join(sanitize_vault_name(vault)?))
    }

    /// `GET /api/v1/status?vault=...`
    pub fn status(&self, vault: &str) -> CoreResult<SyncStatus> {
        let path = self.vault_path(vault)?;
        let meta = fs::metadata(&path).map_err(|_| CoreError::NotFound(format!("база {vault}")))?;
        let data = fs::read(&path)?;
        let modified = meta
            .modified()
            .ok()
            .map(|t| {
                chrono::DateTime::<chrono::Utc>::from(t)
                    .format("%Y-%m-%dT%H:%M:%SZ")
                    .to_string()
            })
            .unwrap_or_else(iso_now);
        Ok(SyncStatus {
            vault_uuid: vault.trim_end_matches(".kdbx").to_string(),
            etag_sha256: sha256_hex(&data),
            size_bytes: data.len() as u64,
            last_modified_utc: modified,
            schema_version: self.schema_version,
        })
    }

    /// `GET /api/v1/pull?vault=...` c `If-None-Match`.
    pub fn pull(&self, vault: &str, if_none_match: Option<&str>) -> CoreResult<PullResult> {
        let path = self.vault_path(vault)?;
        let data = fs::read(&path).map_err(|_| CoreError::NotFound(format!("база {vault}")))?;
        let etag = sha256_hex(&data);
        if let Some(inm) = if_none_match {
            let clean = inm.trim().trim_matches('"');
            if clean.eq_ignore_ascii_case(&etag) {
                return Ok(PullResult::NotModified { etag });
            }
        }
        Ok(PullResult::Ok { etag, data })
    }

    /// `POST /api/v1/push?vault=...` с `If-Match`.
    /// При несовпадении etag возвращается 409 Conflict с текущей серверной базой —
    /// клиент обязан выполнить `merge_kdbx_bytes` и повторить push с новым `If-Match`.
    pub fn push(&self, vault: &str, expected_etag: &str, data: &[u8]) -> CoreResult<PushResult> {
        // Проверяем, что прислан валидный KDBX (сигнатура 0x03D9A29A = 03 D9 A2 9A).
        if data.len() < 12 || data[0..4] != [0x03, 0xD9, 0xA2, 0x9A] {
            return Err(CoreError::InvalidFormat(
                "push отклонён: данные не являются KDBX-контейнером".into(),
            ));
        }
        let path = self.vault_path(vault)?;
        fs::create_dir_all(&self.root)?;
        let current_etag = if path.exists() {
            sha256_hex(&fs::read(&path)?)
        } else {
            String::new()
        };
        let expected = expected_etag.trim().trim_matches('"');
        if !current_etag.is_empty() && !expected.eq_ignore_ascii_case(&current_etag) {
            let current_data = fs::read(&path)?;
            return Ok(PushResult::Conflict {
                current_etag: current_etag.clone(),
                current_data,
            });
        }
        if current_etag.is_empty() && !expected.is_empty() && !expected.eq_ignore_ascii_case("new")
        {
            // База уже отсутствует/удалена, а клиент ждал конкретный etag — конфликт.
            return Ok(PushResult::Conflict {
                current_etag: String::new(),
                current_data: Vec::new(),
            });
        }
        let tmp = self.root.join(".sync_push.tmp");
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(data)?;
            f.sync_all()?;
        }
        atomic_replace(&tmp, &path)?;
        Ok(PushResult::Ok {
            new_etag: sha256_hex(data),
        })
    }

    /// `GET /api/v1/media/manifest` — список `.vcm`/`.vct` и tombstone-удалений.
    pub fn media_manifest(&self, media_base: impl AsRef<Path>) -> CoreResult<Vec<MediaBlobInfo>> {
        let dir = media_base.as_ref().join(crate::media_vault::REAL_DIR);
        let tombstones = self.load_tombstones(&dir)?;
        let mut out = Vec::new();
        if dir.exists() {
            for entry in fs::read_dir(&dir)? {
                let entry = entry?;
                let name = entry.file_name().to_string_lossy().to_string();
                let (id, kind) = if let Some(id) = name.strip_suffix(".photo.vcm") {
                    (id.to_string(), "vcm")
                } else if let Some(id) = name.strip_suffix(".video.vcm") {
                    (id.to_string(), "vcm")
                } else if let Some(id) = name.strip_suffix(".vcm") {
                    (id.to_string(), "vcm")
                } else if let Some(id) = name.strip_suffix(".vct") {
                    (id.to_string(), "vct")
                } else {
                    continue;
                };
                let data = fs::read(entry.path())?;
                out.push(MediaBlobInfo {
                    id,
                    kind: kind.to_string(),
                    size_bytes: data.len() as u64,
                    sha256: sha256_hex(&data),
                    deleted_at: tombstones.get(&name).cloned(),
                });
            }
        }
        // Tombstone-записи для уже удалённых файлов тоже попадают в манифест («не воскрешать»).
        for (name, deleted_at) in &tombstones {
            let id = name
                .trim_end_matches(".vct")
                .trim_end_matches(".vcm")
                .trim_end_matches(".photo")
                .trim_end_matches(".video")
                .to_string();
            if !out.iter().any(|b| b.id == id) {
                out.push(MediaBlobInfo {
                    id,
                    kind: if name.ends_with(".vct") {
                        "vct".into()
                    } else {
                        "vcm".into()
                    },
                    size_bytes: 0,
                    sha256: String::new(),
                    deleted_at: Some(deleted_at.clone()),
                });
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    fn load_tombstones(&self, media_dir: &Path) -> CoreResult<BTreeMap<String, String>> {
        let path = media_dir.join("tombstones.json");
        if !path.exists() {
            return Ok(BTreeMap::new());
        }
        let raw = fs::read_to_string(path)?;
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    fn save_tombstones(&self, media_dir: &Path, map: &BTreeMap<String, String>) -> CoreResult<()> {
        fs::create_dir_all(media_dir)?;
        let tmp = media_dir.join("tombstones.json.tmp");
        fs::write(&tmp, serde_json::to_string_pretty(map)?)?;
        atomic_replace(&tmp, &media_dir.join("tombstones.json"))?;
        Ok(())
    }

    fn find_media_file(media_base: &Path, id: &str) -> CoreResult<PathBuf> {
        let dir = media_base.join(crate::media_vault::REAL_DIR);
        for name in [
            format!("{id}.vcm"),
            format!("{id}.photo.vcm"),
            format!("{id}.video.vcm"),
            format!("{id}.vct"),
        ] {
            let p = dir.join(name);
            if p.exists() {
                return Ok(p);
            }
        }
        Err(CoreError::NotFound(format!("медиа-блоб {id}")))
    }

    /// `GET /api/v1/media/blob/{id}` c HTTP Range: возвращает `(bytes, start, end, total)`.
    pub fn media_get_range(
        &self,
        media_base: impl AsRef<Path>,
        id: &str,
        range_start: Option<u64>,
        range_end: Option<u64>,
    ) -> CoreResult<(Vec<u8>, u64, u64, u64)> {
        let path = Self::find_media_file(media_base.as_ref(), id)?;
        let total = fs::metadata(&path)?.len();
        if total == 0 {
            return Ok((Vec::new(), 0, 0, 0));
        }
        let start = range_start.unwrap_or(0);
        if start >= total {
            return Err(CoreError::InvalidFormat(
                "Range start за пределами файла".into(),
            ));
        }
        let end = range_end.unwrap_or(total - 1).min(total - 1);
        if end < start {
            return Err(CoreError::InvalidFormat("Range end < start".into()));
        }
        let len = (end - start + 1) as usize;
        let mut f = fs::File::open(&path)?;
        f.seek(SeekFrom::Start(start))?;
        let mut buf = vec![0u8; len];
        f.read_exact(&mut buf)?;
        Ok((buf, start, end, total))
    }

    /// `PUT /api/v1/media/blob/{id}` с докачкой (`Upload-Offset`) и проверкой `X-Content-SHA256`.
    pub fn media_put_blob(
        &self,
        media_base: impl AsRef<Path>,
        id: &str,
        kind: &str,
        offset: u64,
        data: &[u8],
        content_sha256: Option<&str>,
    ) -> CoreResult<MediaBlobInfo> {
        if id.is_empty() || id.contains('/') || id.contains('\\') || id.contains("..") {
            return Err(CoreError::InvalidFormat(
                "недопустимый id медиа-блоба".into(),
            ));
        }
        let dir = media_base.as_ref().join(crate::media_vault::REAL_DIR);
        fs::create_dir_all(&dir)?;
        let suffix = if kind == "vct" { ".vct" } else { ".vcm" };
        let part = dir.join(format!("{id}{suffix}.part"));
        let target = dir.join(format!("{id}{suffix}"));
        let tmp = dir.join(".sync_media.tmp");

        // Собираем итоговый файл: то, что уже было загружено до offset, + новые данные.
        let mut assembled: Vec<u8> = Vec::new();
        if offset > 0 {
            if part.exists() {
                assembled.extend_from_slice(&fs::read(&part)?);
            } else if target.exists() {
                assembled.extend_from_slice(&fs::read(&target)?);
            }
            if assembled.len() as u64 != offset {
                return Err(CoreError::InvalidFormat(format!(
                    "Upload-Offset {offset} не совпадает с размером уже загруженного {}",
                    assembled.len()
                )));
            }
        }
        assembled.extend_from_slice(data);
        let total_sha = sha256_hex(&assembled);
        let complete = match content_sha256 {
            Some(expected) if !expected.trim().is_empty() => {
                total_sha.eq_ignore_ascii_case(expected.trim())
            }
            _ => false,
        };
        if complete {
            fs::write(&tmp, &assembled)?;
            atomic_replace(&tmp, &target)?;
            let _ = fs::remove_file(&part);
            Ok(MediaBlobInfo {
                id: id.to_string(),
                kind: if kind == "vct" {
                    "vct".into()
                } else {
                    "vcm".into()
                },
                size_bytes: assembled.len() as u64,
                sha256: total_sha,
                deleted_at: None,
            })
        } else {
            // Не завершено: сохраняем накопленный буфер для продолжения докачки.
            fs::write(&part, &assembled)?;
            Ok(MediaBlobInfo {
                id: id.to_string(),
                kind: if kind == "vct" {
                    "vct".into()
                } else {
                    "vcm".into()
                },
                size_bytes: assembled.len() as u64,
                sha256: String::new(),
                deleted_at: None,
            })
        }
    }

    /// `DELETE /api/v1/media/blob/{id}` — пометка tombstone без «воскрешения».
    pub fn media_delete(&self, media_base: impl AsRef<Path>, id: &str) -> CoreResult<()> {
        let base = media_base.as_ref();
        let dir = base.join(crate::media_vault::REAL_DIR);
        if let Ok(path) = Self::find_media_file(base, id) {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                let mut tombstones = self.load_tombstones(&dir)?;
                tombstones.insert(name.to_string(), iso_now());
                self.save_tombstones(&dir, &tombstones)?;
            }
            fs::remove_file(&path)?;
        }
        let mut tombstones = self.load_tombstones(&dir)?;
        tombstones
            .entry(format!("{id}.vcm"))
            .or_insert_with(iso_now);
        self.save_tombstones(&dir, &tombstones)?;
        Ok(())
    }

    /// Проверка целостности медиа-блоба как `.vcm` (заголовок `VCM1`).
    pub fn is_valid_vcm(path: &Path) -> bool {
        crate::media_vault::is_vcm_file(path)
    }
}

/// Удобная обёртка: зашифровать локальный файл в `MediaVault` и вернуть размер/хеш для manifest.
pub fn media_vault_stats_for_sync(vault: &MediaVault) -> CoreResult<u64> {
    Ok(vault.storage_stats()?.total_media_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{merge_kdbx_bytes, EntryInput, Vault};
    use crate::media_vault::MediaKind;

    fn new_vault_file(path: &Path) -> Vault {
        let mut v = Vault::create(
            path,
            "sync-pass",
            None,
            crate::kdbx::CipherChoice::Aes256Cbc,
            crate::kdbx::Argon2Params {
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        v.create_entry(&EntryInput::new("Seed").field("Password", "seed"))
            .unwrap();
        v.save_atomic().unwrap();
        v
    }

    #[test]
    fn status_pull_304_and_push_etag_flow() {
        let dir = tempfile::tempdir().unwrap();
        let store = VaultSyncStore::new(dir.path().join("server"));
        fs::create_dir_all(dir.path().join("server")).unwrap();

        let client_a = new_vault_file(&dir.path().join("a.kdbx"));
        let bytes_a = fs::read(dir.path().join("a.kdbx")).unwrap();
        // Первый push (If-Match: new) создаёт базу.
        let pushed = store.push("vault.kdbx", "new", &bytes_a).unwrap();
        let etag1 = match pushed {
            PushResult::Ok { new_etag } => new_etag,
            other => panic!("unexpected: {other:?}"),
        };
        let status = store.status("vault.kdbx").unwrap();
        assert_eq!(status.etag_sha256, etag1);
        assert_eq!(status.size_bytes, bytes_a.len() as u64);
        assert_eq!(status.schema_version, 3);

        // pull без If-None-Match → 200 с данными.
        match store.pull("vault.kdbx", None).unwrap() {
            PullResult::Ok { etag, data } => {
                assert_eq!(etag, etag1);
                assert_eq!(data, bytes_a);
            }
            other => panic!("unexpected: {other:?}"),
        }
        // pull с актуальным ETag → 304.
        match store
            .pull("vault.kdbx", Some(&format!("\"{etag1}\"")))
            .unwrap()
        {
            PullResult::NotModified { etag } => assert_eq!(etag, etag1),
            other => panic!("unexpected: {other:?}"),
        }
        // push с устаревшим ETag → 409 Conflict с текущими данными.
        let bytes_b = {
            let mut vb = Vault::open(dir.path().join("a.kdbx"), "sync-pass", None).unwrap();
            vb.create_entry(&EntryInput::new("From B").field("Password", "b"))
                .unwrap();
            vb.save_atomic().unwrap();
            fs::read(dir.path().join("a.kdbx")).unwrap()
        };
        match store.push("vault.kdbx", "deadbeef", &bytes_b).unwrap() {
            PushResult::Conflict {
                current_etag,
                current_data,
            } => {
                assert_eq!(current_etag, etag1);
                assert_eq!(current_data, bytes_a);
            }
            other => panic!("unexpected: {other:?}"),
        }
        let _ = client_a;
        // Мусор вместо KDBX отклоняется.
        assert!(store.push("vault.kdbx", &etag1, b"not a kdbx").is_err());
        // Path traversal в имени базы отклоняется.
        assert!(store.status("../evil").is_err());
        assert!(store.pull("a/b", None).is_err());
    }

    #[test]
    fn push_conflict_resolved_by_merge_then_retry() {
        let dir = tempfile::tempdir().unwrap();
        let server_root = dir.path().join("server");
        fs::create_dir_all(&server_root).unwrap();
        let store = VaultSyncStore::new(&server_root);

        // Серверная база с записью "Server".
        let server_file = dir.path().join("server_seed.kdbx");
        let mut sv = new_vault_file(&server_file);
        sv.create_entry(&EntryInput::new("Server entry").field("Password", "srv"))
            .unwrap();
        sv.save_atomic().unwrap();
        let server_bytes = fs::read(&server_file).unwrap();
        store.push("vault.kdbx", "new", &server_bytes).unwrap();

        // Клиент B (локальная база с записью "Client") пытается запушить со старым etag → 409.
        let client_file = dir.path().join("client.kdbx");
        let mut cv = new_vault_file(&client_file);
        cv.create_entry(&EntryInput::new("Client entry").field("Password", "cli"))
            .unwrap();
        cv.save_atomic().unwrap();
        let client_bytes = fs::read(&client_file).unwrap();
        let conflict = store
            .push(
                "vault.kdbx",
                "stale-etag-from-old-client-sync",
                &client_bytes,
            )
            .unwrap();
        let (current_etag, current_data) = match conflict {
            PushResult::Conflict {
                current_etag,
                current_data,
            } => (current_etag, current_data),
            _ => panic!("ожидался 409 Conflict"),
        };
        // Клиент делает pull + локальный merge (409 → pull + merge + retry push).
        let merged = merge_kdbx_bytes(&client_bytes, &current_data, "sync-pass", None).unwrap();
        let merged2 = merge_kdbx_bytes(&client_bytes, &current_data, "sync-pass", None).unwrap();
        // KDBX при каждом сохранении использует новые случайные salt/IV, поэтому сравниваем
        // логическое содержимое баз через канонический отпечаток.
        let ma = dir.path().join("merged_a.kdbx");
        let mb = dir.path().join("merged_b.kdbx");
        fs::write(&ma, &*merged).unwrap();
        fs::write(&mb, &*merged2).unwrap();
        let va = Vault::open(&ma, "sync-pass", None).unwrap();
        let vb = Vault::open(&mb, "sync-pass", None).unwrap();
        assert_eq!(
            crate::merge::canonical_fingerprint(va.database()),
            crate::merge::canonical_fingerprint(vb.database()),
            "merge детерминирован по содержимому"
        );
        let new_etag = match store.push("vault.kdbx", &current_etag, &merged).unwrap() {
            PushResult::Ok { new_etag } => new_etag,
            other => panic!("retry push должен пройти: {other:?}"),
        };
        // Сервер теперь содержит обе записи.
        let final_bytes = match store.pull("vault.kdbx", None).unwrap() {
            PullResult::Ok { etag, data } => {
                assert_eq!(etag, new_etag);
                data
            }
            _ => panic!(),
        };
        let final_path = dir.path().join("final.kdbx");
        fs::write(&final_path, &final_bytes).unwrap();
        let final_vault = Vault::open(&final_path, "sync-pass", None).unwrap();
        let titles: Vec<String> = final_vault
            .list_entries()
            .into_iter()
            .map(|e| e.title)
            .collect();
        assert!(titles.contains(&"Server entry".to_string()), "{titles:?}");
        assert!(titles.contains(&"Client entry".to_string()), "{titles:?}");
    }

    #[test]
    fn media_delta_manifest_range_resume_and_tombstone() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("pc");
        fs::create_dir_all(&base).unwrap();
        let store = VaultSyncStore::new(&base);

        // Готовим зашифрованный .vcm на «ПК».
        let vault = crate::media_vault::MediaVault::open_real(&base, [5u8; 32]).unwrap();
        let id = uuid::Uuid::new_v4().to_string();
        vault
            .encrypt_bytes(&id, MediaKind::Video, &vec![7u8; 5000])
            .unwrap();
        let blob_path = vault.root().join(format!("{id}.video.vcm"));
        let full = fs::read(&blob_path).unwrap();
        let full_sha = sha256_hex(&full);

        // manifest содержит блоб с sha256 и размером.
        let manifest = store.media_manifest(&base).unwrap();
        let item = manifest
            .iter()
            .find(|b| b.id == id)
            .expect("blob in manifest");
        assert_eq!(item.kind, "vcm");
        assert_eq!(item.sha256, full_sha);
        assert_eq!(item.size_bytes, full.len() as u64);
        assert!(item.deleted_at.is_none());

        // Range-выдача по частям (как докачка клиентом).
        let (part1, start1, end1, total) =
            store.media_get_range(&base, &id, Some(0), Some(0)).unwrap();
        assert_eq!(total, full.len() as u64);
        assert_eq!((start1, end1), (0, 0));
        assert_eq!(part1, full[..1]);
        let (tail, start2, end2, _) = store.media_get_range(&base, &id, Some(100), None).unwrap();
        assert_eq!((start2, end2), (100, full.len() as u64 - 1));
        assert_eq!(tail, full[100..]);

        // PUT с докачкой на «телефон»: две части, вторая с X-Content-SHA256 → готовый блоб.
        let phone_base = dir.path().join("phone");
        fs::create_dir_all(&phone_base).unwrap();
        let split = full.len() / 2;
        let info1 = store
            .media_put_blob(&phone_base, &id, "vcm", 0, &full[..split], None)
            .unwrap();
        assert_eq!(info1.sha256, "");
        assert_eq!(info1.size_bytes, split as u64);
        let info2 = store
            .media_put_blob(
                &phone_base,
                &id,
                "vcm",
                split as u64,
                &full[split..],
                Some(&full_sha),
            )
            .unwrap();
        assert_eq!(info2.sha256, full_sha);
        let phone_file = phone_base.join("media-vault").join(format!("{id}.vcm"));
        assert_eq!(fs::read(&phone_file).unwrap(), full);
        // Неверный Upload-Offset отклоняется.
        assert!(store
            .media_put_blob(&phone_base, &id, "vcm", 9999, b"x", Some(&full_sha))
            .is_err());

        // DELETE → tombstone, блоб исчезает с диска и не воскресает в manifest.
        store.media_delete(&base, &id).unwrap();
        assert!(!blob_path.exists());
        let manifest2 = store.media_manifest(&base).unwrap();
        let tomb = manifest2
            .iter()
            .find(|b| b.id == id)
            .expect("tombstone in manifest");
        assert!(
            tomb.deleted_at.is_some(),
            "tombstone должен быть в manifest"
        );
    }
}
