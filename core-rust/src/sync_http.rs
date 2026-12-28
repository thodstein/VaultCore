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
    /// Тип медиа для сохранения суффикса: `photo` / `video` / `other` / `preview`.
    #[serde(default)]
    pub media_type: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub deleted_at: Option<String>,
}

fn classify_media_name(name: &str) -> Option<(String, String)> {
    if let Some(id) = name.strip_suffix(".photo.vcm") {
        return Some((id.to_string(), "photo".into()));
    }
    if let Some(id) = name.strip_suffix(".video.vcm") {
        return Some((id.to_string(), "video".into()));
    }
    if let Some(id) = name.strip_suffix(".vcm") {
        if name.ends_with(".vcm.tmp") {
            return None;
        }
        return Some((id.to_string(), "other".into()));
    }
    name.strip_suffix(".vct")
        .map(|id| (id.to_string(), "preview".into()))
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
                let Some((id, media_type)) = classify_media_name(&name) else {
                    continue;
                };
                let data = fs::read(entry.path())?;
                let kind = if name.ends_with(".vct") { "vct" } else { "vcm" };
                out.push(MediaBlobInfo {
                    id,
                    kind: kind.to_string(),
                    media_type,
                    size_bytes: data.len() as u64,
                    sha256: sha256_hex(&data),
                    deleted_at: tombstones.get(&name).cloned(),
                });
            }
        }
        // Tombstone-записи для уже удалённых файлов тоже попадают в манифест («не воскрешать»).
        for (name, deleted_at) in &tombstones {
            let Some((id, media_type)) = classify_media_name(name) else {
                continue;
            };
            if !out.iter().any(|b| b.id == id) {
                out.push(MediaBlobInfo {
                    id,
                    kind: if name.ends_with(".vct") {
                        "vct".into()
                    } else {
                        "vcm".into()
                    },
                    media_type,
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
        let (suffix, media_type, kind_norm) = match kind {
            "vct" | "preview" => (".vct", "preview", "vct"),
            "photo" => (".photo.vcm", "photo", "vcm"),
            "video" => (".video.vcm", "video", "vcm"),
            _ => (".vcm", "other", "vcm"),
        };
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
                kind: kind_norm.to_string(),
                media_type: media_type.to_string(),
                size_bytes: assembled.len() as u64,
                sha256: total_sha,
                deleted_at: None,
            })
        } else {
            // Не завершено: сохраняем накопленный буфер для продолжения докачки.
            fs::write(&part, &assembled)?;
            Ok(MediaBlobInfo {
                id: id.to_string(),
                kind: kind_norm.to_string(),
                media_type: media_type.to_string(),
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

// ===================== Транспортно-независимый HTTP-роутер (SYNC_PROTOCOL.md §4) =====================

/// Минимальный HTTP-запрос для маршрутизации (используется HTTPS-сервером desktop-win и тестами).
#[derive(Debug, Clone, Default)]
pub struct HttpRequestLite {
    pub method: String,
    /// Полный `path?query`.
    pub target: String,
    /// Заголовки с ключами в нижнем регистре.
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Минимальный HTTP-ответ.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpResponseLite {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponseLite {
    pub fn json(status: u16, value: &impl Serialize) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_default();
        Self {
            status,
            headers: vec![("Content-Type".into(), "application/json".into())],
            body,
        }
    }

    pub fn text(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".into(), "text/plain; charset=utf-8".into())],
            body: message.into().into_bytes(),
        }
    }

    pub fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    pub fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn core_error_response(e: &CoreError) -> HttpResponseLite {
    let status = match e {
        CoreError::NotFound(_) => 404,
        CoreError::InvalidFormat(_) => 400,
        CoreError::UnsupportedCipher(_) => 400,
        _ => 500,
    };
    HttpResponseLite::json(status, &serde_json::json!({ "error": e.to_string() }))
}

fn query_param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        if k == name {
            Some(
                url::form_urlencoded::parse(v.as_bytes())
                    .map(|(s, _)| s.into_owned())
                    .collect::<String>(),
            )
        } else {
            None
        }
    })
}

fn parse_range_header(value: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = value.trim().strip_prefix("bytes=")?;
    let (start_s, end_s) = spec.split_once('-')?;
    if start_s.is_empty() {
        let n: u64 = end_s.parse().ok()?;
        if n == 0 {
            return None;
        }
        let start = total.saturating_sub(n);
        return Some((start, total - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() {
        total - 1
    } else {
        end_s.parse::<u64>().ok()?.min(total - 1)
    };
    if end < start {
        return None;
    }
    Some((start, end))
}

/// Маршрутизировать запрос по контракту `/api/v1/*` (`status`, `pull`, `push`, media manifest/blob).
/// Парный `/api/v1/pair` обслуживается транспортным слоем (нужен pair-token и сертификат сервера).
pub fn handle_http(
    store: &VaultSyncStore,
    media_base: &Path,
    req: &HttpRequestLite,
) -> HttpResponseLite {
    let (path, query) = req
        .target
        .split_once('?')
        .unwrap_or((req.target.as_str(), ""));
    let method = req.method.to_ascii_uppercase();
    let header = |name: &str| {
        req.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    };
    let vault = || query_param(query, "vault").unwrap_or_default();

    match (method.as_str(), path) {
        ("GET", "/api/v1/status") => {
            let v = vault();
            if v.is_empty() {
                return HttpResponseLite::text(400, "не указан параметр vault");
            }
            match store.status(&v) {
                Ok(s) => HttpResponseLite::json(200, &s),
                Err(e) => core_error_response(&e),
            }
        }
        ("GET", "/api/v1/pull") => {
            let v = vault();
            if v.is_empty() {
                return HttpResponseLite::text(400, "не указан параметр vault");
            }
            match store.pull(&v, header("if-none-match")) {
                Ok(PullResult::NotModified { etag }) => {
                    HttpResponseLite::empty(304).with_header("ETag", format!("\"{etag}\""))
                }
                Ok(PullResult::Ok { etag, data }) => HttpResponseLite {
                    status: 200,
                    headers: vec![
                        ("Content-Type".into(), "application/octet-stream".into()),
                        ("ETag".into(), format!("\"{etag}\"")),
                    ],
                    body: data,
                },
                Err(e) => core_error_response(&e),
            }
        }
        ("POST", "/api/v1/push") => {
            let v = vault();
            if v.is_empty() {
                return HttpResponseLite::text(400, "не указан параметр vault");
            }
            let expected = header("if-match").unwrap_or("new");
            match store.push(&v, expected, &req.body) {
                Ok(PushResult::Ok { new_etag }) => HttpResponseLite::json(
                    200,
                    &serde_json::json!({ "etag": new_etag, "new_etag": new_etag, "status": "ok" }),
                )
                .with_header("ETag", format!("\"{new_etag}\"")),
                Ok(PushResult::Conflict { current_etag, .. }) => HttpResponseLite::json(
                    409,
                    &serde_json::json!({
                        "error": "conflict",
                        "current_etag": current_etag,
                        "etag": current_etag
                    }),
                )
                .with_header("ETag", format!("\"{current_etag}\"")),
                Err(e) => core_error_response(&e),
            }
        }
        ("GET", "/api/v1/media/manifest") => match store.media_manifest(media_base) {
            Ok(list) => HttpResponseLite::json(200, &list),
            Err(e) => core_error_response(&e),
        },
        _ if path.starts_with("/api/v1/media/blob/") => {
            let id = &path["/api/v1/media/blob/".len()..];
            if id.is_empty() || id.contains('/') || id.contains("..") {
                return HttpResponseLite::text(400, "некорректный id блоба");
            }
            match method.as_str() {
                "GET" => {
                    // Сначала узнаём полный размер через manifest/заголовок файла.
                    let total = match store.media_manifest(media_base) {
                        Ok(list) => list
                            .into_iter()
                            .find(|b| b.id == id && b.deleted_at.is_none())
                            .map(|b| b.size_bytes)
                            .unwrap_or(0),
                        Err(e) => return core_error_response(&e),
                    };
                    let range = header("range").and_then(|r| parse_range_header(r, total));
                    let (start, end) =
                        range.unwrap_or_else(|| if total == 0 { (0, 0) } else { (0, total - 1) });
                    match store.media_get_range(media_base, id, Some(start), Some(end)) {
                        Ok((data, s, e, t)) => {
                            let status = if range.is_some() { 206 } else { 200 };
                            let mut resp = HttpResponseLite {
                                status,
                                headers: vec![
                                    ("Content-Type".into(), "application/octet-stream".into()),
                                    ("Accept-Ranges".into(), "bytes".into()),
                                ],
                                body: data,
                            };
                            if t > 0 {
                                resp =
                                    resp.with_header("Content-Range", format!("bytes {s}-{e}/{t}"));
                            }
                            resp
                        }
                        Err(e) => core_error_response(&e),
                    }
                }
                "PUT" => {
                    let offset: u64 = header("upload-offset")
                        .and_then(|v| v.trim().parse::<u64>().ok())
                        .or_else(|| {
                            header("content-range").and_then(|v| {
                                v.strip_prefix("bytes ")
                                    .and_then(|r| r.split_once('-'))
                                    .and_then(|(s, _)| s.parse::<u64>().ok())
                            })
                        })
                        .unwrap_or(0);
                    let kind = header("x-content-kind").unwrap_or("vcm");
                    let sha = header("x-content-sha256");
                    match store.media_put_blob(media_base, id, kind, offset, &req.body, sha) {
                        Ok(info) => {
                            let complete = !info.sha256.is_empty();
                            let status = if complete { 201 } else { 202 };
                            HttpResponseLite::json(status, &info)
                                .with_header("Upload-Offset", info.size_bytes.to_string())
                        }
                        Err(e) => core_error_response(&e),
                    }
                }
                "DELETE" => match store.media_delete(media_base, id) {
                    Ok(()) => HttpResponseLite::empty(204),
                    Err(e) => core_error_response(&e),
                },
                _ => HttpResponseLite::text(405, "method not allowed"),
            }
        }
        (_, "/api/v1/status")
        | (_, "/api/v1/pull")
        | (_, "/api/v1/push")
        | (_, "/api/v1/media/manifest") => HttpResponseLite::text(405, "method not allowed"),
        _ => HttpResponseLite::text(404, "not found"),
    }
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

    #[test]
    fn http_router_full_contract() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("pc");
        fs::create_dir_all(&base).unwrap();
        let store = VaultSyncStore::new(&base);
        let seed = dir.path().join("seed.kdbx");
        new_vault_file(&seed);
        let seed_bytes = fs::read(&seed).unwrap();
        let mut headers = BTreeMap::new();

        // status без vault → 400; до push → 404.
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/status".into(),
                headers: headers.clone(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 400);
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/status?vault=vault.kdbx".into(),
                headers: headers.clone(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 404);

        // push с If-Match: new → 200 + ETag; затем status/pull/304.
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "POST".into(),
                target: "/api/v1/push?vault=vault.kdbx".into(),
                headers: BTreeMap::from([("if-match".into(), "new".into())]),
                body: seed_bytes.clone(),
            },
        );
        assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
        let etag = r.header("ETag").unwrap().trim_matches('"').to_string();
        assert_eq!(etag.len(), 64);

        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/status?vault=vault.kdbx".into(),
                headers: headers.clone(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 200);
        let st: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(st["etag_sha256"], etag);

        headers.insert("if-none-match".into(), format!("\"{etag}\""));
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/pull?vault=vault.kdbx".into(),
                headers: headers.clone(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 304);
        assert!(r.body.is_empty());

        headers.clear();
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/pull?vault=vault.kdbx".into(),
                headers: headers.clone(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 200);
        assert_eq!(r.body, seed_bytes);

        // push со старым etag → 409 с current_etag.
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "POST".into(),
                target: "/api/v1/push?vault=vault.kdbx".into(),
                headers: BTreeMap::from([("if-match".into(), "deadbeef".into())]),
                body: seed_bytes.clone(),
            },
        );
        assert_eq!(r.status, 409);
        let conflict: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(conflict["current_etag"], etag);

        // media: manifest пуст → PUT части → PUT завершение с SHA → Range GET 206 → DELETE 204.
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/media/manifest".into(),
                headers: BTreeMap::new(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 200);
        let manifest: Vec<MediaBlobInfo> = serde_json::from_slice(&r.body).unwrap();
        assert!(manifest.is_empty());

        let id = uuid::Uuid::new_v4().to_string();
        let blob: Vec<u8> = (0..3000).map(|i| (i % 251) as u8).collect();
        let sha = sha256_hex(&blob);
        let split = 1200;
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "PUT".into(),
                target: format!("/api/v1/media/blob/{id}"),
                headers: BTreeMap::from([
                    ("x-content-kind".into(), "vcm".into()),
                    ("upload-offset".into(), "0".into()),
                ]),
                body: blob[..split].to_vec(),
            },
        );
        assert_eq!(r.status, 202);
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "PUT".into(),
                target: format!("/api/v1/media/blob/{id}"),
                headers: BTreeMap::from([
                    ("x-content-kind".into(), "vcm".into()),
                    ("upload-offset".into(), split.to_string()),
                    ("x-content-sha256".into(), sha.clone()),
                ]),
                body: blob[split..].to_vec(),
            },
        );
        assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));

        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: format!("/api/v1/media/blob/{id}"),
                headers: BTreeMap::from([("range".into(), "bytes=100-199".into())]),
                body: vec![],
            },
        );
        assert_eq!(r.status, 206);
        assert_eq!(r.body, blob[100..200]);
        assert_eq!(
            r.header("Content-Range").unwrap(),
            format!("bytes 100-199/{}", blob.len())
        );

        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "DELETE".into(),
                target: format!("/api/v1/media/blob/{id}"),
                headers: BTreeMap::new(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 204);
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/media/manifest".into(),
                headers: BTreeMap::new(),
                body: vec![],
            },
        );
        let manifest: Vec<MediaBlobInfo> = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(manifest.len(), 1);
        assert!(manifest[0].deleted_at.is_some());

        // Неизвестный путь и method.
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "GET".into(),
                target: "/api/v1/unknown".into(),
                headers: BTreeMap::new(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 404);
        let r = handle_http(
            &store,
            &base,
            &HttpRequestLite {
                method: "DELETE".into(),
                target: "/api/v1/status?vault=vault.kdbx".into(),
                headers: BTreeMap::new(),
                body: vec![],
            },
        );
        assert_eq!(r.status, 405);
    }
}
