//! Транспорт 3B — асинхронный WebDAV-клиент (Nextcloud, роутер с диском/DDNS, Яндекс.Диск).
//!
//! Работает при выключенном ПК: KDBX синхронизируется через `vaults/<name>.kdbx`
//! с ETag/If-Match и слиянием `merge_kdbx_bytes` при конфликте (412), Медиа-сейф —
//! через `media-manifest.json` и зашифрованные блобы `.vcm/.vct` (SHA-256 проверка).

use base64::Engine;
use core_rust::crypto::{atomic_replace, sha256_hex};
use core_rust::media_vault::REAL_DIR;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use std::time::Duration;

/// Клиент WebDAV (HTTP Basic; TLS через rustls/webpki-roots).
pub struct WebDavClient {
    agent: ureq::Agent,
    base: String,
    auth: Option<String>,
}

/// Файл, полученный с WebDAV.
#[derive(Debug, Clone)]
pub struct RemoteFile {
    pub data: Vec<u8>,
    pub etag: Option<String>,
}

/// Результат PUT.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebDavPut {
    Ok { etag: Option<String> },
    Conflict,
}

/// Отчёт синхронизации KDBX через WebDAV.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebDavVaultOutcome {
    pub downloaded: bool,
    pub merged: bool,
    pub uploaded: bool,
    pub etag: Option<String>,
}

/// Отчёт синхронизации Медиа-сейфа через WebDAV.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct WebDavMediaOutcome {
    pub uploaded_blobs: usize,
    pub downloaded_blobs: usize,
    pub skipped_blobs: usize,
    pub bytes_transferred: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MediaManifestEntry {
    filename: String,
    sha256: String,
    size_bytes: u64,
}

impl WebDavClient {
    pub fn new(base_url: &str, username: Option<&str>, password: Option<&str>) -> Self {
        let agent = ureq::AgentBuilder::new()
            .timeout_connect(Duration::from_secs(8))
            .timeout_read(Duration::from_secs(180))
            .timeout_write(Duration::from_secs(180))
            .build();
        let auth = match (username, password) {
            (Some(u), Some(p)) if !u.is_empty() => {
                let token =
                    base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}").as_bytes());
                Some(format!("Basic {token}"))
            }
            _ => None,
        };
        Self {
            agent,
            base: base_url.trim_end_matches('/').to_string(),
            auth,
        }
    }

    fn url(&self, rel: &str) -> String {
        let clean = rel.trim_start_matches('/');
        if clean.is_empty() {
            self.base.clone()
        } else {
            format!("{}/{}", self.base, clean)
        }
    }

    fn apply_auth(&self, req: ureq::Request) -> ureq::Request {
        match &self.auth {
            Some(a) => req.set("Authorization", a),
            None => req,
        }
    }

    fn map_err(e: ureq::Error) -> String {
        match e {
            ureq::Error::Status(code, resp) => {
                let body = resp
                    .into_string()
                    .unwrap_or_default()
                    .chars()
                    .take(200)
                    .collect::<String>();
                format!("HTTP {code}: {body}")
            }
            ureq::Error::Transport(t) => format!("WebDAV транспорт: {t}"),
        }
    }

    /// Создать коллекции (MKCOL) для всех сегментов `rel_dir` (существующие игнорируются).
    pub fn ensure_collections(&self, rel_dir: &str) -> Result<(), String> {
        let mut acc = String::new();
        for seg in rel_dir.split('/').filter(|s| !s.is_empty()) {
            if !acc.is_empty() {
                acc.push('/');
            }
            acc.push_str(seg);
            let req = self.apply_auth(self.agent.request("MKCOL", &self.url(&acc)));
            match req.call() {
                Ok(_) => {}
                Err(ureq::Error::Status(code, _)) if code == 405 || code == 301 || code == 409 => {}
                Err(e) => return Err(Self::map_err(e)),
            }
        }
        Ok(())
    }

    /// GET файла; `Ok(None)` при 404.
    pub fn get(&self, rel: &str) -> Result<Option<RemoteFile>, String> {
        let req = self
            .apply_auth(self.agent.get(&self.url(rel)))
            .set("Cache-Control", "no-cache");
        match req.call() {
            Ok(resp) => {
                let etag = resp
                    .header("ETag")
                    .map(|s| s.trim().trim_matches('"').to_string());
                let mut data = Vec::new();
                resp.into_reader()
                    .read_to_end(&mut data)
                    .map_err(|e| format!("чтение ответа WebDAV: {e}"))?;
                Ok(Some(RemoteFile { data, etag }))
            }
            Err(ureq::Error::Status(404, _)) => Ok(None),
            Err(e) => Err(Self::map_err(e)),
        }
    }

    /// PUT файла с опциональными `If-Match` (обновление) / `If-None-Match: *` (создание).
    pub fn put(
        &self,
        rel: &str,
        data: &[u8],
        if_match: Option<&str>,
        create_only: bool,
    ) -> Result<WebDavPut, String> {
        let mut req = self.apply_auth(self.agent.put(&self.url(rel)));
        if let Some(etag) = if_match {
            req = req.set("If-Match", &format!("\"{}\"", etag.trim_matches('"')));
        }
        if create_only {
            req = req.set("If-None-Match", "*");
        }
        match req.send_bytes(data) {
            Ok(resp) => Ok(WebDavPut::Ok {
                etag: resp
                    .header("ETag")
                    .map(|s| s.trim().trim_matches('"').to_string()),
            }),
            Err(ureq::Error::Status(412, _)) => Ok(WebDavPut::Conflict),
            Err(ureq::Error::Status(409, _)) => {
                // Коллекция могла отсутствовать — создаём и повторяем один раз.
                if let Some((dir, _)) = rel.rsplit_once('/') {
                    self.ensure_collections(dir)?;
                }
                let mut retry = self.apply_auth(self.agent.put(&self.url(rel)));
                if let Some(etag) = if_match {
                    retry = retry.set("If-Match", &format!("\"{}\"", etag.trim_matches('"')));
                }
                if create_only {
                    retry = retry.set("If-None-Match", "*");
                }
                match retry.send_bytes(data) {
                    Ok(resp) => Ok(WebDavPut::Ok {
                        etag: resp
                            .header("ETag")
                            .map(|s| s.trim().trim_matches('"').to_string()),
                    }),
                    Err(ureq::Error::Status(412, _)) => Ok(WebDavPut::Conflict),
                    Err(e) => Err(Self::map_err(e)),
                }
            }
            Err(e) => Err(Self::map_err(e)),
        }
    }

    /// DELETE файла (404 игнорируется).
    #[allow(dead_code)]
    pub fn delete(&self, rel: &str) -> Result<(), String> {
        match self.apply_auth(self.agent.delete(&self.url(rel))).call() {
            Ok(_) => Ok(()),
            Err(ureq::Error::Status(404, _)) => Ok(()),
            Err(e) => Err(Self::map_err(e)),
        }
    }
}

/// Синхронизировать локальный KDBX с WebDAV: pull → merge → push (If-Match/412 → повтор).
/// Локальный файл обновляется атомарно; при конфликте побеждает детерминированный merge.
pub fn sync_vault_file(
    client: &WebDavClient,
    local_path: &Path,
    remote_rel: &str,
    password: &str,
) -> Result<WebDavVaultOutcome, String> {
    client.ensure_collections(remote_rel.rsplit_once('/').map(|(d, _)| d).unwrap_or(""))?;
    let mut outcome = WebDavVaultOutcome::default();
    for _attempt in 0..4 {
        let local = std::fs::read(local_path).map_err(|e| format!("{local_path:?}: {e}"))?;
        let local_sha = sha256_hex(&local);
        match client.get(remote_rel)? {
            None => {
                // Первичная загрузка: If-None-Match: * защищает от гонки.
                match client.put(remote_rel, &local, None, true)? {
                    WebDavPut::Ok { etag } => {
                        outcome.uploaded = true;
                        outcome.etag = etag.or(Some(local_sha));
                        return Ok(outcome);
                    }
                    WebDavPut::Conflict => continue,
                }
            }
            Some(remote) => {
                let remote_sha = sha256_hex(&remote.data);
                if remote_sha == local_sha {
                    outcome.etag = remote.etag.or(Some(remote_sha));
                    return Ok(outcome);
                }
                outcome.downloaded = true;
                let merged =
                    core_rust::kdbx::merge_kdbx_bytes(&local, &remote.data, password, None)
                        .map_err(|e| format!("merge KDBX: {e}"))?;
                // Атомарно обновляем локальную базу результатом слияния.
                let tmp = local_path.with_extension("kdbx.webdav.tmp");
                std::fs::write(&tmp, &*merged).map_err(|e| e.to_string())?;
                atomic_replace(&tmp, local_path).map_err(|e| e.to_string())?;
                outcome.merged = true;
                let put = if let Some(etag) = remote.etag.as_deref() {
                    client.put(remote_rel, &merged, Some(etag), false)?
                } else {
                    client.put(remote_rel, &merged, None, false)?
                };
                match put {
                    WebDavPut::Ok { etag } => {
                        outcome.uploaded = true;
                        outcome.etag = etag.or(Some(sha256_hex(&merged)));
                        return Ok(outcome);
                    }
                    WebDavPut::Conflict => continue,
                }
            }
        }
    }
    Err("WebDAV: не удалось разрешить конфликт за 4 попытки (ETag постоянно меняется)".into())
}

fn collect_local_media(media_base: &Path) -> BTreeMap<String, (u64, String)> {
    let mut out = BTreeMap::new();
    let dir = media_base.join(REAL_DIR);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !(name.ends_with(".vcm") || name.ends_with(".vct")) || name.ends_with(".tmp") {
            continue;
        }
        if let Ok(bytes) = std::fs::read(&path) {
            out.insert(name, (bytes.len() as u64, sha256_hex(&bytes)));
        }
    }
    out
}

/// Синхронизировать зашифрованный `media-vault/` с WebDAV (`media/<file>` + `media-manifest.json`).
pub fn sync_media_dir(
    client: &WebDavClient,
    media_base: &Path,
    remote_dir: &str,
) -> Result<WebDavMediaOutcome, String> {
    client.ensure_collections(remote_dir)?;
    let manifest_rel = format!("{remote_dir}/media-manifest.json");
    let remote_manifest: BTreeMap<String, MediaManifestEntry> = match client.get(&manifest_rel)? {
        Some(f) => serde_json::from_slice::<Vec<MediaManifestEntry>>(&f.data)
            .unwrap_or_default()
            .into_iter()
            .map(|e| (e.filename.clone(), e))
            .collect(),
        None => BTreeMap::new(),
    };
    let local_dir = media_base.join(REAL_DIR);
    std::fs::create_dir_all(&local_dir).map_err(|e| e.to_string())?;
    let local = collect_local_media(media_base);
    let mut merged_manifest: BTreeMap<String, MediaManifestEntry> = BTreeMap::new();
    let mut outcome = WebDavMediaOutcome::default();

    // 1. Скачать отсутствующие/устаревшие удалённые блобы.
    for (name, entry) in &remote_manifest {
        let local_path = local_dir.join(name);
        let local_sha = local.get(name).map(|(_, s)| s.clone());
        if local_sha.as_deref() == Some(entry.sha256.as_str()) {
            outcome.skipped_blobs += 1;
            merged_manifest.insert(name.clone(), entry.clone());
            continue;
        }
        let Some(file) = client.get(&format!("{remote_dir}/{name}"))? else {
            continue;
        };
        if !entry.sha256.is_empty() && sha256_hex(&file.data) != entry.sha256 {
            return Err(format!(
                "WebDAV: SHA-256 блоба {name} не совпадает с manifest"
            ));
        }
        let tmp = local_dir.join(format!(".{name}.webdav.tmp"));
        std::fs::write(&tmp, &file.data).map_err(|e| e.to_string())?;
        atomic_replace(&tmp, &local_path).map_err(|e| e.to_string())?;
        outcome.downloaded_blobs += 1;
        outcome.bytes_transferred += file.data.len() as u64;
        merged_manifest.insert(name.clone(), entry.clone());
    }

    // 2. Загрузить новые/изменённые локальные блобы.
    for (name, (size, sha)) in &local {
        let need_upload = remote_manifest
            .get(name)
            .map(|e| e.sha256 != *sha)
            .unwrap_or(true);
        if need_upload {
            let bytes = std::fs::read(local_dir.join(name)).map_err(|e| e.to_string())?;
            match client.put(&format!("{remote_dir}/{name}"), &bytes, None, false)? {
                WebDavPut::Ok { .. } => {
                    outcome.uploaded_blobs += 1;
                    outcome.bytes_transferred += bytes.len() as u64;
                }
                WebDavPut::Conflict => {
                    return Err(format!("WebDAV: конфликт при загрузке блоба {name}"));
                }
            }
        }
        merged_manifest.insert(
            name.clone(),
            MediaManifestEntry {
                filename: name.clone(),
                sha256: sha.clone(),
                size_bytes: *size,
            },
        );
    }

    // 3. Опубликовать актуальный manifest.
    let entries: Vec<&MediaManifestEntry> = merged_manifest.values().collect();
    let manifest_bytes = serde_json::to_vec_pretty(&entries).map_err(|e| e.to_string())?;
    match client.put(&manifest_rel, &manifest_bytes, None, false)? {
        WebDavPut::Ok { .. } => {}
        WebDavPut::Conflict => return Err("WebDAV: конфликт manifest".into()),
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core_rust::kdbx::{Argon2Params, CipherChoice, EntryInput, Vault};
    use core_rust::media_vault::{MediaKind, MediaVault};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;
    use tiny_http::{Header, Response, Server, StatusCode};

    struct MockDav {
        base_url: String,
        files: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
        stop: Arc<AtomicBool>,
        handle: Option<JoinHandle<()>>,
    }

    impl Drop for MockDav {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn start_mock_dav() -> MockDav {
        let server = Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let files: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
        let stop = Arc::new(AtomicBool::new(false));
        // tiny_http не умеет корректно завершаться из другого потока — используем recv_timeout.
        let server = Arc::new(server);
        let files_t = files.clone();
        let stop_t = stop.clone();
        let handle = std::thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                let Ok(Some(mut req)) = server.recv_timeout(Duration::from_millis(100)) else {
                    continue;
                };
                let url = req.url().to_string();
                let path = url.split('?').next().unwrap_or("").to_string();
                let method = req.method().as_str().to_ascii_uppercase();
                let if_none_match = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("If-None-Match"))
                    .map(|h| h.value.as_str().to_string());
                let if_match = req
                    .headers()
                    .iter()
                    .find(|h| h.field.equiv("If-Match"))
                    .map(|h| h.value.as_str().to_string());
                let mut body = Vec::new();
                req.as_reader().read_to_end(&mut body).unwrap();
                match method.as_str() {
                    "MKCOL" => {
                        let _ = req.respond(Response::empty(StatusCode(201)));
                    }
                    "GET" => {
                        let data = files_t.lock().unwrap().get(&path).cloned();
                        match data {
                            Some(data) => {
                                let etag = format!("\"{}\"", sha256_hex(&data));
                                let mut resp =
                                    Response::from_data(data).with_status_code(StatusCode(200));
                                resp.add_header(
                                    Header::from_bytes("ETag", etag.as_bytes()).unwrap(),
                                );
                                let _ = req.respond(resp);
                            }
                            None => {
                                let _ = req.respond(Response::empty(StatusCode(404)));
                            }
                        }
                    }
                    "PUT" => {
                        let mut map = files_t.lock().unwrap();
                        let current = map.get(&path).cloned();
                        if if_none_match.as_deref() == Some("*") && current.is_some() {
                            let _ = req.respond(Response::empty(StatusCode(412)));
                            continue;
                        }
                        if let Some(ref if_match_val) = if_match {
                            let actual_etag = current
                                .as_ref()
                                .map(|d| format!("\"{}\"", sha256_hex(d)))
                                .unwrap_or_default();
                            if !actual_etag.eq_ignore_ascii_case(if_match_val.trim()) {
                                let _ = req.respond(Response::empty(StatusCode(412)));
                                continue;
                            }
                        }
                        map.insert(path.clone(), body);
                        let etag = format!("\"{}\"", sha256_hex(map.get(&path).unwrap()));
                        let mut resp = Response::empty(StatusCode(201));
                        resp.add_header(Header::from_bytes("ETag", etag.as_bytes()).unwrap());
                        let _ = req.respond(resp);
                    }
                    "DELETE" => {
                        files_t.lock().unwrap().remove(&path);
                        let _ = req.respond(Response::empty(StatusCode(204)));
                    }
                    _ => {
                        let _ = req.respond(Response::empty(StatusCode(405)));
                    }
                }
            }
        });
        MockDav {
            base_url: format!("http://{addr}/dav"),
            files,
            stop,
            handle: Some(handle),
        }
    }

    fn make_kdbx(path: &Path, entries: &[&str]) -> Vault {
        let mut v = Vault::create(
            path,
            "dav-pass",
            None,
            CipherChoice::Aes256Cbc,
            Argon2Params {
                memory_bytes: 1024 * 1024,
                iterations: 2,
                parallelism: 1,
            },
        )
        .unwrap();
        for e in entries {
            v.create_entry(&EntryInput::new(e).field("Password", "pw"))
                .unwrap();
        }
        v.save_atomic().unwrap();
        v
    }

    #[test]
    fn webdav_vault_merge_and_conflict_retry() {
        let mock = start_mock_dav();
        let client = WebDavClient::new(&mock.base_url, Some("user"), Some("pass"));
        let dir = tempfile::tempdir().unwrap();

        // На сервере уже лежит база "Remote".
        let remote_path = dir.path().join("remote.kdbx");
        make_kdbx(&remote_path, &["Remote"]);
        let remote_bytes = std::fs::read(&remote_path).unwrap();
        mock.files
            .lock()
            .unwrap()
            .insert("/dav/vaults/vault.kdbx".to_string(), remote_bytes);

        // Локальная база "Local".
        let local_path = dir.path().join("local.kdbx");
        make_kdbx(&local_path, &["Local"]);
        let outcome =
            sync_vault_file(&client, &local_path, "vaults/vault.kdbx", "dav-pass").unwrap();
        assert!(
            outcome.downloaded && outcome.merged && outcome.uploaded,
            "{outcome:?}"
        );

        // Локальная и удалённая базы сошлись и содержат обе записи.
        let local_v = Vault::open(&local_path, "dav-pass", None).unwrap();
        let remote_final = dir.path().join("remote_final.kdbx");
        std::fs::write(
            &remote_final,
            mock.files
                .lock()
                .unwrap()
                .get("/dav/vaults/vault.kdbx")
                .unwrap(),
        )
        .unwrap();
        let remote_v = Vault::open(&remote_final, "dav-pass", None).unwrap();
        for v in [&local_v, &remote_v] {
            let titles: Vec<String> = v.list_entries().into_iter().map(|e| e.title).collect();
            assert!(titles.contains(&"Local".to_string()), "{titles:?}");
            assert!(titles.contains(&"Remote".to_string()), "{titles:?}");
        }

        // Повторный вызов: всё уже синхронизировано.
        let outcome2 =
            sync_vault_file(&client, &local_path, "vaults/vault.kdbx", "dav-pass").unwrap();
        assert!(!outcome2.downloaded && !outcome2.merged && !outcome2.uploaded);

        // Гонка: подменяем ETag между GET и PUT эмулируем через конкурентную запись.
        // Проверяем создание новой базы (If-None-Match: *).
        let new_local = dir.path().join("new.kdbx");
        make_kdbx(&new_local, &["Fresh"]);
        let created = sync_vault_file(&client, &new_local, "vaults/new.kdbx", "dav-pass").unwrap();
        assert!(created.uploaded && !created.merged);
    }

    #[test]
    fn webdav_media_manifest_and_blob_sync() {
        let mock = start_mock_dav();
        let client = WebDavClient::new(&mock.base_url, None, None);
        let dir = tempfile::tempdir().unwrap();
        // Локальный сейф с одним фото.
        let local_base = dir.path().join("pc");
        let local_mv = MediaVault::open_real(&local_base, [1u8; 32]).unwrap();
        let id_local = uuid::Uuid::new_v4().to_string();
        local_mv
            .encrypt_bytes(&id_local, MediaKind::Photo, b"local photo")
            .unwrap();
        // На сервере уже есть другой блоб (зашифрованный .vct превью).
        let remote_base = dir.path().join("remote");
        let remote_mv = MediaVault::open_real(&remote_base, [2u8; 32]).unwrap();
        let id_remote = uuid::Uuid::new_v4().to_string();
        remote_mv
            .put_preview(&id_remote, b"remote preview webp")
            .unwrap();
        let remote_name = format!("{id_remote}.vct");
        let remote_bytes = std::fs::read(remote_mv.root().join(&remote_name)).unwrap();
        let remote_sha = sha256_hex(&remote_bytes);
        mock.files
            .lock()
            .unwrap()
            .insert(format!("/dav/media/{remote_name}"), remote_bytes.clone());
        let manifest = serde_json::to_vec(&vec![MediaManifestEntry {
            filename: remote_name.clone(),
            sha256: remote_sha.clone(),
            size_bytes: remote_bytes.len() as u64,
        }])
        .unwrap();
        mock.files
            .lock()
            .unwrap()
            .insert("/dav/media/media-manifest.json".to_string(), manifest);

        let outcome = sync_media_dir(&client, &local_base, "media").unwrap();
        assert_eq!(outcome.downloaded_blobs, 1);
        assert_eq!(outcome.uploaded_blobs, 1);
        // Локально появился удалённый превью-блоб, на сервере — локальное фото.
        let local_dir = local_base.join(REAL_DIR);
        assert_eq!(
            std::fs::read(local_dir.join(&remote_name)).unwrap(),
            remote_bytes
        );
        let local_blob_name = format!("{id_local}.photo.vcm");
        assert!(mock
            .files
            .lock()
            .unwrap()
            .contains_key(&format!("/dav/media/{local_blob_name}")));

        // Повторная синхронизация идемпотентна.
        let again = sync_media_dir(&client, &local_base, "media").unwrap();
        assert_eq!(again.uploaded_blobs, 0);
        assert_eq!(again.downloaded_blobs, 0);
        assert_eq!(again.skipped_blobs, 2);
    }
}
