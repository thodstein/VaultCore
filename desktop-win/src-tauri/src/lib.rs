//! VaultCore Windows Desktop — Tauri 2 backend.
//! Прямое подключение `core-rust` (KDBX 4.1, merge, OCR-парсер, Медиа-сейф `.vcm`, sync-протокол).

mod bt_rfcomm;
mod importer;
mod loopback;
mod p2p_iroh;
mod security;
mod sync_server;
mod webdav;

use base64::Engine;
use core_rust::audit::audit_vault as core_audit_vault;
use core_rust::generator::{
    generate_passphrase as core_generate_passphrase, generate_password as core_generate_password,
    passphrase_entropy_bits as core_passphrase_entropy_bits,
    password_entropy_bits as core_password_entropy_bits, PassphraseLanguage, PassphraseOptions,
    PasswordOptions,
};
use core_rust::kdbx::{
    decoy_path_for, EntryInput, EntryView, GroupView, HistoryView, Vault, VaultInfo,
};
use core_rust::media_vault::{import_file, MediaKind, MediaVault, StorageStats, VcmMeta};
use core_rust::ocr_parser::{parse_ocr_text, OcrCandidate};
use core_rust::schema::*;
use core_rust::sync_backup::{self, FileWatcher};
use core_rust::sync_peers::{PeerRegistry, TransportReachability};
use core_rust::totp::parse_otpauth;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct VaultState {
    vault: Vault,
    path: PathBuf,
    /// Исходный путь основной базы (для Duress-файла и синхронизации).
    requested_path: PathBuf,
    is_decoy: bool,
    #[allow(dead_code)]
    password: Zeroizing<String>,
}

#[derive(Default)]
struct AppState {
    vault: Mutex<Option<VaultState>>,
    media: Mutex<Option<Arc<MediaVault>>>,
    loopback: Mutex<Option<loopback::LoopbackServer>>,
    sync_server: Mutex<Option<sync_server::RunningSyncServer>>,
    bt_server: Mutex<Option<bt_rfcomm::BtRfcommServer>>,
    file_watcher: Mutex<Option<FileWatcher>>,
    iroh_node: Mutex<Option<p2p_iroh::RunningIrohNode>>,
}

/// Каталог данных приложения (`%LOCALAPPDATA%\VaultCore`).
fn app_data_dir() -> PathBuf {
    std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("VaultCore")
}

fn default_peers_path() -> PathBuf {
    app_data_dir().join("trusted_peers.json")
}

fn bt_secret_hex() -> Result<String, String> {
    let path = app_data_dir().join("bt-identity.hex");
    if let Ok(existing) = std::fs::read_to_string(&path) {
        let s = existing.trim().to_string();
        if s.len() == 64 && hex::decode(&s).map(|b| b.len() == 32).unwrap_or(false) {
            return Ok(s);
        }
    }
    let identity = core_rust::sync_bt_frame::BtIdentity::generate().map_err(err)?;
    let secret = hex::encode(identity.secret_bytes().as_ref());
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(err)?;
    }
    std::fs::write(&path, &secret).map_err(err)?;
    Ok(secret)
}

type CmdResult<T> = Result<T, String>;

fn err<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct EntryPayload {
    #[serde(default)]
    title: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    notes: String,
    #[serde(default)]
    otp: String,
    #[serde(default = "default_type")]
    entry_type: String,
    #[serde(default)]
    group_path: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    favorite: bool,
    #[serde(default)]
    extra: BTreeMap<String, String>,
}

fn default_type() -> String {
    "login".to_string()
}

impl EntryPayload {
    fn into_input(self) -> EntryInput {
        let mut fields = BTreeMap::new();
        fields.insert(F_TITLE.to_string(), self.title);
        if !self.username.is_empty() {
            fields.insert(F_USERNAME.to_string(), self.username);
        }
        if !self.password.is_empty() {
            fields.insert(F_PASSWORD.to_string(), self.password);
        }
        if !self.url.is_empty() {
            fields.insert(F_URL.to_string(), self.url);
        }
        if !self.notes.is_empty() {
            fields.insert(F_NOTES.to_string(), self.notes);
        }
        if !self.otp.is_empty() {
            fields.insert(F_OTP.to_string(), self.otp);
        }
        for (k, v) in self.extra {
            if !v.is_empty() {
                fields.insert(k, v);
            }
        }
        EntryInput {
            fields,
            tags: self.tags,
            group_path: self.group_path,
            group_uuid: None,
            uuid: None,
            entry_type: Some(self.entry_type),
            favorite: self.favorite,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct GenResponse {
    value: String,
    entropy_bits: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TotpResponse {
    code: String,
    remaining: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct OcrImageResponse {
    text: String,
    candidates: Vec<OcrCandidate>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct MediaItem {
    id: String,
    kind: String,
    original_size: u64,
    file_size: u64,
    created_at: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct StreamInfo {
    url: String,
    token: String,
    port: u16,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct TransportDecision {
    device_id: String,
    transport: Option<String>,
    media_transport: Option<String>,
    error: Option<String>,
}

fn with_vault<T>(
    state: &tauri::State<'_, AppState>,
    f: impl FnOnce(&mut VaultState) -> CmdResult<T>,
) -> CmdResult<T> {
    let mut guard = state
        .vault
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    let vs = guard
        .as_mut()
        .ok_or_else(|| "хранилище не открыто".to_string())?;
    f(vs)
}

fn media_kind_of(vault: &MediaVault, id: &str) -> &'static str {
    if vault.root().join(format!("{id}.photo.vcm")).exists() {
        "photo"
    } else if vault.root().join(format!("{id}.video.vcm")).exists() {
        "video"
    } else {
        "other"
    }
}

// ===================== Хранилище =====================

#[tauri::command]
fn vault_create(
    _state: tauri::State<'_, AppState>,
    path: String,
    password: String,
) -> CmdResult<()> {
    let vault = Vault::create(
        &path,
        &password,
        None,
        core_rust::kdbx::CipherChoice::Aes256Cbc,
        Default::default(),
    )
    .map_err(err)?;
    vault.save_atomic().map_err(err)?;
    Ok(())
}

#[tauri::command]
fn vault_open(
    state: tauri::State<'_, AppState>,
    path: String,
    password: String,
) -> CmdResult<VaultInfo> {
    let requested = PathBuf::from(&path);
    let (vault, opened_path, is_decoy) = match Vault::open(&path, &password, None) {
        Ok(v) => (v, requested.clone(), false),
        Err(real_err) => {
            let decoy = decoy_path_for(&requested);
            if decoy.is_file() {
                match Vault::open(&decoy, &password, None) {
                    Ok(v) => (v, decoy, true),
                    Err(_) => return Err(err(real_err)),
                }
            } else {
                return Err(err(real_err));
            }
        }
    };
    let info = vault.info();
    let mut guard = state
        .vault
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = Some(VaultState {
        vault,
        path: opened_path,
        requested_path: requested,
        is_decoy,
        password: Zeroizing::new(password),
    });
    Ok(info)
}

#[tauri::command]
fn vault_lock(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    if let Ok(mut guard) = state.vault.lock() {
        *guard = None;
    }
    if let Ok(mut lb) = state.loopback.lock() {
        *lb = None;
    }
    if let Ok(mut media) = state.media.lock() {
        *media = None;
    }
    Ok(())
}

#[tauri::command]
fn vault_status(state: tauri::State<'_, AppState>) -> bool {
    state.vault.lock().map(|g| g.is_some()).unwrap_or(false)
}

#[tauri::command]
fn vault_info(state: tauri::State<'_, AppState>) -> CmdResult<VaultInfo> {
    with_vault(&state, |vs| Ok(vs.vault.info()))
}

#[tauri::command]
fn list_entries(state: tauri::State<'_, AppState>) -> CmdResult<Vec<EntryView>> {
    with_vault(&state, |vs| Ok(vs.vault.list_entries()))
}

#[tauri::command]
fn list_groups(state: tauri::State<'_, AppState>) -> CmdResult<Vec<GroupView>> {
    with_vault(&state, |vs| Ok(vs.vault.list_groups()))
}

#[tauri::command]
fn search_entries(state: tauri::State<'_, AppState>, query: String) -> CmdResult<Vec<EntryView>> {
    with_vault(&state, |vs| Ok(vs.vault.search(&query)))
}

#[tauri::command]
fn create_entry(state: tauri::State<'_, AppState>, payload: EntryPayload) -> CmdResult<EntryView> {
    let input = payload.into_input();
    with_vault(&state, |vs| {
        let view = vs.vault.create_entry(&input).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        Ok(view)
    })
}

#[tauri::command]
fn update_entry(
    state: tauri::State<'_, AppState>,
    uuid: String,
    payload: EntryPayload,
) -> CmdResult<EntryView> {
    let input = payload.into_input();
    with_vault(&state, |vs| {
        let view = vs.vault.update_entry(&uuid, &input).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        Ok(view)
    })
}

#[tauri::command]
fn delete_entry(state: tauri::State<'_, AppState>, uuid: String) -> CmdResult<()> {
    with_vault(&state, |vs| {
        vs.vault.delete_entry(&uuid).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        Ok(())
    })
}

#[tauri::command]
fn entry_history(state: tauri::State<'_, AppState>, uuid: String) -> CmdResult<Vec<HistoryView>> {
    with_vault(&state, |vs| vs.vault.entry_history(&uuid).map_err(err))
}

#[tauri::command]
fn totp_code(uri: String, unix_time: u64) -> CmdResult<TotpResponse> {
    let auth = parse_otpauth(&uri).map_err(err)?;
    let code = auth.code_at(unix_time).map_err(err)?;
    Ok(TotpResponse {
        code,
        remaining: auth.remaining_seconds(unix_time),
    })
}

#[tauri::command]
fn generate_password(
    length: u32,
    symbols: bool,
    digits: bool,
    avoid_ambiguous: bool,
) -> CmdResult<GenResponse> {
    let opts = PasswordOptions {
        length: length.clamp(4, 256) as usize,
        symbols,
        digits,
        avoid_ambiguous,
        ..Default::default()
    };
    let entropy_bits = core_password_entropy_bits(&opts);
    let value = core_generate_password(&opts).map_err(err)?;
    Ok(GenResponse {
        value: value.to_string(),
        entropy_bits,
    })
}

#[tauri::command]
fn generate_passphrase(
    words: u32,
    russian: bool,
    separator: String,
    include_number: bool,
) -> CmdResult<GenResponse> {
    let opts = PassphraseOptions {
        words: words.clamp(3, 24) as usize,
        separator: if separator.is_empty() {
            "-".into()
        } else {
            separator
        },
        language: if russian {
            PassphraseLanguage::Russian
        } else {
            PassphraseLanguage::English
        },
        capitalize: false,
        include_number,
    };
    let entropy_bits = core_passphrase_entropy_bits(&opts);
    let value = core_generate_passphrase(&opts).map_err(err)?;
    Ok(GenResponse {
        value: value.to_string(),
        entropy_bits,
    })
}

#[tauri::command]
fn audit_vault(state: tauri::State<'_, AppState>) -> CmdResult<serde_json::Value> {
    with_vault(&state, |vs| {
        let report = core_audit_vault(&vs.vault.list_entries(), core_rust::audit::now_naive_utc());
        serde_json::to_value(report).map_err(err)
    })
}

#[tauri::command]
fn merge_vault(
    state: tauri::State<'_, AppState>,
    path: String,
    password: String,
) -> CmdResult<String> {
    with_vault(&state, |vs| {
        let stats = vs.vault.merge_file(&path, &password, None).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        serde_json::to_string(&stats).map_err(err)
    })
}

#[tauri::command]
fn import_files(
    state: tauri::State<'_, AppState>,
    paths: Vec<String>,
    group_path: Vec<String>,
) -> CmdResult<importer::ImportSummary> {
    with_vault(&state, |vs| {
        Ok(importer::import_files(&mut vs.vault, &paths, &group_path))
    })
}

// ===================== OCR =====================

#[tauri::command]
fn parse_ocr(text: String) -> Vec<OcrCandidate> {
    parse_ocr_text(&text).candidates
}

#[tauri::command]
fn ocr_image(base64_image: String) -> CmdResult<OcrImageResponse> {
    let raw = base64_image
        .split_once(',')
        .map(|(_, b)| b)
        .unwrap_or(base64_image.as_str());
    let data = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| format!("base64: {e}"))?;
    let text = security::ocr_image_bytes(&data)?;
    let candidates = parse_ocr_text(&text).candidates;
    Ok(OcrImageResponse { text, candidates })
}

// ===================== Быстрая разблокировка =====================

#[tauri::command]
fn quick_unlock_enable(state: tauri::State<'_, AppState>, password: String) -> CmdResult<()> {
    let path = with_vault(&state, |vs| Ok(vs.path.to_string_lossy().to_string()))?;
    security::enable_quick_unlock(&path, &password)
}

#[tauri::command]
fn quick_unlock_available() -> bool {
    security::quick_unlock_available()
}

#[tauri::command]
fn quick_unlock(state: tauri::State<'_, AppState>, path: String) -> CmdResult<VaultInfo> {
    security::hello_gate()?;
    let password = security::load_quick_unlock(&path)?;
    let requested = PathBuf::from(&path);
    let (vault, opened_path, is_decoy) = match Vault::open(&path, &password, None) {
        Ok(v) => (v, requested.clone(), false),
        Err(real_err) => {
            let decoy = decoy_path_for(&requested);
            if decoy.is_file() {
                match Vault::open(&decoy, &password, None) {
                    Ok(v) => (v, decoy, true),
                    Err(_) => return Err(err(real_err)),
                }
            } else {
                return Err(err(real_err));
            }
        }
    };
    let info = vault.info();
    let mut guard = state
        .vault
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = Some(VaultState {
        vault,
        path: opened_path,
        requested_path: requested,
        is_decoy,
        password,
    });
    Ok(info)
}

#[tauri::command]
fn quick_unlock_disable() {
    security::disable_quick_unlock();
}

#[tauri::command]
fn secure_window(window: tauri::WebviewWindow) -> bool {
    match window.hwnd() {
        Ok(hwnd) => security::exclude_from_capture(hwnd.0 as isize).is_ok(),
        Err(_) => false,
    }
}

#[tauri::command]
fn copy_sensitive(value: String, clear_after_sec: u64) -> CmdResult<String> {
    security::copy_sensitive(&value, clear_after_sec)
}

// ===================== Медиа-сейф =====================

#[tauri::command]
fn media_open(state: tauri::State<'_, AppState>, vault_key_hex: String) -> CmdResult<()> {
    let bytes = hex::decode(vault_key_hex.trim()).map_err(|e| format!("hex ключа: {e}"))?;
    if bytes.len() != 32 {
        return Err("ключ Медиа-сейфа должен быть 32 байта (64 hex-символа)".into());
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    let (base, is_decoy) = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        let is_decoy = guard.as_ref().map(|vs| vs.is_decoy).unwrap_or(false);
        let base = guard
            .as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        (base, is_decoy)
    };
    let mv = MediaVault::open_profile(&base, if is_decoy { "decoy" } else { "real" }, key)
        .map_err(err)?;
    let mut guard = state
        .media
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = Some(Arc::new(mv));
    Ok(())
}

#[tauri::command]
fn media_import(
    state: tauri::State<'_, AppState>,
    path: String,
    kind: String,
) -> CmdResult<MediaItem> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    let id = uuid::Uuid::new_v4().to_string();
    let kind_enum = match kind.as_str() {
        "photo" => MediaKind::Photo,
        "video" => MediaKind::Video,
        _ => MediaKind::Other,
    };
    let meta = import_file(&mv, &id, kind_enum, std::path::Path::new(&path)).map_err(err)?;
    Ok(MediaItem {
        id: meta.id,
        kind,
        original_size: meta.original_size,
        file_size: meta.file_size,
        created_at: meta.created_at,
    })
}

#[tauri::command]
fn media_list(state: tauri::State<'_, AppState>) -> CmdResult<Vec<MediaItem>> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    let metas: Vec<VcmMeta> = mv.list_media().map_err(err)?;
    Ok(metas
        .into_iter()
        .map(|m| MediaItem {
            kind: media_kind_of(&mv, &m.id).to_string(),
            id: m.id,
            original_size: m.original_size,
            file_size: m.file_size,
            created_at: m.created_at,
        })
        .collect())
}

#[tauri::command]
fn media_stats(state: tauri::State<'_, AppState>) -> CmdResult<StorageStats> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    mv.storage_stats().map_err(err)
}

#[tauri::command]
fn media_clear_previews(state: tauri::State<'_, AppState>) -> CmdResult<usize> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    mv.clear_previews().map_err(err)
}

#[tauri::command]
fn media_stream_start(state: tauri::State<'_, AppState>, id: String) -> CmdResult<StreamInfo> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    let mut lb_guard = state
        .loopback
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    // Останавливаем предыдущий поток.
    *lb_guard = None;
    let server = loopback::start_loopback(mv, id)?;
    let info = StreamInfo {
        url: server.url.clone(),
        token: server.token.clone(),
        port: server.port,
    };
    *lb_guard = Some(server);
    Ok(info)
}

#[tauri::command]
fn media_stream_stop(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let mut lb_guard = state
        .loopback
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *lb_guard = None;
    Ok(())
}

#[tauri::command]
fn media_export(state: tauri::State<'_, AppState>, id: String, dest_path: String) -> CmdResult<()> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    let meta = mv.meta(&id).map_err(err)?;
    let mut out = std::fs::File::create(&dest_path).map_err(err)?;
    mv.decrypt_to_writer(&id, 0, meta.original_size as usize, &mut out)
        .map_err(err)?;
    Ok(())
}

#[tauri::command]
fn media_remove(state: tauri::State<'_, AppState>, id: String) -> CmdResult<()> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    mv.remove(&id).map_err(err)
}

// ===================== Синхронизация: реестр устройств =====================

#[tauri::command]
fn peers_load(path: String) -> CmdResult<PeerRegistry> {
    PeerRegistry::load(&path).map_err(err)
}

#[tauri::command]
fn peers_save(path: String, registry: PeerRegistry) -> CmdResult<()> {
    registry.save(&path).map_err(err)
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn peers_test_plan(
    path: String,
    vault_name: String,
    wifi: bool,
    bluetooth: bool,
    vpn: bool,
    webdav: bool,
    iroh: bool,
) -> CmdResult<Vec<TransportDecision>> {
    let registry = PeerRegistry::load(&path).map_err(err)?;
    let reach = TransportReachability {
        wifi,
        bluetooth,
        vpn,
        webdav,
        iroh,
    };
    let mut out = Vec::new();
    for peer in registry.effective_peers() {
        if !PeerRegistry::peer_syncs_vault(peer, &vault_name) {
            continue;
        }
        let kdbx = registry.select_transport(peer, None, false, reach);
        let media = if peer.sync_media {
            registry.select_transport(peer, None, true, reach).ok()
        } else {
            None
        };
        out.push(TransportDecision {
            device_id: peer.device_id.clone(),
            transport: kdbx.as_ref().ok().map(|t| format!("{t:?}")),
            media_transport: media.map(|t| format!("{t:?}")),
            error: kdbx.err().map(|e| e.to_string()),
        });
    }
    Ok(out)
}

// ===================== Duress, синхронизация, бэкапы, FileWatcher, USB =====================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct BtServerInfo {
    channel: u8,
    service_uuid: String,
    secret_fingerprint: String,
}

#[tauri::command]
fn vault_is_decoy(state: tauri::State<'_, AppState>) -> bool {
    state
        .vault
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|vs| vs.is_decoy))
        .unwrap_or(false)
}

#[tauri::command]
fn vault_create_decoy(state: tauri::State<'_, AppState>, password: String) -> CmdResult<String> {
    if password.is_empty() {
        return Err("пароль ложной базы не может быть пустым".into());
    }
    let requested = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        let vs = guard
            .as_ref()
            .ok_or_else(|| "хранилище не открыто".to_string())?;
        if vs.is_decoy {
            return Err("нельзя создать ложную базу из ложной базы".into());
        }
        vs.requested_path.clone()
    };
    let decoy_path = decoy_path_for(&requested);
    let vault = Vault::create(
        &decoy_path,
        &password,
        None,
        core_rust::kdbx::CipherChoice::Aes256Cbc,
        Default::default(),
    )
    .map_err(err)?;
    vault.save_atomic().map_err(err)?;
    Ok(decoy_path.to_string_lossy().to_string())
}

#[tauri::command]
fn vault_remove_decoy(state: tauri::State<'_, AppState>) -> CmdResult<bool> {
    let requested = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .as_ref()
            .map(|vs| vs.requested_path.clone())
            .ok_or_else(|| "хранилище не открыто".to_string())?
    };
    let decoy = decoy_path_for(&requested);
    if decoy.is_file() {
        std::fs::remove_file(&decoy).map_err(err)?;
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
fn default_peers_path_cmd() -> String {
    default_peers_path().to_string_lossy().to_string()
}

#[tauri::command]
fn sync_server_start(
    state: tauri::State<'_, AppState>,
    port: Option<u16>,
) -> CmdResult<sync_server::SyncServerInfo> {
    let mut guard = state
        .sync_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    if let Some(running) = guard.as_ref() {
        return Ok(running.state_summary());
    }
    let base_dir = {
        let v = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        v.as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| app_data_dir().join("vaults"))
    };
    let device_id = device_id();
    let device_name = format!(
        "{} (VaultCore)",
        std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into())
    );
    let cfg = sync_server::SyncServerConfig {
        store_root: base_dir.clone(),
        media_base: base_dir,
        peers_path: default_peers_path(),
        identity_dir: app_data_dir().join("sync-identity"),
        device_id,
        device_name,
        port: port.unwrap_or(core_rust::sync_peers::DEFAULT_LAN_PORT),
        advertise_mdns: true,
    };
    let running = sync_server::start_sync_server(cfg)?;
    let info = running.state_summary();
    *guard = Some(running);
    Ok(info)
}

fn device_id() -> String {
    let path = app_data_dir().join("device-id.txt");
    if let Ok(s) = std::fs::read_to_string(&path) {
        let t = s.trim().to_string();
        if !t.is_empty() {
            return t;
        }
    }
    let id = format!(
        "win-{}-{}",
        std::env::var("COMPUTERNAME")
            .unwrap_or_else(|_| "pc".into())
            .to_lowercase(),
        uuid::Uuid::new_v4().simple()
    );
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::write(&path, &id);
    id
}

#[tauri::command]
fn sync_server_stop(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let mut guard = state
        .sync_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
fn sync_server_status(
    state: tauri::State<'_, AppState>,
) -> CmdResult<Option<sync_server::SyncServerInfo>> {
    let guard = state
        .sync_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    Ok(guard.as_ref().map(|r| r.state_summary()))
}

#[tauri::command]
fn sync_pairing_qr(
    state: tauri::State<'_, AppState>,
    vault_uuid: String,
    vpn_host: Option<String>,
) -> CmdResult<sync_server::PairingInfo> {
    let guard = state
        .sync_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    let running = guard
        .as_ref()
        .ok_or_else(|| "сервер синхронизации не запущен".to_string())?;
    Ok(running.issue_pairing(&vault_uuid, vpn_host.as_deref()))
}

#[tauri::command]
fn webdav_sync_vault(
    state: tauri::State<'_, AppState>,
    url: String,
    username: Option<String>,
    password: Option<String>,
    remote_rel: Option<String>,
) -> CmdResult<webdav::WebDavVaultOutcome> {
    let (vault_path, master_pw) = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        let vs = guard
            .as_ref()
            .ok_or_else(|| "хранилище не открыто".to_string())?;
        (vs.path.clone(), vs.password.clone())
    };
    let client = webdav::WebDavClient::new(&url, username.as_deref(), password.as_deref());
    let rel = remote_rel
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "vaults/vault.kdbx".to_string());
    webdav::sync_vault_file(&client, &vault_path, &rel, &master_pw)
}

#[tauri::command]
fn webdav_sync_media(
    state: tauri::State<'_, AppState>,
    url: String,
    username: Option<String>,
    password: Option<String>,
    remote_dir: Option<String>,
) -> CmdResult<webdav::WebDavMediaOutcome> {
    let media_base = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| app_data_dir().join("vaults"))
    };
    let client = webdav::WebDavClient::new(&url, username.as_deref(), password.as_deref());
    let dir = remote_dir
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "media".to_string());
    webdav::sync_media_dir(&client, &media_base, &dir)
}

#[tauri::command]
fn bt_server_start(
    state: tauri::State<'_, AppState>,
    expected_client_fp: String,
) -> CmdResult<BtServerInfo> {
    let mut guard = state
        .bt_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    if let Some(s) = guard.as_ref() {
        let secret = bt_secret_hex()?;
        let identity = core_rust::sync_bt_frame::BtIdentity::from_secret_bytes(
            <[u8; 32]>::try_from(hex::decode(&secret).map_err(err)?.as_slice()).map_err(err)?,
        );
        return Ok(BtServerInfo {
            channel: s.channel,
            service_uuid: core_rust::sync_peers::BT_SPP_SERVICE_UUID.to_string(),
            secret_fingerprint: identity.cert_sha256(),
        });
    }
    let base_dir = {
        let v = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        v.as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| app_data_dir().join("vaults"))
    };
    let secret_hex = bt_secret_hex()?;
    let cfg = bt_rfcomm::BtServerConfig {
        identity_secret_hex: secret_hex.clone(),
        expected_client_fp,
        store_root: base_dir.clone(),
        media_base: base_dir,
        service_name: "VaultCoreSync".into(),
    };
    let server = bt_rfcomm::start_bt_rfcomm_server(cfg)?;
    let identity = core_rust::sync_bt_frame::BtIdentity::from_secret_bytes(
        <[u8; 32]>::try_from(hex::decode(&secret_hex).map_err(err)?.as_slice()).map_err(err)?,
    );
    let info = BtServerInfo {
        channel: server.channel,
        service_uuid: core_rust::sync_peers::BT_SPP_SERVICE_UUID.to_string(),
        secret_fingerprint: identity.cert_sha256(),
    };
    *guard = Some(server);
    Ok(info)
}

#[tauri::command]
fn bt_server_stop(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let mut guard = state
        .bt_server
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
fn bt_client_sync(
    state: tauri::State<'_, AppState>,
    mac: String,
    expected_peer_fp: String,
    remote_vault: Option<String>,
) -> CmdResult<String> {
    let vault_name = remote_vault
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "vault.kdbx".to_string());
    let secret_hex = bt_secret_hex()?;
    #[cfg(windows)]
    {
        let client = bt_rfcomm::BtRfcommClient::connect(&mac)?;
        let mut session = client.handshake(&secret_hex, &expected_peer_fp)?;
        let status = session.status(&vault_name).map_err(err)?;
        let (_etag, remote_bytes) = session.pull(&vault_name).map_err(err)?;
        let (local_bytes, password) = {
            let mut guard = state
                .vault
                .lock()
                .map_err(|_| "блокировка состояния".to_string())?;
            let vs = guard
                .as_mut()
                .ok_or_else(|| "хранилище не открыто".to_string())?;
            vs.vault.merge_bytes(&remote_bytes).map_err(err)?;
            vs.vault.save_atomic().map_err(err)?;
            (
                vs.vault.to_kdbx_bytes().map_err(err)?.to_vec(),
                vs.password.to_string(),
            )
        };
        let _ = password;
        let mut etag = status.etag_sha256;
        for _ in 0..3 {
            match session
                .push(&vault_name, &etag, &local_bytes)
                .map_err(err)?
            {
                core_rust::sync_bt_session::BtPushOutcome::Ok { new_etag } => {
                    return Ok(serde_json::json!({
                        "ok": true,
                        "vault": vault_name,
                        "new_etag": new_etag
                    })
                    .to_string());
                }
                core_rust::sync_bt_session::BtPushOutcome::Conflict { current_etag } => {
                    let (_e, latest) = session.pull(&vault_name).map_err(err)?;
                    {
                        let mut guard = state
                            .vault
                            .lock()
                            .map_err(|_| "блокировка состояния".to_string())?;
                        let vs = guard
                            .as_mut()
                            .ok_or_else(|| "хранилище не открыто".to_string())?;
                        vs.vault.merge_bytes(&latest).map_err(err)?;
                        vs.vault.save_atomic().map_err(err)?;
                    }
                    etag = current_etag;
                }
            }
        }
        Err("Bluetooth: не удалось разрешить конфликт push".into())
    }
    #[cfg(not(windows))]
    {
        let _ = (state, mac, expected_peer_fp, secret_hex);
        Err("Bluetooth RFCOMM доступен только на Windows".into())
    }
}

#[tauri::command]
fn backup_now(
    state: tauri::State<'_, AppState>,
    target_dir: String,
    max_copies: Option<usize>,
) -> CmdResult<sync_backup::BackupReport> {
    let (vault_path, media_base) = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        let vs = guard
            .as_ref()
            .ok_or_else(|| "хранилище не открыто".to_string())?;
        (
            vs.path.clone(),
            vs.path
                .parent()
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| PathBuf::from(".")),
        )
    };
    sync_backup::backup_all(
        &vault_path,
        &media_base,
        Path::new(&target_dir),
        max_copies.unwrap_or(10),
    )
    .map_err(err)
}

#[tauri::command]
fn adb_reverse_enable(serial: Option<String>) -> CmdResult<String> {
    sync_backup::enable_adb_reverse(serial.as_deref()).map_err(err)
}

#[tauri::command]
fn file_watcher_poll(state: tauri::State<'_, AppState>, folder: String) -> CmdResult<Vec<String>> {
    let mut guard = state
        .file_watcher
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    let need_new = guard
        .as_ref()
        .map(|w| w.folder() != Path::new(&folder))
        .unwrap_or(true);
    if need_new {
        *guard = Some(FileWatcher::new(&folder));
    }
    guard
        .as_mut()
        .ok_or_else(|| "FileWatcher не инициализирован".to_string())?
        .poll()
        .map_err(err)
}

// ===================== P2P QUIC (iroh) =====================

#[tauri::command]
fn iroh_node_info(state: tauri::State<'_, AppState>) -> CmdResult<p2p_iroh::IrohNodeInfo> {
    if let Ok(guard) = state.iroh_node.lock() {
        if let Some(node) = guard.as_ref() {
            return Ok(node.info());
        }
    }
    let secret = p2p_iroh::load_or_create_secret_hex(&app_data_dir())?;
    let node_id = p2p_iroh::node_id_from_secret(&secret)?;
    Ok(p2p_iroh::IrohNodeInfo {
        running: false,
        node_id,
    })
}

#[tauri::command]
fn iroh_node_start(state: tauri::State<'_, AppState>) -> CmdResult<p2p_iroh::IrohNodeInfo> {
    let mut guard = state
        .iroh_node
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    if let Some(node) = guard.as_ref() {
        return Ok(node.info());
    }
    let base_dir = {
        let v = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        v.as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| app_data_dir().join("vaults"))
    };
    let secret = p2p_iroh::load_or_create_secret_hex(&app_data_dir())?;
    let node = p2p_iroh::start_iroh_node(secret, base_dir.clone(), base_dir, default_peers_path())?;
    let info = node.info();
    *guard = Some(node);
    Ok(info)
}

#[tauri::command]
fn iroh_node_stop(state: tauri::State<'_, AppState>) -> CmdResult<()> {
    let mut guard = state
        .iroh_node
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = None;
    Ok(())
}

#[tauri::command]
fn iroh_sync_vault(
    state: tauri::State<'_, AppState>,
    peer_node_id: String,
    remote_vault: Option<String>,
) -> CmdResult<String> {
    let vault_name = remote_vault
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "vault.kdbx".to_string());
    if vault_name.contains('/') || vault_name.contains('\\') || vault_name.contains("..") {
        return Err("недопустимое имя базы".into());
    }
    let secret = p2p_iroh::load_or_create_secret_hex(&app_data_dir())?;
    let client = p2p_iroh::IrohClient::connect(&secret, &peer_node_id)?;
    let mut merged = 0u32;

    let status = client.request(
        "GET",
        &format!("/api/v1/status?vault={vault_name}"),
        BTreeMap::new(),
        Vec::new(),
    )?;
    let mut etag = if status.status == 200 {
        let j: serde_json::Value = serde_json::from_slice(&status.body).map_err(err)?;
        j.get("etag_sha256")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    } else if status.status == 404 {
        "new".to_string()
    } else {
        return Err(format!(
            "iroh status HTTP {}: {}",
            status.status,
            String::from_utf8_lossy(&status.body)
        ));
    };

    if etag != "new" {
        let pull = client.request(
            "GET",
            &format!("/api/v1/pull?vault={vault_name}"),
            BTreeMap::new(),
            Vec::new(),
        )?;
        if pull.status == 200 {
            let local = {
                let mut g = state
                    .vault
                    .lock()
                    .map_err(|_| "блокировка состояния".to_string())?;
                let vs = g
                    .as_mut()
                    .ok_or_else(|| "хранилище не открыто".to_string())?;
                let local_bytes = vs.vault.to_kdbx_bytes().map_err(err)?.to_vec();
                if core_rust::crypto::sha256_hex(&local_bytes)
                    != core_rust::crypto::sha256_hex(&pull.body)
                {
                    let st = vs.vault.merge_bytes(&pull.body).map_err(err)?;
                    vs.vault.save_atomic().map_err(err)?;
                    merged += st.entries_added as u32 + st.entries_updated as u32;
                }
                vs.vault.to_kdbx_bytes().map_err(err)?.to_vec()
            };
            let _ = local;
        }
    }

    for _ in 0..4 {
        let local = {
            let g = state
                .vault
                .lock()
                .map_err(|_| "блокировка состояния".to_string())?;
            let vs = g
                .as_ref()
                .ok_or_else(|| "хранилище не открыто".to_string())?;
            vs.vault.to_kdbx_bytes().map_err(err)?.to_vec()
        };
        let mut headers = BTreeMap::new();
        headers.insert("If-Match".to_string(), etag.clone());
        let push = client.request(
            "POST",
            &format!("/api/v1/push?vault={vault_name}"),
            headers,
            local,
        )?;
        if push.status == 200 {
            let j: serde_json::Value = serde_json::from_slice(&push.body).unwrap_or_default();
            return Ok(serde_json::json!({
                "ok": true,
                "transport": "p2p_quic_iroh",
                "vault": vault_name,
                "merged_entries": merged,
                "new_etag": j.get("new_etag").and_then(|v| v.as_str()).unwrap_or(""),
            })
            .to_string());
        }
        if push.status != 409 {
            return Err(format!(
                "iroh push HTTP {}: {}",
                push.status,
                String::from_utf8_lossy(&push.body)
            ));
        }
        let conflict: serde_json::Value = serde_json::from_slice(&push.body).unwrap_or_default();
        etag = conflict
            .get("current_etag")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let pull = client.request(
            "GET",
            &format!("/api/v1/pull?vault={vault_name}"),
            BTreeMap::new(),
            Vec::new(),
        )?;
        if pull.status != 200 {
            return Err(format!("iroh pull после 409: HTTP {}", pull.status));
        }
        let mut g = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        let vs = g
            .as_mut()
            .ok_or_else(|| "хранилище не открыто".to_string())?;
        let st = vs.vault.merge_bytes(&pull.body).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        merged += st.entries_added as u32 + st.entries_updated as u32;
    }
    Err("iroh: не удалось разрешить конфликт за 4 попытки".into())
}

/// Запуск приложения Tauri.
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            vault_create,
            vault_open,
            vault_lock,
            vault_status,
            vault_info,
            list_entries,
            list_groups,
            search_entries,
            create_entry,
            update_entry,
            delete_entry,
            entry_history,
            totp_code,
            generate_password,
            generate_passphrase,
            audit_vault,
            merge_vault,
            import_files,
            parse_ocr,
            ocr_image,
            quick_unlock_enable,
            quick_unlock_available,
            quick_unlock,
            quick_unlock_disable,
            secure_window,
            copy_sensitive,
            media_open,
            media_import,
            media_list,
            media_stats,
            media_clear_previews,
            media_stream_start,
            media_stream_stop,
            media_export,
            media_remove,
            peers_load,
            peers_save,
            peers_test_plan,
            vault_is_decoy,
            vault_create_decoy,
            vault_remove_decoy,
            default_peers_path_cmd,
            sync_server_start,
            sync_server_stop,
            sync_server_status,
            sync_pairing_qr,
            webdav_sync_vault,
            webdav_sync_media,
            bt_server_start,
            bt_server_stop,
            bt_client_sync,
            backup_now,
            adb_reverse_enable,
            file_watcher_poll,
            iroh_node_info,
            iroh_node_start,
            iroh_node_stop,
            iroh_sync_vault
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска VaultCore");
}
