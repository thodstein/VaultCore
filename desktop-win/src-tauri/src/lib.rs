//! VaultCore Windows Desktop — Tauri 2 backend.
//! Прямое подключение `core-rust` (KDBX 4.1, merge, OCR-парсер, Медиа-сейф `.vcm`, sync-протокол).

mod importer;
mod loopback;
mod security;

use base64::Engine;
use core_rust::audit::audit_vault as core_audit_vault;
use core_rust::generator::{
    generate_passphrase as core_generate_passphrase, generate_password as core_generate_password,
    passphrase_entropy_bits as core_passphrase_entropy_bits,
    password_entropy_bits as core_password_entropy_bits, PassphraseLanguage, PassphraseOptions,
    PasswordOptions,
};
use core_rust::kdbx::{EntryInput, EntryView, GroupView, HistoryView, Vault, VaultInfo};
use core_rust::media_vault::{import_file, MediaKind, MediaVault, StorageStats, VcmMeta};
use core_rust::ocr_parser::{parse_ocr_text, OcrCandidate};
use core_rust::schema::*;
use core_rust::sync_peers::{PeerRegistry, TransportReachability};
use core_rust::totp::parse_otpauth;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

struct VaultState {
    vault: Vault,
    path: PathBuf,
    #[allow(dead_code)]
    password: Zeroizing<String>,
}

#[derive(Default)]
struct AppState {
    vault: Mutex<Option<VaultState>>,
    media: Mutex<Option<Arc<MediaVault>>>,
    loopback: Mutex<Option<loopback::LoopbackServer>>,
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
    let vault = Vault::open(&path, &password, None).map_err(err)?;
    let info = vault.info();
    let mut guard = state
        .vault
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = Some(VaultState {
        vault,
        path: PathBuf::from(&path),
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
    let vault = Vault::open(&path, &password, None).map_err(err)?;
    let info = vault.info();
    let mut guard = state
        .vault
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = Some(VaultState {
        vault,
        path: PathBuf::from(&path),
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
    let base = {
        let guard = state
            .vault
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .as_ref()
            .and_then(|vs| vs.path.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let mv = MediaVault::open_real(&base, key).map_err(err)?;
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
            peers_test_plan
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска VaultCore");
}
