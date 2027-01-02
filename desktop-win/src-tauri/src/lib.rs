//! VaultCore Windows Desktop — Tauri 2 backend.
//! Прямое подключение `core-rust` (KDBX 4.1, merge, OCR-парсер, Медиа-сейф `.vcm`, sync-протокол).

mod agent_server;
mod bt_rfcomm;
mod firefox_nss;
mod importer;
mod loopback;
mod p2p_iroh;
mod security;
mod sync_server;
mod webdav;

use base64::Engine;
use core_rust::audit::audit_vault as core_audit_vault;
use core_rust::domain::registrable_domain;
use core_rust::generator::{
    generate_passphrase as core_generate_passphrase, generate_password as core_generate_password,
    passphrase_entropy_bits as core_passphrase_entropy_bits,
    password_entropy_bits as core_password_entropy_bits, PassphraseLanguage, PassphraseOptions,
    PasswordOptions,
};
use core_rust::kdbx::{
    decoy_path_for, AttachmentInfo, EntryInput, EntryView, GroupView, HistoryView, Vault, VaultInfo,
};
use core_rust::media_vault::{
    import_file, MediaKind, MediaLabels, MediaVault, StorageStats, VcmMeta,
};
use core_rust::ocr_parser::{parse_ocr_text, OcrCandidate};
use core_rust::schema::*;
use core_rust::sync_backup::{self, FileWatcher};
use core_rust::sync_peers::{PeerRegistry, TransportReachability};
use core_rust::templates::EntryTemplate;
use core_rust::totp::parse_otpauth;
use core_rust::yubikey::YubikeyOtpInfo;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tauri::Manager;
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
    vault: Arc<Mutex<Option<VaultState>>>,
    media: Mutex<Option<Arc<MediaVault>>>,
    loopback: Mutex<Option<loopback::LoopbackServer>>,
    sync_server: Mutex<Option<sync_server::RunningSyncServer>>,
    bt_server: Mutex<Option<bt_rfcomm::BtRfcommServer>>,
    file_watcher: Mutex<Option<FileWatcher>>,
    iroh_node: Mutex<Option<p2p_iroh::RunningIrohNode>>,
    agents: Mutex<Option<agent_server::AgentServer>>,
    favicons: Mutex<std::collections::HashMap<String, Option<String>>>,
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
    qr_codes: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct MediaItem {
    id: String,
    kind: String,
    original_size: u64,
    file_size: u64,
    created_at: u64,
    album: String,
    tags: Vec<String>,
    has_preview: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScreenCaptureResponse {
    width: u32,
    height: u32,
    png_base64: String,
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
    let qr_codes = security::decode_qr_bytes(&data);
    Ok(OcrImageResponse {
        text,
        candidates,
        qr_codes,
    })
}

#[tauri::command]
fn decode_qr_image(base64_image: String) -> CmdResult<Vec<String>> {
    let raw = base64_image
        .split_once(',')
        .map(|(_, b)| b)
        .unwrap_or(base64_image.as_str());
    let data = base64::engine::general_purpose::STANDARD
        .decode(raw.trim())
        .map_err(|e| format!("base64: {e}"))?;
    Ok(security::decode_qr_bytes(&data))
}

#[tauri::command]
fn capture_screen() -> CmdResult<ScreenCaptureResponse> {
    let (width, height, png) = security::capture_screen_png()?;
    Ok(ScreenCaptureResponse {
        width,
        height,
        png_base64: format!(
            "data:image/png;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(png)
        ),
    })
}

#[tauri::command]
fn shamir_split(secret: String) -> CmdResult<Vec<String>> {
    core_rust::shamir::split_text_2_of_3(&secret).map_err(err)
}

#[tauri::command]
fn shamir_combine(shares: Vec<String>) -> CmdResult<String> {
    core_rust::shamir::combine_text(&shares).map_err(err)
}

#[tauri::command]
fn hibp_check_passwords(passwords: Vec<String>) -> CmdResult<Vec<u64>> {
    let mut cache: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut out = Vec::with_capacity(passwords.len());
    for pw in passwords {
        if pw.is_empty() {
            out.push(0);
            continue;
        }
        let (prefix, suffix) = core_rust::audit::hibp_k_anonymity_prefix(&pw);
        let body = if let Some(b) = cache.get(&prefix) {
            b.clone()
        } else {
            let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
            let resp = ureq::get(&url)
                .set("User-Agent", "VaultCore")
                .set("Add-Padding", "true")
                .call()
                .map_err(|e| format!("HIBP: {e}"))?;
            let body = resp.into_string().map_err(|e| format!("HIBP: {e}"))?;
            cache.insert(prefix.clone(), body.clone());
            body
        };
        out.push(core_rust::audit::hibp_parse_range(&body, &suffix));
    }
    Ok(out)
}

#[tauri::command]
fn backup_vault_before_update(state: tauri::State<'_, AppState>) -> CmdResult<String> {
    let path = with_vault(&state, |vs| Ok(vs.path.clone()))?;
    let dir = app_data_dir().join("backups");
    std::fs::create_dir_all(&dir).map_err(err)?;
    let stamp = chrono::Local::now().format("%Y%m%d_%H%M%S");
    let dest = dir.join(format!("vault_{stamp}.kdbx"));
    std::fs::copy(&path, &dest).map_err(err)?;
    Ok(dest.to_string_lossy().to_string())
}

// ===================== Вложения KDBX =====================

#[tauri::command]
fn entry_attachments(
    state: tauri::State<'_, AppState>,
    uuid: String,
) -> CmdResult<Vec<AttachmentInfo>> {
    with_vault(&state, |vs| vs.vault.list_attachments(&uuid).map_err(err))
}

#[tauri::command]
fn entry_add_attachment(
    state: tauri::State<'_, AppState>,
    uuid: String,
    name: String,
    source_path: String,
) -> CmdResult<AttachmentInfo> {
    let data = std::fs::read(&source_path).map_err(err)?;
    let size = data.len() as u64;
    with_vault(&state, |vs| {
        vs.vault.add_attachment(&uuid, &name, &data).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        Ok(AttachmentInfo {
            name: name.clone(),
            size,
        })
    })
}

#[tauri::command]
fn entry_read_attachment(
    state: tauri::State<'_, AppState>,
    uuid: String,
    name: String,
    dest_path: String,
) -> CmdResult<usize> {
    with_vault(&state, |vs| {
        let data = vs.vault.get_attachment(&uuid, &name).map_err(err)?;
        std::fs::write(&dest_path, &data).map_err(err)?;
        Ok(data.len())
    })
}

#[tauri::command]
fn entry_remove_attachment(
    state: tauri::State<'_, AppState>,
    uuid: String,
    name: String,
) -> CmdResult<()> {
    with_vault(&state, |vs| {
        vs.vault.remove_attachment(&uuid, &name).map_err(err)?;
        vs.vault.save_atomic().map_err(err)?;
        Ok(())
    })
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
fn quick_unlock(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, AppState>,
    path: String,
) -> CmdResult<VaultInfo> {
    if let Ok(hwnd) = window.hwnd() {
        security::bring_to_foreground(hwnd.0 as isize);
    }
    let _ = window.set_focus();
    std::thread::sleep(std::time::Duration::from_millis(90));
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

fn encode_webp(img: &image::DynamicImage, quality: f32) -> CmdResult<Vec<u8>> {
    let rgba = img.to_rgba8();
    let encoder = webp::Encoder::from_rgba(rgba.as_raw(), rgba.width(), rgba.height());
    Ok(encoder.encode(quality).to_vec())
}

/// Декодировать фото, применить EXIF-ориентацию и перекодировать в WebP без метаданных
/// (EXIF/GPS удаляются), плюс превью 320×320 WebP. Возвращает (полный WebP, превью WebP).
fn process_photo_file(path: &str) -> CmdResult<(Vec<u8>, Vec<u8>)> {
    use image::ImageDecoder as _;
    let data = std::fs::read(path).map_err(err)?;
    let reader = image::ImageReader::new(std::io::Cursor::new(&data))
        .with_guessed_format()
        .map_err(|e| format!("формат фото: {e}"))?;
    let mut decoder = reader
        .into_decoder()
        .map_err(|e| format!("декодер фото: {e}"))?;
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut img = image::DynamicImage::from_decoder(decoder)
        .map_err(|e| format!("декодирование фото: {e}"))?;
    img.apply_orientation(orientation);
    if img.width() > 8192 || img.height() > 8192 {
        img = img.thumbnail(8192, 8192);
    }
    let full = encode_webp(&img, 82.0)?;
    let thumb = img.thumbnail(320, 320);
    let preview = encode_webp(&thumb, 75.0)?;
    Ok((full, preview))
}

fn media_item_of(mv: &MediaVault, meta: &VcmMeta) -> MediaItem {
    let labels = mv.get_labels(&meta.id).unwrap_or_default();
    MediaItem {
        id: meta.id.clone(),
        kind: media_kind_of(mv, &meta.id).to_string(),
        original_size: meta.original_size,
        file_size: meta.file_size,
        created_at: meta.created_at,
        album: labels.album,
        tags: labels.tags,
        has_preview: mv.root().join(format!("{}.vct", meta.id)).exists(),
    }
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
    let meta = if kind_enum == MediaKind::Photo {
        let (full_webp, preview_webp) = process_photo_file(&path)?;
        let meta = mv
            .encrypt_bytes(&id, MediaKind::Photo, &full_webp)
            .map_err(err)?;
        mv.put_preview(&id, &preview_webp).map_err(err)?;
        meta
    } else {
        import_file(&mv, &id, kind_enum, std::path::Path::new(&path)).map_err(err)?
    };
    Ok(media_item_of(&mv, &meta))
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
    Ok(metas.iter().map(|m| media_item_of(&mv, m)).collect())
}

#[tauri::command]
fn media_preview(state: tauri::State<'_, AppState>, id: String) -> CmdResult<Option<String>> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    match mv.get_preview(&id) {
        Ok(bytes) => Ok(Some(format!(
            "data:image/webp;base64,{}",
            base64::engine::general_purpose::STANDARD.encode(bytes.as_slice())
        ))),
        Err(_) => Ok(None),
    }
}

#[tauri::command]
fn media_set_labels(
    state: tauri::State<'_, AppState>,
    id: String,
    album: String,
    tags: Vec<String>,
) -> CmdResult<MediaLabels> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    mv.set_labels(&id, &album, &tags).map_err(err)
}

#[tauri::command]
fn media_export_bulk(
    state: tauri::State<'_, AppState>,
    ids: Vec<String>,
    dest_dir: String,
) -> CmdResult<Vec<String>> {
    let mv = {
        let guard = state
            .media
            .lock()
            .map_err(|_| "блокировка состояния".to_string())?;
        guard
            .clone()
            .ok_or_else(|| "Медиа-сейф не открыт".to_string())?
    };
    let dir = PathBuf::from(&dest_dir);
    std::fs::create_dir_all(&dir).map_err(err)?;
    let mut written = Vec::new();
    for id in ids {
        let meta = mv.meta(&id).map_err(err)?;
        let ext = match media_kind_of(&mv, &id) {
            "photo" => "webp",
            "video" => "mp4",
            _ => "bin",
        };
        let dest = dir.join(format!("{id}.{ext}"));
        let mut out = std::fs::File::create(&dest).map_err(err)?;
        mv.decrypt_to_writer(&id, 0, meta.original_size as usize, &mut out)
            .map_err(err)?;
        written.push(dest.to_string_lossy().to_string());
    }
    Ok(written)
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

// ===================== Локальные SSH- и GPG-агенты =====================

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentKeyInfo {
    comment: String,
    algorithm: String,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct AgentsStatus {
    running: bool,
    ssh_pipe: Option<String>,
    gpg_pipe: Option<String>,
    ssh_keys: Vec<AgentKeyInfo>,
    gpg_keys: Vec<AgentKeyInfo>,
}

fn ssh_keys_provider(vault: Arc<Mutex<Option<VaultState>>>) -> agent_server::SshKeysProvider {
    Arc::new(move || {
        let Ok(guard) = vault.lock() else {
            return Vec::new();
        };
        let Some(vs) = guard.as_ref() else {
            return Vec::new();
        };
        core_rust::ssh_agent::keys_from_entries(&vs.vault.list_entries())
    })
}

fn gpg_keys_provider(vault: Arc<Mutex<Option<VaultState>>>) -> agent_server::GpgKeysProvider {
    Arc::new(move || {
        let Ok(guard) = vault.lock() else {
            return Vec::new();
        };
        let Some(vs) = guard.as_ref() else {
            return Vec::new();
        };
        core_rust::gpg_agent::keys_from_entries(&vs.vault.list_entries())
    })
}

fn agents_status_inner(state: &tauri::State<'_, AppState>) -> AgentsStatus {
    let (running, ssh_pipe, gpg_pipe) = match state.agents.lock() {
        Ok(g) => match g.as_ref() {
            Some(server) => {
                let st = server.status();
                (st.running, st.ssh_pipe, st.gpg_pipe)
            }
            None => (false, None, None),
        },
        Err(_) => (false, None, None),
    };
    let mut ssh_keys = Vec::new();
    let mut gpg_keys = Vec::new();
    if let Ok(guard) = state.vault.lock() {
        if let Some(vs) = guard.as_ref() {
            for entry in vs.vault.list_entries() {
                if entry.fields.contains_key(F_SSH_PRIVATE_KEY) {
                    if let Ok((algorithm, fingerprint)) =
                        core_rust::ssh_agent::describe_entry(&entry)
                    {
                        ssh_keys.push(AgentKeyInfo {
                            comment: entry.title.clone(),
                            algorithm,
                            detail: fingerprint,
                        });
                    }
                }
                if entry.fields.contains_key(F_GPG_PRIVATE_KEY) {
                    if let Ok((algorithm, keygrip)) = core_rust::gpg_agent::describe_entry(&entry) {
                        gpg_keys.push(AgentKeyInfo {
                            comment: entry.title.clone(),
                            algorithm,
                            detail: keygrip,
                        });
                    }
                }
            }
        }
    }
    AgentsStatus {
        running,
        ssh_pipe,
        gpg_pipe,
        ssh_keys,
        gpg_keys,
    }
}

#[tauri::command]
fn agents_status(state: tauri::State<'_, AppState>) -> AgentsStatus {
    agents_status_inner(&state)
}

#[tauri::command]
fn agents_start(state: tauri::State<'_, AppState>) -> CmdResult<AgentsStatus> {
    let mut guard = state
        .agents
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    if guard.is_none() {
        let server = agent_server::start(
            ssh_keys_provider(state.vault.clone()),
            gpg_keys_provider(state.vault.clone()),
        )?;
        *guard = Some(server);
    }
    drop(guard);
    Ok(agents_status_inner(&state))
}

#[tauri::command]
fn agents_stop(state: tauri::State<'_, AppState>) -> CmdResult<AgentsStatus> {
    let mut guard = state
        .agents
        .lock()
        .map_err(|_| "блокировка состояния".to_string())?;
    *guard = None;
    drop(guard);
    Ok(agents_status_inner(&state))
}

// ===================== v1.2: Share Once, шаблоны, Emergency Kit, favicons, YubiKey, Change-Password =====================

#[tauri::command]
fn share_once_create(secret: String, ttl_seconds: u64, now_unix: u64) -> CmdResult<String> {
    core_rust::share_once::create_share_once(&secret, ttl_seconds, now_unix).map_err(err)
}

#[tauri::command]
fn share_once_open(
    state: tauri::State<'_, AppState>,
    token: String,
    now_unix: u64,
) -> CmdResult<String> {
    let dir = with_vault(&state, |vs| {
        Ok(vs
            .path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from(".")))
    })?;
    let ledger = dir.join("share-once-used.json");
    core_rust::share_once::open_share_once(&ledger, &token, now_unix).map_err(err)
}

#[tauri::command]
fn entry_templates() -> Vec<EntryTemplate> {
    core_rust::templates::document_templates()
}

#[tauri::command]
fn yubikey_parse(otp: String) -> CmdResult<YubikeyOtpInfo> {
    core_rust::yubikey::parse_yubikey_otp_public(&otp).map_err(err)
}

#[tauri::command]
fn yubikey_decrypt(otp: String, aes_key_hex: String) -> CmdResult<YubikeyOtpInfo> {
    core_rust::yubikey::decrypt_yubikey_otp(&otp, &aes_key_hex).map_err(err)
}

#[tauri::command]
fn yubikey_hmac_sha1(challenge: String, secret: String) -> String {
    core_rust::yubikey::hmac_sha1_hex(secret.as_bytes(), challenge.as_bytes())
}

#[tauri::command]
fn open_external(url: String) -> CmdResult<()> {
    let parsed = url::Url::parse(url.trim()).map_err(|e| format!("некорректный URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => return Err(format!("разрешены только http/https (получено {other})")),
    }
    open::that(parsed.as_str()).map_err(|e| format!("не удалось открыть URL: {e}"))
}

#[tauri::command]
fn export_emergency_kit(
    state: tauri::State<'_, AppState>,
    dest_path: String,
    recovery_shares: Vec<String>,
    notes: String,
) -> CmdResult<String> {
    let (vault_path, info) = with_vault(&state, |vs| {
        Ok((
            vs.requested_path.to_string_lossy().to_string(),
            vs.vault.info(),
        ))
    })?;
    let dest = PathBuf::from(&dest_path);
    build_emergency_kit_pdf(&dest, &vault_path, &info, &recovery_shares, &notes)?;
    Ok(dest.to_string_lossy().to_string())
}

fn build_emergency_kit_pdf(
    dest: &Path,
    vault_path: &str,
    info: &VaultInfo,
    shares: &[String],
    notes: &str,
) -> CmdResult<()> {
    use genpdf::{elements, style, Element as _};
    let font_dir = Path::new("C:\\Windows\\Fonts");
    let load = |name: &str| -> CmdResult<genpdf::fonts::FontData> {
        let data = std::fs::read(font_dir.join(name)).map_err(|e| format!("шрифт {name}: {e}"))?;
        genpdf::fonts::FontData::new(data, None).map_err(|e| format!("шрифт {name}: {e}"))
    };
    let family = genpdf::fonts::FontFamily {
        regular: load("arial.ttf")?,
        bold: load("arialbd.ttf")?,
        italic: load("ariali.ttf")?,
        bold_italic: load("arialbi.ttf")?,
    };
    let mut doc = genpdf::Document::new(family);
    doc.set_title("VaultCore Emergency Kit");
    doc.set_minimal_conformance();
    doc.set_font_size(10);
    let mut decorator = genpdf::SimplePageDecorator::new();
    decorator.set_margins(16);
    doc.set_page_decorator(decorator);

    doc.push(
        elements::Paragraph::new("VaultCore Emergency Kit")
            .styled(style::Style::new().bold().with_font_size(18)),
    );
    doc.push(elements::Paragraph::new(format!(
        "Дата формирования (UTC): {}",
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S")
    )));
    doc.push(elements::Paragraph::new(format!("Файл базы: {vault_path}")));
    doc.push(elements::Paragraph::new(format!(
        "Формат: KDBX {} · шифр: {} · KDF: {} · записей: {} · групп: {} · удалённых: {} · размер: {} Б",
        info.version, info.cipher, info.kdf, info.entry_count, info.group_count, info.deleted_count, info.size_bytes
    )));
    doc.push(elements::Paragraph::new(""));
    doc.push(
        elements::Paragraph::new("1. Инструкция по восстановлению доступа")
            .styled(style::Style::new().bold().with_font_size(13)),
    );
    for line in [
        "• Храните этот документ и доли восстановления раздельно (сейф, банковская ячейка, доверенное лицо).",
        "• Откройте vault.kdbx в VaultCore или совместимом менеджере (KeePassXC / KeePassDX) с мастер-паролем и keyfile.",
        "• Мастер-пароль в документ не записывается. Для восстановления используйте схему Шамира 2-из-3 (любые 2 доли из 3).",
        "• Резервные копии vault.kdbx создаются автоматически (ротация 5) рядом с базой в vault-backups/.",
        "• При компрометации немедленно смените мастер-пароль и восстановите базу из офлайн-бэкапа.",
        "• Медиа-сейф (media-vault/) хранится отдельно от KDBX и расшифровывается только ключом из записи media_vault_config.",
    ] {
        doc.push(elements::Paragraph::new(line));
    }
    if !shares.is_empty() {
        doc.push(elements::Paragraph::new(""));
        doc.push(
            elements::Paragraph::new("2. Доли восстановления Шамира 2-из-3")
                .styled(style::Style::new().bold().with_font_size(13)),
        );
        for (i, s) in shares.iter().enumerate() {
            doc.push(elements::Paragraph::new(format!("Доля {}: {}", i + 1, s)));
        }
    }
    if !notes.trim().is_empty() {
        doc.push(elements::Paragraph::new(""));
        doc.push(
            elements::Paragraph::new("Заметки владельца")
                .styled(style::Style::new().bold().with_font_size(13)),
        );
        for line in notes.lines() {
            doc.push(elements::Paragraph::new(line));
        }
    }
    doc.push(elements::Paragraph::new(""));
    doc.push(elements::Paragraph::new(
        "Документ сгенерирован локально VaultCore; в интернет ничего не передавалось.",
    ));
    if let Some(parent) = dest.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(err)?;
        }
    }
    let tmp = dest.with_extension("pdf.tmp");
    doc.render_to_file(&tmp).map_err(err)?;
    std::fs::rename(&tmp, dest).map_err(err)?;
    Ok(())
}

/// Разрешён ли URL как цель загрузки фавиконки: только https и публичный хост.
fn favicon_target_allowed(parsed: &url::Url) -> bool {
    parsed.scheme() == "https" && core_rust::domain::url_host_is_public(parsed)
}

#[tauri::command]
fn fetch_favicon(state: tauri::State<'_, AppState>, url: String) -> CmdResult<Option<String>> {
    let parsed = url::Url::parse(url.trim()).map_err(|e| format!("URL: {e}"))?;
    if !favicon_target_allowed(&parsed) {
        return Ok(None);
    }
    let Some(host) = parsed.host_str() else {
        return Ok(None);
    };
    let host = host.to_ascii_lowercase();
    if let Some(cached) = state
        .favicons
        .lock()
        .ok()
        .and_then(|m| m.get(&host).cloned())
    {
        return Ok(cached);
    }
    // DNS-проверка: все адреса хоста должны быть публичными (защита от SSRF/DNS-rebinding).
    if core_rust::domain::resolve_public_host(&host, 443).is_err() {
        return Ok(None);
    }
    // Редиректы отключены: 3xx не уводит запрос на приватные адреса.
    let agent = ureq::AgentBuilder::new()
        .timeout(std::time::Duration::from_secs(4))
        .redirects(0)
        .build();
    let mut result: Option<String> = None;
    for path in ["/favicon.ico", "/apple-touch-icon.png"] {
        let target = format!("https://{host}{path}");
        let Ok(resp) = agent.get(&target).call() else {
            continue;
        };
        if resp.status() != 200 {
            continue;
        }
        let mut bytes = Vec::new();
        let mut reader = std::io::Read::take(resp.into_reader(), 262_145);
        if std::io::Read::read_to_end(&mut reader, &mut bytes).is_err()
            || bytes.is_empty()
            || bytes.len() > 262_144
        {
            continue;
        }
        if let Some(data_url) = favicon_data_url(&bytes) {
            result = Some(data_url);
            break;
        }
    }
    if let Ok(mut cache) = state.favicons.lock() {
        cache.insert(host, result.clone());
    }
    Ok(result)
}

fn favicon_data_url(bytes: &[u8]) -> Option<String> {
    let mime = if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "image/png"
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        "image/x-icon"
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        "image/jpeg"
    } else if bytes.len() > 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else {
        return None;
    };
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

// ===================== Auto-Type и глобальные горячие клавиши =====================

fn pick_entry_for_title(vault: &Vault, title: &str) -> Option<EntryView> {
    let lower = title.to_lowercase();
    if lower.is_empty() {
        return None;
    }
    let mut best: Option<(u32, EntryView)> = None;
    for e in vault.list_entries() {
        if e.password.is_empty() {
            continue;
        }
        if !e.entry_type.is_empty() && e.entry_type != "login" {
            continue;
        }
        let mut score = 0u32;
        if !e.title.is_empty() && lower.contains(&e.title.to_lowercase()) {
            score += 50;
        }
        if let Some(dom) = registrable_domain(&e.url) {
            if lower.contains(&dom) {
                score += 100;
            } else if let Some(first) = dom.split('.').next() {
                if first.len() >= 3 && lower.contains(first) {
                    score += 40;
                }
            }
        }
        if score > 0 && best.as_ref().map(|(s, _)| score > *s).unwrap_or(true) {
            best = Some((score, e));
        }
    }
    best.map(|(_, e)| e)
}

fn auto_type_matching(app: &tauri::AppHandle) -> Result<String, String> {
    let title = security::foreground_window_title();
    if title.trim().eq_ignore_ascii_case("VaultCore") {
        return Err("Активное окно — VaultCore; переключитесь в браузер/приложение".into());
    }
    let state = app.state::<AppState>();
    let entry = with_vault(&state, |vs| {
        pick_entry_for_title(&vs.vault, &title)
            .ok_or_else(|| format!("Auto-Type: нет подходящей записи для окна «{title}»"))
    })?;
    let pw = Zeroizing::new(entry.password.clone());
    security::auto_type_text(&entry.username, &pw)?;
    Ok(entry.title)
}

#[tauri::command]
fn auto_type_entry(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, AppState>,
    uuid: String,
) -> CmdResult<String> {
    let entry = with_vault(&state, |vs| vs.vault.get_entry(&uuid).map_err(err))?;
    let _ = window.minimize();
    std::thread::sleep(std::time::Duration::from_millis(350));
    let pw = Zeroizing::new(entry.password.clone());
    security::auto_type_text(&entry.username, &pw)?;
    Ok(entry.title)
}

fn on_global_shortcut(
    app: &tauri::AppHandle,
    shortcut: &tauri_plugin_global_shortcut::Shortcut,
    event: tauri_plugin_global_shortcut::ShortcutEvent,
) {
    use std::str::FromStr;
    use tauri::Emitter;
    use tauri_plugin_global_shortcut::{Shortcut, ShortcutState};
    if event.state != ShortcutState::Pressed {
        return;
    }
    let quick = Shortcut::from_str("CommandOrControl+Shift+Space").ok();
    let auto = Shortcut::from_str("CommandOrControl+Shift+A").ok();
    if quick.as_ref() == Some(shortcut) {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
            let _ = win.emit("vaultcore://quick-search", ());
        }
    } else if auto.as_ref() == Some(shortcut) {
        let _ = auto_type_matching(app);
    }
}

/// Запуск приложения Tauri.
pub fn run() {
    let shortcut_plugin = tauri_plugin_global_shortcut::Builder::new()
        .with_shortcuts(["CommandOrControl+Shift+Space", "CommandOrControl+Shift+A"])
        .expect("регистрация глобальных горячих клавиш")
        .with_handler(on_global_shortcut)
        .build();
    tauri::Builder::default()
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(shortcut_plugin)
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
            decode_qr_image,
            capture_screen,
            shamir_split,
            shamir_combine,
            share_once_create,
            share_once_open,
            entry_templates,
            yubikey_parse,
            yubikey_decrypt,
            yubikey_hmac_sha1,
            open_external,
            export_emergency_kit,
            fetch_favicon,
            hibp_check_passwords,
            backup_vault_before_update,
            entry_attachments,
            entry_add_attachment,
            entry_read_attachment,
            entry_remove_attachment,
            quick_unlock_enable,
            quick_unlock_available,
            quick_unlock,
            quick_unlock_disable,
            secure_window,
            copy_sensitive,
            auto_type_entry,
            media_open,
            media_import,
            media_list,
            media_preview,
            media_set_labels,
            media_stats,
            media_clear_previews,
            media_stream_start,
            media_stream_stop,
            media_export,
            media_export_bulk,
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
            iroh_sync_vault,
            agents_status,
            agents_start,
            agents_stop
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска VaultCore");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn favicon_data_url_detects_images_and_rejects_unknown() {
        let png = [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        assert!(favicon_data_url(&png)
            .unwrap()
            .starts_with("data:image/png;base64,"));
        let ico = [0x00u8, 0x00, 0x01, 0x00, 0x01, 0x00];
        assert!(favicon_data_url(&ico)
            .unwrap()
            .starts_with("data:image/x-icon;base64,"));
        assert!(favicon_data_url(b"<html>not an icon</html>").is_none());
        assert!(favicon_data_url(&[]).is_none());
    }

    #[test]
    fn favicon_target_rejects_private_and_insecure_urls() {
        let ok = url::Url::parse("https://example.com/favicon.ico").unwrap();
        assert!(favicon_target_allowed(&ok));
        for bad in [
            "http://example.com/favicon.ico",
            "https://127.0.0.1/favicon.ico",
            "https://localhost/favicon.ico",
            "https://10.0.0.1/favicon.ico",
            "https://[::1]/favicon.ico",
            "https://[fe80::1]/favicon.ico",
            "https://printer.local/favicon.ico",
            "file:///C:/Windows/favicon.ico",
        ] {
            let u = url::Url::parse(bad).unwrap();
            assert!(!favicon_target_allowed(&u), "{bad} must be rejected");
        }
    }

    #[test]
    fn emergency_kit_pdf_is_generated_locally() {
        if !Path::new("C:\\Windows\\Fonts\\arial.ttf").exists() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let dest = dir.path().join("EmergencyKit.pdf");
        let info = VaultInfo {
            version: "KDBX 4".into(),
            cipher: "AES-256-CBC".into(),
            kdf: "Argon2id".into(),
            entry_count: 7,
            group_count: 2,
            deleted_count: 1,
            size_bytes: 4096,
        };
        build_emergency_kit_pdf(
            &dest,
            "C:\\VaultCore\\vault.kdbx",
            &info,
            &["vcshamir1:1:aa".into(), "vcshamir1:2:bb".into()],
            "хранить в сейфе",
        )
        .unwrap();
        let bytes = std::fs::read(&dest).unwrap();
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.len() > 1000);
    }
}
