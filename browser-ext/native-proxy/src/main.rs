//! VaultCore Native Messaging proxy (`vaultcore-proxy.exe`).
//!
//! Протокол в стиле keepassxc-browser:
//! 1) Chrome/Firefox запускает процесс и общается через stdin/stdout (native messaging:
//!    4-байтовая длина в native byte order + UTF-8 JSON).
//! 2) Первый пакет — рукопожатие в открытом виде: `{"action":"handshake","public_key":"<b64 X25519>"}`.
//!    Прокси отвечает своим публичным ключом X25519.
//! 3) Далее все пакеты — `{"nonce":"<b64 24B>","ciphertext":"<b64>"}` с шифрованием
//!    X25519 + XSalsa20-Poly1305 (crypto_box::SalsaBox).
//! 4) Внутри шифрованного канала: `{id, action}` → `{id, ...}`:
//!    `status`, `get-entries`, `save-entry`, `get-totp`, `get-passkey`.
//!
//! `--register` прописывает host-манифест и ключи реестра Windows (Chrome/Edge/Brave/Chromium/Firefox).

use base64::Engine;
use core_rust::domain::registrable_domain;
use crypto_box::aead::Aead;
use crypto_box::{PublicKey, SalsaBox, SecretKey};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use zeroize::Zeroizing;

const HOST_NAME: &str = "com.thodstein.vaultcore.proxy";
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct StoredEntry {
    #[serde(default)]
    title: String,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    otp: Option<String>,
    #[serde(default)]
    fields: BTreeMap<String, String>,
}

struct Store {
    path: Option<PathBuf>,
    entries: Mutex<Vec<StoredEntry>>,
}

impl Store {
    fn load(path: Option<PathBuf>) -> Self {
        let entries = path
            .as_ref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Vec<StoredEntry>>(&s).ok())
            .unwrap_or_default();
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    fn persist(&self) {
        if let Some(path) = &self.path {
            if let Ok(guard) = self.entries.lock() {
                if let Ok(json) = serde_json::to_string_pretty(&*guard) {
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let _ = std::fs::write(path, json);
                }
            }
        }
    }

    fn for_domain(&self, domain: &str) -> Vec<StoredEntry> {
        let want = registrable_domain(domain).unwrap_or_else(|| domain.to_lowercase());
        let guard = self.entries.lock().expect("store");
        guard
            .iter()
            .filter(|e| {
                if e.url.trim().is_empty() {
                    return false;
                }
                registrable_domain(&e.url).as_deref() == Some(want.as_str())
            })
            .cloned()
            .collect()
    }
}

fn b64e(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn b64d(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| e.to_string())
}

// ===================== Native messaging framing =====================

fn read_message<R: Read>(mut r: R) -> std::io::Result<Option<serde_json::Value>> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len == 0 || len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "некорректная длина native-сообщения",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let value = serde_json::from_slice(&buf)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(Some(value))
}

fn write_message<W: Write>(mut w: W, value: &serde_json::Value) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let len = (bytes.len() as u32).to_ne_bytes();
    w.write_all(&len)?;
    w.write_all(&bytes)?;
    w.flush()
}

// ===================== Шифрованный канал =====================

struct SecureChannel {
    cipher: SalsaBox,
}

impl SecureChannel {
    fn new(peer_public: [u8; 32], secret: &SecretKey) -> Self {
        let peer = PublicKey::from(peer_public);
        Self {
            cipher: SalsaBox::new(&peer, secret),
        }
    }

    fn open(&self, msg: &serde_json::Value) -> Result<serde_json::Value, String> {
        let nonce_vec = b64d(msg.get("nonce").and_then(|v| v.as_str()).unwrap_or(""))?;
        let ct = b64d(msg.get("ciphertext").and_then(|v| v.as_str()).unwrap_or(""))?;
        if nonce_vec.len() != 24 {
            return Err("nonce должен быть 24 байта".into());
        }
        let nonce = crypto_box::Nonce::from_slice(&nonce_vec);
        let plain = self.cipher.decrypt(nonce, ct.as_ref()).map_err(|_| {
            "не удалось расшифровать сообщение (неверный ключ или повреждение)".to_string()
        })?;
        serde_json::from_slice(&plain).map_err(|e| e.to_string())
    }

    fn seal(&self, value: &serde_json::Value) -> Result<serde_json::Value, String> {
        let mut nonce_bytes = [0u8; 24];
        rand::rngs::OsRng
            .try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| "rng".to_string())?;
        let nonce = crypto_box::Nonce::from_slice(&nonce_bytes);
        let plain = serde_json::to_vec(value).map_err(|e| e.to_string())?;
        let ct = self
            .cipher
            .encrypt(nonce, plain.as_slice())
            .map_err(|_| "ошибка шифрования".to_string())?;
        Ok(serde_json::json!({ "nonce": b64e(&nonce_bytes), "ciphertext": b64e(&ct) }))
    }
}

// ===================== Обработка действий =====================

fn handle_action(store: &Store, req: &serde_json::Value) -> serde_json::Value {
    let id = req.get("id").cloned().unwrap_or(serde_json::json!(0));
    let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");
    let field = |k: &str| {
        req.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    match action {
        "status" => serde_json::json!({
            "id": id,
            "associated": true,
            "vault_open": true,
            "entries": store.entries.lock().map(|e| e.len()).unwrap_or(0),
            "version": VERSION,
        }),
        "get-entries" => {
            let domain = field("domain");
            let entries = store.for_domain(&domain);
            serde_json::json!({ "id": id, "entries": entries })
        }
        "save-entry" => {
            let url = field("url");
            let username = field("username");
            let password = field("password");
            if url.is_empty() || password.is_empty() {
                return serde_json::json!({ "id": id, "saved": false, "error": "url и password обязательны" });
            }
            let dom = registrable_domain(&url).unwrap_or_default();
            let mut updated = false;
            if let Ok(mut guard) = store.entries.lock() {
                if let Some(existing) = guard.iter_mut().find(|e| {
                    registrable_domain(&e.url).as_deref() == Some(dom.as_str())
                        && e.username.eq_ignore_ascii_case(&username)
                }) {
                    existing.password = password;
                    updated = true;
                } else {
                    guard.push(StoredEntry {
                        title: dom.clone(),
                        username,
                        password,
                        url,
                        otp: None,
                        fields: BTreeMap::new(),
                    });
                }
            }
            store.persist();
            serde_json::json!({ "id": id, "saved": true, "updated": updated })
        }
        "get-totp" => {
            let domain = field("domain");
            let entries = store.for_domain(&domain);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            for e in entries {
                if let Some(uri) = e.otp.as_deref() {
                    if let Ok(auth) = core_rust::totp::parse_otpauth(uri) {
                        if let Ok(code) = auth.code_at(now) {
                            return serde_json::json!({
                                "id": id,
                                "code": code,
                                "remaining": auth.remaining_seconds(now),
                                "title": e.title,
                            });
                        }
                    }
                }
            }
            serde_json::json!({ "id": id, "code": null, "error": "нет TOTP для домена" })
        }
        "get-passkey" => {
            let domain = field("domain");
            let entries = store.for_domain(&domain);
            let passkeys: Vec<serde_json::Value> = entries
                .iter()
                .filter_map(|e| {
                    let cred = e.fields.get("KPEX_PASSKEY_CREDENTIAL_ID")?;
                    Some(serde_json::json!({
                        "credential_id": cred,
                        "rp": e.fields.get("KPEX_PASSKEY_RELYING_PARTY").cloned().unwrap_or_default(),
                        "username": e.fields.get("KPEX_PASSKEY_USERNAME").cloned().unwrap_or_else(|| e.username.clone()),
                        "title": e.title,
                    }))
                })
                .collect();
            serde_json::json!({ "id": id, "passkeys": passkeys })
        }
        other => serde_json::json!({ "id": id, "error": format!("неизвестное действие: {other}") }),
    }
}

/// Сессия native messaging через произвольные Read/Write (тестируемо без процесса).
fn serve<R: Read, W: Write>(mut reader: R, mut writer: W, store: &Store) -> Result<(), String> {
    let Some(first) = read_message(&mut reader).map_err(|e| e.to_string())? else {
        return Ok(());
    };
    if first.get("action").and_then(|v| v.as_str()) != Some("handshake") {
        return Err("первый пакет должен быть handshake".into());
    }
    let peer_bytes = b64d(
        first
            .get("public_key")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    )?;
    if peer_bytes.len() != 32 {
        return Err("публичный ключ расширения должен быть 32 байта".into());
    }
    let mut peer_public = [0u8; 32];
    peer_public.copy_from_slice(&peer_bytes);

    // Генерируем эфемерную пару X25519; секрет живёт только в памяти процесса.
    let mut secret_bytes = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng
        .try_fill_bytes(secret_bytes.as_mut())
        .map_err(|_| "rng".to_string())?;
    let secret = SecretKey::from(*secret_bytes);
    let public = secret.public_key();
    let channel = SecureChannel::new(peer_public, &secret);
    write_message(
        &mut writer,
        &serde_json::json!({
            "public_key": b64e(public.as_bytes()),
            "version": VERSION,
            "host": HOST_NAME,
        }),
    )
    .map_err(|e| e.to_string())?;

    while let Some(msg) = read_message(&mut reader).map_err(|e| e.to_string())? {
        let response = match channel.open(&msg) {
            Ok(req) => handle_action(store, &req),
            Err(e) => serde_json::json!({ "id": 0, "error": e }),
        };
        let sealed = channel.seal(&response)?;
        write_message(&mut writer, &sealed).map_err(|e| e.to_string())?;
    }
    Ok(())
}

// ===================== Регистрация Native Messaging Host =====================

fn register(extension_id: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let exe_str = exe.to_string_lossy().to_string();
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("VaultCore");
    std::fs::create_dir_all(&base).map_err(|e| e.to_string())?;

    let id = if extension_id.contains('@') {
        extension_id.to_string()
    } else {
        format!("chrome-extension://{extension_id}/")
    };

    // Chromium-манифест.
    let chrome_manifest = base.join("vaultcore-proxy-manifest.json");
    let chrome_json = serde_json::json!({
        "name": HOST_NAME,
        "description": "VaultCore native messaging proxy",
        "path": exe_str,
        "type": "stdio",
        "allowed_origins": [id],
    });
    std::fs::write(
        &chrome_manifest,
        serde_json::to_string_pretty(&chrome_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    // Firefox-манифест.
    let firefox_manifest = base.join("vaultcore-proxy-manifest.firefox.json");
    let firefox_allowed = if let Some(rest) = id.strip_prefix("chrome-extension://") {
        rest.trim_end_matches('/').to_string()
    } else {
        id.clone()
    };
    let firefox_json = serde_json::json!({
        "name": HOST_NAME,
        "description": "VaultCore native messaging proxy",
        "path": exe_str,
        "type": "stdio",
        "allowed_extensions": [firefox_allowed],
    });
    std::fs::write(
        &firefox_manifest,
        serde_json::to_string_pretty(&firefox_json).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    #[cfg(windows)]
    {
        use std::process::Command;
        let reg_add = |key: &str, manifest: &Path| -> Result<(), String> {
            let status = Command::new("reg")
                .args(["add", key, "/ve", "/t", "REG_SZ", "/d"])
                .arg(manifest)
                .arg("/f")
                .status()
                .map_err(|e| e.to_string())?;
            if status.success() {
                Ok(())
            } else {
                Err(format!("reg add завершился с кодом {status}"))
            }
        };
        let chrome_manifest_s = chrome_manifest.to_string_lossy().to_string();
        let firefox_manifest_s = firefox_manifest.to_string_lossy().to_string();
        for vendor in [
            "Google\\Chrome",
            "Microsoft\\Edge",
            "BraveSoftware\\Brave-Browser",
            "Chromium",
            "Yandex",
        ] {
            reg_add(
                &format!("HKCU\\Software\\{vendor}\\NativeMessagingHosts\\{HOST_NAME}"),
                Path::new(&chrome_manifest_s),
            )?;
        }
        reg_add(
            &format!("HKCU\\Software\\Mozilla\\NativeMessagingHosts\\{HOST_NAME}"),
            Path::new(&firefox_manifest_s),
        )?;
    }
    println!("VaultCore native host зарегистрирован: {HOST_NAME}");
    println!("  Chromium manifest: {}", chrome_manifest.display());
    println!("  Firefox manifest:  {}", firefox_manifest.display());
    println!("  Extension allowed id: {id}");
    Ok(())
}

fn print_help() {
    println!(
        "vaultcore-proxy {VERSION}\n\
         Использование:\n\
           vaultcore-proxy [--data <entries.json>]        — работа из браузера (native messaging stdio)\n\
           vaultcore-proxy --register [--extension-id <id>] — регистрация в реестре Windows\n\
         Данные для --data: JSON-массив {{title, username, password, url, otp?, fields?}}.\n\
         Без --data используется %LOCALAPPDATA%\\VaultCore\\browser-entries.json (если создан экспорт из desktop-win)."
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut register_mode = false;
    let mut extension_id = "vaultcore@thodstein.dev".to_string();
    let mut data_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--register" => register_mode = true,
            "--extension-id" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    extension_id = v.clone();
                }
            }
            "--data" => {
                i += 1;
                if let Some(v) = args.get(i) {
                    data_path = Some(PathBuf::from(v));
                }
            }
            "--help" | "-h" => {
                print_help();
                return;
            }
            _ => {}
        }
        i += 1;
    }
    if register_mode {
        if let Err(e) = register(&extension_id) {
            eprintln!("vaultcore-proxy: регистрация не удалась: {e}");
            std::process::exit(1);
        }
        return;
    }
    let data_path = data_path.or_else(|| {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|p| p.join("VaultCore").join("browser-entries.json"))
    });
    let store = Store::load(data_path);
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    if let Err(e) = serve(stdin.lock(), stdout.lock(), &store) {
        eprintln!("vaultcore-proxy: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_roundtrip() {
        let mut buf = Vec::new();
        write_message(&mut buf, &serde_json::json!({"a": 1, "b": "тест"})).unwrap();
        let msg = read_message(&mut buf.as_slice()).unwrap().unwrap();
        assert_eq!(msg["a"], 1);
        assert_eq!(msg["b"], "тест");
        assert!(read_message(&[][..]).unwrap().is_none());
    }

    #[test]
    fn encrypted_handshake_and_request_flow() {
        // Эмулируем расширение: своя пара X25519.
        let mut ext_secret_bytes = [7u8; 32];
        ext_secret_bytes[0] = 42;
        let ext_secret = SecretKey::from(ext_secret_bytes);
        let ext_public = ext_secret.public_key();

        let store = Store::load(None);
        {
            let mut g = store.entries.lock().unwrap();
            g.push(StoredEntry {
                title: "GitHub".into(),
                username: "octo".into(),
                password: "secret".into(),
                url: "https://github.com".into(),
                otp: Some("otpauth://totp/GitHub?secret=JBSWY3DPEHPK3PXP".into()),
                fields: BTreeMap::new(),
            });
        }

        // Пошаговый дуплекс через общие буферы: рукопожатие, затем один зашифрованный запрос.
        let mut step = Vec::new();
        write_message(
            &mut step,
            &serde_json::json!({"action": "handshake", "public_key": b64e(ext_public.as_bytes())}),
        )
        .unwrap();
        // Прокси читает handshake и пишет ответ; публичный ключ прокси узнаём из ответа.
        use std::sync::Arc;
        struct SharedBuf(Arc<Mutex<Vec<u8>>>, Arc<Mutex<bool>>);
        impl Read for SharedBuf {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                loop {
                    let mut g = self.0.lock().unwrap();
                    if !g.is_empty() {
                        let n = g.len().min(buf.len());
                        buf[..n].copy_from_slice(&g[..n]);
                        g.drain(..n);
                        return Ok(n);
                    }
                    let done = *self.1.lock().unwrap();
                    if done {
                        return Ok(0);
                    }
                    drop(g);
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
            }
        }
        impl Write for SharedBuf {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let in_buf = Arc::new(Mutex::new(step));
        let out_buf = Arc::new(Mutex::new(Vec::new()));
        let closed = Arc::new(Mutex::new(false));
        let in_read = SharedBuf(in_buf.clone(), closed.clone());
        let out_write = SharedBuf(out_buf.clone(), Arc::new(Mutex::new(false)));
        let store2 = Store::load(None);
        {
            let mut g = store2.entries.lock().unwrap();
            g.extend(store.entries.lock().unwrap().clone());
        }
        let handle = std::thread::spawn(move || serve(in_read, out_write, &store2));

        // Ждём ответ рукопожатия.
        let proxy_pub = loop {
            let out_cursor = out_buf.lock().unwrap().clone();
            if let Ok(Some(msg)) = read_message(out_cursor.as_slice()) {
                let used = 4 + u32::from_ne_bytes([
                    out_cursor[0],
                    out_cursor[1],
                    out_cursor[2],
                    out_cursor[3],
                ]) as usize;
                out_buf.lock().unwrap().drain(..used);
                let pk = b64d(msg["public_key"].as_str().unwrap()).unwrap();
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&pk);
                break arr;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let cipher = SalsaBox::new(&PublicKey::from(proxy_pub), &ext_secret);

        // Отправляем зашифрованный get-entries.
        let nonce_bytes = [9u8; 24];
        let req = serde_json::to_vec(
            &serde_json::json!({"id": 1, "action": "get-entries", "domain": "github.com"}),
        )
        .unwrap();
        let ct = cipher
            .encrypt(crypto_box::Nonce::from_slice(&nonce_bytes), req.as_slice())
            .unwrap();
        let mut wire = Vec::new();
        write_message(
            &mut wire,
            &serde_json::json!({"nonce": b64e(&nonce_bytes), "ciphertext": b64e(&ct)}),
        )
        .unwrap();
        in_buf.lock().unwrap().extend_from_slice(&wire);

        // Читаем ответ.
        let resp_val = loop {
            let snapshot = out_buf.lock().unwrap().clone();
            if let Ok(Some(val)) = read_message(snapshot.as_slice()) {
                let used =
                    4 + u32::from_ne_bytes([snapshot[0], snapshot[1], snapshot[2], snapshot[3]])
                        as usize;
                out_buf.lock().unwrap().drain(..used);
                break val;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        };
        let rn = b64d(resp_val["nonce"].as_str().unwrap()).unwrap();
        let rc = b64d(resp_val["ciphertext"].as_str().unwrap()).unwrap();
        let plain = cipher
            .decrypt(crypto_box::Nonce::from_slice(&rn), rc.as_ref())
            .unwrap();
        let resp: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["entries"][0]["title"], "GitHub");
        assert_eq!(resp["entries"][0]["password"], "secret");

        *closed.lock().unwrap() = true;
        handle.join().unwrap().unwrap();
    }

    #[test]
    fn store_domain_filter_and_dedupe() {
        let store = Store::load(None);
        {
            let mut g = store.entries.lock().unwrap();
            g.push(StoredEntry {
                title: "GH".into(),
                username: "octo".into(),
                password: "old".into(),
                url: "https://github.com/login".into(),
                otp: None,
                fields: BTreeMap::new(),
            });
        }
        assert_eq!(store.for_domain("https://www.github.com").len(), 1);
        assert_eq!(store.for_domain("https://evil.com").len(), 0);
        let req = serde_json::json!({"id": 5, "action": "save-entry", "url": "https://github.com", "username": "octo", "password": "new"});
        let res = handle_action(&store, &req);
        assert_eq!(res["saved"], true);
        assert_eq!(res["updated"], true);
        assert_eq!(store.entries.lock().unwrap().len(), 1);
        assert_eq!(store.entries.lock().unwrap()[0].password, "new");
        let passkey_req =
            serde_json::json!({"id": 6, "action": "get-passkey", "domain": "github.com"});
        assert_eq!(
            handle_action(&store, &passkey_req)["passkeys"]
                .as_array()
                .unwrap()
                .len(),
            0
        );
    }
}
