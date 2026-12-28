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
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, LineEnding};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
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

// ===================== WebAuthn / Passkeys (KPEX_PASSKEY_*) =====================

const PASSKEY_CRED_ID: &str = "KPEX_PASSKEY_CREDENTIAL_ID";
const PASSKEY_PRIVATE_KEY: &str = "KPEX_PASSKEY_PRIVATE_KEY_PEM";
const PASSKEY_RP: &str = "KPEX_PASSKEY_RELYING_PARTY";
const PASSKEY_USERNAME: &str = "KPEX_PASSKEY_USERNAME";
const PASSKEY_USER_HANDLE: &str = "KPEX_PASSKEY_USER_HANDLE";
const PASSKEY_SIGN_COUNT: &str = "KPEX_PASSKEY_SIGN_COUNT";

fn b64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn b64url_decode(s: &str) -> Result<Vec<u8>, String> {
    let t = s.trim();
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(t)
        .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(t))
        .or_else(|_| base64::engine::general_purpose::STANDARD.decode(t))
        .map_err(|e| format!("base64url: {e}"))
}

fn random_bytes(len: usize) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; len];
    rand::rngs::OsRng
        .try_fill_bytes(&mut buf)
        .map_err(|_| "rng".to_string())?;
    Ok(buf)
}

fn origin_host(origin: &str) -> Option<String> {
    let trimmed = origin.trim();
    let after_scheme = trimmed
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(trimmed);
    let host_port = after_scheme.split('/').next()?;
    // Отбрасываем порт (IPv6 в WebAuthn rp_id не используется как домен).
    let host = if host_port.starts_with('[') {
        host_port.split(']').next()?.trim_start_matches('[')
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        None
    } else {
        Some(host)
    }
}

/// rpId должен быть равен хосту origin или быть его родительским доменом (WebAuthn §5.1.3).
fn rp_id_matches_origin(rp_id: &str, origin: &str) -> bool {
    let rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    if rp.is_empty() || rp.contains('/') || rp.contains(':') || rp.contains(' ') {
        return false;
    }
    let Some(host) = origin_host(origin) else {
        return false;
    };
    if host == rp {
        return true;
    }
    if !host.ends_with(&format!(".{rp}")) {
        return false;
    }
    if !rp.contains('.') {
        // Односоставный rpId допустим только для localhost (WebAuthn secure contexts).
        return rp == "localhost";
    }
    // rpId не может быть публичным суффиксом (co.uk, github.io и т.п.):
    // для валидного eTLD+1 registrable_domain("probe.<rp>") == rp.
    registrable_domain(&format!("probe.{rp}")).as_deref() == Some(rp.as_str())
}

fn normalize_challenge(challenge: &str) -> Result<String, String> {
    let bytes = b64url_decode(challenge)?;
    if bytes.is_empty() {
        return Err("пустой challenge".into());
    }
    if bytes.len() < 16 {
        return Err("challenge короче 16 байт".into());
    }
    Ok(b64url(&bytes))
}

fn cbor_head(major: u8, value: u64) -> Vec<u8> {
    let base = major << 5;
    if value < 24 {
        vec![base | value as u8]
    } else if value <= 0xFF {
        vec![base | 24, value as u8]
    } else if value <= 0xFFFF {
        let mut v = vec![base | 25];
        v.extend_from_slice(&(value as u16).to_be_bytes());
        v
    } else if value <= 0xFFFF_FFFF {
        let mut v = vec![base | 26];
        v.extend_from_slice(&(value as u32).to_be_bytes());
        v
    } else {
        let mut v = vec![base | 27];
        v.extend_from_slice(&value.to_be_bytes());
        v
    }
}

fn cbor_uint(v: u64) -> Vec<u8> {
    cbor_head(0, v)
}

fn cbor_neg(n: i64) -> Vec<u8> {
    debug_assert!(n < 0);
    cbor_head(1, (-1 - n) as u64)
}

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, b.len() as u64);
    out.extend_from_slice(b);
    out
}

fn cbor_text(s: &str) -> Vec<u8> {
    let mut out = cbor_head(3, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
    out
}

fn cbor_map(entries: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len() as u64);
    for (k, v) in entries {
        out.extend_from_slice(k);
        out.extend_from_slice(v);
    }
    out
}

fn cose_ec2_p256_key(x: &[u8; 32], y: &[u8; 32]) -> Vec<u8> {
    cbor_map(&[
        (cbor_uint(1), cbor_uint(2)),  // kty: EC2
        (cbor_uint(3), cbor_neg(-7)),  // alg: ES256
        (cbor_neg(-1), cbor_uint(1)),  // crv: P-256
        (cbor_neg(-2), cbor_bytes(x)), // x
        (cbor_neg(-3), cbor_bytes(y)), // y
    ])
}

fn signing_key_to_pem(key: &p256::SecretKey) -> Result<Zeroizing<String>, String> {
    key.to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| format!("PKCS#8 PEM: {e}"))
}

fn signing_key_from_pem(pem: &str) -> Result<SigningKey, String> {
    let secret = p256::SecretKey::from_pkcs8_pem(pem.trim())
        .map_err(|e| format!("ключ passkey повреждён: {e}"))?;
    SigningKey::from_slice(&secret.to_bytes()).map_err(|e| format!("ECDSASigningKey: {e}"))
}

fn client_data_json(kind: &str, challenge_b64url: &str, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "type": kind,
        "challenge": challenge_b64url,
        "origin": origin,
        "crossOrigin": false,
    }))
    .unwrap_or_default()
}

/// Создать passkey (WebAuthn `navigator.credentials.create`) и сохранить KPEX_PASSKEY_* поля.
fn handle_passkey_create(
    store: &Store,
    req: &serde_json::Value,
    id: serde_json::Value,
) -> serde_json::Value {
    let field = |k: &str| {
        req.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let rp_id = field("rp_id");
    let origin = field("origin");
    let username = field("username");
    let challenge = field("challenge");
    if rp_id.is_empty() || origin.is_empty() || challenge.is_empty() {
        return serde_json::json!({"id": id, "error": "rp_id, origin и challenge обязательны", "code": "bad_request"});
    }
    if !rp_id_matches_origin(&rp_id, &origin) {
        return serde_json::json!({"id": id, "error": "rp_id не соответствует origin (анти-фишинг)", "code": "rp_mismatch"});
    }
    let challenge_norm = match normalize_challenge(&challenge) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"id": id, "error": e, "code": "bad_request"}),
    };
    let requested_cred_id = field("credential_id");
    let credential_id = if requested_cred_id.is_empty() {
        match random_bytes(32) {
            Ok(b) => b64url(&b),
            Err(e) => return serde_json::json!({"id": id, "error": e}),
        }
    } else {
        requested_cred_id
    };
    let cred_id_bytes = match b64url_decode(&credential_id) {
        Ok(b) if !b.is_empty() => b,
        _ => return serde_json::json!({"id": id, "error": "некорректный credential_id"}),
    };
    let user_handle = {
        let supplied = field("user_handle");
        if supplied.is_empty() {
            match random_bytes(16) {
                Ok(b) => b64url(&b),
                Err(e) => return serde_json::json!({"id": id, "error": e}),
            }
        } else {
            supplied
        }
    };
    if let Err(e) = b64url_decode(&user_handle) {
        return serde_json::json!({"id": id, "error": e});
    }

    let secret = p256::SecretKey::random(&mut rand::rngs::OsRng);
    let signing_key = match SigningKey::from_slice(&secret.to_bytes()) {
        Ok(k) => k,
        Err(e) => return serde_json::json!({"id": id, "error": format!("EC key: {e}")}),
    };
    let pem = match signing_key_to_pem(&secret) {
        Ok(p) => p,
        Err(e) => return serde_json::json!({"id": id, "error": e}),
    };
    let verifying: VerifyingKey = *signing_key.verifying_key();
    let encoded_point = verifying.to_encoded_point(false);
    let (Some(x), Some(y)) = (encoded_point.x(), encoded_point.y()) else {
        return serde_json::json!({"id": id, "error": "не удалось получить координаты P-256"});
    };
    let mut x_arr = [0u8; 32];
    let mut y_arr = [0u8; 32];
    x_arr.copy_from_slice(x);
    y_arr.copy_from_slice(y);

    // authData: rpIdHash(32) | flags(UP|UV|AT = 0x45) | signCount(0) | AAGUID(16) | credIdLen | credId | COSE key
    let mut auth_data = Vec::new();
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x45);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    auth_data.extend_from_slice(&(cred_id_bytes.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(&cred_id_bytes);
    auth_data.extend_from_slice(&cose_ec2_p256_key(&x_arr, &y_arr));

    let attested = cbor_map(&[
        (cbor_text("fmt"), cbor_text("none")),
        (cbor_text("attStmt"), cbor_map(&[])),
        (cbor_text("authData"), cbor_bytes(&auth_data)),
    ]);
    let client_data = client_data_json("webauthn.create", &challenge_norm, &origin);
    let client_data_b64 = b64url(&client_data);

    // Сохраняем запись passkey в хранилище прокси.
    {
        let mut guard = match store.entries.lock() {
            Ok(g) => g,
            Err(_) => return serde_json::json!({"id": id, "error": "блокировка хранилища"}),
        };
        if guard.iter().any(|e| {
            e.fields.get(PASSKEY_CRED_ID).map(|s| s.as_str()) == Some(credential_id.as_str())
        }) {
            return serde_json::json!({"id": id, "error": "credential_id уже существует", "code": "duplicate"});
        }
        let mut fields = BTreeMap::new();
        fields.insert(PASSKEY_CRED_ID.to_string(), credential_id.clone());
        fields.insert(PASSKEY_PRIVATE_KEY.to_string(), pem.to_string());
        fields.insert(PASSKEY_RP.to_string(), rp_id.clone());
        fields.insert(PASSKEY_USERNAME.to_string(), username.clone());
        fields.insert(PASSKEY_USER_HANDLE.to_string(), user_handle.clone());
        fields.insert(PASSKEY_SIGN_COUNT.to_string(), "0".to_string());
        let display_name = field("user_display_name");
        if !display_name.is_empty() {
            fields.insert("KPEX_PASSKEY_DISPLAY_NAME".to_string(), display_name);
        }
        guard.push(StoredEntry {
            title: rp_id.clone(),
            username,
            password: String::new(),
            url: format!("https://{rp_id}"),
            otp: None,
            fields,
        });
    }
    store.persist();
    serde_json::json!({
        "id": id,
        "ok": true,
        "credential": {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientDataJSON": client_data_b64,
            "attestationObject": b64url(&attested),
            "transports": ["internal"],
        }
    })
}

/// Создать подпись WebAuthn assertion (`navigator.credentials.get`) по passkey из хранилища.
fn handle_passkey_get(
    store: &Store,
    req: &serde_json::Value,
    id: serde_json::Value,
) -> serde_json::Value {
    let field = |k: &str| {
        req.get(k)
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let rp_id = field("rp_id");
    let origin = field("origin");
    let challenge = field("challenge");
    let credential_id = field("credential_id");
    if rp_id.is_empty() || origin.is_empty() || challenge.is_empty() {
        return serde_json::json!({"id": id, "error": "rp_id, origin и challenge обязательны", "code": "bad_request"});
    }
    if !rp_id_matches_origin(&rp_id, &origin) {
        return serde_json::json!({"id": id, "error": "rp_id не соответствует origin", "code": "rp_mismatch"});
    }
    let challenge_norm = match normalize_challenge(&challenge) {
        Ok(c) => c,
        Err(e) => return serde_json::json!({"id": id, "error": e, "code": "bad_request"}),
    };

    let mut guard = match store.entries.lock() {
        Ok(g) => g,
        Err(_) => return serde_json::json!({"id": id, "error": "блокировка хранилища"}),
    };
    let idx = guard.iter().position(|e| {
        let Some(cred) = e.fields.get(PASSKEY_CRED_ID) else {
            return false;
        };
        let rp_ok = e
            .fields
            .get(PASSKEY_RP)
            .map(|rp| rp.eq_ignore_ascii_case(&rp_id))
            .unwrap_or(false);
        if !rp_ok {
            return false;
        }
        if credential_id.is_empty() {
            true
        } else {
            cred == &credential_id
        }
    });
    let Some(idx) = idx else {
        return serde_json::json!({
            "id": id,
            "error": "no passkey for rp",
            "code": "no_passkey"
        });
    };
    let entry = &guard[idx];
    let cred = entry
        .fields
        .get(PASSKEY_CRED_ID)
        .cloned()
        .unwrap_or_default();
    let pem = entry
        .fields
        .get(PASSKEY_PRIVATE_KEY)
        .cloned()
        .unwrap_or_default();
    let user_handle_b64 = entry
        .fields
        .get(PASSKEY_USER_HANDLE)
        .cloned()
        .unwrap_or_default();
    let username = entry.username.clone();
    let sign_count: u32 = entry
        .fields
        .get(PASSKEY_SIGN_COUNT)
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0)
        .wrapping_add(1);

    let signing_key = match signing_key_from_pem(&pem) {
        Ok(k) => k,
        Err(e) => return serde_json::json!({"id": id, "error": e, "code": "corrupt_key"}),
    };

    let client_data = client_data_json("webauthn.get", &challenge_norm, &origin);
    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x05); // UP | UV
    auth_data.extend_from_slice(&sign_count.to_be_bytes());
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&Sha256::digest(&client_data));
    let signature: Signature = signing_key.sign(&signed);
    let sig_der = signature.to_der();
    if let Some(e) = guard.get_mut(idx) {
        e.fields
            .insert(PASSKEY_SIGN_COUNT.to_string(), sign_count.to_string());
    }
    drop(guard);
    store.persist();

    let user_handle_out = if user_handle_b64.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::Value::String(user_handle_b64)
    };
    serde_json::json!({
        "id": id,
        "ok": true,
        "assertion": {
            "id": cred,
            "rawId": cred,
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "clientDataJSON": b64url(&client_data),
            "authenticatorData": b64url(&auth_data),
            "signature": b64url(sig_der.as_bytes()),
            "userHandle": user_handle_out,
            "username": username,
            "signCount": sign_count,
        }
    })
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
            // Приватные ключи passkey никогда не покидают прокси.
            let entries: Vec<StoredEntry> = store
                .for_domain(&domain)
                .into_iter()
                .map(|mut e| {
                    e.fields.remove(PASSKEY_PRIVATE_KEY);
                    e
                })
                .collect();
            serde_json::json!({ "id": id, "entries": entries })
        }
        "passkey-create" => handle_passkey_create(store, req, id),
        "passkey-get" => handle_passkey_get(store, req, id),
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
                        "user_handle": e.fields.get("KPEX_PASSKEY_USER_HANDLE").cloned().unwrap_or_default(),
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
        let reg_add = |key: &str, manifest: &std::path::Path| -> Result<(), String> {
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
                std::path::Path::new(&chrome_manifest_s),
            )?;
        }
        reg_add(
            &format!("HKCU\\Software\\Mozilla\\NativeMessagingHosts\\{HOST_NAME}"),
            std::path::Path::new(&firefox_manifest_s),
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
    fn passkey_create_get_signature_and_security() {
        use p256::ecdsa::signature::Verifier;
        let store = Store::load(None);
        let challenge = b64url(&[7u8; 32]);
        let create_req = serde_json::json!({
            "id": 10,
            "action": "passkey-create",
            "rp_id": "example.com",
            "origin": "https://login.example.com",
            "challenge": challenge,
            "username": "alice@example.com",
            "user_display_name": "Alice",
        });
        let created = handle_action(&store, &create_req);
        assert_eq!(created["ok"], true, "{created}");
        let cred_id = created["credential"]["id"].as_str().unwrap().to_string();
        let att = b64url_decode(created["credential"]["attestationObject"].as_str().unwrap())
            .map(|b| String::from_utf8_lossy(&b).to_string())
            .unwrap_or_default();
        assert!(att.contains("fmt") && att.contains("none") && att.contains("authData"));
        let att_bytes =
            b64url_decode(created["credential"]["attestationObject"].as_str().unwrap()).unwrap();
        let rp_hash = Sha256::digest(b"example.com");
        assert!(att_bytes.windows(32).any(|w| w == rp_hash.as_slice()));
        let cred_bytes = b64url_decode(&cred_id).unwrap();
        assert!(att_bytes
            .windows(cred_bytes.len())
            .any(|w| w == cred_bytes.as_slice()));

        // Приватный ключ сохранён в KPEX_PASSKEY_PRIVATE_KEY_PEM и не отдаётся в get-entries.
        {
            let guard = store.entries.lock().unwrap();
            let entry = guard.last().unwrap();
            assert!(entry.fields.contains_key("KPEX_PASSKEY_PRIVATE_KEY_PEM"));
            assert_eq!(
                entry.fields.get("KPEX_PASSKEY_RELYING_PARTY").unwrap(),
                "example.com"
            );
        }
        let entries = handle_action(
            &store,
            &serde_json::json!({"id": 11, "action": "get-entries", "domain": "login.example.com"}),
        );
        let entries_str = entries.to_string();
        assert!(!entries_str.contains("PRIVATE_KEY_PEM"));
        assert!(!entries_str.contains("BEGIN PRIVATE KEY"));
        assert!(entries_str.contains(&cred_id));

        // Ошибочный origin/rp отклоняется.
        let bad = handle_action(
            &store,
            &serde_json::json!({
                "id": 12, "action": "passkey-create",
                "rp_id": "example.com", "origin": "https://evil.com",
                "challenge": challenge, "username": "mallory"
            }),
        );
        assert_eq!(bad["code"], "rp_mismatch");
        let public_suffix = handle_action(
            &store,
            &serde_json::json!({
                "id": 13, "action": "passkey-create",
                "rp_id": "co.uk", "origin": "https://site.co.uk",
                "challenge": challenge, "username": "mallory"
            }),
        );
        assert_eq!(public_suffix["code"], "rp_mismatch");

        // Assertion: подпись проверяется публичным ключом из PEM.
        let challenge2 = b64url(&[9u8; 32]);
        let get_req = serde_json::json!({
            "id": 14, "action": "passkey-get",
            "rp_id": "example.com", "origin": "https://login.example.com",
            "challenge": challenge2, "credential_id": cred_id,
        });
        let got = handle_action(&store, &get_req);
        assert_eq!(got["ok"], true, "{got}");
        let assertion = &got["assertion"];
        assert_eq!(assertion["signCount"], 1);
        assert_eq!(assertion["id"], cred_id);
        let client_data = b64url_decode(assertion["clientDataJSON"].as_str().unwrap()).unwrap();
        let cd: serde_json::Value = serde_json::from_slice(&client_data).unwrap();
        assert_eq!(cd["type"], "webauthn.get");
        assert_eq!(cd["challenge"], challenge2);
        assert_eq!(cd["origin"], "https://login.example.com");
        let auth_data = b64url_decode(assertion["authenticatorData"].as_str().unwrap()).unwrap();
        assert_eq!(&auth_data[0..32], Sha256::digest(b"example.com").as_slice());
        assert_eq!(auth_data[32], 0x05);
        assert_eq!(u32::from_be_bytes(auth_data[33..37].try_into().unwrap()), 1);
        let sig_bytes = b64url_decode(assertion["signature"].as_str().unwrap()).unwrap();
        let sig = Signature::from_der(&sig_bytes).unwrap();
        let pem = store.entries.lock().unwrap()[0]
            .fields
            .get("KPEX_PASSKEY_PRIVATE_KEY_PEM")
            .unwrap()
            .clone();
        let sk = signing_key_from_pem(&pem).unwrap();
        let mut msg = auth_data.clone();
        msg.extend_from_slice(&Sha256::digest(&client_data));
        sk.verifying_key()
            .verify(&msg, &sig)
            .expect("WebAuthn assertion signature must verify");

        // Второй get увеличивает signCount; чужой credential_id → no_passkey.
        let got2 = handle_action(&store, &get_req);
        assert_eq!(got2["assertion"]["signCount"], 2);
        let missing = handle_action(
            &store,
            &serde_json::json!({
                "id": 15, "action": "passkey-get",
                "rp_id": "example.com", "origin": "https://login.example.com",
                "challenge": challenge2, "credential_id": b64url(b"other"),
            }),
        );
        assert_eq!(missing["code"], "no_passkey");
        let bad_origin = handle_action(
            &store,
            &serde_json::json!({
                "id": 16, "action": "passkey-get",
                "rp_id": "example.com", "origin": "https://evil.com",
                "challenge": challenge2, "credential_id": cred_id,
            }),
        );
        assert_eq!(bad_origin["code"], "rp_mismatch");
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
