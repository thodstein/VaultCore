//! GPG-агент VaultCore: подмножество протокола `gpg-agent` (Assuan) для ключей из KDBX.
//!
//! Ключи берутся из записей `gpg_key` (`VaultCore.GPG.PrivateKey` — OpenSSH или PEM/PKCS#8,
//! опциональные парольная фраза, переопределение keygrip и флаг `VaultCore.GPG.AutoLoad`).
//! Keygrip считается по каноническому S-выражению публичного ключа, как в libgcrypt:
//! SHA-1 для RSA (`std_mpi(modulus)`), SHA-1 по `p,a,b,g,n,q` (Ed25519). Формулы сверены
//! с GnuPG 2.4.9 / libgcrypt 1.12.4.
//!
//! Поддерживаются команды: `RESET`, `BYE`, `OPTION`, `SETKEYDESC`, `SETKEY`, `SETHASH`,
//! `PKSIGN` (RSA PKCS#1 v1.5 SHA-256/384/512, Ed25519), `PKDECRYPT` (RSA PKCS#1 v1.5),
//! `HAVEKEY`, `KEYINFO`, `GETINFO`, `NOP`.

use crate::kdbx::EntryView;
use crate::schema::*;
use ed25519_dalek::pkcs8::DecodePrivateKey;
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Encrypt, Pkcs1v15Sign, PrivateKey as RsaPrivateKey};
use sha1::{Digest, Sha1};
use sha2_11::{Sha256, Sha384, Sha512};
use signature::Signer;
#[cfg(unix)]
use std::io::ErrorKind;
use std::io::{BufRead, Write};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(unix)]
use std::sync::Arc;

/// Коды ошибок gpg-agent (GPG_ERR_SOURCE_GPGAGENT = 4, старший байт 0x04).
pub const ERR_NO_SECKEY: u32 = 67108881;
pub const ERR_INV_VALUE: u32 = 67108919;
pub const ERR_NOT_SUPPORTED: u32 = 67108924;
pub const ERR_INV_DATA: u32 = 67108943;
pub const ERR_CANCELED: u32 = 67108963;
pub const ERR_DECRYPT_FAILED: u32 = 67109016;
pub const ERR_ASS_UNKNOWN_CMD: u32 = 67109139;

pub const GPG_AGENT_VERSION: &str = "2.4.9";

/// Алгоритмы хеша GnuPG (номер из SETHASH).
pub const HASH_SHA1: u32 = 2;
pub const HASH_SHA256: u32 = 8;
pub const HASH_SHA384: u32 = 9;
pub const HASH_SHA512: u32 = 10;
pub const HASH_SHA224: u32 = 11;

#[derive(Debug, Clone)]
pub struct GpgError {
    pub code: u32,
    pub message: String,
}

impl GpgError {
    pub fn new(code: u32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn line(&self) -> Vec<u8> {
        format!("ERR {} {}", self.code, self.message).into_bytes()
    }
}

enum KeyMaterial {
    Rsa(RsaPrivateKey),
    Ed25519(ed25519_dalek::SigningKey),
}

/// Ключ GPG-агента, готовый к подписи и расшифровке.
pub struct GpgAgentKey {
    keygrip: String,
    comment: String,
    material: KeyMaterial,
}

impl std::fmt::Debug for GpgAgentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GpgAgentKey")
            .field("keygrip", &self.keygrip)
            .field("comment", &self.comment)
            .field("algorithm", &self.algorithm())
            .finish()
    }
}

fn sha1_hex(data: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn std_mpi(bytes: &[u8]) -> Vec<u8> {
    let trimmed = {
        let mut start = 0;
        while start + 1 < bytes.len() && bytes[start] == 0 {
            start += 1;
        }
        &bytes[start..]
    };
    if trimmed.first().map(|b| b & 0x80 != 0).unwrap_or(false) {
        let mut out = Vec::with_capacity(trimmed.len() + 1);
        out.push(0);
        out.extend_from_slice(trimmed);
        out
    } else {
        trimmed.to_vec()
    }
}

/// Keygrip RSA-ключа: SHA-1 над `std_mpi(modulus)` (libgcrypt `compute_keygrip`).
pub fn rsa_keygrip(key: &RsaPrivateKey) -> String {
    sha1_hex(&std_mpi(&key.n_bytes()))
}

/// Keygrip Ed25519-ключа (libgcrypt Ed25519 domain params + `q`).
pub fn ed25519_keygrip(public_key: &[u8; 32]) -> String {
    const P: &str = "7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFED";
    const B: &str = "2DFC9311D490018C7338BF8688861767FF8FF5B2BEBE27548A14B235ECA6874A";
    const G: &str = "04216936D3CD6E53FEC0A4E231FDD6DC5C692CC7609525A7B2C9562D608F25D51A6666666666666666666666666666666666666666666666666666666666666658";
    const N: &str = "1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED";
    let mut data = Vec::with_capacity(256);
    for (name, value) in [
        ("p", hex::decode(P).expect("p")),
        ("a", vec![1u8]),
        ("b", hex::decode(B).expect("b")),
        ("g", hex::decode(G).expect("g")),
        ("n", hex::decode(N).expect("n")),
        ("q", public_key.to_vec()),
    ] {
        data.extend_from_slice(format!("(1:{}{}:", name, value.len()).as_bytes());
        data.extend_from_slice(&value);
        data.push(b')');
    }
    sha1_hex(&data)
}

fn parse_key_material(
    private_key_text: &str,
    passphrase: Option<&str>,
) -> Result<(KeyMaterial, String), String> {
    let text = private_key_text.trim();
    if text.is_empty() {
        return Err("пустой приватный ключ GPG".into());
    }
    if text.contains("-----BEGIN OPENSSH PRIVATE KEY-----") {
        let mut key = ssh_key::PrivateKey::from_openssh(text)
            .map_err(|e| format!("разбор OpenSSH-ключа: {e}"))?;
        if key.is_encrypted() {
            let pass = passphrase.unwrap_or("");
            if pass.is_empty() {
                return Err("ключ зашифрован, но парольная фраза не задана".into());
            }
            key = key
                .decrypt(pass.as_bytes())
                .map_err(|e| format!("расшифровка ключа: {e}"))?;
        }
        match key.key_data() {
            ssh_key::private::KeypairData::Ed25519(kp) => {
                let signing = ed25519_dalek::SigningKey::try_from(kp)
                    .map_err(|e| format!("Ed25519 OpenSSH: {e}"))?;
                let grip = ed25519_keygrip(&signing.verifying_key().to_bytes());
                return Ok((KeyMaterial::Ed25519(signing), grip));
            }
            ssh_key::private::KeypairData::Rsa(kp) => {
                let rsa_key =
                    RsaPrivateKey::try_from(kp).map_err(|e| format!("RSA OpenSSH: {e}"))?;
                let grip = rsa_keygrip(&rsa_key);
                return Ok((KeyMaterial::Rsa(rsa_key), grip));
            }
            other => {
                let alg = match other {
                    ssh_key::private::KeypairData::Dsa(_) => "ssh-dss".to_string(),
                    _ => "unsupported".to_string(),
                };
                return Err(format!(
                    "тип ключа {alg} не поддерживается GPG-агентом (RSA/Ed25519)"
                ));
            }
        }
    }
    if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        return Err(
            "зашифрованный PKCS#8 PEM не поддерживается: используйте OpenSSH-ключ с парольной фразой"
                .into(),
        );
    }
    if text.contains("-----BEGIN RSA PRIVATE KEY-----") {
        let key =
            RsaPrivateKey::from_pkcs1_pem(text).map_err(|e| format!("разбор PKCS#1 PEM: {e}"))?;
        let grip = rsa_keygrip(&key);
        return Ok((KeyMaterial::Rsa(key), grip));
    }
    if text.contains("-----BEGIN PRIVATE KEY-----") {
        if let Ok(key) = RsaPrivateKey::from_pkcs8_pem(text) {
            let grip = rsa_keygrip(&key);
            return Ok((KeyMaterial::Rsa(key), grip));
        }
        if let Ok(signing) = ed25519_dalek::SigningKey::from_pkcs8_pem(text) {
            let grip = ed25519_keygrip(&signing.verifying_key().to_bytes());
            return Ok((KeyMaterial::Ed25519(signing), grip));
        }
        return Err("не удалось разобрать PKCS#8 PEM (ожидается RSA или Ed25519)".into());
    }
    Err("неизвестный формат приватного ключа (OpenSSH / PKCS#1 PEM / PKCS#8 PEM)".into())
}

impl GpgAgentKey {
    pub fn from_fields(
        private_key_text: &str,
        passphrase: Option<&str>,
        keygrip_override: Option<&str>,
        comment: &str,
    ) -> Result<Self, String> {
        let (material, computed_grip) = parse_key_material(private_key_text, passphrase)?;
        let keygrip = match keygrip_override.map(str::trim).filter(|s| !s.is_empty()) {
            Some(g) => {
                let clean = g.to_ascii_lowercase();
                if clean.len() != 40 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Err("keygrip должен быть 40 hex-символов".into());
                }
                clean
            }
            None => computed_grip,
        };
        Ok(Self {
            keygrip,
            comment: comment.to_string(),
            material,
        })
    }

    pub fn keygrip(&self) -> &str {
        &self.keygrip
    }

    pub fn comment(&self) -> &str {
        &self.comment
    }

    pub fn algorithm(&self) -> &'static str {
        match self.material {
            KeyMaterial::Rsa(_) => "rsa",
            KeyMaterial::Ed25519(_) => "ed25519",
        }
    }

    /// Подписать хеш (байты из SETHASH) и вернуть каноническое S-выражение `sig-val`.
    pub fn sign_hash_sexp(&self, hash_algo: u32, hash: &[u8]) -> Result<Vec<u8>, GpgError> {
        match &self.material {
            KeyMaterial::Rsa(key) => {
                let sig = match hash_algo {
                    HASH_SHA256 => key
                        .sign(Pkcs1v15Sign::new::<Sha256>(), hash)
                        .map_err(|e| GpgError::new(ERR_INV_VALUE, format!("RSA sign: {e}")))?,
                    HASH_SHA384 => key
                        .sign(Pkcs1v15Sign::new::<Sha384>(), hash)
                        .map_err(|e| GpgError::new(ERR_INV_VALUE, format!("RSA sign: {e}")))?,
                    HASH_SHA512 => key
                        .sign(Pkcs1v15Sign::new::<Sha512>(), hash)
                        .map_err(|e| GpgError::new(ERR_INV_VALUE, format!("RSA sign: {e}")))?,
                    _ => {
                        return Err(GpgError::new(
                            ERR_NOT_SUPPORTED,
                            "алгоритм хеша не поддерживается для RSA",
                        ))
                    }
                };
                let k = key.size();
                let mut em = vec![0u8; k];
                if sig.len() > k {
                    return Err(GpgError::new(ERR_INV_DATA, "размер подписи RSA"));
                }
                em[k - sig.len()..].copy_from_slice(&sig);
                let mut out = b"(7:sig-val(3:rsa(1:s".to_vec();
                out.extend_from_slice(format!("{k}:").as_bytes());
                out.extend_from_slice(&em);
                out.extend_from_slice(b")))");
                Ok(out)
            }
            KeyMaterial::Ed25519(signing) => {
                let signature: ed25519_dalek::Signature = signing.sign(hash);
                let bytes = signature.to_bytes();
                let (r, s) = bytes.split_at(32);
                let mut out = b"(7:sig-val(5:eddsa(1:r32:".to_vec();
                out.extend_from_slice(r);
                out.extend_from_slice(b")(1:s32:");
                out.extend_from_slice(s);
                out.extend_from_slice(b")))");
                Ok(out)
            }
        }
    }

    /// Расшифровать данные (RSA PKCS#1 v1.5).
    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, GpgError> {
        match &self.material {
            KeyMaterial::Rsa(key) => key
                .decrypt(Pkcs1v15Encrypt, ciphertext)
                .map_err(|_| GpgError::new(ERR_DECRYPT_FAILED, "Decryption failed")),
            KeyMaterial::Ed25519(_) => Err(GpgError::new(
                ERR_NOT_SUPPORTED,
                "расшифровка Ed25519 не поддерживается",
            )),
        }
    }

    /// Строка `S KEYINFO` для команды KEYINFO.
    pub fn keyinfo_status(&self) -> String {
        format!("S KEYINFO {} D - - - P - - -", self.keygrip)
    }
}

/// Собрать ключи GPG-агента из записей хранилища (учитывая `VaultCore.GPG.AutoLoad`).
pub fn keys_from_entries(entries: &[EntryView]) -> Vec<GpgAgentKey> {
    let mut keys = Vec::new();
    for entry in entries {
        let private = entry
            .fields
            .get(F_GPG_PRIVATE_KEY)
            .map(String::as_str)
            .unwrap_or("");
        if private.trim().is_empty() {
            continue;
        }
        let autoload = entry
            .fields
            .get(F_GPG_AUTOLOAD)
            .map(|s| s.trim().eq_ignore_ascii_case("true"))
            .unwrap_or(true);
        if !autoload {
            continue;
        }
        let passphrase = entry.fields.get(F_GPG_PASSPHRASE).map(String::as_str);
        let grip_override = entry.fields.get(F_GPG_KEYGRIP).map(String::as_str);
        let comment = if entry.title.trim().is_empty() {
            entry.username.clone()
        } else {
            entry.title.clone()
        };
        if let Ok(key) = GpgAgentKey::from_fields(private, passphrase, grip_override, &comment) {
            keys.push(key);
        }
    }
    keys
}

/// Проверить запись GPG-ключа для UI: `(алгоритм, keygrip)`.
pub fn describe_entry(entry: &EntryView) -> Result<(String, String), String> {
    let private = entry
        .fields
        .get(F_GPG_PRIVATE_KEY)
        .map(String::as_str)
        .unwrap_or("");
    let passphrase = entry.fields.get(F_GPG_PASSPHRASE).map(String::as_str);
    let grip_override = entry.fields.get(F_GPG_KEYGRIP).map(String::as_str);
    let key = GpgAgentKey::from_fields(private, passphrase, grip_override, &entry.title)?;
    Ok((key.algorithm().to_string(), key.keygrip().to_string()))
}

// ===================== Assuan =====================

/// Состояние Assuan-сессии gpg-agent по одному соединению.
#[derive(Default)]
pub struct GpgSession {
    keygrip: Option<String>,
    hash_algo: Option<u32>,
    hash: Option<Vec<u8>>,
    pending_decrypt: bool,
    pending_ciphertext: Vec<u8>,
}

impl GpgSession {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_waiting_inquire(&self) -> bool {
        self.pending_decrypt
    }
}

fn ok_line(text: &str) -> Vec<u8> {
    if text.is_empty() {
        b"OK".to_vec()
    } else {
        format!("OK {text}").into_bytes()
    }
}

fn err_line(code: u32, message: &str) -> Vec<u8> {
    format!("ERR {code} {message}").into_bytes()
}

fn percent_decode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            let hex_part = &input[i + 1..i + 3];
            if let Ok(s) = std::str::from_utf8(hex_part) {
                if let Ok(b) = u8::from_str_radix(s, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// Разбить бинарные данные на строки Assuan `D ...` с экранированием `%`, CR, LF.
pub fn assuan_data_lines(data: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    for chunk in data.chunks(256) {
        let mut line = Vec::with_capacity(2 + chunk.len() * 3);
        line.extend_from_slice(b"D ");
        for &b in chunk {
            match b {
                b'%' => line.extend_from_slice(b"%25"),
                b'\n' => line.extend_from_slice(b"%0A"),
                b'\r' => line.extend_from_slice(b"%0D"),
                _ => line.push(b),
            }
        }
        lines.push(line);
    }
    lines
}

fn parse_hash_algo(token: &str) -> Option<u32> {
    if let Ok(n) = token.parse::<u32>() {
        return Some(n);
    }
    match token.to_ascii_lowercase().as_str() {
        "sha1" => Some(HASH_SHA1),
        "sha224" => Some(HASH_SHA224),
        "sha256" => Some(HASH_SHA256),
        "sha384" => Some(HASH_SHA384),
        "sha512" => Some(HASH_SHA512),
        _ => None,
    }
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn find_key<'a>(keys: &'a [GpgAgentKey], grip: &str) -> Option<&'a GpgAgentKey> {
    let needle = grip.to_ascii_lowercase();
    keys.iter().find(|k| k.keygrip() == needle)
}

fn trim_eol(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && matches!(bytes[end - 1], b'\n' | b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

/// Обработать одну строку Assuan как текст (команды агента).
pub fn handle_assuan_line(
    keys: &[GpgAgentKey],
    session: &mut GpgSession,
    line: &str,
) -> (Vec<Vec<u8>>, bool) {
    handle_assuan_line_bytes(keys, session, line.as_bytes())
}

/// Обработать одну строку Assuan как байты: важно для бинарных `D`-строк INQUIRE.
/// Возвращает строки ответа (без `\n`) и флаг закрытия соединения.
pub fn handle_assuan_line_bytes(
    keys: &[GpgAgentKey],
    session: &mut GpgSession,
    raw_line: &[u8],
) -> (Vec<Vec<u8>>, bool) {
    let line = trim_eol(raw_line);
    // Режим INQUIRE: клиент присылает D-строки с данными и END/CAN.
    if session.pending_decrypt {
        if let Some(rest) = line.strip_prefix(b"D ".as_slice()) {
            session
                .pending_ciphertext
                .extend_from_slice(&percent_decode(rest));
            return (Vec::new(), false);
        }
        if line == b"D" {
            return (Vec::new(), false);
        }
        if line == b"END" {
            let ciphertext = std::mem::take(&mut session.pending_ciphertext);
            session.pending_decrypt = false;
            let Some(grip) = session.keygrip.clone() else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            let Some(key) = find_key(keys, &grip) else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            return match key.decrypt(&ciphertext) {
                Ok(plain) => {
                    let mut lines = assuan_data_lines(&plain);
                    lines.push(ok_line(""));
                    (lines, false)
                }
                Err(e) => (vec![e.line()], false),
            };
        }
        if line == b"CAN" {
            session.pending_decrypt = false;
            session.pending_ciphertext.clear();
            return (vec![err_line(ERR_CANCELED, "Operation cancelled")], false);
        }
        session.pending_decrypt = false;
        session.pending_ciphertext.clear();
        return (vec![err_line(ERR_CANCELED, "Operation cancelled")], false);
    }
    match std::str::from_utf8(line) {
        Ok(text) => handle_assuan_command(keys, session, text),
        Err(_) => (
            vec![err_line(ERR_ASS_UNKNOWN_CMD, "Unknown IPC command")],
            false,
        ),
    }
}

fn handle_assuan_command(
    keys: &[GpgAgentKey],
    session: &mut GpgSession,
    line: &str,
) -> (Vec<Vec<u8>>, bool) {
    let (cmd_raw, args) = match line.split_once(' ') {
        Some((c, a)) => (c, a.trim()),
        None => (line, ""),
    };
    let cmd = cmd_raw.to_ascii_uppercase();
    match cmd.as_str() {
        "RESET" => {
            session.keygrip = None;
            session.hash_algo = None;
            session.hash = None;
            (vec![ok_line("")], false)
        }
        "BYE" => (vec![ok_line("closing connection")], true),
        "OPTION" | "SETKEYDESC" | "NOP" | "UPDATESTARTUPTTY" | "END" => (vec![ok_line("")], false),
        "SETKEY" => {
            let mut grip = args;
            if let Some(rest) = grip.strip_prefix("--another ") {
                grip = rest.trim();
            }
            if !is_hex40(grip) {
                return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false);
            }
            session.keygrip = Some(grip.to_ascii_lowercase());
            (vec![ok_line("")], false)
        }
        "SETHASH" => {
            let mut iter = args.split_whitespace();
            let Some(first) = iter.next() else {
                return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false);
            };
            let (algo_token, hex_hash) = if let Some(name) = first.strip_prefix("--hash=") {
                match iter.next() {
                    Some(h) => (name, h),
                    None => return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false),
                }
            } else {
                match iter.next() {
                    Some(h) => (first, h),
                    None => return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false),
                }
            };
            let Some(algo) = parse_hash_algo(algo_token) else {
                return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false);
            };
            let Ok(hash) = hex::decode(hex_hash) else {
                return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false);
            };
            session.hash_algo = Some(algo);
            session.hash = Some(hash);
            (vec![ok_line("")], false)
        }
        "PKSIGN" => {
            let Some(grip) = session.keygrip.clone() else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            let Some(key) = find_key(keys, &grip) else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            let (Some(algo), Some(hash)) = (session.hash_algo, session.hash.clone()) else {
                return (vec![err_line(ERR_INV_VALUE, "Missing hash")], false);
            };
            match key.sign_hash_sexp(algo, &hash) {
                Ok(sexp) => {
                    let mut lines = assuan_data_lines(&sexp);
                    lines.push(ok_line(""));
                    (lines, false)
                }
                Err(e) => (vec![e.line()], false),
            }
        }
        "PKDECRYPT" => {
            let Some(grip) = session.keygrip.clone() else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            let Some(key) = find_key(keys, &grip) else {
                return (vec![err_line(ERR_NO_SECKEY, "No secret key")], false);
            };
            if key.algorithm() != "rsa" {
                return (vec![err_line(ERR_NOT_SUPPORTED, "Not supported")], false);
            }
            session.pending_decrypt = true;
            session.pending_ciphertext.clear();
            (
                vec![
                    b"S INQUIRE_MAXLEN 4096".to_vec(),
                    b"INQUIRE CIPHERTEXT".to_vec(),
                ],
                false,
            )
        }
        "HAVEKEY" => {
            let grips: Vec<&str> = args
                .split_whitespace()
                .filter(|t| !t.starts_with('-') && is_hex40(t))
                .collect();
            if grips.is_empty() || find_key(keys, grips[0]).is_some() {
                (vec![ok_line("")], false)
            } else {
                (vec![err_line(ERR_NO_SECKEY, "No secret key")], false)
            }
        }
        "KEYINFO" => {
            let grip = args
                .split_whitespace()
                .find(|t| !t.starts_with('-'))
                .unwrap_or("");
            if !is_hex40(grip) {
                return (vec![err_line(ERR_INV_VALUE, "Invalid value")], false);
            }
            match find_key(keys, grip) {
                Some(key) => {
                    let data_mode = args.split_whitespace().any(|t| t == "--data");
                    let info = key.keyinfo_status();
                    let mut lines = vec![];
                    if data_mode {
                        let payload = info.strip_prefix("S ").unwrap_or(&info);
                        lines.extend(assuan_data_lines(payload.as_bytes()));
                    } else {
                        lines.push(info.into_bytes());
                    }
                    lines.push(ok_line(""));
                    (lines, false)
                }
                None => (vec![err_line(ERR_NO_SECKEY, "No secret key")], false),
            }
        }
        "GETINFO" => {
            let what = args.split_whitespace().next().unwrap_or("");
            match what {
                "version" => (
                    vec![format!("D {GPG_AGENT_VERSION}").into_bytes(), ok_line("")],
                    false,
                ),
                "pid" => (
                    vec![
                        format!("D {}", std::process::id()).into_bytes(),
                        ok_line(""),
                    ],
                    false,
                ),
                "flavor" => (vec![b"D 3".to_vec(), ok_line("")], false),
                _ => (vec![ok_line("")], false),
            }
        }
        "" => (Vec::new(), false),
        _ => (
            vec![err_line(ERR_ASS_UNKNOWN_CMD, "Unknown IPC command")],
            false,
        ),
    }
}

/// Обслуживать Assuan-поток (строки `\n`, ответы с `\n`).
pub fn process_assuan_stream<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    keys: &[GpgAgentKey],
) -> std::io::Result<()> {
    let mut session = GpgSession::new();
    let mut raw = Vec::new();
    loop {
        raw.clear();
        let n = reader.read_until(b'\n', &mut raw)?;
        if n == 0 {
            return Ok(());
        }
        let (lines, close) = handle_assuan_line_bytes(keys, &mut session, &raw);
        for l in lines {
            writer.write_all(&l)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        if close {
            return Ok(());
        }
    }
}

/// Сервер GPG-агента на Unix-сокете (POSIX-сторона).
#[cfg(unix)]
pub fn serve_unix_socket(
    path: &std::path::Path,
    keys_provider: Arc<dyn Fn() -> Vec<GpgAgentKey> + Send + Sync>,
    stop: Arc<AtomicBool>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    if path.exists() {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)?;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    listener.set_nonblocking(true)?;
    let socket_path = path.to_path_buf();
    let handle = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let keys = keys_provider();
                    let Ok(writer) = stream.try_clone() else {
                        continue;
                    };
                    std::thread::spawn(move || {
                        let _ =
                            process_assuan_stream(std::io::BufReader::new(stream), writer, &keys);
                    });
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                Err(_) => break,
            }
        }
        let _ = std::fs::remove_file(socket_path);
    });
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519_TEST_PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIHyuBw2pQ9lajBINuvasCvi+wJ/4ldScYZSZxtj9IPFU\n-----END PRIVATE KEY-----\n";

    fn rsa_test_pem() -> String {
        // Тестовый RSA-ключ 2048 (сгенерирован только для unit-тестов, не является секретом).
        std::fs::read_to_string("tests/fixtures/rsa_test_key.pem")
            .expect("tests/fixtures/rsa_test_key.pem должен существовать")
    }

    #[test]
    fn ed25519_keygrip_matches_gnupg_vector() {
        // Публичный ключ и keygrip, полученные `gpg --with-keygrip --list-secret-keys` (GnuPG 2.4.9).
        let q: [u8; 32] =
            hex::decode("d22d717967a4a7da5e1be072aae4a23fea1aa7ccb7c76ac2642ba958ec78a53d")
                .unwrap()
                .try_into()
                .unwrap();
        assert_eq!(
            ed25519_keygrip(&q),
            "7ab4034998e975ee1dc61765d424bc4fc0b5a1d0"
        );
    }

    #[test]
    fn rsa_keygrip_matches_gnupg_vector_and_parses_formats() {
        let pem = rsa_test_pem();
        let key = GpgAgentKey::from_fields(&pem, None, None, "rsa").unwrap();
        assert_eq!(key.algorithm(), "rsa");
        assert_eq!(key.keygrip(), "da41471bbd5c25d7fd4fa7b8a86eb711cc3fd5bc");
        let pkcs1 = rsa::pkcs1::EncodeRsaPrivateKey::to_pkcs1_pem(
            &RsaPrivateKey::from_pkcs8_pem(&pem).unwrap(),
            rsa::pkcs1::LineEnding::LF,
        )
        .unwrap();
        let parsed = GpgAgentKey::from_fields(&pkcs1, None, None, "rsa-pkcs1").unwrap();
        assert_eq!(parsed.keygrip(), key.keygrip());
        // Переопределение keygrip валидируется.
        let override_grip = "aa".repeat(20);
        let custom = GpgAgentKey::from_fields(&pem, None, Some(&override_grip), "c").unwrap();
        assert_eq!(custom.keygrip(), override_grip);
        assert!(GpgAgentKey::from_fields(&pem, None, Some("xyz"), "c").is_err());
        assert!(GpgAgentKey::from_fields("", None, None, "c").is_err());
        assert!(GpgAgentKey::from_fields("not a key", None, None, "c").is_err());
    }

    fn run_raw(keys: &[GpgAgentKey], session: &mut GpgSession, line: &str) -> Vec<Vec<u8>> {
        handle_assuan_line(keys, session, line).0
    }

    fn lines_text(lines: &[Vec<u8>]) -> Vec<String> {
        lines
            .iter()
            .map(|l| String::from_utf8_lossy(l).to_string())
            .collect()
    }

    fn run_command(keys: &[GpgAgentKey], session: &mut GpgSession, line: &str) -> Vec<String> {
        lines_text(&run_raw(keys, session, line))
    }

    fn data_lines_to_bytes(lines: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for l in lines {
            if let Some(rest) = l.strip_prefix(b"D ") {
                out.extend_from_slice(&percent_decode(rest));
            }
        }
        out
    }

    #[test]
    fn assuan_ed25519_sign_and_protocol_edges() {
        let key = GpgAgentKey::from_fields(ED25519_TEST_PEM, None, None, "ed").unwrap();
        let grip = key.keygrip().to_string();
        let keys = vec![key];
        let mut session = GpgSession::new();

        assert_eq!(run_command(&keys, &mut session, "RESET"), vec!["OK"]);
        assert_eq!(
            run_command(&keys, &mut session, &format!("SETKEY {grip}")),
            vec!["OK"]
        );
        let hash = <Sha256 as sha2_11::Digest>::digest(b"vaultcore-gpg-agent-test");
        let hash = hex::encode(hash);
        assert_eq!(
            run_command(&keys, &mut session, &format!("SETHASH 8 {hash}")),
            vec!["OK"]
        );
        let lines = run_raw(&keys, &mut session, "PKSIGN");
        assert_eq!(lines.last().unwrap().as_slice(), b"OK");
        let sexp = data_lines_to_bytes(&lines);
        let expected_prefix = "(7:sig-val(5:eddsa(1:r32:";
        let text = String::from_utf8_lossy(&sexp);
        assert!(text.starts_with(expected_prefix), "{text}");
        assert!(text.ends_with(")))"));
        // Извлекаем r||s и проверяем подпись Ed25519 над хешем.
        let r_start = expected_prefix.len();
        let r = &sexp[r_start..r_start + 32];
        let s_marker = b")(1:s32:";
        assert_eq!(&sexp[r_start + 32..r_start + 32 + s_marker.len()], s_marker);
        let s_start = r_start + 32 + s_marker.len();
        let s = &sexp[s_start..s_start + 32];
        assert_eq!(&sexp[s_start + 32..], b")))");
        let mut sig_bytes = Vec::with_capacity(64);
        sig_bytes.extend_from_slice(r);
        sig_bytes.extend_from_slice(s);
        let signing = ed25519_dalek::SigningKey::from_pkcs8_pem(ED25519_TEST_PEM).unwrap();
        let verifying = signing.verifying_key();
        let signature = ed25519_dalek::Signature::from_bytes(&sig_bytes.try_into().unwrap());
        use ed25519_dalek::Verifier;
        let hash_bytes = hex::decode(&hash).unwrap();
        verifying.verify(&hash_bytes, &signature).unwrap();

        // KEYINFO/HAVEKEY/GETINFO.
        assert!(
            run_command(&keys, &mut session, &format!("KEYINFO {grip}"))[0]
                .starts_with(&format!("S KEYINFO {grip} D - - - P"))
        );
        assert_eq!(
            run_command(&keys, &mut session, &format!("HAVEKEY {}", "0".repeat(40))),
            vec![format!("ERR {ERR_NO_SECKEY} No secret key")]
        );
        assert_eq!(
            run_command(&keys, &mut session, &format!("HAVEKEY {grip}")),
            vec!["OK"]
        );
        assert_eq!(
            run_command(&keys, &mut session, "GETINFO version")[0],
            format!("D {GPG_AGENT_VERSION}")
        );
        assert_eq!(
            run_command(&keys, &mut session, "UNKNOWNCMD"),
            vec![format!("ERR {ERR_ASS_UNKNOWN_CMD} Unknown IPC command")]
        );
        assert_eq!(
            run_command(&keys, &mut session, "SETKEY zzz"),
            vec![format!("ERR {ERR_INV_VALUE} Invalid value")]
        );
        assert_eq!(
            run_command(&keys, &mut session, "SETHASH 8 zz"),
            vec![format!("ERR {ERR_INV_VALUE} Invalid value")]
        );
        let other_grip = "11".repeat(20);
        assert_eq!(
            run_command(&keys, &mut session, &format!("SETKEY {other_grip}")),
            vec!["OK"]
        );
        assert_eq!(
            run_command(&keys, &mut session, "PKSIGN"),
            vec![format!("ERR {ERR_NO_SECKEY} No secret key")]
        );
        assert_eq!(
            run_command(&keys, &mut session, "PKDECRYPT"),
            vec![format!("ERR {ERR_NO_SECKEY} No secret key")]
        );
        let (lines, close) = handle_assuan_line(&keys, &mut session, "BYE");
        assert!(close);
        assert_eq!(String::from_utf8_lossy(&lines[0]), "OK closing connection");
    }

    #[test]
    fn assuan_rsa_sign_decrypt_and_stream_roundtrip() {
        let pem = rsa_test_pem();
        let key = GpgAgentKey::from_fields(&pem, None, None, "rsa").unwrap();
        let grip = key.keygrip().to_string();
        let rsa_priv = RsaPrivateKey::from_pkcs8_pem(&pem).unwrap();
        let pubkey = rsa_priv.to_public_key();
        let keys = vec![key];
        let mut session = GpgSession::new();

        // PKSIGN (SHA-256).
        run_command(&keys, &mut session, &format!("SETKEY {grip}"));
        let digest = <Sha256 as sha2_11::Digest>::digest(b"rsa message");
        let digest = digest.as_slice();
        assert_eq!(
            run_command(
                &keys,
                &mut session,
                &format!("SETHASH 8 {}", hex::encode(digest))
            ),
            vec!["OK"]
        );
        let lines = run_raw(&keys, &mut session, "PKSIGN");
        assert_eq!(lines.last().unwrap().as_slice(), b"OK");
        let sexp = data_lines_to_bytes(&lines);
        let prefix = b"(7:sig-val(3:rsa(1:s";
        assert!(sexp.starts_with(prefix));
        let rest = &sexp[prefix.len()..];
        let colon = rest.iter().position(|&b| b == b':').unwrap();
        let len: usize = std::str::from_utf8(&rest[..colon])
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(len, rsa_priv.size());
        let em = &rest[colon + 1..colon + 1 + len];
        assert_eq!(&rest[colon + 1 + len..], b")))");
        pubkey
            .verify(Pkcs1v15Sign::new::<Sha256>(), digest, em)
            .unwrap();

        // Неподдерживаемый алгоритм хеша.
        assert_eq!(
            run_command(
                &keys,
                &mut session,
                &format!("SETHASH 2 {}", "aa".repeat(20))
            ),
            vec!["OK"]
        );
        assert_eq!(
            run_command(&keys, &mut session, "PKSIGN"),
            vec![format!(
                "ERR {ERR_NOT_SUPPORTED} алгоритм хеша не поддерживается для RSA"
            )]
        );

        // PKDECRYPT: INQUIRE → D ... → END.
        let mut rng = rsa::rand_core::UnwrapErr(ssh_key::getrandom::SysRng);
        let ciphertext = pubkey
            .encrypt(&mut rng, Pkcs1v15Encrypt, b"vaultcore secret")
            .unwrap();
        let (lines, close) = handle_assuan_line(&keys, &mut session, "PKDECRYPT");
        assert!(!close);
        let text: Vec<String> = lines
            .iter()
            .map(|l| String::from_utf8_lossy(l).to_string())
            .collect();
        assert_eq!(text, vec!["S INQUIRE_MAXLEN 4096", "INQUIRE CIPHERTEXT"]);
        assert!(session.is_waiting_inquire());
        for l in assuan_data_lines(&ciphertext) {
            let (resp, _) = handle_assuan_line_bytes(&keys, &mut session, &l);
            assert!(resp.is_empty());
        }
        let (resp, _) = handle_assuan_line(&keys, &mut session, "END");
        assert_eq!(resp.last().unwrap().as_slice(), b"OK");
        assert_eq!(data_lines_to_bytes(&resp), b"vaultcore secret");

        // Полный поток через process_assuan_stream.
        let mut input = Vec::new();
        input.extend_from_slice(
            format!(
                "RESET\nSETKEY {grip}\nSETHASH 8 {}\nPKSIGN\nBYE\n",
                hex::encode(digest)
            )
            .as_bytes(),
        );
        let mut output = Vec::new();
        process_assuan_stream(std::io::Cursor::new(input), &mut output, &keys).unwrap();
        let text = String::from_utf8_lossy(&output);
        assert!(text.contains("OK\n"));
        assert!(text.contains("OK closing connection\n"));
        assert!(text.contains("D (7:sig-val"));
    }

    #[test]
    fn keys_from_entries_respects_autoload_and_fields() {
        let mut entry = EntryView {
            uuid: "g1".into(),
            group_uuid: String::new(),
            group_path: String::new(),
            title: "My GPG key".into(),
            username: "gpg".into(),
            password: String::new(),
            url: String::new(),
            notes: String::new(),
            otp: String::new(),
            entry_type: EntryType::GpgKey.as_str().into(),
            tags: vec![],
            favorite: false,
            fields: std::collections::BTreeMap::new(),
            created: None,
            modified: None,
            history_count: 0,
            expires: false,
            expiry: None,
        };
        entry
            .fields
            .insert(F_GPG_PRIVATE_KEY.into(), ED25519_TEST_PEM.into());
        let keys = keys_from_entries(std::slice::from_ref(&entry));
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment(), "My GPG key");
        assert_eq!(keys[0].algorithm(), "ed25519");
        let (alg, grip) = describe_entry(&entry).unwrap();
        assert_eq!(alg, "ed25519");
        assert_eq!(grip.len(), 40);
        entry.fields.insert(F_GPG_KEYGRIP.into(), "ab".repeat(20));
        let (_, overridden) = describe_entry(&entry).unwrap();
        assert_eq!(overridden, "ab".repeat(20));
        entry.fields.insert(F_GPG_AUTOLOAD.into(), "false".into());
        assert!(keys_from_entries(&[entry]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_answers_getinfo() {
        use std::io::{BufReader, Read};
        use std::os::unix::net::UnixStream;
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("gpg.sock");
        let pem = ED25519_TEST_PEM.to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let handle = serve_unix_socket(
            &sock,
            Arc::new(move || vec![GpgAgentKey::from_fields(&pem, None, None, "u").unwrap()]),
            stop.clone(),
        )
        .unwrap();
        let mut stream = UnixStream::connect(&sock).unwrap();
        stream.write_all(b"GETINFO version\nBYE\n").unwrap();
        stream.flush().unwrap();
        let mut reader = BufReader::new(stream);
        let mut out = String::new();
        reader.read_to_string(&mut out).unwrap();
        assert!(out.contains(&format!("D {GPG_AGENT_VERSION}\n")));
        assert!(out.contains("OK closing connection\n"));
        stop.store(true, Ordering::SeqCst);
        let _ = handle.join();
    }
}
