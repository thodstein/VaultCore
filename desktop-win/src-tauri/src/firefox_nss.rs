//! Расшифровка Firefox NSS (Level 1A, встроено в Tauri):
//! `key4.db` (PKCS#12 PBE SHA1+3DES и PBES2/PBKDF2/AES-CBC, NSS quirk IV `04 0e`),
//! `logins.json` (SDR 3DES/AES-CBC) и `logins.db` Firefox 144+ (JWE dir/A256GCM).
//! Код портирован с Go-импортёра (`browser-importer/firefox.go`), 0 внешних бинарников.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use cbc::cipher::block_padding::Pkcs7;
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use std::path::Path;

const ERR_PRIMARY_REQUIRED: &str =
    "Firefox NSS: требуется Primary Password (мастер-пароль Firefox)";
const ERR_WRONG_PRIMARY: &str = "Firefox NSS: неверный Primary Password";
const NSS_KEY_ID: [u8; 16] = [
    0xF8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

// DER-кодировки OID (содержимое без тега/длины).
const OID_PKCS12_SHA1_3DES: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x05, 0x01, 0x03,
];
const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0a];
const OID_HMAC_SHA512: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x0b];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];

#[derive(Debug, Clone, Default)]
pub struct FirefoxLogin {
    pub url: String,
    pub username: String,
    pub password: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    full: &'a [u8],
}

fn read_tlv(data: &[u8]) -> Result<(Tlv<'_>, &[u8]), String> {
    if data.len() < 2 {
        return Err("ASN.1: слишком короткий TLV".into());
    }
    let tag = data[0];
    let mut pos = 1usize;
    let len_byte = data[pos];
    pos += 1;
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < pos + n {
            return Err("ASN.1: недопустимая длина".into());
        }
        let mut l = 0usize;
        for b in &data[pos..pos + n] {
            l = (l << 8) | (*b as usize);
        }
        pos += n;
        l
    };
    if data.len() < pos + len {
        return Err("ASN.1: выход за границы данных".into());
    }
    let value = &data[pos..pos + len];
    let full = &data[..pos + len];
    Ok((Tlv { tag, value, full }, &data[pos + len..]))
}

fn sequence_children(value: &[u8]) -> Result<Vec<Tlv<'_>>, String> {
    let mut out = Vec::new();
    let mut rest = value;
    while !rest.is_empty() {
        let (tlv, next) = read_tlv(rest)?;
        out.push(tlv);
        rest = next;
    }
    Ok(out)
}

fn parse_alg(full: &[u8]) -> Result<(&[u8], Option<&[u8]>), String> {
    let (seq, _) = read_tlv(full)?;
    if seq.tag != 0x30 {
        return Err("ASN.1: AlgorithmIdentifier не SEQUENCE".into());
    }
    let children = sequence_children(seq.value)?;
    let oid = children
        .first()
        .ok_or_else(|| "ASN.1: пустой AlgorithmIdentifier".to_string())?;
    if oid.tag != 0x06 {
        return Err("ASN.1: OID ожидался первым".into());
    }
    Ok((oid.value, children.get(1).map(|p| p.full)))
}

fn der_uint(tlv: &Tlv<'_>) -> Result<u64, String> {
    if tlv.tag != 0x02 {
        return Err("ASN.1: ожидался INTEGER".into());
    }
    if tlv.value.is_empty() || tlv.value.len() > 8 {
        return Err("ASN.1: INTEGER неверной длины".into());
    }
    let mut v = 0u64;
    for b in tlv.value {
        v = (v << 8) | (*b as u64);
    }
    Ok(v)
}

fn base64_decode_any(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    let std_engine = base64::engine::general_purpose::STANDARD;
    if let Ok(v) = std_engine.decode(trimmed) {
        return Ok(v);
    }
    base64::engine::general_purpose::STANDARD_NO_PAD
        .decode(trimmed)
        .map_err(|e| format!("base64: {e}"))
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, String> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim())
        .map_err(|e| format!("base64url: {e}"))
}

fn hmac_sha1(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("HMAC accepts any key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().to_vec()
}

/// NSS password key: SHA-384 для 48-байтного globalSalt, иначе SHA-1.
fn nss_password_key(global_salt: &[u8], primary_password: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(global_salt.len() + primary_password.len());
    buf.extend_from_slice(global_salt);
    buf.extend_from_slice(primary_password);
    if global_salt.len() == 48 {
        Sha384::digest(&buf).to_vec()
    } else {
        Sha1::digest(&buf).to_vec()
    }
}

/// PKCS#12 PBE with SHA1 and 3DES-CBC (NSS nsspkcs5_PBKDF1Extended).
fn derive_legacy_pbe(password_key: &[u8], salt: &[u8], iterations: u64) -> ([u8; 24], [u8; 8]) {
    let iterations = iterations.max(1);
    let mut input = password_key.to_vec();
    input.extend_from_slice(salt);
    let mut cur: Vec<u8> = Sha1::digest(&input).to_vec();
    for _ in 1..iterations {
        cur = Sha1::digest(&cur).to_vec();
    }
    let padded_len = salt.len().max(20);
    let mut padded = vec![0u8; padded_len];
    padded[..salt.len()].copy_from_slice(salt);
    let state = hmac_sha1(&cur, &[&padded]);
    let block0 = hmac_sha1(&cur, &[&padded, salt]);
    let block1 = hmac_sha1(&cur, &[&state, salt]);
    let mut derived = Vec::with_capacity(40);
    derived.extend_from_slice(&block0);
    derived.extend_from_slice(&block1);
    let mut key = [0u8; 24];
    key.copy_from_slice(&derived[..24]);
    let mut iv = [0u8; 8];
    iv.copy_from_slice(&derived[32..40]);
    (key, iv)
}

fn pbkdf2_derive(
    prf_oid: &[u8],
    password: &[u8],
    salt: &[u8],
    iterations: u64,
    key_len: usize,
) -> Result<Vec<u8>, String> {
    let iters = iterations.max(1) as u32;
    let mut out = vec![0u8; key_len];
    if prf_oid.is_empty() || prf_oid == OID_HMAC_SHA1 {
        pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iters, &mut out);
    } else if prf_oid == OID_HMAC_SHA256 {
        pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iters, &mut out);
    } else if prf_oid == OID_HMAC_SHA384 {
        pbkdf2::pbkdf2_hmac::<Sha384>(password, salt, iters, &mut out);
    } else if prf_oid == OID_HMAC_SHA512 {
        pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iters, &mut out);
    } else {
        return Err("NSS: неподдерживаемый PRF OID".into());
    }
    Ok(out)
}

fn cbc_decrypt<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String>
where
    C: cbc::cipher::BlockCipher
        + cbc::cipher::KeyInit
        + BlockDecryptMut
        + cbc::cipher::BlockSizeUser,
    cbc::Decryptor<C>: KeyIvInit,
{
    let dec = cbc::Decryptor::<C>::new_from_slices(key, iv)
        .map_err(|_| "CBC: неверный ключ/IV".to_string())?;
    dec.decrypt_padded_vec_mut::<Pkcs7>(ciphertext)
        .map_err(|e| format!("CBC/PKCS7: {e}"))
}

fn decrypt_3des_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    if key.len() < 24 {
        return Err("3DES: ключ должен быть 24 байта".into());
    }
    cbc_decrypt::<des::TdesEde3>(&key[..24], iv, ciphertext)
}

fn decrypt_aes_cbc(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
    match key.len() {
        16 => cbc_decrypt::<aes::Aes128>(key, iv, ciphertext),
        24 => cbc_decrypt::<aes::Aes192>(key, iv, ciphertext),
        32 => cbc_decrypt::<aes::Aes256>(key, iv, ciphertext),
        n => Err(format!("AES-CBC: недопустимая длина ключа {n}")),
    }
}

/// Расшифровать ASN.1 DER из key4.db (password-check или nssPrivate.a11).
pub fn decrypt_key4_item(der: &[u8], password_key: &[u8]) -> Result<Vec<u8>, String> {
    let (seq, rest) = read_tlv(der)?;
    if !rest.is_empty() {
        return Err("key4.db ASN.1: лишние байты".into());
    }
    if seq.tag != 0x30 {
        return Err("key4.db ASN.1: ожидался SEQUENCE".into());
    }
    let children = sequence_children(seq.value)?;
    if children.len() != 2 {
        return Err("key4.db ASN.1: EncryptedContentInfo должен иметь 2 поля".into());
    }
    let (oid, params) = parse_alg(children[0].full)?;
    let encrypted = children[1].value;
    if oid == OID_PKCS12_SHA1_3DES {
        let params_full = params.ok_or_else(|| "PKCS12 PBE: нет параметров".to_string())?;
        let (pseq, _) = read_tlv(params_full)?;
        let pchildren = sequence_children(pseq.value)?;
        if pchildren.len() < 2 {
            return Err("PKCS12 PBE params: мало полей".into());
        }
        let salt = pchildren[0].value;
        let iterations = der_uint(&pchildren[1])?;
        let (key, iv) = derive_legacy_pbe(password_key, salt, iterations);
        return decrypt_3des_cbc(&key, &iv, encrypted);
    }
    if oid == OID_PBES2 {
        let params_full = params.ok_or_else(|| "PBES2: нет параметров".to_string())?;
        let (pseq, _) = read_tlv(params_full)?;
        let pchildren = sequence_children(pseq.value)?;
        if pchildren.len() != 2 {
            return Err("PBES2 params: ожидалось 2 поля".into());
        }
        let (kdf_oid, kdf_params_full) = parse_alg(pchildren[0].full)?;
        if kdf_oid != OID_PBKDF2 {
            return Err("PBES2: неподдерживаемый KDF".into());
        }
        let (enc_oid, enc_params_full) = parse_alg(pchildren[1].full)?;
        let kdf_full = kdf_params_full.ok_or_else(|| "PBKDF2: нет параметров".to_string())?;
        let (kseq, _) = read_tlv(kdf_full)?;
        let kchildren = sequence_children(kseq.value)?;
        if kchildren.len() < 2 {
            return Err("PBKDF2 params: мало полей".into());
        }
        let salt = kchildren[0].value;
        if kchildren[0].tag != 0x04 {
            return Err("PBKDF2: salt не OCTET STRING".into());
        }
        let iterations = der_uint(&kchildren[1])?;
        let mut key_len = 0usize;
        let mut idx = 2usize;
        if let Some(c) = kchildren.get(idx) {
            if c.tag == 0x02 {
                key_len = der_uint(c)? as usize;
                idx += 1;
            }
        }
        let prf = if let Some(c) = kchildren.get(idx) {
            parse_alg(c.full)?.0
        } else {
            OID_HMAC_SHA1
        };
        if key_len == 0 {
            key_len = if enc_oid == OID_AES128_CBC {
                16
            } else if enc_oid == OID_AES192_CBC {
                24
            } else {
                32
            };
        }
        let key = pbkdf2_derive(prf, password_key, salt, iterations, key_len)?;
        let enc_params = enc_params_full.ok_or_else(|| "PBES2: нет IV".to_string())?;
        let (iv_tlv, _) = read_tlv(enc_params)?;
        let mut iv = iv_tlv.value.to_vec();
        if iv.len() == 14 {
            // NSS quirk: реальный IV = 04 0e || 14 байт.
            let mut full = vec![0x04, 0x0e];
            full.extend_from_slice(&iv);
            iv = full;
        }
        if enc_oid == OID_AES128_CBC || enc_oid == OID_AES192_CBC || enc_oid == OID_AES256_CBC {
            return decrypt_aes_cbc(&key, &iv, encrypted);
        }
        return Err("PBES2: неподдерживаемый шифр".into());
    }
    Err("key4.db: неподдерживаемый алгоритм".into())
}

fn password_check_matches(check_der: &[u8], global_salt: &[u8], primary: &[u8]) -> bool {
    let key = nss_password_key(global_salt, primary);
    match decrypt_key4_item(check_der, &key) {
        Ok(plain) => plain
            .windows(b"password-check".len())
            .any(|w| w == b"password-check"),
        Err(_) => false,
    }
}

fn select_nss_password(
    global_salt: &[u8],
    check_der: &[u8],
    supplied: &[u8],
) -> Result<Vec<u8>, String> {
    if !supplied.is_empty() && password_check_matches(check_der, global_salt, supplied) {
        return Ok(supplied.to_vec());
    }
    if password_check_matches(check_der, global_salt, &[]) {
        return Ok(Vec::new());
    }
    if !supplied.is_empty() {
        return Err(ERR_WRONG_PRIMARY.into());
    }
    Err(ERR_PRIMARY_REQUIRED.into())
}

/// Расшифровать `encryptedUsername` / `encryptedPassword` из logins.json.
pub fn decrypt_nss_field(b64: &str, master_key: &[u8]) -> Result<String, String> {
    let raw = base64_decode_any(b64)?;
    let (seq, _) = read_tlv(&raw)?;
    if seq.tag != 0x30 {
        return Err("logins.json ASN.1: ожидался SEQUENCE".into());
    }
    let children = sequence_children(seq.value)?;
    if children.len() < 3 {
        return Err("logins.json ASN.1: мало полей".into());
    }
    let (_, params) = parse_alg(children[1].full)?;
    let iv = match params {
        Some(p) => {
            let (tlv, _) = read_tlv(p)?;
            tlv.value.to_vec()
        }
        None => Vec::new(),
    };
    let encrypted = children[2].value;
    let plain = match iv.len() {
        8 => decrypt_3des_cbc(master_key, &iv, encrypted)?,
        16 => decrypt_aes_cbc(master_key, &iv, encrypted)?,
        n => return Err(format!("logins.json: неподдерживаемая длина IV {n}")),
    };
    Ok(String::from_utf8_lossy(&plain).to_string())
}

fn row_bytes(row: &rusqlite::Row<'_>, idx: usize) -> Vec<u8> {
    match row.get_ref(idx) {
        Ok(ValueRef::Blob(b)) => b.to_vec(),
        Ok(ValueRef::Text(t)) => t.to_vec(),
        Ok(ValueRef::Integer(i)) => i.to_be_bytes().to_vec(),
        _ => Vec::new(),
    }
}

/// Прочитать key4.db: вернуть passwordKey и расшифрованные кандидаты мастер-ключей NSS.
pub fn key4_master_keys(
    key4_path: &Path,
    supplied_password: &str,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), String> {
    let conn = Connection::open_with_flags(key4_path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("key4.db: {e}"))?;
    let try_meta = |table: &str| -> Result<(Vec<u8>, Vec<u8>), rusqlite::Error> {
        let mut stmt = conn.prepare(&format!(
            "SELECT item1, item2 FROM {table} WHERE id = 'password'"
        ))?;
        let mut rows = stmt.query([])?;
        if let Some(row) = rows.next()? {
            Ok((row_bytes(row, 0), row_bytes(row, 1)))
        } else {
            Err(rusqlite::Error::QueryReturnedNoRows)
        }
    };
    let (item1, item2) = try_meta("metaData")
        .or_else(|_| try_meta("metadata"))
        .map_err(|_| "key4.db: metadata (password) не найдена".to_string())?;
    let pw = select_nss_password(&item1, &item2, supplied_password.as_bytes())?;
    let password_key = nss_password_key(&item1, &pw);

    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let mut stmt = conn
        .prepare("SELECT a3, a11, a102 FROM nssPrivate")
        .map_err(|e| format!("key4.db nssPrivate: {e}"))?;
    let mut rows = stmt
        .query([])
        .map_err(|e| format!("key4.db nssPrivate: {e}"))?;
    while let Some(row) = rows.next().map_err(|e| e.to_string())? {
        let label = row_bytes(row, 0);
        let a11 = row_bytes(row, 1);
        let a102 = row_bytes(row, 2);
        if a11.is_empty() {
            continue;
        }
        let is_sdr = a102.as_slice() == NSS_KEY_ID;
        let is_logins_key = label.as_slice() == b"as-logins-key";
        if !is_sdr && !is_logins_key {
            continue;
        }
        if let Ok(plain) = decrypt_key4_item(&a11, &password_key) {
            if plain.len() >= 24 {
                if is_logins_key {
                    candidates.insert(0, plain);
                } else {
                    candidates.push(plain);
                }
            }
        }
    }
    if candidates.is_empty() {
        return Err("key4.db: не удалось расшифровать мастер-ключ NSS".into());
    }
    Ok((password_key, candidates))
}

fn decrypt_firefox_secret(b64: &str, candidates: &[Vec<u8>]) -> Result<String, String> {
    let mut last_err = "нет ключей NSS".to_string();
    for key in candidates {
        match decrypt_nss_field(b64, key) {
            Ok(v) => return Ok(v),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

fn decrypt_logins_db_fields(sec_fields: &str, key: &[u8]) -> Result<(String, String), String> {
    let parts: Vec<&str> = sec_fields.trim().split('.').collect();
    if parts.len() != 5 {
        return Err(format!(
            "secFields JWE: ожидалось 5 сегментов, получено {}",
            parts.len()
        ));
    }
    let header_json = base64url_decode(parts[0])?;
    #[derive(Deserialize)]
    struct Header {
        alg: String,
        enc: String,
    }
    let header: Header = serde_json::from_slice(&header_json).map_err(|e| e.to_string())?;
    if header.alg != "dir" || header.enc != "A256GCM" {
        return Err(format!(
            "secFields JWE: неподдерживаемый alg/enc {}/{}",
            header.alg, header.enc
        ));
    }
    let nonce = base64url_decode(parts[2])?;
    let ct = base64url_decode(parts[3])?;
    let tag = base64url_decode(parts[4])?;
    if key.len() != 32 || nonce.len() != 12 || tag.len() != 16 {
        return Err("secFields JWE: неверные длины key/nonce/tag".into());
    }
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|e| e.to_string())?;
    let mut msg = ct;
    msg.extend_from_slice(&tag);
    let plain = cipher
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &msg,
                aad: parts[0].as_bytes(),
            },
        )
        .map_err(|_| "secFields JWE decrypt: ошибка аутентификации".to_string())?;
    #[derive(Deserialize)]
    struct Fields {
        #[serde(default)]
        u: String,
        #[serde(default)]
        p: String,
    }
    let fields: Fields = serde_json::from_slice(&plain).map_err(|e| e.to_string())?;
    Ok((fields.u, fields.p))
}

fn read_firefox_logins_db(
    profile_dir: &Path,
    master_password: &str,
) -> Result<Vec<FirefoxLogin>, String> {
    let (_, candidates) = key4_master_keys(&profile_dir.join("key4.db"), master_password)?;
    let key = candidates
        .iter()
        .find(|c| c.len() == 32)
        .ok_or_else(|| "logins.db: не найден 32-байтный ключ as-logins-key".to_string())?;
    let conn = Connection::open_with_flags(
        profile_dir.join("logins.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .map_err(|e| format!("logins.db: {e}"))?;
    let mut out = Vec::new();
    for table in ["loginsL", "loginsM"] {
        let cols: Vec<String> = {
            let mut stmt = conn
                .prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|e| e.to_string())?;
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))
                .map_err(|e| e.to_string())?
                .filter_map(|r| r.ok())
                .collect();
            names
        };
        if !cols.iter().any(|c| c == "secFields") {
            continue;
        }
        let has_deleted = cols.iter().any(|c| c == "deleted");
        let query = format!(
            "SELECT origin, secFields FROM {table} WHERE secFields IS NOT NULL{}",
            if has_deleted {
                " AND (deleted = 0 OR deleted IS NULL)"
            } else {
                ""
            }
        );
        let mut stmt = match conn.prepare(&query) {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let origin = match row.get_ref(0) {
                Ok(ValueRef::Text(t)) => String::from_utf8_lossy(t).to_string(),
                _ => String::new(),
            };
            let sec = match row.get_ref(1) {
                Ok(ValueRef::Text(t)) => String::from_utf8_lossy(t).to_string(),
                Ok(ValueRef::Blob(b)) => String::from_utf8_lossy(b).to_string(),
                _ => String::new(),
            };
            if origin.is_empty() || sec.is_empty() {
                continue;
            }
            match decrypt_logins_db_fields(&sec, key) {
                Ok((username, password)) => out.push(FirefoxLogin {
                    url: origin,
                    username,
                    password,
                    error: None,
                }),
                Err(e) => out.push(FirefoxLogin {
                    url: origin,
                    username: String::new(),
                    password: String::new(),
                    error: Some(e),
                }),
            }
        }
    }
    Ok(out)
}

/// Прочитать профиль Firefox: logins.db (Firefox 144+), либо logins.json + key4.db.
pub fn read_firefox_logins(
    profile_dir: &Path,
    master_password: &str,
) -> (Vec<FirefoxLogin>, Vec<String>) {
    let mut errors = Vec::new();
    let prefs = std::fs::read_to_string(profile_dir.join("prefs.js")).unwrap_or_default();
    let logins_db = profile_dir.join("logins.db");
    let logins_json = profile_dir.join("logins.json");
    let logins_db_active = logins_db.is_file()
        && (prefs.contains(r#"user_pref("signon.storage.rust.active", true)"#)
            || !logins_json.is_file());
    if logins_db_active {
        match read_firefox_logins_db(profile_dir, master_password) {
            Ok(records) => return (records, errors),
            Err(e) => errors.push(format!("logins.db: {e}")),
        }
    }

    let raw = match std::fs::read_to_string(&logins_json) {
        Ok(r) => r,
        Err(e) => {
            if errors.is_empty() {
                errors.push(format!("logins.json: {e}"));
            }
            return (Vec::new(), errors);
        }
    };
    let parsed: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("logins.json: {e}"));
            return (Vec::new(), errors);
        }
    };
    let key4 = profile_dir.join("key4.db");
    let keys = if key4.is_file() {
        match key4_master_keys(&key4, master_password) {
            Ok((_, c)) => Some(c),
            Err(e) => {
                errors.push(format!("key4.db: {e}"));
                None
            }
        }
    } else {
        errors.push("key4.db: файл не найден в профиле".into());
        None
    };
    let mut out = Vec::new();
    let logins = parsed
        .get("logins")
        .and_then(|l| l.as_array())
        .cloned()
        .unwrap_or_default();
    for l in logins {
        let host = l
            .get("hostname")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let eu = l
            .get("encryptedUsername")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ep = l
            .get("encryptedPassword")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if host.is_empty() || (eu.is_empty() && ep.is_empty()) {
            continue;
        }
        let Some(candidates) = keys.as_ref() else {
            out.push(FirefoxLogin {
                url: host,
                username: String::new(),
                password: String::new(),
                error: Some("key4.db не расшифрован".into()),
            });
            continue;
        };
        let u = if eu.is_empty() {
            Ok(String::new())
        } else {
            decrypt_firefox_secret(eu, candidates)
        };
        let p = if ep.is_empty() {
            Ok(String::new())
        } else {
            decrypt_firefox_secret(ep, candidates)
        };
        match (u, p) {
            (Ok(username), Ok(password)) => out.push(FirefoxLogin {
                url: host,
                username,
                password,
                error: None,
            }),
            (u_res, p_res) => out.push(FirefoxLogin {
                url: host,
                username: String::new(),
                password: String::new(),
                error: Some(
                    u_res
                        .err()
                        .or_else(|| p_res.err())
                        .unwrap_or_else(|| "ошибка расшифровки".into()),
                ),
            }),
        }
    }
    (out, errors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nss_password_key_uses_sha384_for_48_byte_salt() {
        let salt = vec![7u8; 48];
        let key = nss_password_key(&salt, b"pw");
        assert_eq!(key.len(), 48);
        let salt20 = vec![7u8; 20];
        assert_eq!(nss_password_key(&salt20, b"pw").len(), 20);
    }

    #[test]
    fn legacy_pbe_and_cbc_roundtrip() {
        let (key, iv) = derive_legacy_pbe(b"passwordKey", &[1, 2, 3, 4], 3);
        use cbc::cipher::BlockEncryptMut;
        type Enc = cbc::Encryptor<des::TdesEde3>;
        let enc = Enc::new_from_slices(&key, &iv).unwrap();
        let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(b"password-check\x00\x01");
        let pt = decrypt_3des_cbc(&key, &iv, &ct).unwrap();
        assert!(pt.starts_with(b"password-check"));
    }

    #[test]
    fn nss_field_decrypts_aes_cbc_sdr() {
        use cbc::cipher::BlockEncryptMut;
        let key = [9u8; 32];
        let iv = [3u8; 16];
        let enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap();
        let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(b"secret-user-pw");
        // Построить SDR DER: SEQUENCE { OCTET keyId, SEQUENCE { OID aes256, OCTET iv }, OCTET ct }
        fn der(tag: u8, val: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if val.len() < 128 {
                out.push(val.len() as u8);
            } else {
                out.push(0x81);
                out.push(val.len() as u8);
            }
            out.extend_from_slice(val);
            out
        }
        let mut alg_inner = der(0x06, OID_AES256_CBC);
        alg_inner.extend_from_slice(&der(0x04, &iv));
        let alg = der(0x30, &alg_inner);
        let mut seq_inner = der(0x04, &[0u8; 16]);
        seq_inner.extend_from_slice(&alg);
        seq_inner.extend_from_slice(&der(0x04, &ct));
        let sdr = der(0x30, &seq_inner);
        let b64 = base64::engine::general_purpose::STANDARD.encode(sdr);
        assert_eq!(decrypt_nss_field(&b64, &key).unwrap(), "secret-user-pw");
    }

    #[test]
    fn logins_db_jwe_roundtrip() {
        let key = [5u8; 32];
        let nonce = [1u8; 12];
        let header = br#"{"alg":"dir","enc":"A256GCM"}"#;
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(header);
        let n = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce);
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let mut ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: br#"{"u":"user","p":"pass"}"#,
                    aad: h.as_bytes(),
                },
            )
            .unwrap();
        let tag = ct.split_off(ct.len() - 16);
        let c = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&ct);
        let t = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&tag);
        // В JWE 5 сегментов: header..iv.ciphertext.tag (пустой encrypted key).
        let jwe = format!("{h}..{n}.{c}.{t}");
        assert_eq!(
            decrypt_logins_db_fields(&jwe, &key).unwrap(),
            ("user".into(), "pass".into())
        );
    }

    fn der(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 128 {
            out.push(val.len() as u8);
        } else if val.len() < 256 {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn der_int(v: u32) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
        let mut slice = bytes[start..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        der(0x02, &slice)
    }

    fn encrypt_pbes2(plain: &[u8], password_key: &[u8]) -> Vec<u8> {
        use cbc::cipher::BlockEncryptMut;
        let salt = [1u8; 16];
        let iv = [2u8; 16];
        let key = pbkdf2_derive(OID_HMAC_SHA256, password_key, &salt, 1000, 32).unwrap();
        let enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv).unwrap();
        let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plain);
        let mut pbkdf2 = der(0x04, &salt);
        pbkdf2.extend_from_slice(&der_int(1000));
        pbkdf2.extend_from_slice(&der(0x30, &der(0x06, OID_HMAC_SHA256)));
        let kdf_alg = der(0x30, &{
            let mut v = der(0x06, OID_PBKDF2);
            v.extend_from_slice(&der(0x30, &pbkdf2));
            v
        });
        let enc_alg = der(0x30, &{
            let mut v = der(0x06, OID_AES256_CBC);
            v.extend_from_slice(&der(0x04, &iv));
            v
        });
        let mut pbes2 = kdf_alg;
        pbes2.extend_from_slice(&enc_alg);
        let alg = der(0x30, &{
            let mut v = der(0x06, OID_PBES2);
            v.extend_from_slice(&der(0x30, &pbes2));
            v
        });
        der(0x30, &{
            let mut v = alg;
            v.extend_from_slice(&der(0x04, &ct));
            v
        })
    }

    fn encrypt_sdr_b64(plain: &[u8], key: &[u8]) -> String {
        use cbc::cipher::BlockEncryptMut;
        let iv = [4u8; 16];
        let enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(key, &iv).unwrap();
        let ct = enc.encrypt_padded_vec_mut::<Pkcs7>(plain);
        let alg = der(0x30, &{
            let mut v = der(0x06, OID_AES256_CBC);
            v.extend_from_slice(&der(0x04, &iv));
            v
        });
        let mut seq = der(0x04, &[0u8; 16]);
        seq.extend_from_slice(&alg);
        seq.extend_from_slice(&der(0x04, &ct));
        base64::engine::general_purpose::STANDARD.encode(der(0x30, &seq))
    }

    #[test]
    fn reads_synthetic_key4_and_logins_json() {
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path();
        let global_salt = [5u8; 20];
        let password_key = nss_password_key(&global_salt, &[]);
        let check = encrypt_pbes2(b"password-check\x00\x01", &password_key);
        let sdr_key = [7u8; 32];
        let a11 = encrypt_pbes2(&sdr_key, &password_key);
        let conn = Connection::open(profile.join("key4.db")).unwrap();
        conn.execute(
            "CREATE TABLE metaData (id TEXT, item1 BLOB, item2 BLOB)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO metaData (id, item1, item2) VALUES ('password', ?1, ?2)",
            rusqlite::params![global_salt.to_vec(), check],
        )
        .unwrap();
        conn.execute("CREATE TABLE nssPrivate (a3 TEXT, a11 BLOB, a102 BLOB)", [])
            .unwrap();
        conn.execute(
            "INSERT INTO nssPrivate (a3, a11, a102) VALUES ('SDR key', ?1, ?2)",
            rusqlite::params![a11, NSS_KEY_ID.to_vec()],
        )
        .unwrap();
        drop(conn);
        let eu = encrypt_sdr_b64(b"octocat", &sdr_key);
        let ep = encrypt_sdr_b64(b"s3cret-pw", &sdr_key);
        let logins = serde_json::json!({
            "nextId": 2,
            "logins": [{
                "hostname": "https://github.com",
                "encryptedUsername": eu,
                "encryptedPassword": ep
            }]
        });
        std::fs::write(profile.join("logins.json"), logins.to_string()).unwrap();
        let (records, errors) = read_firefox_logins(profile, "");
        assert!(errors.is_empty(), "errors: {errors:?}");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].url, "https://github.com");
        assert_eq!(records[0].username, "octocat");
        assert_eq!(records[0].password, "s3cret-pw");
        assert!(records[0].error.is_none());
    }
}
