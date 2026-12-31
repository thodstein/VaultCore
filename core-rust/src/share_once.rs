//! Share Once (v1.2+): одноразовая передача секрета.
//! Токен самодостаточен (XChaCha20-Poly1305 + случайный ключ внутри токена),
//! а получатель фиксирует идентификатор в локальном журнале `share-once-used.json`,
//! поэтому повторное открытие того же токена на устройстве отклоняется.
//! Срок жизни токена ограничен (`expires_at`).

use crate::error::{CoreError, CoreResult};
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::path::Path;

const TOKEN_PREFIX: &str = "vcso1.";
const MAX_TOKEN_BYTES: usize = 16 * 1024;
const MAX_SECRET_BYTES: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
struct SharePayload {
    v: u8,
    id: String,
    created_at: u64,
    expires_at: u64,
    nonce: String,
    key: String,
    ciphertext: String,
}

/// Создать одноразовый токен для `secret` со сроком жизни `ttl_seconds`.
pub fn create_share_once(secret: &str, ttl_seconds: u64, now_unix: u64) -> CoreResult<String> {
    if secret.is_empty() {
        return Err(CoreError::InvalidFormat("Share Once: пустой секрет".into()));
    }
    if secret.len() > MAX_SECRET_BYTES {
        return Err(CoreError::InvalidFormat(
            "Share Once: секрет больше 4 КБ".into(),
        ));
    }
    if ttl_seconds == 0 {
        return Err(CoreError::InvalidFormat(
            "Share Once: TTL должен быть > 0".into(),
        ));
    }
    let mut rng = rand::rngs::OsRng;
    let mut key = [0u8; 32];
    rng.fill_bytes(&mut key);
    let mut nonce = [0u8; 24];
    rng.fill_bytes(&mut nonce);
    let mut id_bytes = [0u8; 12];
    rng.fill_bytes(&mut id_bytes);
    let id = hex::encode(id_bytes);
    let expires_at = now_unix.saturating_add(ttl_seconds);
    let aad = format!("vcso1:{id}:{expires_at}");
    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: secret.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CoreError::Crypto("Share Once: ошибка шифрования".into()))?;
    let payload = SharePayload {
        v: 1,
        id,
        created_at: now_unix,
        expires_at,
        nonce: hex::encode(nonce),
        key: hex::encode(key),
        ciphertext: hex::encode(ct),
    };
    let json = serde_json::to_vec(&payload)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once JSON: {e}")))?;
    let token = format!(
        "{TOKEN_PREFIX}{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
    );
    if token.len() > MAX_TOKEN_BYTES {
        return Err(CoreError::InvalidFormat(
            "Share Once: токен слишком длинный".into(),
        ));
    }
    Ok(token)
}

fn parse_token(token: &str) -> CoreResult<SharePayload> {
    let trimmed = token.trim();
    let body = trimmed
        .strip_prefix(TOKEN_PREFIX)
        .ok_or_else(|| CoreError::InvalidFormat("Share Once: неверный префикс токена".into()))?;
    if trimmed.len() > MAX_TOKEN_BYTES {
        return Err(CoreError::InvalidFormat(
            "Share Once: токен слишком длинный".into(),
        ));
    }
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once base64: {e}")))?;
    let payload: SharePayload = serde_json::from_slice(&raw)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once JSON: {e}")))?;
    if payload.v != 1 {
        return Err(CoreError::InvalidFormat(
            "Share Once: неподдерживаемая версия".into(),
        ));
    }
    Ok(payload)
}

/// Расшифровать токен без проверки журнала (для предпросмотра/тестов).
pub fn decrypt_share_once(token: &str, now_unix: u64) -> CoreResult<(String, String, u64)> {
    let payload = parse_token(token)?;
    if now_unix > payload.expires_at {
        return Err(CoreError::InvalidFormat(
            "Share Once: срок действия токена истёк".into(),
        ));
    }
    let key = hex::decode(&payload.key)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once key: {e}")))?;
    let nonce = hex::decode(&payload.nonce)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once nonce: {e}")))?;
    let ct = hex::decode(&payload.ciphertext)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once ciphertext: {e}")))?;
    if key.len() != 32 || nonce.len() != 24 {
        return Err(CoreError::InvalidFormat(
            "Share Once: повреждённый токен".into(),
        ));
    }
    let aad = format!("vcso1:{}:{}", payload.id, payload.expires_at);
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| CoreError::Crypto("Share Once: ключ".into()))?;
    let plain = cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| CoreError::Crypto("Share Once: токен повреждён или неверный ключ".into()))?;
    let secret = String::from_utf8(plain)
        .map_err(|_| CoreError::InvalidFormat("Share Once: секрет не UTF-8".into()))?;
    Ok((secret, payload.id, payload.expires_at))
}

fn read_ledger(path: &Path) -> CoreResult<Vec<String>> {
    if !path.exists() {
        return Ok(Vec::new());
    }
    let data = std::fs::read(path)?;
    if data.is_empty() {
        return Ok(Vec::new());
    }
    serde_json::from_slice(&data)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once ledger: {e}")))
}

fn write_ledger(path: &Path, ids: &[String]) -> CoreResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let json = serde_json::to_vec(ids)
        .map_err(|e| CoreError::InvalidFormat(format!("Share Once ledger JSON: {e}")))?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &json)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Открыть одноразовый токен с фиксацией использования в журнале `ledger_path`.
/// Повторное открытие того же `id` на этом устройстве отклоняется.
pub fn open_share_once(ledger_path: &Path, token: &str, now_unix: u64) -> CoreResult<String> {
    let (secret, id, _expires) = decrypt_share_once(token, now_unix)?;
    // В журнале храним только SHA-256 идентификатора (без метаданных токена).
    use sha2::{Digest, Sha256};
    let id_hash = hex::encode(Sha256::digest(id.as_bytes()));
    let mut ids = read_ledger(ledger_path)?;
    if ids.iter().any(|x| x == &id_hash) {
        return Err(CoreError::InvalidFormat(
            "Share Once: токен уже был использован".into(),
        ));
    }
    ids.push(id_hash);
    // Журнал ограничен последними 512 идентификаторами.
    if ids.len() > 512 {
        let start = ids.len() - 512;
        ids.drain(0..start);
    }
    write_ledger(ledger_path, &ids)?;
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn share_once_is_single_use_and_expires() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("share-once-used.json");
        let token = create_share_once("секретный пароль", 60, 1_000).unwrap();
        assert!(token.starts_with("vcso1."));
        assert!(!token.contains("секретный пароль"));
        assert_eq!(
            open_share_once(&ledger, &token, 1_010).unwrap(),
            "секретный пароль"
        );
        assert!(open_share_once(&ledger, &token, 1_011).is_err());
        // Истёкший токен нельзя открыть даже с новым id.
        let expired = create_share_once("old", 10, 2_000).unwrap();
        assert!(open_share_once(&ledger, &expired, 2_011).is_err());
    }

    #[test]
    fn share_once_rejects_tamper_and_bad_input() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = dir.path().join("used.json");
        let token = create_share_once("payload", 60, 100).unwrap();
        let mut tampered = token.clone().into_bytes();
        let last = tampered.len() - 2;
        tampered[last] = if tampered[last] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(tampered).unwrap();
        assert!(open_share_once(&ledger, &tampered, 101).is_err());
        assert!(create_share_once("", 60, 100).is_err());
        assert!(create_share_once("x", 0, 100).is_err());
        assert!(open_share_once(&ledger, "bad-token", 101).is_err());
    }
}
