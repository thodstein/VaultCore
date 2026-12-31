//! YubiKey OTP (modhex) разбор и офлайн-проверка (v1.2+).
//! Формат: 44 modhex-символа = 12 public ID + 32 зашифрованных (AES-128-ECB)
//! 16 байт: uid[6], use_counter u16 LE, timestamp[3], session_counter u8,
//! random_number u16, crc16. CRC — CRC-16/CCITT reflected (poly 0x8408, init 0xFFFF,
//! residual 0xF0B8 по всем 16 байтам).
//! Для аппаратного HMAC-SHA1 challenge-response требуется физический YubiKey;
//! этот модуль проверяет OTP, полученный, в том числе, через NFC NDEF.

use crate::error::{CoreError, CoreResult};
use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use serde::{Deserialize, Serialize};

const MODHEX_ALPHABET: &[u8; 16] = b"cbdefghijklnrtuv";
const CRC_POLY_REFLECTED: u16 = 0x8408;
const CRC_RESIDUAL_OK: u16 = 0xf0b8;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct YubikeyOtpInfo {
    pub public_id: String,
    pub modhex_valid: bool,
    pub decrypted: bool,
    pub private_id: Option<String>,
    pub use_counter: Option<u16>,
    pub timestamp: Option<u32>,
    pub session_counter: Option<u8>,
    pub random_number: Option<u16>,
    pub crc_ok: bool,
}

fn modhex_nibble(c: u8) -> Option<u8> {
    let lower = c.to_ascii_lowercase();
    MODHEX_ALPHABET
        .iter()
        .position(|x| *x == lower)
        .map(|i| i as u8)
}

/// Декодировать modhex-строку (по 2 символа на байт).
pub fn modhex_decode(input: &str) -> CoreResult<Vec<u8>> {
    let bytes = input.trim().as_bytes();
    if bytes.len() % 2 != 0 {
        return Err(CoreError::InvalidFormat(
            "YubiKey: нечётная длина modhex".into(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = modhex_nibble(bytes[i]).ok_or_else(|| {
            CoreError::InvalidFormat("YubiKey: недопустимый modhex-символ".into())
        })?;
        let lo = modhex_nibble(bytes[i + 1]).ok_or_else(|| {
            CoreError::InvalidFormat("YubiKey: недопустимый modhex-символ".into())
        })?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// CRC-16/CCITT reflected для блока YubiKey OTP; корректный блок даёт 0xF0B8.
pub fn yubikey_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &b in data {
        crc ^= b as u16;
        for _ in 0..8 {
            let j = crc & 1;
            crc >>= 1;
            if j != 0 {
                crc ^= CRC_POLY_REFLECTED;
            }
        }
    }
    crc
}

/// Разобрать OTP без ключа: вернуть public ID и признак корректного modhex.
pub fn parse_yubikey_otp_public(otp: &str) -> CoreResult<YubikeyOtpInfo> {
    let decoded = modhex_decode(otp)?;
    if decoded.len() < 16 || decoded.len() > 24 {
        return Err(CoreError::InvalidFormat(
            "YubiKey: длина OTP должна быть 44 modhex-символа (или 32..48)".into(),
        ));
    }
    let public_len = decoded.len() - 16;
    let public_id = hex::encode(&decoded[..public_len]);
    Ok(YubikeyOtpInfo {
        public_id,
        modhex_valid: true,
        decrypted: false,
        private_id: None,
        use_counter: None,
        timestamp: None,
        session_counter: None,
        random_number: None,
        crc_ok: false,
    })
}

/// Расшифровать и проверить YubiKey OTP с 16-байтным AES-ключом (32 hex-символа).
pub fn decrypt_yubikey_otp(otp: &str, aes_key_hex: &str) -> CoreResult<YubikeyOtpInfo> {
    let key_bytes = hex::decode(aes_key_hex.trim())
        .map_err(|e| CoreError::InvalidFormat(format!("YubiKey AES-ключ hex: {e}")))?;
    if key_bytes.len() != 16 {
        return Err(CoreError::InvalidFormat(
            "YubiKey AES-ключ должен быть 16 байт (32 hex-символа)".into(),
        ));
    }
    let decoded = modhex_decode(otp)?;
    if decoded.len() != 22 {
        return Err(CoreError::InvalidFormat(
            "YubiKey: стандартный OTP должен быть 44 modhex-символа".into(),
        ));
    }
    let public_id = hex::encode(&decoded[..6]);
    let cipher = Aes128::new_from_slice(&key_bytes)
        .map_err(|_| CoreError::Crypto("YubiKey: AES-128 ключ".into()))?;
    let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&decoded[6..22]);
    cipher.decrypt_block(&mut block);
    let plain = block.as_slice();
    let crc = yubikey_crc16(plain);
    let crc_ok = crc == CRC_RESIDUAL_OK;
    if !crc_ok {
        return Err(CoreError::Crypto(format!(
            "YubiKey OTP: CRC не сходится (0x{crc:04x}, ожидалось 0xf0b8)"
        )));
    }
    let private_id = hex::encode(&plain[0..6]);
    let use_counter = u16::from_le_bytes([plain[6], plain[7]]);
    let timestamp = (plain[8] as u32) | ((plain[9] as u32) << 8) | ((plain[10] as u32) << 16);
    let session_counter = plain[11];
    let random_number = u16::from_le_bytes([plain[12], plain[13]]);
    Ok(YubikeyOtpInfo {
        public_id,
        modhex_valid: true,
        decrypted: true,
        private_id: Some(private_id),
        use_counter: Some(use_counter),
        timestamp: Some(timestamp),
        session_counter: Some(session_counter),
        random_number: Some(random_number),
        crc_ok,
    })
}

/// Кодировать байты в modhex (для тестов/генерации).
pub fn modhex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(MODHEX_ALPHABET[(b >> 4) as usize] as char);
        out.push(MODHEX_ALPHABET[(b & 0x0f) as usize] as char);
    }
    out
}

/// AID Yubico (PC/SC / NFC APDU SELECT).
pub const YUBIKEY_AID: [u8; 7] = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01];

/// APDU выбора приложения Yubico: `00 A4 04 00 07 <AID>`.
pub fn select_apdu() -> Vec<u8> {
    let mut apdu = vec![0x00, 0xA4, 0x04, 0x00, 0x07];
    apdu.extend_from_slice(&YUBIKEY_AID);
    apdu
}

/// APDU HMAC-SHA1 challenge-response для слота 1 (`slot=1`, CMD 0x30) или 2 (`slot=2`, CMD 0x38).
/// Challenge дополняется до 64 байт значением длины паддинга (как в KeePassXC).
pub fn hmac_apdu(challenge: &[u8], slot: u8) -> CoreResult<Vec<u8>> {
    if challenge.len() > 64 {
        return Err(CoreError::InvalidFormat(
            "YubiKey challenge не может быть длиннее 64 байт".into(),
        ));
    }
    let cmd = match slot {
        1 => 0x30u8,
        2 => 0x38u8,
        _ => {
            return Err(CoreError::InvalidFormat(
                "YubiKey: слот HMAC должен быть 1 или 2".into(),
            ))
        }
    };
    let mut padded = [0u8; 64];
    padded[..challenge.len()].copy_from_slice(challenge);
    let pad_len = (64 - challenge.len()) as u8;
    padded[challenge.len()..].fill(pad_len);
    let mut apdu = vec![0x00, 0x01, cmd, 0x00, 0x40];
    apdu.extend_from_slice(&padded);
    Ok(apdu)
}

/// Разобрать ответ APDU: 20 байт HMAC-SHA1 + статус 0x9000.
pub fn parse_hmac_response(response: &[u8]) -> CoreResult<Vec<u8>> {
    if response.len() < 22 {
        return Err(CoreError::InvalidFormat(
            "YubiKey HMAC: короткий ответ APDU".into(),
        ));
    }
    let sw = &response[response.len() - 2..];
    if sw != [0x90, 0x00] {
        return Err(CoreError::Crypto(format!(
            "YubiKey HMAC: статус APDU {:02x}{:02x} (ожидался 9000; для NFC приложите ключ повторно)",
            sw[0], sw[1]
        )));
    }
    let body = &response[..response.len() - 2];
    if body.len() != 20 {
        return Err(CoreError::InvalidFormat(format!(
            "YubiKey HMAC: ожидалось 20 байт ответа, получено {}",
            body.len()
        )));
    }
    Ok(body.to_vec())
}

/// Компонент составного ключа из ответа HMAC-SHA1: SHA-256(response) (32 байта).
pub fn composite_component(hmac_response: &[u8]) -> CoreResult<[u8; 32]> {
    use sha2::{Digest, Sha256};
    if hmac_response.len() != 20 {
        return Err(CoreError::InvalidFormat(
            "YubiKey composite: ответ HMAC должен быть 20 байт".into(),
        ));
    }
    let digest = Sha256::digest(hmac_response);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Вычислить HMAC-SHA1 (для проверки ответа challenge-response, если ключ известен).
pub fn hmac_sha1_hex(secret: &[u8], challenge: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    use sha1::Sha1;
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC key");
    mac.update(challenge);
    hex::encode(mac.finalize().into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modhex_roundtrip_and_validation() {
        let bytes = b"\x01\x23\x45\x67\x89\xab";
        let encoded = modhex_encode(bytes);
        assert_eq!(encoded.len(), 12);
        assert_eq!(modhex_decode(&encoded).unwrap(), bytes.to_vec());
        assert!(modhex_decode("c").is_err());
        assert!(modhex_decode("zz").is_err());
    }

    #[test]
    fn crc_and_otp_decrypt_roundtrip() {
        let key = [0x11u8; 16];
        let public = [0x22u8; 6];
        let mut block = [0u8; 16];
        block[0..6].copy_from_slice(&[0xAA; 6]);
        block[6..8].copy_from_slice(&42u16.to_le_bytes());
        block[8] = 3;
        block[9] = 2;
        block[10] = 1;
        block[11] = 7;
        block[12..14].copy_from_slice(&0x1234u16.to_le_bytes());
        // Подбираем CRC: дополняем последние 2 байта так, чтобы residual был 0xF0B8.
        let mut crc: u16 = 0;
        for candidate in 0..=u16::MAX {
            block[14..16].copy_from_slice(&candidate.to_le_bytes());
            if yubikey_crc16(&block) == CRC_RESIDUAL_OK {
                crc = candidate;
                break;
            }
        }
        block[14..16].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(yubikey_crc16(&block), CRC_RESIDUAL_OK);
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut encrypted = aes::cipher::generic_array::GenericArray::clone_from_slice(&block);
        use aes::cipher::BlockEncrypt;
        cipher.encrypt_block(&mut encrypted);
        let mut raw = Vec::new();
        raw.extend_from_slice(&public);
        raw.extend_from_slice(encrypted.as_slice());
        let otp = modhex_encode(&raw);
        assert_eq!(otp.len(), 44);
        let pub_info = parse_yubikey_otp_public(&otp).unwrap();
        assert_eq!(pub_info.public_id, hex::encode(public));
        let info = decrypt_yubikey_otp(&otp, &hex::encode(key)).unwrap();
        assert!(info.crc_ok);
        assert_eq!(
            info.private_id.as_deref(),
            Some(hex::encode([0xAA; 6]).as_str())
        );
        assert_eq!(info.use_counter, Some(42));
        assert_eq!(info.timestamp, Some(0x010203));
        assert_eq!(info.session_counter, Some(7));
        assert_eq!(info.random_number, Some(0x1234));
        // Неверный ключ не проходит CRC.
        assert!(decrypt_yubikey_otp(&otp, &hex::encode([0x33u8; 16])).is_err());
    }

    #[test]
    fn apdu_hmac_framing_and_composite_component() {
        assert_eq!(select_apdu().len(), 12);
        assert_eq!(&select_apdu()[..5], &[0x00, 0xA4, 0x04, 0x00, 0x07]);
        let apdu = hmac_apdu(b"challenge", 1).unwrap();
        assert_eq!(apdu.len(), 69);
        assert_eq!(&apdu[..5], &[0x00, 0x01, 0x30, 0x00, 0x40]);
        assert_eq!(&apdu[5..14], b"challenge");
        assert!(apdu[14..].iter().all(|b| *b == (64 - 9) as u8));
        let apdu2 = hmac_apdu(&[1u8; 64], 2).unwrap();
        assert_eq!(apdu2[2], 0x38);
        assert!(hmac_apdu(&[0u8; 65], 1).is_err());
        assert!(hmac_apdu(b"x", 3).is_err());
        let mut resp = vec![0x5Au8; 20];
        resp.extend_from_slice(&[0x90, 0x00]);
        let parsed = parse_hmac_response(&resp).unwrap();
        assert_eq!(parsed.len(), 20);
        assert_eq!(composite_component(&parsed).unwrap().len(), 32);
        let mut bad = resp.clone();
        bad[20] = 0x69;
        assert!(parse_hmac_response(&bad).is_err());
        assert!(composite_component(&[0u8; 19]).is_err());
    }

    #[test]
    fn hmac_sha1_matches_rfc2202_vector() {
        let key = [0x0bu8; 20];
        let data = b"Hi There";
        assert_eq!(
            hmac_sha1_hex(&key, data),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
    }
}
