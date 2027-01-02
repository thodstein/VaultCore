//! Движок 2FA: TOTP (RFC 6238), HOTP (RFC 4226), Steam Guard.
//! Источник: `otpauth://` URI и `steam://` URI (совместимо с KeePassXC/KeePassDX).

use crate::error::{CoreError, CoreResult};
use crate::schema::F_OTP;
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use url::Url;
use zeroize::Zeroizing;

/// Алгоритм HMAC для OTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// Вид одноразового кода.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtpKind {
    Totp { period: u64 },
    Hotp { counter: u64 },
    Steam,
}

/// Разобранный OTP-параметр из URI.
#[derive(Debug, Clone)]
pub struct OtpAuth {
    pub label: String,
    pub issuer: String,
    pub secret: Zeroizing<Vec<u8>>,
    pub digits: u32,
    pub algorithm: OtpAlgorithm,
    pub kind: OtpKind,
}

fn decode_secret(secret: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
    let cleaned: String = secret
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() {
        return Err(CoreError::InvalidFormat("пустой OTP secret".into()));
    }
    if let Some(bytes) = base32::decode(base32::Alphabet::Rfc4648 { padding: false }, &cleaned) {
        return Ok(Zeroizing::new(bytes));
    }
    // Steam часто передаёт base64.
    use base32::Alphabet;
    let _ = Alphabet::Rfc4648 { padding: false };
    let bin = Zeroizing::new(cleaned);
    if let Ok(bytes) = base64_decode(&bin) {
        return Ok(Zeroizing::new(bytes));
    }
    Err(CoreError::InvalidFormat(
        "OTP secret не Base32/Base64".into(),
    ))
}

fn base64_decode(input: &str) -> Result<Vec<u8>, ()> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    for c in input.bytes() {
        if c == b'=' || c == b'\r' || c == b'\n' {
            continue;
        }
        let val = TABLE.iter().position(|&t| t == c).ok_or(())? as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn parse_algorithm(s: &str) -> OtpAlgorithm {
    match s.to_ascii_uppercase().as_str() {
        "SHA256" => OtpAlgorithm::Sha256,
        "SHA512" => OtpAlgorithm::Sha512,
        _ => OtpAlgorithm::Sha1,
    }
}

/// Разобрать `otpauth://totp/...`, `otpauth://hotp/...` или `steam://...`.
pub fn parse_otpauth(uri: &str) -> CoreResult<OtpAuth> {
    let trimmed = uri.trim();
    if let Some(rest) = trimmed.strip_prefix("steam://") {
        let secret = decode_secret(rest.trim_end_matches('/'))?;
        return Ok(OtpAuth {
            label: "Steam".into(),
            issuer: "Steam".into(),
            secret,
            digits: 5,
            algorithm: OtpAlgorithm::Sha1,
            kind: OtpKind::Steam,
        });
    }
    let url =
        Url::parse(trimmed).map_err(|e| CoreError::InvalidFormat(format!("otpauth URI: {e}")))?;
    if url.scheme() != "otpauth" {
        return Err(CoreError::InvalidFormat("ожидался otpauth:// URI".into()));
    }
    let kind_str = url.host_str().unwrap_or("").to_ascii_lowercase();
    let mut kind = match kind_str.as_str() {
        "totp" => OtpKind::Totp { period: 30 },
        "hotp" => OtpKind::Hotp { counter: 0 },
        other => {
            return Err(CoreError::InvalidFormat(format!(
                "неизвестный OTP тип {other}"
            )))
        }
    };
    let mut secret = None;
    let mut algorithm = OtpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut issuer = String::new();
    let mut period: u64 = 30;
    let mut counter: u64 = 0;
    for (k, v) in url.query_pairs() {
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(v.to_string()),
            "algorithm" => algorithm = parse_algorithm(&v),
            "digits" => {
                if let Ok(n) = v.parse::<u32>() {
                    digits = n.clamp(4, 10);
                }
            }
            "period" => {
                if let Ok(n) = v.parse::<u64>() {
                    if n > 0 {
                        period = n;
                    }
                }
            }
            "counter" => {
                if let Ok(n) = v.parse::<u64>() {
                    counter = n;
                }
            }
            "issuer" => issuer = v.to_string(),
            _ => {}
        }
    }
    let secret =
        secret.ok_or_else(|| CoreError::InvalidFormat("в otpauth URI нет secret".into()))?;
    let secret = decode_secret(&secret)?;
    let label_raw = url.path().trim_start_matches('/').to_string();
    let label = label_raw.replace("%20", " ");
    if issuer.is_empty() {
        if let Some((prefix, _)) = label.split_once(':') {
            issuer = prefix.trim().to_string();
        }
    }
    match kind {
        OtpKind::Totp { .. } => kind = OtpKind::Totp { period },
        OtpKind::Hotp { .. } => kind = OtpKind::Hotp { counter },
        OtpKind::Steam => {}
    }
    Ok(OtpAuth {
        label,
        issuer,
        secret,
        digits,
        algorithm,
        kind,
    })
}

fn encode_base32(bytes: &[u8]) -> String {
    base32::encode(base32::Alphabet::Rfc4648 { padding: false }, bytes)
}

fn kee_pass_algorithm(value: &str) -> OtpAlgorithm {
    let norm = value.to_ascii_uppercase().replace(['-', '_'], "");
    if norm.contains("SHA512") {
        OtpAlgorithm::Sha512
    } else if norm.contains("SHA256") {
        OtpAlgorithm::Sha256
    } else {
        OtpAlgorithm::Sha1
    }
}

/// Синтезировать `otpauth://totp/...` из полей KeePass 2.47+ (`TimeOtp-*`).
///
/// Поддерживаются секреты в Base32, Hex, Base64 и открытом тексте; период (`TimeOtp-Period`),
/// число цифр (`TimeOtp-Length`) и алгоритм (`TimeOtp-Algorithm`, включая XML-dsig URI).
pub fn otpauth_from_fields(fields: &std::collections::BTreeMap<String, String>) -> Option<String> {
    let base32_secret = fields
        .get("TimeOtp-Secret-Base32")
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_whitespace() && *c != '=')
                .map(|c| c.to_ascii_uppercase())
                .collect::<String>()
        })
        .filter(|s| !s.is_empty());
    let secret = if let Some(s) = base32_secret {
        s
    } else if let Some(hex) = fields.get("TimeOtp-Secret-Hex") {
        let cleaned: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = hex::decode(&cleaned).ok()?;
        encode_base32(&bytes)
    } else if let Some(b64) = fields.get("TimeOtp-Secret-Base64") {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .ok()?;
        encode_base32(&bytes)
    } else {
        let plain = fields.get("TimeOtp-Secret")?;
        if plain.is_empty() {
            return None;
        }
        encode_base32(plain.as_bytes())
    };
    let period = fields
        .get("TimeOtp-Period")
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| *v > 0)
        .unwrap_or(30);
    let digits = fields
        .get("TimeOtp-Length")
        .and_then(|v| v.trim().parse::<u32>().ok())
        .map(|v| v.clamp(4, 10))
        .unwrap_or(6);
    let algorithm = fields
        .get("TimeOtp-Algorithm")
        .map(|v| kee_pass_algorithm(v))
        .unwrap_or(OtpAlgorithm::Sha1);
    let alg_name = match algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    };
    Some(format!(
        "otpauth://totp/VaultCore?secret={secret}&digits={digits}&period={period}&algorithm={alg_name}&issuer=KeePass"
    ))
}

fn hmac_digest(alg: OtpAlgorithm, key: &[u8], msg: &[u8]) -> CoreResult<Vec<u8>> {
    match alg {
        OtpAlgorithm::Sha1 => {
            let mut m = <Hmac<Sha1> as Mac>::new_from_slice(key)
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            m.update(msg);
            Ok(m.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha256 => {
            let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key)
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            m.update(msg);
            Ok(m.finalize().into_bytes().to_vec())
        }
        OtpAlgorithm::Sha512 => {
            let mut m = <Hmac<Sha512> as Mac>::new_from_slice(key)
                .map_err(|e| CoreError::Crypto(e.to_string()))?;
            m.update(msg);
            Ok(m.finalize().into_bytes().to_vec())
        }
    }
}

fn dynamic_truncate(hash: &[u8]) -> u32 {
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    ((hash[offset] & 0x7f) as u32) << 24
        | (hash[offset + 1] as u32) << 16
        | (hash[offset + 2] as u32) << 8
        | (hash[offset + 3] as u32)
}

fn hotp_value(
    secret: &[u8],
    counter: u64,
    algorithm: OtpAlgorithm,
    digits: u32,
) -> CoreResult<String> {
    let hash = hmac_digest(algorithm, secret, &counter.to_be_bytes())?;
    let bin = dynamic_truncate(&hash);
    let modulo = 10u32.pow(digits);
    Ok(format!("{:0width$}", bin % modulo, width = digits as usize))
}

impl OtpAuth {
    /// Код для UNIX-времени (TOTP/Steam) или для `counter` (HOTP).
    pub fn code_at(&self, unix_time: u64) -> CoreResult<String> {
        match self.kind {
            OtpKind::Totp { period } => {
                let counter = unix_time / period.max(1);
                hotp_value(&self.secret, counter, self.algorithm, self.digits)
            }
            OtpKind::Hotp { counter } => {
                hotp_value(&self.secret, counter, self.algorithm, self.digits)
            }
            OtpKind::Steam => {
                let counter = unix_time / 30;
                let hash = hmac_digest(OtpAlgorithm::Sha1, &self.secret, &counter.to_be_bytes())?;
                let mut bin = dynamic_truncate(&hash);
                const ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
                let mut out = String::with_capacity(5);
                for _ in 0..5 {
                    out.push(ALPHABET[(bin as usize) % ALPHABET.len()] as char);
                    bin /= ALPHABET.len() as u32;
                }
                Ok(out)
            }
        }
    }

    /// Код для HOTP с явным счётчиком.
    pub fn hotp_at_counter(&self, counter: u64) -> CoreResult<String> {
        hotp_value(&self.secret, counter, self.algorithm, self.digits)
    }

    /// Сколько секунд осталось до следующего кода (TOTP/Steam), 0 для HOTP.
    pub fn remaining_seconds(&self, unix_time: u64) -> u64 {
        match self.kind {
            OtpKind::Totp { period } => {
                let p = period.max(1);
                p - (unix_time % p)
            }
            OtpKind::Steam => 30 - (unix_time % 30),
            OtpKind::Hotp { .. } => 0,
        }
    }

    /// Код для номера шага (TOTP/Steam) или счётчика (HOTP).
    fn code_for_step(&self, step: u64) -> CoreResult<String> {
        match self.kind {
            OtpKind::Totp { .. } | OtpKind::Hotp { .. } => {
                hotp_value(&self.secret, step, self.algorithm, self.digits)
            }
            OtpKind::Steam => {
                let hash = hmac_digest(OtpAlgorithm::Sha1, &self.secret, &step.to_be_bytes())?;
                let mut bin = dynamic_truncate(&hash);
                const ALPHABET: &[u8] = b"23456789BCDFGHJKMNPQRTVWXY";
                let mut out = String::with_capacity(5);
                for _ in 0..5 {
                    out.push(ALPHABET[(bin as usize) % ALPHABET.len()] as char);
                    bin /= ALPHABET.len() as u32;
                }
                Ok(out)
            }
        }
    }

    /// Проверить код с допустимым окном ±`window` шагов.
    pub fn verify(&self, code: &str, unix_time: u64, window: u32) -> bool {
        let code = code.trim();
        let base = match self.kind {
            OtpKind::Totp { period } => unix_time / period.max(1),
            OtpKind::Steam => unix_time / 30,
            OtpKind::Hotp { counter } => counter,
        };
        let w = window as u64;
        for delta in 0..=w * 2 {
            let step = base.saturating_sub(w) + delta;
            if let Ok(expected) = self.code_for_step(step) {
                if expected.eq_ignore_ascii_case(code) {
                    return true;
                }
            }
        }
        false
    }

    /// Построить `otpauth://` URI (для экспорта).
    pub fn to_uri(&self) -> String {
        let secret = base32::encode(base32::Alphabet::Rfc4648 { padding: false }, &self.secret);
        match self.kind {
            OtpKind::Steam => format!("steam://{secret}"),
            OtpKind::Totp { period } => format!(
                "otpauth://totp/{}?secret={}&issuer={}&algorithm={:?}&digits={}&period={}",
                urlencoding(&self.label),
                secret,
                urlencoding(&self.issuer),
                self.algorithm,
                self.digits,
                period
            ),
            OtpKind::Hotp { counter } => format!(
                "otpauth://hotp/{}?secret={}&issuer={}&algorithm={:?}&digits={}&counter={}",
                urlencoding(&self.label),
                secret,
                urlencoding(&self.issuer),
                self.algorithm,
                self.digits,
                counter
            ),
        }
    }
}

fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Извлечь OTP-параметр из записи (`otp` или `TOTP Seed`/`TOTP Settings` не поддерживаются).
pub fn otp_from_fields(fields: &std::collections::BTreeMap<String, String>) -> CoreResult<OtpAuth> {
    let uri = fields
        .get(F_OTP)
        .ok_or_else(|| CoreError::NotFound("поле otp отсутствует".into()))?;
    parse_otpauth(uri)
}

/// Текущий код записи (по полю `otp`).
pub fn current_code_from_fields(
    fields: &std::collections::BTreeMap<String, String>,
    unix_time: u64,
) -> CoreResult<String> {
    otp_from_fields(fields)?.code_at(unix_time)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn totp_rfc6238_sha1_vector() {
        // RFC 6238: secret "12345678901234567890" (ASCII) -> base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        let auth = parse_otpauth(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=8&period=30",
        )
        .unwrap();
        assert_eq!(auth.code_at(59).unwrap(), "94287082");
        assert_eq!(auth.code_at(1111111109).unwrap(), "07081804");
        assert_eq!(auth.remaining_seconds(59), 1);
        assert!(auth.verify("94287082", 59, 0));
        assert!(!auth.verify("00000000", 59, 1));
    }

    #[test]
    fn totp_rfc6238_sha256_and_sha512_vectors() {
        // RFC 6238: секрет для SHA-256 — ASCII "12345678901234567890123456789012" (32 байта).
        let s256 = parse_otpauth(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA&algorithm=SHA256&digits=8",
        )
        .unwrap();
        assert_eq!(s256.secret.len(), 32);
        assert_eq!(s256.code_at(59).unwrap(), "46119246");
        // RFC 6238: секрет для SHA-512 — ASCII "1234567890" x 6.4 (64 байта).
        let s512 = parse_otpauth(
            "otpauth://totp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA&algorithm=SHA512&digits=8",
        )
        .unwrap();
        assert_eq!(s512.secret.len(), 64);
        assert_eq!(s512.code_at(59).unwrap(), "90693936");
    }

    #[test]
    fn hotp_rfc4226_vectors() {
        let auth = parse_otpauth(
            "otpauth://hotp/Test?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6&counter=0",
        )
        .unwrap();
        let expected = ["755224", "287082", "359152", "969429", "338314"];
        for (i, e) in expected.iter().enumerate() {
            assert_eq!(auth.hotp_at_counter(i as u64).unwrap(), *e);
        }
    }

    #[test]
    fn steam_guard_format_and_determinism() {
        let auth = parse_otpauth("steam://GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        let code = auth.code_at(1_700_000_000).unwrap();
        assert_eq!(code.len(), 5);
        assert!(code
            .chars()
            .all(|c| "23456789BCDFGHJKMNPQRTVWXY".contains(c)));
        assert_eq!(code, auth.code_at(1_700_000_000).unwrap());
        assert_ne!(code, auth.code_at(1_700_000_031).unwrap());
        assert!(auth.verify(&code, 1_700_000_000, 0));
    }

    #[test]
    fn issuer_falls_back_to_label_prefix() {
        let auth = parse_otpauth("otpauth://totp/GitHub:user?secret=JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(auth.issuer, "GitHub");
        assert_eq!(auth.label, "GitHub:user");
    }

    #[test]
    fn timeotp_fields_synthesize_otpauth_uri() {
        use std::collections::BTreeMap;
        // RFC 6238 SHA-1 вектор: secret "12345678901234567890" (Base32), t=59 → 94287082.
        let mut fields = BTreeMap::new();
        fields.insert(
            "TimeOtp-Secret-Base32".to_string(),
            "gezd gnbv gy3t qojq gezd gnbv gy3t qojq".to_string(),
        );
        fields.insert("TimeOtp-Period".to_string(), "30".to_string());
        fields.insert("TimeOtp-Length".to_string(), "8".to_string());
        let uri = otpauth_from_fields(&fields).unwrap();
        assert!(uri.contains("digits=8"));
        assert!(uri.contains("period=30"));
        assert!(uri.contains("algorithm=SHA1"));
        let auth = parse_otpauth(&uri).unwrap();
        assert_eq!(auth.digits, 8);
        assert_eq!(auth.code_at(59).unwrap(), "94287082");

        // Hex-секрет даёт тот же код.
        let mut hex_fields = BTreeMap::new();
        hex_fields.insert(
            "TimeOtp-Secret-Hex".to_string(),
            hex::encode_upper(b"12345678901234567890"),
        );
        hex_fields.insert("TimeOtp-Length".to_string(), "8".to_string());
        let hex_uri = otpauth_from_fields(&hex_fields).unwrap();
        assert_eq!(
            parse_otpauth(&hex_uri).unwrap().code_at(59).unwrap(),
            "94287082"
        );

        // Base64-секрет и алгоритм SHA-256 через XML-dsig URI.
        let mut b64_fields = BTreeMap::new();
        use base64::Engine;
        b64_fields.insert(
            "TimeOtp-Secret-Base64".to_string(),
            base64::engine::general_purpose::STANDARD.encode(b"12345678901234567890123456789012"),
        );
        b64_fields.insert(
            "TimeOtp-Algorithm".to_string(),
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256".to_string(),
        );
        b64_fields.insert("TimeOtp-Length".to_string(), "8".to_string());
        let b64_uri = otpauth_from_fields(&b64_fields).unwrap();
        assert!(b64_uri.contains("algorithm=SHA256"));
        let b64_auth = parse_otpauth(&b64_uri).unwrap();
        assert_eq!(b64_auth.algorithm, OtpAlgorithm::Sha256);
        assert_eq!(b64_auth.code_at(59).unwrap(), "46119246");

        // Открытый секрет и отсутствие полей.
        let mut plain = BTreeMap::new();
        plain.insert(
            "TimeOtp-Secret".to_string(),
            "12345678901234567890".to_string(),
        );
        plain.insert("TimeOtp-Length".to_string(), "8".to_string());
        assert_eq!(
            parse_otpauth(&otpauth_from_fields(&plain).unwrap())
                .unwrap()
                .code_at(59)
                .unwrap(),
            "94287082"
        );
        assert!(otpauth_from_fields(&BTreeMap::new()).is_none());
    }
}
