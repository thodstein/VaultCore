//! Схема разделения секрета Шамира 2-из-3 над GF(256) (полином AES 0x11b).
//! Используется для QR-долей восстановления доступа к хранилищу (SPEC v1.2+).

use crate::error::{CoreError, CoreResult};
use rand::RngCore;

/// Умножение в GF(2^8) с неприводимым полиномом x^8 + x^4 + x^3 + x + 1 (0x11b).
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn gf_pow(mut a: u8, mut n: u8) -> u8 {
    let mut r = 1u8;
    while n > 0 {
        if n & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        n >>= 1;
    }
    r
}

fn gf_inv(a: u8) -> Option<u8> {
    if a == 0 {
        None
    } else {
        Some(gf_pow(a, 254))
    }
}

fn gf_div(a: u8, b: u8) -> Option<u8> {
    gf_inv(b).map(|inv| gf_mul(a, inv))
}

/// Разделить `secret` на `total` долей с порогом `threshold`.
/// Возвращает пары `(x, share_bytes)`, где `x` — ненулевой идентификатор доли.
pub fn split_secret(secret: &[u8], total: u8, threshold: u8) -> CoreResult<Vec<(u8, Vec<u8>)>> {
    if secret.is_empty() {
        return Err(CoreError::InvalidFormat(
            "нельзя разделить пустой секрет".into(),
        ));
    }
    if threshold < 2 || total < threshold {
        return Err(CoreError::InvalidFormat(format!(
            "недопустимые параметры Шамира: total={total}, threshold={threshold}"
        )));
    }
    let mut rng = rand::rngs::OsRng;
    let mut shares: Vec<(u8, Vec<u8>)> = (1..=total)
        .map(|x| (x, Vec::with_capacity(secret.len())))
        .collect();
    let degree = (threshold - 1) as usize;
    for &byte in secret {
        let mut coeffs = vec![0u8; degree + 1];
        coeffs[0] = byte;
        // Старшие коэффициенты — случайные; младший (свободный член) — байт секрета.
        rng.fill_bytes(&mut coeffs[1..]);
        for (x, share) in shares.iter_mut() {
            // Схема Горнера: (((c_d * x + c_{d-1}) * x + ...) * x + c_0)
            let mut y = 0u8;
            for c in coeffs.iter().rev() {
                y = gf_mul(y, *x) ^ *c;
            }
            share.push(y);
        }
    }
    Ok(shares)
}

/// Восстановить секрет по долям (достаточно 2 долей для схемы 2-из-3).
pub fn combine_shares(shares: &[(u8, Vec<u8>)]) -> CoreResult<Vec<u8>> {
    if shares.len() < 2 {
        return Err(CoreError::InvalidFormat("нужно минимум 2 доли".into()));
    }
    let len = shares[0].1.len();
    if len == 0 {
        return Err(CoreError::InvalidFormat("пустая доля".into()));
    }
    for i in 0..shares.len() {
        if shares[i].1.len() != len {
            return Err(CoreError::InvalidFormat("доли разной длины".into()));
        }
        if shares[i].0 == 0 {
            return Err(CoreError::InvalidFormat(
                "координата доли x не может быть 0".into(),
            ));
        }
        for j in (i + 1)..shares.len() {
            if shares[i].0 == shares[j].0 {
                return Err(CoreError::InvalidFormat(
                    "повторяющаяся координата доли".into(),
                ));
            }
        }
    }
    let mut out = vec![0u8; len];
    for (pos, slot) in out.iter_mut().enumerate() {
        let mut acc = 0u8;
        for (i, (xi, yi)) in shares.iter().enumerate() {
            let mut num = 1u8;
            let mut den = 1u8;
            for (j, (xj, _)) in shares.iter().enumerate() {
                if i == j {
                    continue;
                }
                // Лагранж в точке x = 0: (0 - x_j) / (x_i - x_j); в GF(2^8) вычитание = XOR.
                num = gf_mul(num, *xj);
                den = gf_mul(den, *xi ^ *xj);
            }
            let coef = gf_div(num, den)
                .ok_or_else(|| CoreError::InvalidFormat("вырожденные доли".into()))?;
            acc ^= gf_mul(yi[pos], coef);
        }
        *slot = acc;
    }
    Ok(out)
}

const SHARE_PREFIX: &str = "vcshamir1";

/// Разделить UTF-8 секрет на 3 доли (порог 2) в текстовом формате `vcshamir1:<x>:<hex>`.
pub fn split_text_2_of_3(secret: &str) -> CoreResult<Vec<String>> {
    if secret.is_empty() {
        return Err(CoreError::InvalidFormat(
            "пустой секрет восстановления".into(),
        ));
    }
    let shares = split_secret(secret.as_bytes(), 3, 2)?;
    Ok(shares
        .into_iter()
        .map(|(x, data)| format!("{SHARE_PREFIX}:{x}:{}", hex::encode(data)))
        .collect())
}

fn parse_share(text: &str) -> CoreResult<(u8, Vec<u8>)> {
    let trimmed = text.trim();
    let mut parts = trimmed.split(':');
    let prefix = parts
        .next()
        .ok_or_else(|| CoreError::InvalidFormat("пустая доля".into()))?;
    if prefix != SHARE_PREFIX {
        return Err(CoreError::InvalidFormat(format!(
            "неизвестный формат доли: ожидался {SHARE_PREFIX}"
        )));
    }
    let x = parts
        .next()
        .and_then(|s| s.parse::<u8>().ok())
        .ok_or_else(|| CoreError::InvalidFormat("некорректный x доли".into()))?;
    let hex_part = parts
        .next()
        .ok_or_else(|| CoreError::InvalidFormat("в доле нет данных".into()))?;
    if parts.next().is_some() {
        return Err(CoreError::InvalidFormat("лишние части в доле".into()));
    }
    let data = hex::decode(hex_part.trim())
        .map_err(|e| CoreError::InvalidFormat(format!("hex доли: {e}")))?;
    Ok((x, data))
}

/// Восстановить UTF-8 секрет по текстовым долям (2 из 3 и более).
pub fn combine_text(shares: &[String]) -> CoreResult<String> {
    let parsed: Result<Vec<(u8, Vec<u8>)>, _> = shares.iter().map(|s| parse_share(s)).collect();
    let raw = combine_shares(&parsed?)?;
    String::from_utf8(raw).map_err(|_| CoreError::InvalidFormat("секрет не является UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_two_of_three_shares_reconstruct() {
        let secret = "correct horse battery staple / пароль".as_bytes();
        let shares = split_secret(secret, 3, 2).unwrap();
        assert_eq!(shares.len(), 3);
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            let got = combine_shares(&[shares[a].clone(), shares[b].clone()]).unwrap();
            assert_eq!(got, secret);
        }
        // Одна доля не раскрывает секрет.
        assert_ne!(shares[0].1.as_slice(), secret);
    }

    #[test]
    fn text_roundtrip_and_invalid_inputs() {
        let shares = split_text_2_of_3("мой мастер-пароль").unwrap();
        assert_eq!(shares.len(), 3);
        assert!(shares.iter().all(|s| s.starts_with("vcshamir1:")));
        let restored = combine_text(&[shares[1].clone(), shares[2].clone()]).unwrap();
        assert_eq!(restored, "мой мастер-пароль");
        assert!(combine_text(&[shares[0].clone()]).is_err());
        assert!(combine_text(&[shares[0].clone(), shares[0].clone()]).is_err());
        assert!(combine_text(&["bad".to_string(), shares[1].clone()]).is_err());
        assert!(split_text_2_of_3("").is_err());
        // Смешанные доли от разных секретов не дают исходный секрет.
        let other = split_text_2_of_3("совершенно другой секрет").unwrap();
        let mixed = combine_text(&[shares[0].clone(), other[1].clone()]);
        assert!(mixed.map(|s| s != "мой мастер-пароль").unwrap_or(true));
    }

    #[test]
    fn multiple_shares_beyond_threshold_still_reconstruct() {
        let secret = b"abc123";
        let shares = split_secret(secret, 5, 3).unwrap();
        let subset = vec![shares[0].clone(), shares[2].clone(), shares[4].clone()];
        assert_eq!(combine_shares(&subset).unwrap(), secret);
    }
}
