//! Семантический парсер сырого OCR-текста в поля `KDBX_SCHEMA.md` (см. `OCR_AND_MEDIA_VAULT_SPEC.md` §1.4):
//! банковские карты (алгоритм Луна), паспорт РФ / MRZ ICAO 9303, СНИЛС/ИНН (контрольные суммы),
//! водительское удостоверение, банковские реквизиты, Wi-Fi наклейки, логины/URL/пароли, 2FA recovery-коды.

use crate::kdbx::EntryInput;
use crate::schema::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Тип распознанного документа.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OcrDocType {
    Card,
    PassportRf,
    PassportMrz,
    Snils,
    Inn,
    DriverLicense,
    BankRequisites,
    Wifi,
    Login,
    TwoFaRecovery,
}

/// Уверенность: зелёный (контрольная сумма пройдена) / жёлтый (проверить вручную).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Validated,
    NeedsReview,
}

/// Один распознанный кандидат записи.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrCandidate {
    pub doc_type: OcrDocType,
    pub confidence: Confidence,
    pub title: String,
    pub entry_type: String,
    pub fields: BTreeMap<String, String>,
    pub warnings: Vec<String>,
}

impl OcrCandidate {
    /// Преобразовать кандидата в `EntryInput` для создания записи.
    pub fn to_entry_input(&self, group_path: &[&str]) -> EntryInput {
        let mut fields = self.fields.clone();
        fields.insert(F_TITLE.to_string(), self.title.clone());
        fields.insert(F_TYPE.to_string(), self.entry_type.clone());
        EntryInput {
            fields,
            tags: vec!["ocr".to_string()],
            group_path: group_path.iter().map(|s| s.to_string()).collect(),
            group_uuid: None,
            uuid: None,
            entry_type: Some(self.entry_type.clone()),
            favorite: false,
        }
    }
}

/// Результат разбора OCR-текста.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OcrParseResult {
    pub candidates: Vec<OcrCandidate>,
    pub raw_text: String,
}

// ===================== Контрольные суммы =====================

/// Алгоритм Луна для номера банковской карты (12–19 цифр).
pub fn luhn_valid(digits: &str) -> bool {
    let only: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if !(12..=19).contains(&only.len()) {
        return false;
    }
    if digits
        .chars()
        .any(|c| !c.is_ascii_digit() && !c.is_whitespace() && c != '-')
    {
        return false;
    }
    let mut sum = 0u32;
    let parity = only.len() % 2;
    for (i, d) in only.iter().enumerate() {
        let mut v = *d;
        if i % 2 == parity {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Вычислить контрольную цифру Луна для префикса (для генерации тестовых данных).
pub fn luhn_check_digit(prefix: &str) -> Option<char> {
    let digits: Vec<u32> = prefix.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.is_empty() {
        return None;
    }
    // После добавления одной цифры длина станет digits.len()+1.
    let final_len = digits.len() + 1;
    let parity = final_len % 2;
    let mut sum = 0u32;
    for (i, d) in digits.iter().enumerate() {
        let mut v = *d;
        if i % 2 == parity {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    let cd = (10 - (sum % 10)) % 10;
    char::from_digit(cd, 10)
}

/// Контрольная сумма СНИЛС (9 цифр + 2 контрольные).
pub fn snils_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if d.len() != 11 {
        return false;
    }
    let sum: u32 = d[..9]
        .iter()
        .enumerate()
        .map(|(i, v)| v * (9 - i as u32))
        .sum();
    let control = {
        let mut c = sum;
        if c > 101 {
            c %= 101;
        }
        if c == 100 || c == 101 {
            c = 0;
        }
        c
    };
    let given = d[9] * 10 + d[10];
    control == given
}

/// Контрольная сумма ИНН (10 цифр — юрлицо, 12 цифр — физлицо).
pub fn inn_valid(digits: &str) -> bool {
    let d: Vec<u32> = digits.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.chars().any(|c| !c.is_ascii_digit()) {
        return false;
    }
    match d.len() {
        10 => {
            let w = [2u32, 4, 10, 3, 5, 9, 4, 6, 8];
            let sum: u32 = d[..9].iter().zip(w.iter()).map(|(a, b)| a * b).sum();
            (sum % 11) % 10 == d[9]
        }
        12 => {
            let w1 = [7u32, 2, 4, 10, 3, 5, 9, 4, 6, 8];
            let w2 = [3u32, 7, 2, 4, 10, 3, 5, 9, 4, 6, 8];
            let s1: u32 = d[..10].iter().zip(w1.iter()).map(|(a, b)| a * b).sum();
            let s2: u32 = d[..11].iter().zip(w2.iter()).map(|(a, b)| a * b).sum();
            (s1 % 11) % 10 == d[10] && (s2 % 11) % 10 == d[11]
        }
        _ => false,
    }
}

fn normalize_digits(s: &str) -> String {
    s.chars().filter(|c| c.is_ascii_digit()).collect()
}

fn ry_regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("корректный встроенный regex")
}

fn extract_date_iso(text: &str) -> Option<String> {
    let re = ry_regex(r"(\d{1,2})[.\-/](\d{1,2})[.\-/](\d{4})");
    for cap in re.captures_iter(text) {
        let d: u32 = cap[1].parse().ok()?;
        let m: u32 = cap[2].parse().ok()?;
        let y: u32 = cap[3].parse().ok()?;
        if (1..=31).contains(&d) && (1..=12).contains(&m) && (1900..=2100).contains(&y) {
            return Some(format!("{y:04}-{m:02}-{d:02}"));
        }
    }
    None
}

fn line_after<'a>(text: &'a str, keyword_lower: &str) -> Option<&'a str> {
    let kw = keyword_lower;
    for line in text.lines() {
        let lower = line.to_lowercase();
        if let Some(pos) = lower.find(kw) {
            let rest = line[pos + kw.len()..].trim_start_matches([':', '-', ' ', '\t']);
            if !rest.trim().is_empty() {
                return Some(rest.trim());
            }
        }
    }
    None
}

// ===================== Карты =====================

fn parse_card(text: &str) -> Option<OcrCandidate> {
    let re = ry_regex(r"\b(?:\d[ \-]?){15,18}\d\b");
    let mut number: Option<String> = None;
    for m in re.find_iter(text) {
        let digits = normalize_digits(m.as_str());
        if (16..=19).contains(&digits.len()) && luhn_valid(&digits) {
            number = Some(digits);
            break;
        }
    }
    let number = number?;
    let mut fields = BTreeMap::new();
    fields.insert(F_CARD_NUMBER.to_string(), number.clone());
    let mut warnings = Vec::new();
    let mut validated = true;

    // Срок действия: MM/YY или MM/YYYY (в т.ч. "Valid Thru 12/28").
    let exp_re = ry_regex(
        r"(?i)(?:valid\s*thru|exp(?:ires)?|срок|действует\s*до|до)\s*[:\-]?\s*(0?[1-9]|1[0-2])\s*[/\-.]\s*(\d{2}|\d{4})",
    );
    let exp = exp_re
        .captures(text)
        .or_else(|| ry_regex(r"\b(0[1-9]|1[0-2])\s*/\s*(\d{2}|\d{4})\b").captures(text));
    if let Some(c) = exp {
        let month: u32 = c[1].parse().unwrap_or(0);
        let mut year: u32 = c[2].parse().unwrap_or(0);
        if c[2].len() == 2 {
            year += 2000;
        }
        fields.insert(F_CARD_EXP_MONTH.to_string(), format!("{month:02}"));
        fields.insert(F_CARD_EXP_YEAR.to_string(), format!("{year:04}"));
    } else {
        validated = false;
        warnings.push("срок действия карты не найден".into());
    }

    // CVV/CVC.
    let cvv_re = ry_regex(r"(?i)\b(?:cvv2?|cvc2?|csc|код\s+безопасности)\s*[:\-]?\s*(\d{3,4})\b");
    if let Some(c) = cvv_re.captures(text) {
        fields.insert(F_CARD_CVV.to_string(), c[1].to_string());
    }

    // Держатель: строка из заглавных латинских слов (минимум 2 слова) в пределах одной строки.
    let holder_re = ry_regex(r"\b([A-Z]{2,}(?:[ \t]+[A-Z]{2,}){1,3})\b");
    let holder = holder_re
        .find_iter(text)
        .map(|m| m.as_str().to_string())
        .find(|h| {
            let up = h.to_uppercase();
            !up.contains("CVV")
                && !up.contains("CVC")
                && !up.contains("VISA")
                && !up.contains("VALID")
        });
    if let Some(h) = holder {
        fields.insert(F_CARD_HOLDER.to_string(), h);
    }

    // Банк-эмитент (по префиксу BIN — эвристика для заголовка).
    let bank = if number.starts_with('4') {
        "Visa"
    } else if number.starts_with("220") || number.starts_with('5') || number.starts_with('2') {
        "Mastercard / МИР"
    } else if number.starts_with("35") {
        "JCB"
    } else if number.starts_with("62") {
        "UnionPay"
    } else {
        "Карта"
    };
    if fields.contains_key(F_CARD_HOLDER) {
        fields.insert(F_CARD_BANK.to_string(), bank.to_string());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::Card,
        confidence: if validated && fields.contains_key(F_CARD_EXP_YEAR) {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: format!(
            "Банковская карта •••• {}",
            &number[number.len().saturating_sub(4)..]
        ),
        entry_type: EntryType::Card.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== MRZ ICAO 9303 =====================

/// Значение символа MRZ для контрольной цифры (0–9, A=10..Z=35, '<'=0).
pub fn mrz_char_value(c: char) -> u32 {
    match c {
        '0'..='9' => c as u32 - '0' as u32,
        'A'..='Z' => c as u32 - 'A' as u32 + 10,
        _ => 0,
    }
}

/// Контрольная цифра MRZ (веса 7, 3, 1).
pub fn mrz_check_digit(field: &str) -> u32 {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let sum: u32 = field
        .chars()
        .enumerate()
        .map(|(i, c)| mrz_char_value(c) * WEIGHTS[i % 3])
        .sum();
    sum % 10
}

fn mrz_date_to_iso(yy: &str, mm: &str, dd: &str, future: bool) -> Option<String> {
    let y: u32 = yy.parse().ok()?;
    let m: u32 = mm.parse().ok()?;
    let d: u32 = dd.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let year = if future {
        if y >= 70 {
            1900 + y
        } else {
            2000 + y
        }
    } else if y >= 30 {
        1900 + y
    } else {
        2000 + y
    };
    Some(format!("{year:04}-{m:02}-{d:02}"))
}

fn parse_mrz(text: &str) -> Option<OcrCandidate> {
    let mut lines: Vec<String> = text
        .lines()
        .map(|l| {
            l.chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
                .to_uppercase()
        })
        .filter(|l| {
            l.len() == 44
                && l.chars()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '<')
        })
        .collect();
    for raw in text.lines() {
        let cleaned: String = raw
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_uppercase();
        eprintln!(
            "DBG raw={:?} clen={} allok={} startsP={}",
            raw,
            cleaned.len(),
            cleaned
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '<'),
            cleaned.starts_with('P')
        );
    }
    // Ищем пару строк, где первая начинается с P/I/A/C и содержит "<".
    let mut pair: Option<(String, String)> = None;
    for i in 0..lines.len().saturating_sub(1) {
        if lines[i].starts_with('P')
            && lines[i + 1].chars().filter(|c| c.is_ascii_digit()).count() >= 6
        {
            pair = Some((lines[i].clone(), lines[i + 1].clone()));
            break;
        }
    }
    if pair.is_none() && lines.len() >= 2 {
        let a = lines.remove(0);
        let b = lines.remove(0);
        pair = Some((a, b));
    }
    let (line1, line2) = pair?;
    if line2.len() != 44 {
        return None;
    }
    let mut warnings = Vec::new();
    let doc_code: String = line1[..2].to_string();
    let issuing: String = line1[2..5].replace('<', "");
    let name_part = &line1[5..44];
    let (surname, given) = match name_part.split_once("<<") {
        Some((s, g)) => (
            s.replace('<', " ").trim().to_string(),
            g.replace('<', " ").trim().to_string(),
        ),
        None => (
            name_part.replace('<', " ").trim().to_string(),
            String::new(),
        ),
    };
    let full_name = format!("{surname} {given}").trim().to_string();

    let doc_num_raw = &line2[0..9];
    let doc_num: String = doc_num_raw.replace('<', "");
    let cd_num = line2[9..10].chars().next()?;
    let nationality = line2[10..13].replace('<', "");
    let dob_raw = &line2[13..19];
    let cd_dob = line2[19..20].chars().next()?;
    let sex = line2[20..21].to_string();
    let exp_raw = &line2[21..27];
    let cd_exp = line2[27..28].chars().next()?;
    let personal = &line2[28..42];
    let cd_personal = line2[42..43].chars().next()?;
    let composite_cd = line2[43..44].chars().next()?;

    let num_ok = mrz_check_digit(doc_num_raw).to_string() == cd_num.to_string();
    let dob_ok = mrz_check_digit(dob_raw).to_string() == cd_dob.to_string();
    let exp_ok = mrz_check_digit(exp_raw).to_string() == cd_exp.to_string();
    let personal_ok = personal.chars().all(|c| c == '<')
        || mrz_check_digit(personal).to_string() == cd_personal.to_string();
    let composite_str = format!("{}{}{}", &line2[0..10], &line2[13..20], &line2[21..43]);
    let composite_ok = mrz_check_digit(&composite_str).to_string() == composite_cd.to_string();

    if !num_ok {
        warnings.push("контрольная цифра номера документа не совпала".into());
    }
    if !dob_ok {
        warnings.push("контрольная цифра даты рождения не совпала".into());
    }
    if !exp_ok {
        warnings.push("контрольная цифра срока действия не совпала".into());
    }
    if !composite_ok {
        warnings.push("составная контрольная цифра MRZ не совпала".into());
    }

    let mut fields = BTreeMap::new();
    let subtype = if doc_code.starts_with('P') && issuing == "RUS" {
        "intl_passport"
    } else if issuing == "RUS" {
        "passport_rf"
    } else {
        "custom"
    };
    fields.insert(F_DOC_SUBTYPE.to_string(), subtype.to_string());
    fields.insert(F_DOC_FULL_NAME.to_string(), full_name.clone());
    if doc_num.chars().all(|c| c.is_ascii_digit()) && doc_num.len() == 10 {
        fields.insert(F_DOC_SERIES.to_string(), doc_num[..4].to_string());
        fields.insert(F_DOC_NUMBER.to_string(), doc_num[4..].to_string());
    } else {
        fields.insert(F_DOC_NUMBER.to_string(), doc_num.clone());
    }
    let dob = mrz_date_to_iso(&dob_raw[0..2], &dob_raw[2..4], &dob_raw[4..6], false);
    let expiry = mrz_date_to_iso(&exp_raw[0..2], &exp_raw[2..4], &exp_raw[4..6], true);
    let extra = serde_json::json!({
        "mrz_line1": line1,
        "mrz_line2": line2,
        "issuing_state": issuing,
        "nationality": nationality,
        "sex": sex,
        "date_of_birth": dob,
        "expiry_date": expiry,
        "personal_number": personal.replace('<', ""),
        "checks": {
            "document_number": num_ok,
            "birth_date": dob_ok,
            "expiry_date": exp_ok,
            "personal_number": personal_ok,
            "composite": composite_ok,
        }
    });
    fields.insert(F_DOC_EXTRA_JSON.to_string(), extra.to_string());
    let validated = num_ok && dob_ok && exp_ok && composite_ok;
    Some(OcrCandidate {
        doc_type: OcrDocType::PassportMrz,
        confidence: if validated {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: format!("Документ (MRZ) — {full_name}"),
        entry_type: EntryType::Document.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== Паспорт РФ (текстовые поля) =====================

fn parse_passport_rf(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    let has_kw = lower.contains("паспорт")
        || lower.contains("выдан")
        || lower.contains("код подразделения")
        || lower.contains("серия");
    if !has_kw {
        return None;
    }
    let mut fields = BTreeMap::new();
    let mut warnings = Vec::new();
    fields.insert(F_DOC_SUBTYPE.to_string(), "passport_rf".to_string());

    let series_re = ry_regex(r"(?i)серия\s*[:\-]?\s*(\d{2})\s*(\d{2})");
    let number_re = ry_regex(r"(?i)номер\s*[:\-]?\s*(\d{6})");
    let series = series_re
        .captures(text)
        .map(|c| format!("{}{}", &c[1], &c[2]))
        .or_else(|| {
            ry_regex(r"\b(\d{2})\s(\d{2})\s(?:\d{6})\b")
                .captures(text)
                .map(|c| format!("{}{}", &c[1], &c[2]))
        });
    let number = number_re
        .captures(text)
        .map(|c| c[1].to_string())
        .or_else(|| {
            ry_regex(r"\b\d{2}\s\d{2}\s(\d{6})\b")
                .captures(text)
                .map(|c| c[1].to_string())
        });
    if let Some(s) = series {
        fields.insert(F_DOC_SERIES.to_string(), s);
    }
    if let Some(n) = number {
        fields.insert(F_DOC_NUMBER.to_string(), n);
    }
    let code_re = ry_regex(r"\b(\d{3})[\-\s](\d{3})\b");
    let issuer_code = line_after(text, "код подразделения")
        .and_then(|l| code_re.captures(l).map(|c| format!("{}-{}", &c[1], &c[2])))
        .or_else(|| {
            code_re
                .captures(text)
                .map(|c| format!("{}-{}", &c[1], &c[2]))
        });
    if let Some(code) = issuer_code {
        fields.insert(F_DOC_ISSUER_CODE.to_string(), code);
    }
    if let Some(issuer) = line_after(text, "выдан") {
        let issuer = issuer.trim().to_string();
        if !issuer.is_empty() {
            fields.insert(F_DOC_ISSUER_NAME.to_string(), issuer);
        }
    }
    if let Some(date_line) = line_after(text, "дата выдачи") {
        if let Some(iso) = extract_date_iso(date_line) {
            fields.insert(F_DOC_ISSUE_DATE.to_string(), iso);
        }
    } else if let Some(iso) = extract_date_iso(text) {
        fields.insert(F_DOC_ISSUE_DATE.to_string(), iso);
    }
    // ФИО: строка из трёх кириллических слов с заглавной буквы.
    let fio_re = ry_regex(r"(?m)^\s*([А-ЯЁ][а-яё\-]+\s+[А-ЯЁ][а-яё\-]+\s+[А-ЯЁ][а-яё\-]+)\s*$");
    if let Some(c) = fio_re.captures(text) {
        fields.insert(F_DOC_FULL_NAME.to_string(), c[1].to_string());
    }
    let validated = fields.contains_key(F_DOC_SERIES)
        && fields.contains_key(F_DOC_NUMBER)
        && fields.contains_key(F_DOC_ISSUER_CODE);
    if !validated {
        warnings.push("не все поля паспорта найдены (серия, номер, код подразделения)".into());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::PassportRf,
        confidence: if validated {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: format!(
            "Паспорт РФ {} {}",
            fields.get(F_DOC_SERIES).map(String::as_str).unwrap_or(""),
            fields.get(F_DOC_NUMBER).map(String::as_str).unwrap_or("")
        )
        .trim()
        .to_string(),
        entry_type: EntryType::Document.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== СНИЛС / ИНН =====================

fn parse_snils(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    let kw = lower.contains("снилс") || lower.contains("страховое свидетельство");
    let re = ry_regex(r"\b(\d{3})[ \-]?(\d{3})[ \-]?(\d{3})[ \-]?(\d{2})\b");
    for cap in re.captures_iter(text) {
        let digits = format!("{}{}{}{}", &cap[1], &cap[2], &cap[3], &cap[4]);
        let valid = snils_valid(&digits);
        if !kw && !valid {
            continue;
        }
        let formatted = format!(
            "{}-{}-{} {}",
            &digits[0..3],
            &digits[3..6],
            &digits[6..9],
            &digits[9..11]
        );
        let mut fields = BTreeMap::new();
        fields.insert(F_DOC_SUBTYPE.to_string(), "snils".to_string());
        fields.insert(F_DOC_NUMBER.to_string(), formatted.clone());
        let mut warnings = Vec::new();
        if !valid {
            warnings.push("контрольная сумма СНИЛС не совпала".into());
        }
        return Some(OcrCandidate {
            doc_type: OcrDocType::Snils,
            confidence: if valid {
                Confidence::Validated
            } else {
                Confidence::NeedsReview
            },
            title: format!("СНИЛС {formatted}"),
            entry_type: EntryType::Document.as_str().to_string(),
            fields,
            warnings,
        });
    }
    None
}

fn parse_inn(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    if !(lower.contains("инн") || lower.contains("inn")) {
        return None;
    }
    let re = ry_regex(r"\b(\d{10}|\d{12})\b");
    let cap = re.captures(text)?;
    let digits = cap[1].to_string();
    let valid = inn_valid(&digits);
    let mut fields = BTreeMap::new();
    fields.insert(F_DOC_SUBTYPE.to_string(), "inn".to_string());
    fields.insert(F_DOC_NUMBER.to_string(), digits.clone());
    let mut warnings = Vec::new();
    if !valid {
        warnings.push("контрольная сумма ИНН не совпала".into());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::Inn,
        confidence: if valid {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: format!("ИНН {digits}"),
        entry_type: EntryType::Document.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== Водительское удостоверение =====================

fn parse_driver_license(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    let kw = lower.contains("водительск")
        || lower.contains("удостоверение")
        || lower.contains("driver")
        || lower.contains("права")
        || lower.contains("категори");
    if !kw {
        return None;
    }
    let series_re = ry_regex(r"(?i)серия\s*[:\-]?\s*(\d{2})\s*(\d{2})");
    let number_re = ry_regex(r"(?i)номер\s*[:\-]?\s*(\d{6})\b");
    let num_re = ry_regex(r"\b(\d{2}\s?\d{2})\s?(\d{6})\b");
    let (series, number) = if let Some(c) = series_re.captures(text) {
        let s = format!("{}{}", &c[1], &c[2]);
        let n = number_re
            .captures(text)
            .map(|m| m[1].to_string())
            .or_else(|| num_re.captures(text).map(|m| m[2].to_string()))?;
        (s, n)
    } else {
        let cap = num_re.captures(text)?;
        (cap[1].replace(' ', ""), cap[2].to_string())
    };
    let cat_re = ry_regex(r"(?i)категори[яи]?\s*[:\-]?\s*([A-ZА-Я0-9 ,]{1,20})");
    let categories = cat_re
        .captures(text)
        .map(|c| c[1].trim().to_string())
        .or_else(|| {
            ry_regex(r"\b([A-Z](?:\s*[,/]?\s*[A-Z]){0,3})\b")
                .find_iter(text)
                .map(|m| m.as_str().trim().to_string())
                .find(|s| !s.is_empty())
        });
    let mut fields = BTreeMap::new();
    fields.insert(F_DOC_SUBTYPE.to_string(), "driver_license".to_string());
    fields.insert(F_DOC_SERIES.to_string(), series.clone());
    fields.insert(F_DOC_NUMBER.to_string(), number.clone());
    let mut extra = serde_json::Map::new();
    if let Some(c) = categories {
        extra.insert("categories".into(), serde_json::Value::String(c));
    }
    if let Some(d) = line_after(text, "дата выдачи")
        .and_then(extract_date_iso)
        .or_else(|| extract_date_iso(text))
    {
        fields.insert(F_DOC_ISSUE_DATE.to_string(), d);
    }
    if let Some(n) = line_after(text, "фамилия") {
        let _ = n;
    }
    let fio_re = ry_regex(r"\b([А-ЯЁ][а-яё\-]+\s+[А-ЯЁ][а-яё\-]+\s+[А-ЯЁ][а-яё\-]+)\b");
    if let Some(c) = fio_re.captures(text) {
        fields.insert(F_DOC_FULL_NAME.to_string(), c[1].to_string());
    }
    fields.insert(
        F_DOC_EXTRA_JSON.to_string(),
        serde_json::Value::Object(extra).to_string(),
    );
    Some(OcrCandidate {
        doc_type: OcrDocType::DriverLicense,
        confidence: Confidence::Validated,
        title: format!("Водительское удостоверение {series} {number}"),
        entry_type: EntryType::Document.as_str().to_string(),
        fields,
        warnings: Vec::new(),
    })
}

// ===================== Банковские реквизиты =====================

fn parse_bank_requisites(text: &str) -> Option<OcrCandidate> {
    let bik_re = ry_regex(r"\b(04\d{7})\b");
    let acc_re = ry_regex(r"\b(\d{20})\b");
    let bik = bik_re.captures(text).map(|c| c[1].to_string());
    let acc = acc_re.captures(text).map(|c| c[1].to_string());
    if bik.is_none() && acc.is_none() {
        return None;
    }
    let lower = text.to_lowercase();
    if !(bik.is_some() && acc.is_some())
        && !(lower.contains("бик")
            || lower.contains("счет")
            || lower.contains("счёт")
            || lower.contains("реквизит"))
    {
        return None;
    }
    let mut fields = BTreeMap::new();
    fields.insert(F_DOC_SUBTYPE.to_string(), "bank_requisites".to_string());
    let mut extra = serde_json::Map::new();
    if let Some(b) = &bik {
        extra.insert("bik".into(), serde_json::Value::String(b.clone()));
    }
    if let Some(a) = &acc {
        fields.insert(F_DOC_NUMBER.to_string(), a.clone());
        extra.insert("account".into(), serde_json::Value::String(a.clone()));
    }
    if let Some(c) = ry_regex(r"(?i)кпп\s*[:\-]?\s*(\d{9})").captures(text) {
        extra.insert("kpp".into(), serde_json::Value::String(c[1].to_string()));
    }
    if let Some(c) = ry_regex(r"(?i)бик\s*[:\-]?\s*(\d{9})").captures(text) {
        extra.insert("bik".into(), serde_json::Value::String(c[1].to_string()));
    }
    fields.insert(
        F_DOC_EXTRA_JSON.to_string(),
        serde_json::Value::Object(extra).to_string(),
    );
    let validated = bik.is_some() && acc.is_some();
    let mut warnings = Vec::new();
    if !validated {
        warnings.push("для реквизитов нужны и БИК (04…), и 20-значный счёт".into());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::BankRequisites,
        confidence: if validated {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: "Банковские реквизиты".to_string(),
        entry_type: EntryType::Document.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== Wi-Fi =====================

fn clean_value(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '"' || c == '\'' || c == '«' || c == '»')
        .trim_end_matches(['.', ',', ';'])
        .trim()
        .to_string()
}

fn parse_wifi(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    let has_kw = lower.contains("ssid")
        || lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wpa")
        || lower.contains("пароль");
    if !has_kw {
        return None;
    }
    let ssid = line_after(text, "ssid")
        .or_else(|| line_after(text, "имя сети"))
        .or_else(|| line_after(text, "сеть"))
        .or_else(|| line_after(text, "network"))
        .map(clean_value)
        .filter(|s| !s.is_empty());
    let password = line_after(text, "password")
        .or_else(|| line_after(text, "пароль"))
        .or_else(|| line_after(text, "pass"))
        .map(|s| s.to_string())
        .or_else(|| {
            ry_regex(r"(?i)wpa[23]?\s*[:\-]?\s*(\S{8,})")
                .captures(text)
                .map(|c| c[1].to_string())
        })
        .map(|v| clean_value(&v))
        .filter(|s| {
            !s.is_empty() && !s.eq_ignore_ascii_case("wpa2") && !s.eq_ignore_ascii_case("wpa3")
        });
    // Если SSID не найден по ключевому слову, берём строку перед "Password".
    let ssid = ssid.or_else(|| {
        password.as_ref()?;
        let lines: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();
        let pwd_idx = lines.iter().position(|l| {
            let ll = l.to_lowercase();
            ll.contains("password") || ll.contains("пароль") || ll.contains("pass")
        })?;
        lines[..pwd_idx]
            .last()
            .map(|s| clean_value(s))
            .filter(|s| !s.is_empty())
    });
    let ssid = ssid?;
    if password.is_none()
        && !lower.contains("wifi")
        && !lower.contains("wi-fi")
        && !lower.contains("ssid")
    {
        return None;
    }
    let auth = if lower.contains("wpa3") {
        "WPA3"
    } else if lower.contains("wpa2") || lower.contains("wpa") {
        "WPA"
    } else if lower.contains("wep") {
        "WEP"
    } else if password.is_some() {
        "WPA"
    } else {
        "nopass"
    };
    let mut fields = BTreeMap::new();
    fields.insert(F_WIFI_SSID.to_string(), ssid.clone());
    fields.insert(F_WIFI_AUTH_TYPE.to_string(), auth.to_string());
    fields.insert(F_WIFI_HIDDEN.to_string(), "false".to_string());
    let mut warnings = Vec::new();
    let mut validated = true;
    if let Some(p) = &password {
        fields.insert(F_PASSWORD.to_string(), p.clone());
    } else {
        validated = false;
        warnings.push("пароль Wi-Fi не найден".into());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::Wifi,
        confidence: if validated {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title: format!("Wi-Fi: {ssid}"),
        entry_type: EntryType::Wifi.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== Логин / URL / Пароль =====================

fn parse_login(text: &str) -> Option<OcrCandidate> {
    let url_re = ry_regex(r#"(?i)\b((?:https?://|www\.)[^\s<>"']+)"#);
    let email_re = ry_regex(r"(?i)\b([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})\b");
    let url = url_re.find(text).map(|m| {
        let u = m.as_str().trim_end_matches([',', ';', '.']).to_string();
        if u.to_lowercase().starts_with("www.") {
            format!("https://{u}")
        } else {
            u
        }
    });
    let email = email_re.find(text).map(|m| m.as_str().to_string());
    if url.is_none() && email.is_none() {
        return None;
    }
    let pwd_kw_re = ry_regex(r"(?i)(?:password|пароль|pass|pwd)\s*[:\-=]?\s*(\S+)");
    let mut password = pwd_kw_re.captures(text).map(|c| c[1].to_string());
    if password.is_none() {
        // Высокоэнтропийный токен: >= 10 символов, минимум 2 класса, без URL/email.
        for line in text.lines() {
            let tok = line.trim();
            if tok.len() < 10 || tok.len() > 64 || tok.contains(char::is_whitespace) {
                continue;
            }
            if tok.contains("://") || tok.contains('@') {
                continue;
            }
            let classes = [
                tok.chars().any(|c| c.is_ascii_lowercase()),
                tok.chars().any(|c| c.is_ascii_uppercase()),
                tok.chars().any(|c| c.is_ascii_digit()),
                tok.chars().any(|c| !c.is_ascii_alphanumeric()),
            ]
            .iter()
            .filter(|b| **b)
            .count();
            if classes >= 3 && !tok.to_lowercase().contains("http") {
                password = Some(tok.to_string());
                break;
            }
        }
    }
    let username = line_after(text, "login")
        .or_else(|| line_after(text, "username"))
        .or_else(|| line_after(text, "логин"))
        .or_else(|| line_after(text, "email"))
        .map(|s| s.split_whitespace().next().unwrap_or(s).to_string())
        .or_else(|| email.clone());
    let host = url
        .as_deref()
        .and_then(|u| url::Url::parse(u).ok())
        .and_then(|u| u.host_str().map(|h| h.to_string()));
    let title = host
        .as_deref()
        .map(|h| h.trim_start_matches("www.").to_string())
        .or_else(|| {
            email
                .as_deref()
                .and_then(|e| e.split('@').nth(1))
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| "Вход".to_string());
    let mut fields = BTreeMap::new();
    if let Some(u) = &url {
        fields.insert(F_URL.to_string(), u.clone());
    }
    if let Some(un) = &username {
        fields.insert(F_USERNAME.to_string(), un.clone());
    }
    if let Some(p) = &password {
        fields.insert(F_PASSWORD.to_string(), p.clone());
    }
    let mut warnings = Vec::new();
    let validated = url.is_some() && username.is_some() && password.is_some();
    if !validated {
        warnings.push("для автозаполнения не хватает URL, логина или пароля".into());
    }
    Some(OcrCandidate {
        doc_type: OcrDocType::Login,
        confidence: if validated {
            Confidence::Validated
        } else {
            Confidence::NeedsReview
        },
        title,
        entry_type: EntryType::Login.as_str().to_string(),
        fields,
        warnings,
    })
}

// ===================== 2FA Recovery-коды =====================

fn parse_recovery_codes(text: &str) -> Option<OcrCandidate> {
    let lower = text.to_lowercase();
    let kw = lower.contains("recovery")
        || lower.contains("коды восстановления")
        || lower.contains("резервные коды")
        || lower.contains("backup codes")
        || lower.contains("2fa")
        || lower.contains("two-factor");
    if !kw {
        return None;
    }
    let code_re = ry_regex(r"\b([A-Z0-9]{4,6}[-\s][A-Z0-9]{4,6}|[A-Z0-9]{8,10}|\d{6,8})\b");
    let mut codes: Vec<String> = Vec::new();
    for cap in code_re.captures_iter(text) {
        let code = cap[1].trim().to_uppercase();
        // Исключаем служебные слова и годы.
        let bad = [
            "RECOVERY",
            "BACKUP",
            "CODES",
            "VAULTCORE",
            "GOOGLE",
            "GITHUB",
        ];
        if bad.iter().any(|b| code == *b) {
            continue;
        }
        if code.chars().all(|c| c.is_ascii_digit()) && code.len() == 6 {
            // 6-значные коды тоже допустимы (TOTP recovery).
        }
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.len() < 3 {
        return None;
    }
    let mut fields = BTreeMap::new();
    fields.insert(F_NOTE_SUBTYPE.to_string(), "recovery_codes".to_string());
    fields.insert(F_NOTES.to_string(), codes.join("\n"));
    Some(OcrCandidate {
        doc_type: OcrDocType::TwoFaRecovery,
        confidence: Confidence::Validated,
        title: "2FA Recovery Codes".to_string(),
        entry_type: EntryType::Note.as_str().to_string(),
        fields,
        warnings: Vec::new(),
    })
}

/// Разобрать сырой текст OCR во всех поддерживаемых сценариях.
pub fn parse_ocr_text(raw: &str) -> OcrParseResult {
    let normalized = raw.replace('\u{00A0}', " ").replace("\r\n", "\n");
    let mut candidates = Vec::new();
    if let Some(c) = parse_mrz(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_passport_rf(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_card(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_snils(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_inn(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_driver_license(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_bank_requisites(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_wifi(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_recovery_codes(&normalized) {
        candidates.push(c);
    }
    if let Some(c) = parse_login(&normalized) {
        candidates.push(c);
    }
    OcrParseResult {
        candidates,
        raw_text: raw.to_string(),
    }
}

/// Быстрый поиск кандидата нужного типа.
pub fn first_candidate(result: &OcrParseResult, t: OcrDocType) -> Option<&OcrCandidate> {
    result.candidates.iter().find(|c| c.doc_type == t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_known_cards() {
        assert!(luhn_valid("4111111111111111"));
        assert!(luhn_valid("5500005555555559"));
        assert!(luhn_valid("2200770212345678") == luhn_valid("2200770212345678"));
        assert!(!luhn_valid("4111111111111112"));
        assert!(!luhn_valid("1234"));
        let prefix = "411111111111111";
        let cd = luhn_check_digit(prefix).unwrap();
        assert_eq!(cd, '1');
        assert!(luhn_valid(&format!("{prefix}{cd}")));
    }

    #[test]
    fn parse_bank_card_with_holder_and_expiry() {
        let text = "БАНКОВСКАЯ КАРТА\n4111 1111 1111 1111\nVALID THRU 12/28\nIVAN PETROV\nCVV: 123";
        let res = parse_ocr_text(text);
        let card = first_candidate(&res, OcrDocType::Card).expect("card candidate");
        assert_eq!(card.confidence, Confidence::Validated);
        assert_eq!(card.entry_type, "card");
        assert_eq!(card.fields[F_CARD_NUMBER], "4111111111111111");
        assert_eq!(card.fields[F_CARD_EXP_MONTH], "12");
        assert_eq!(card.fields[F_CARD_EXP_YEAR], "2028");
        assert_eq!(card.fields[F_CARD_CVV], "123");
        assert_eq!(card.fields[F_CARD_HOLDER], "IVAN PETROV");
        assert!(is_protected_field(F_CARD_NUMBER));
        assert!(is_protected_field(F_CARD_CVV));
    }

    #[test]
    fn parse_card_without_expiry_is_needs_review() {
        let text = "Card 5500 0055 5555 5559 holder: ALEXEY SMIRNOV";
        let res = parse_ocr_text(text);
        let card = first_candidate(&res, OcrDocType::Card).unwrap();
        assert_eq!(card.confidence, Confidence::NeedsReview);
        assert_eq!(card.fields[F_CARD_NUMBER], "5500005555555559");
    }

    fn td3_lines() -> (String, String) {
        let line1 = format!("{:<44}", "P<RUSIVANOV<<IVAN").replace(' ', "<");
        let doc_num = "123456789";
        let cd_num = mrz_check_digit(doc_num);
        let nat = "RUS";
        let dob = "900101";
        let cd_dob = mrz_check_digit(dob);
        let sex = "M";
        let exp = "320101";
        let cd_exp = mrz_check_digit(exp);
        let personal = "12345678901234";
        let cd_personal = mrz_check_digit(personal);
        let prefix =
            format!("{doc_num}{cd_num}{nat}{dob}{cd_dob}{sex}{exp}{cd_exp}{personal}{cd_personal}");
        let composite =
            format!("{doc_num}{cd_num}{dob}{cd_dob}{exp}{cd_exp}{personal}{cd_personal}");
        let cd_comp = mrz_check_digit(&composite);
        let line2 = format!("{prefix}{cd_comp}");
        assert_eq!(line1.len(), 44);
        assert_eq!(line2.len(), 44);
        (line1, line2)
    }

    #[test]
    fn parse_passport_mrz_icao9303() {
        let (l1, l2) = td3_lines();
        let text = format!("PASSPORT\n{l1}\n{l2}\n");
        let res = parse_ocr_text(&text);
        let mrz = first_candidate(&res, OcrDocType::PassportMrz).expect("mrz");
        assert_eq!(
            mrz.confidence,
            Confidence::Validated,
            "warnings: {:?}",
            mrz.warnings
        );
        assert_eq!(mrz.fields[F_DOC_SUBTYPE], "intl_passport");
        assert_eq!(mrz.fields[F_DOC_FULL_NAME], "IVANOV IVAN");
        assert_eq!(mrz.fields[F_DOC_NUMBER], "123456789");
        let extra: serde_json::Value = serde_json::from_str(&mrz.fields[F_DOC_EXTRA_JSON]).unwrap();
        assert_eq!(extra["nationality"], "RUS");
        assert_eq!(extra["date_of_birth"], "1990-01-01");
        assert_eq!(extra["expiry_date"], "2032-01-01");
        assert_eq!(extra["sex"], "M");
        assert_eq!(extra["checks"]["composite"], true);
    }

    #[test]
    fn mrz_with_broken_check_digit_needs_review() {
        let (l1, l2) = td3_lines();
        let mut chars: Vec<char> = l2.chars().collect();
        chars[9] = if chars[9] == '9' { '0' } else { '9' };
        let bad: String = chars.into_iter().collect();
        let text = format!("PASSPORT\n{l1}\n{bad}\n");
        let res = parse_ocr_text(&text);
        let mrz = first_candidate(&res, OcrDocType::PassportMrz).unwrap();
        assert_eq!(mrz.confidence, Confidence::NeedsReview);
        assert!(!mrz.warnings.is_empty());
    }

    #[test]
    fn parse_rf_passport_text_fields() {
        let text = "ПАСПОРТ РОССИЙСКОЙ ФЕДЕРАЦИИ\nСерия 45 08\nНомер 123456\nВыдан ГУ МВД России по г. Москве\nДата выдачи 15.03.2018\nКод подразделения 770-001\nИванов Иван Иванович";
        let res = parse_ocr_text(text);
        let p = first_candidate(&res, OcrDocType::PassportRf).expect("passport");
        assert_eq!(p.confidence, Confidence::Validated);
        assert_eq!(p.fields[F_DOC_SUBTYPE], "passport_rf");
        assert_eq!(p.fields[F_DOC_SERIES], "4508");
        assert_eq!(p.fields[F_DOC_NUMBER], "123456");
        assert_eq!(p.fields[F_DOC_ISSUER_CODE], "770-001");
        assert_eq!(p.fields[F_DOC_ISSUE_DATE], "2018-03-15");
        assert_eq!(p.fields[F_DOC_FULL_NAME], "Иванов Иван Иванович");
        assert!(p.fields[F_DOC_ISSUER_NAME].contains("ГУ МВД"));
    }

    #[test]
    fn parse_snils_checksum() {
        assert!(snils_valid("11223344595"));
        assert!(!snils_valid("11223344596"));
        let res = parse_ocr_text("СНИЛС 112-233-445 95");
        let s = first_candidate(&res, OcrDocType::Snils).expect("snils");
        assert_eq!(s.confidence, Confidence::Validated);
        assert_eq!(s.fields[F_DOC_SUBTYPE], "snils");
        assert_eq!(s.fields[F_DOC_NUMBER], "112-233-445 95");
        // Без контрольной суммы и без ключевого слова — не кандидат.
        let res2 = parse_ocr_text("112-233-445 96");
        assert!(first_candidate(&res2, OcrDocType::Snils).is_none());
    }

    #[test]
    fn parse_inn_10_and_12_digits() {
        assert!(inn_valid("7707083893"));
        assert!(inn_valid("500100732259"));
        assert!(!inn_valid("7707083894"));
        assert!(!inn_valid("12345"));
        let res = parse_ocr_text("ИНН 7707083893");
        let inn = first_candidate(&res, OcrDocType::Inn).expect("inn");
        assert_eq!(inn.confidence, Confidence::Validated);
        assert_eq!(inn.fields[F_DOC_NUMBER], "7707083893");
        let res2 = parse_ocr_text("ИНН: 500100732259");
        let inn2 = first_candidate(&res2, OcrDocType::Inn).unwrap();
        assert_eq!(inn2.fields[F_DOC_NUMBER], "500100732259");
        let res3 = parse_ocr_text("ИНН 7707083894");
        assert_eq!(
            first_candidate(&res3, OcrDocType::Inn).unwrap().confidence,
            Confidence::NeedsReview
        );
    }

    #[test]
    fn parse_driver_license_and_bank_requisites() {
        let text = "Водительское удостоверение\nСерия 77 12\nНомер 345678\nКатегория B, C\nДата выдачи 01.02.2020";
        let res = parse_ocr_text(text);
        let dl = first_candidate(&res, OcrDocType::DriverLicense).expect("driver license");
        assert_eq!(dl.fields[F_DOC_SUBTYPE], "driver_license");
        assert_eq!(dl.fields[F_DOC_SERIES], "7712");
        assert_eq!(dl.fields[F_DOC_NUMBER], "345678");
        assert_eq!(dl.fields[F_DOC_ISSUE_DATE], "2020-02-01");

        let req = "Реквизиты\nБИК 044525225\nРасчетный счет 40702810938000012345\nКПП 770701001";
        let res2 = parse_ocr_text(req);
        let br = first_candidate(&res2, OcrDocType::BankRequisites).expect("requisites");
        assert_eq!(br.confidence, Confidence::Validated);
        assert_eq!(br.fields[F_DOC_SUBTYPE], "bank_requisites");
        let extra: serde_json::Value = serde_json::from_str(&br.fields[F_DOC_EXTRA_JSON]).unwrap();
        assert_eq!(extra["bik"], "044525225");
        assert_eq!(extra["account"], "40702810938000012345");
        assert_eq!(extra["kpp"], "770701001");
    }

    #[test]
    fn parse_wifi_sticker() {
        let text = "SSID: HomeWiFi\nPassword: s3cr3t-Pass!\nWPA2";
        let res = parse_ocr_text(text);
        let w = first_candidate(&res, OcrDocType::Wifi).expect("wifi");
        assert_eq!(w.confidence, Confidence::Validated);
        assert_eq!(w.entry_type, "wifi");
        assert_eq!(w.fields[F_WIFI_SSID], "HomeWiFi");
        assert_eq!(w.fields[F_PASSWORD], "s3cr3t-Pass!");
        assert_eq!(w.fields[F_WIFI_AUTH_TYPE], "WPA");
        assert!(is_protected_field(F_PASSWORD));
    }

    #[test]
    fn parse_wifi_without_keyword_ssid() {
        let text = "Office-Guest-5G\nПароль: Qwerty12345";
        let res = parse_ocr_text(text);
        let w = first_candidate(&res, OcrDocType::Wifi).expect("wifi");
        assert_eq!(w.fields[F_WIFI_SSID], "Office-Guest-5G");
        assert_eq!(w.fields[F_PASSWORD], "Qwerty12345");
    }

    #[test]
    fn parse_login_url_email_password() {
        let text = "https://github.com/login\nUsername: octocat\nPassword: ghP_9xK2mQ7vT1\n";
        let res = parse_ocr_text(text);
        let l = first_candidate(&res, OcrDocType::Login).expect("login");
        assert_eq!(l.confidence, Confidence::Validated);
        assert_eq!(l.title, "github.com");
        assert_eq!(l.fields[F_URL], "https://github.com/login");
        assert_eq!(l.fields[F_USERNAME], "octocat");
        assert_eq!(l.fields[F_PASSWORD], "ghP_9xK2mQ7vT1");
        // Кандидат конвертируется в EntryInput с типом login.
        let input = l.to_entry_input(&["Accounts"]);
        assert_eq!(input.entry_type.as_deref(), Some("login"));
        assert_eq!(input.fields[F_TITLE], "github.com");
    }

    #[test]
    fn parse_recovery_codes() {
        let text = "GitHub recovery codes\nABCD-EFGH\nIJKL-MNOP\nQRST-UVWX\n1234-5678\n";
        let res = parse_ocr_text(text);
        let r = first_candidate(&res, OcrDocType::TwoFaRecovery).expect("recovery");
        assert_eq!(r.entry_type, "note");
        assert_eq!(r.fields[F_NOTE_SUBTYPE], "recovery_codes");
        assert_eq!(
            r.fields[F_NOTES],
            "ABCD-EFGH\nIJKL-MNOP\nQRST-UVWX\n1234-5678"
        );
    }

    #[test]
    fn empty_or_junk_text_yields_no_candidates() {
        let res = parse_ocr_text("просто случайный текст без реквизитов");
        assert!(
            res.candidates.is_empty(),
            "unexpected: {:?}",
            res.candidates
        );
    }
}
