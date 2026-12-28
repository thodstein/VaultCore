//! Локальный аудит паролей: zxcvbn, дубли, устаревшие пароли, сводная оценка Security Score.

use crate::kdbx::EntryView;
use chrono::{NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Результат оценки одного пароля.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PasswordAudit {
    /// Оценка zxcvbn 0..4.
    pub score: u8,
    pub guesses_log10: f64,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    pub is_weak: bool,
}

fn score_to_u8(s: zxcvbn::Score) -> u8 {
    match s {
        zxcvbn::Score::Zero => 0,
        zxcvbn::Score::One => 1,
        zxcvbn::Score::Two => 2,
        zxcvbn::Score::Three => 3,
        zxcvbn::Score::Four => 4,
        _ => 3,
    }
}

/// Локальная оценка пароля через zxcvbn (без сети).
pub fn audit_password(password: &str) -> PasswordAudit {
    let estimate = zxcvbn::zxcvbn(password, &[]);
    let score = score_to_u8(estimate.score());
    let guesses_log10 = estimate.guesses_log10();
    let mut warning = None;
    let mut suggestions = Vec::new();
    if let Some(fb) = estimate.feedback() {
        warning = fb.warning().map(|w| w.to_string());
        suggestions = fb.suggestions().iter().map(|s| s.to_string()).collect();
    }
    PasswordAudit {
        score,
        guesses_log10,
        warning,
        suggestions,
        is_weak: score <= 1 || password.len() < 8,
    }
}

/// Запись, требующая внимания.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditFinding {
    pub uuid: String,
    pub title: String,
    pub reason: String,
}

/// Группа переиспользуемого пароля (по отпечатку, сам пароль не хранится).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReuseGroup {
    pub fingerprint: String,
    pub count: usize,
    pub entries: Vec<String>,
}

/// Полный отчёт аудита хранилища.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultAuditReport {
    pub total_login_entries: usize,
    pub weak: Vec<AuditFinding>,
    pub reused: Vec<ReuseGroup>,
    pub old: Vec<AuditFinding>,
    pub score: u8,
}

fn password_fingerprint(password: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"VaultCore-audit-fingerprint:");
    h.update(password.as_bytes());
    hex::encode(&h.finalize()[..8])
}

fn parse_modified(entry: &EntryView) -> Option<NaiveDateTime> {
    entry
        .modified
        .as_deref()
        .and_then(|s| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%SZ").ok())
}

/// Аудит всех записей-логинов (тип `login` или без типа, с непустым `Password`).
pub fn audit_vault(entries: &[EntryView], now_utc: NaiveDateTime) -> VaultAuditReport {
    let mut login_count = 0usize;
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut by_fp: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut score_sum = 0u32;

    for e in entries {
        let is_login = e.entry_type.is_empty() || e.entry_type == "login";
        if !is_login || e.password.is_empty() {
            continue;
        }
        login_count += 1;
        let a = audit_password(&e.password);
        score_sum += a.score as u32;
        if a.is_weak {
            weak.push(AuditFinding {
                uuid: e.uuid.clone(),
                title: e.title.clone(),
                reason: format!(
                    "слабый пароль (zxcvbn score {}, {} симв.)",
                    a.score,
                    e.password.chars().count()
                ),
            });
        }
        let fp = password_fingerprint(&e.password);
        by_fp.entry(fp).or_default().push(if e.title.is_empty() {
            e.uuid.clone()
        } else {
            e.title.clone()
        });
        if let Some(m) = parse_modified(e) {
            if (now_utc - m).num_days() > 365 {
                old.push(AuditFinding {
                    uuid: e.uuid.clone(),
                    title: e.title.clone(),
                    reason: "пароль не менялся более года".to_string(),
                });
            }
        }
    }
    let reused: Vec<ReuseGroup> = by_fp
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(fp, entries)| ReuseGroup {
            fingerprint: fp,
            count: entries.len(),
            entries,
        })
        .collect();

    let avg = if login_count > 0 {
        (score_sum as f64 / login_count as f64).round() as u8
    } else {
        4
    };
    let mut score = avg * 25; // 0..100
    if !reused.is_empty() {
        score = score.saturating_sub((reused.len() as u8 * 10).min(30));
    }
    if !weak.is_empty() {
        score = score.saturating_sub((weak.len() as u8 * 5).min(20));
    }
    if !old.is_empty() {
        score = score.saturating_sub((old.len() as u8 * 2).min(10));
    }
    VaultAuditReport {
        total_login_entries: login_count,
        weak,
        reused,
        old,
        score,
    }
}

/// Проверка «пароль угнан в утечке» через HIBP k-anonymity (по желанию, работает только онлайн).
/// Возвращает `range_prefix` (первые 5 hex SHA-1) для запроса к
/// `https://api.pwnedpasswords.com/range/{prefix}` и `suffix` для сверки ответа.
pub fn hibp_k_anonymity_prefix(password: &str) -> (String, String) {
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(password.as_bytes());
    let digest = hex::encode_upper(h.finalize());
    (digest[..5].to_string(), digest[5..].to_string())
}

/// Разобрать ответ HIBP range и получить число утечек (0 — не найдено).
pub fn hibp_parse_range(range_body: &str, suffix: &str) -> u64 {
    for line in range_body.lines() {
        if let Some((s, count)) = line.trim().split_once(':') {
            if s.eq_ignore_ascii_case(suffix) {
                return count.trim().parse().unwrap_or(1);
            }
        }
    }
    0
}

/// Строка «свежести» для UI.
pub fn is_old(entry: &EntryView, now_utc: NaiveDateTime, max_days: i64) -> bool {
    parse_modified(entry)
        .map(|m| (now_utc - m).num_days() > max_days)
        .unwrap_or(false)
}

/// Текущее UTC время без nanoseconds.
pub fn now_naive_utc() -> NaiveDateTime {
    Utc::now().naive_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn login(title: &str, password: &str, modified: Option<&str>) -> EntryView {
        EntryView {
            uuid: title.to_lowercase(),
            title: title.into(),
            password: password.into(),
            entry_type: "login".into(),
            modified: modified.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn weak_passwords_flagged() {
        let a = audit_password("password");
        assert!(a.is_weak);
        assert!(a.score <= 1);
        let b = audit_password("Tr0ub4dor&3-Correct-Horse-Battery-Staple!x9");
        assert!(!b.is_weak);
        assert!(b.score >= 3);
    }

    #[test]
    fn reuse_and_old_detection() {
        let now =
            NaiveDateTime::parse_from_str("2026-12-28T00:00:00", "%Y-%m-%dT%H:%M:%S").unwrap();
        let entries = vec![
            login(
                "A",
                "Tr0ub4dor&3-Correct-Horse-Battery-Staple!x9",
                Some("2026-12-01T00:00:00Z"),
            ),
            login(
                "B",
                "Tr0ub4dor&3-Correct-Horse-Battery-Staple!x9",
                Some("2024-01-01T00:00:00Z"),
            ),
            login("C", "qwerty123", Some("2026-12-01T00:00:00Z")),
        ];
        let report = audit_vault(&entries, now);
        assert_eq!(report.total_login_entries, 3);
        assert_eq!(report.reused.len(), 1);
        assert_eq!(report.reused[0].count, 2);
        assert_eq!(report.old.len(), 1);
        assert_eq!(report.old[0].title, "B");
        assert!(!report.weak.is_empty());
        assert!(report.score < 100);
    }

    #[test]
    fn hibp_prefix_and_parse() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (prefix, suffix) = hibp_k_anonymity_prefix("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\n";
        assert_eq!(hibp_parse_range(body, &suffix), 9659365);
        assert_eq!(
            hibp_parse_range(body, "00000000000000000000000000000000000"),
            0
        );
    }
}
