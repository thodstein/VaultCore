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

/// Оценка здоровья одной записи (0..100) с учётом переиспользования и срока действия.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntryHealth {
    pub uuid: String,
    pub title: String,
    pub score: u8,
    pub base_score: u8,
    pub reuse_count: usize,
    pub expired: bool,
    pub expires_in_days: Option<i64>,
    pub details: Vec<String>,
}

/// Группа записей с одинаковыми учётными данными (логин + пароль).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DuplicateGroup {
    pub key: String,
    pub entries: Vec<String>,
    pub reason: String,
}

/// Полный отчёт аудита хранилища.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VaultAuditReport {
    pub total_login_entries: usize,
    pub weak: Vec<AuditFinding>,
    pub reused: Vec<ReuseGroup>,
    pub old: Vec<AuditFinding>,
    pub score: u8,
    /// Здоровье каждой записи-логина (0..100).
    pub health: Vec<EntryHealth>,
    /// Записи с истёкшим сроком действия.
    pub expired: Vec<AuditFinding>,
    /// Возможные дубликаты (совпадают логин и пароль).
    pub duplicates: Vec<DuplicateGroup>,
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

fn parse_expiry(entry: &EntryView) -> Option<NaiveDateTime> {
    entry
        .expiry
        .as_deref()
        .and_then(|s| NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%SZ").ok())
}

/// Базовое качество пароля 0..100 по оценке zxcvbn 0..4.
fn base_quality(score: u8) -> u8 {
    match score {
        0 => 0,
        1 => 30,
        2 => 55,
        3 => 80,
        _ => 100,
    }
}

/// Аудит всех записей-логинов (тип `login` или без типа, с непустым `Password`).
pub fn audit_vault(entries: &[EntryView], now_utc: NaiveDateTime) -> VaultAuditReport {
    let mut login_count = 0usize;
    let mut weak = Vec::new();
    let mut old = Vec::new();
    let mut expired = Vec::new();
    let mut by_fp: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut by_credentials: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut login_entries: Vec<&EntryView> = Vec::new();
    let mut score_sum = 0u32;

    for e in entries {
        let is_login = e.entry_type.is_empty() || e.entry_type == "login";
        if !is_login || e.password.is_empty() {
            continue;
        }
        login_count += 1;
        login_entries.push(e);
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
        let display = if e.title.is_empty() {
            e.uuid.clone()
        } else {
            e.title.clone()
        };
        by_fp.entry(fp.clone()).or_default().push(display.clone());
        if !e.username.trim().is_empty() {
            let key = format!("{}|{}", e.username.trim().to_lowercase(), fp);
            by_credentials.entry(key).or_default().push(display);
        }
        if let Some(m) = parse_modified(e) {
            if (now_utc - m).num_days() > 365 {
                old.push(AuditFinding {
                    uuid: e.uuid.clone(),
                    title: e.title.clone(),
                    reason: "пароль не менялся более года".to_string(),
                });
            }
        }
        if e.expires {
            if let Some(exp) = parse_expiry(e) {
                if exp <= now_utc {
                    expired.push(AuditFinding {
                        uuid: e.uuid.clone(),
                        title: e.title.clone(),
                        reason: format!("срок действия истёк ({})", exp.format("%Y-%m-%d")),
                    });
                }
            }
        }
    }
    let reuse_counts: BTreeMap<String, usize> = by_fp
        .iter()
        .map(|(fp, entries)| (fp.clone(), entries.len()))
        .collect();
    let reused: Vec<ReuseGroup> = by_fp
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(fp, entries)| ReuseGroup {
            fingerprint: fp,
            count: entries.len(),
            entries,
        })
        .collect();

    // Здоровье записей: база по zxcvbn, штраф за reuse (−15 за каждое повторение, потолок 74),
    // срок действия (истёк → 0; ≤30 дней → потолок 70 и −2 за каждый день до истечения).
    let mut health = Vec::with_capacity(login_entries.len());
    for e in &login_entries {
        let a = audit_password(&e.password);
        let base_score = base_quality(a.score);
        let mut score = base_score;
        let fp = password_fingerprint(&e.password);
        let reuse_count = reuse_counts.get(&fp).copied().unwrap_or(1);
        let mut details = Vec::new();
        if reuse_count > 1 {
            score = score.saturating_sub((reuse_count as u8 - 1).saturating_mul(15));
            score = score.min(74);
            details.push(format!("пароль используется в {reuse_count} записях"));
        }
        let mut expired_flag = false;
        let mut expires_in_days = None;
        if e.expires {
            if let Some(exp) = parse_expiry(e) {
                let days = (exp - now_utc).num_days();
                expires_in_days = Some(days);
                if exp <= now_utc {
                    expired_flag = true;
                    score = 0;
                    details.push("срок действия истёк".to_string());
                } else if days <= 30 {
                    score = score.min(70);
                    score = score.saturating_sub(((30 - days).max(0) as u8).saturating_mul(2));
                    details.push(format!("истекает через {days} дн."));
                }
            }
        }
        health.push(EntryHealth {
            uuid: e.uuid.clone(),
            title: e.title.clone(),
            score: score.min(100),
            base_score,
            reuse_count,
            expired: expired_flag,
            expires_in_days,
            details,
        });
    }

    let duplicates: Vec<DuplicateGroup> = by_credentials
        .into_iter()
        .filter(|(_, v)| v.len() > 1)
        .map(|(key, entries)| DuplicateGroup {
            key,
            entries,
            reason: "совпадают логин и пароль".to_string(),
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
        health,
        expired,
        duplicates,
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
    fn health_penalizes_reuse_expiry_and_finds_duplicates() {
        let now =
            NaiveDateTime::parse_from_str("2026-12-28T00:00:00", "%Y-%m-%dT%H:%M:%S").unwrap();
        let strong = "Tr0ub4dor&3-Correct-Horse-Battery-Staple!x9";
        let mut expired = login("Expired", strong, Some("2026-12-01T00:00:00Z"));
        expired.expires = true;
        expired.expiry = Some("2026-12-20T00:00:00Z".into());
        expired.username = "same-user".into();
        let mut soon = login("Soon", strong, Some("2026-12-01T00:00:00Z"));
        soon.expires = true;
        soon.expiry = Some("2027-01-07T00:00:00Z".into()); // 10 дней
        soon.username = "other-user".into();
        let mut dup = login("Dup", strong, Some("2026-12-01T00:00:00Z"));
        dup.username = "same-user".into();
        let entries = vec![expired, soon, dup];
        let report = audit_vault(&entries, now);
        assert_eq!(report.expired.len(), 1);
        assert_eq!(report.expired[0].title, "Expired");
        assert_eq!(report.health.len(), 3);
        let h_expired = report.health.iter().find(|h| h.title == "Expired").unwrap();
        assert_eq!(h_expired.score, 0);
        assert!(h_expired.expired);
        let h_soon = report.health.iter().find(|h| h.title == "Soon").unwrap();
        assert!(h_soon.score <= 70);
        assert_eq!(h_soon.expires_in_days, Some(10));
        // Переиспользование: 3 записи с одним паролем → штраф и потолок 74.
        for h in &report.health {
            assert_eq!(h.reuse_count, 3);
            assert!(h.score <= 74, "{} score {}", h.title, h.score);
        }
        // Дубликаты по (логин, пароль): Expired и Dup имеют одинаковый username.
        let dup_group = report
            .duplicates
            .iter()
            .find(|g| g.entries.contains(&"Expired".to_string()))
            .expect("duplicate group for same username+password");
        assert!(dup_group.entries.contains(&"Dup".to_string()));
        // Свежий уникальный сильный пароль без срока действия → 100.
        let fresh = login(
            "Fresh",
            "Xk9#mQ2$vL7!pR4@zT8&wN3%",
            Some("2026-12-20T00:00:00Z"),
        );
        let one = audit_vault(&[fresh], now);
        assert_eq!(one.health[0].score, one.health[0].base_score);
        assert_eq!(one.health[0].reuse_count, 1);
        assert!(!one.health[0].expired);
        assert_eq!(one.health[0].score, 100);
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
