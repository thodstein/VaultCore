//! Импорт Уровень 1A (встроен в Tauri, без внешних бинарников):
//! CSV/JSON браузеров (Chrome, Edge, Яндекс.Браузер, Brave, Opera, Vivaldi, Bitwarden),
//! KeePass XML, Firefox logins.json. Дедупликация по (eTLD+1, username) в core-rust.

use core_rust::domain::registrable_domain;
use core_rust::kdbx::{EntryInput, Vault};
use core_rust::schema::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportedRecord {
    pub title: String,
    pub username: String,
    pub password: String,
    pub url: String,
    pub notes: String,
    pub otp: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ImportSummary {
    pub imported: usize,
    pub skipped_duplicates: usize,
    pub total_parsed: usize,
    pub errors: Vec<String>,
}

/// Разбор одной CSV-строки (RFC 4180: кавычки, удвоенные кавычки, запятые внутри).
fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '"' => in_quotes = true,
                ',' => {
                    out.push(std::mem::take(&mut cur));
                }
                '\r' => {}
                _ => cur.push(c),
            }
        }
    }
    out.push(cur);
    out
}

fn looks_like_header(cols: &[String]) -> bool {
    let joined = cols.join(",").to_lowercase();
    joined.contains("url")
        && (joined.contains("login") || joined.contains("username") || joined.contains("password"))
}

/// Универсальный CSV-парсер (Chrome/Edge/Brave/Opera/Vivaldi/Яндекс/Bitwarden CSV).
pub fn parse_csv(content: &str) -> Vec<ImportedRecord> {
    let mut lines = content.lines().filter(|l| !l.trim().is_empty());
    let Some(first) = lines.next() else {
        return Vec::new();
    };
    let header_cols = parse_csv_line(first);
    let (headers, data_lines): (Vec<String>, Vec<&str>) = if looks_like_header(&header_cols) {
        (
            header_cols
                .iter()
                .map(|h| h.trim().to_lowercase())
                .collect(),
            lines.collect(),
        )
    } else {
        (
            vec![
                "name".into(),
                "url".into(),
                "username".into(),
                "password".into(),
                "note".into(),
            ],
            std::iter::once(first).chain(lines).collect(),
        )
    };
    let idx = |names: &[&str]| {
        headers
            .iter()
            .position(|h| names.iter().any(|n| h == n || h.contains(n)))
    };
    let i_name = idx(&["name", "title", "account"]);
    let i_url = idx(&["url", "uri", "website", "login_uri"]);
    let i_user = idx(&["username", "login_username", "login"]);
    let i_pass = idx(&["password", "login_password"]);
    let i_note = idx(&["note", "notes", "comment"]);
    let i_otp = idx(&["totp", "otp", "login_totp"]);
    let mut records = Vec::new();
    for line in data_lines {
        let cols = parse_csv_line(line);
        let get = |i: Option<usize>| i.and_then(|i| cols.get(i)).cloned().unwrap_or_default();
        let url = get(i_url);
        let username = get(i_user);
        let password = get(i_pass);
        if url.is_empty() && username.is_empty() && password.is_empty() {
            continue;
        }
        let mut title = get(i_name);
        if title.is_empty() {
            title = registrable_domain(&url).unwrap_or_else(|| "Импорт".to_string());
        }
        let otp = get(i_otp);
        records.push(ImportedRecord {
            title,
            username,
            password,
            url,
            notes: get(i_note),
            otp: if otp.starts_with("otpauth://") || otp.starts_with("steam://") {
                otp
            } else {
                String::new()
            },
        });
    }
    records
}

/// Bitwarden JSON export (`{"items": [{"name": "...", "login": {...}}]}`).
pub fn parse_bitwarden_json(content: &str) -> Result<Vec<ImportedRecord>, String> {
    let v: serde_json::Value = serde_json::from_str(content).map_err(|e| format!("JSON: {e}"))?;
    let Some(items) = v.get("items").and_then(|i| i.as_array()) else {
        return Err("не найден массив items (ожидался Bitwarden JSON)".into());
    };
    let mut out = Vec::new();
    for item in items {
        let Some(login) = item.get("login") else {
            continue;
        };
        let uri = login
            .get("uris")
            .and_then(|u| u.as_array())
            .and_then(|a| a.first())
            .and_then(|u| u.get("uri"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let name = item
            .get("name")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let username = login
            .get("username")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let password = login
            .get("password")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let totp = login
            .get("totp")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        let notes = item
            .get("notes")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();
        if username.is_empty() && password.is_empty() && uri.is_empty() {
            continue;
        }
        out.push(ImportedRecord {
            title: if name.is_empty() {
                registrable_domain(&uri).unwrap_or_else(|| "Импорт".into())
            } else {
                name
            },
            username,
            password,
            url: uri,
            notes,
            otp: if totp.starts_with("otpauth://") || totp.starts_with("steam://") {
                totp
            } else {
                String::new()
            },
        });
    }
    Ok(out)
}

/// KeePass XML 3.1/4 (`<KeePassFile><Root><Group>...<Entry><String><Key>..</Key><Value>..</Value></String>`).
pub fn parse_keepass_xml(content: &str) -> Result<Vec<ImportedRecord>, String> {
    use quick_xml::events::Event;
    use quick_xml::Reader;
    let mut reader = Reader::from_str(content);
    reader.config_mut().trim_text(true);
    let mut records = Vec::new();
    let mut in_entry = false;
    let mut in_history = false;
    let mut capture: Option<&'static str> = None;
    let mut current_key = String::new();
    let mut cur = ImportedRecord::default();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => match e.name().as_ref() {
                b"Entry" => {
                    in_entry = true;
                    in_history = false;
                    cur = ImportedRecord::default();
                    current_key.clear();
                }
                b"History" if in_entry => in_history = true,
                b"Key" if in_entry && !in_history => capture = Some("key"),
                b"Value" if in_entry && !in_history => capture = Some("value"),
                _ => {}
            },
            Ok(Event::End(e)) => match e.name().as_ref() {
                b"Entry" if in_entry => {
                    in_entry = false;
                    if !(cur.title.is_empty() && cur.username.is_empty() && cur.password.is_empty())
                    {
                        records.push(std::mem::take(&mut cur));
                    }
                }
                b"History" => in_history = false,
                b"Key" | b"Value" => capture = None,
                _ => {}
            },
            Ok(Event::Text(t)) => {
                if !in_entry || in_history {
                    continue;
                }
                let text = t.unescape().map(|c| c.into_owned()).unwrap_or_default();
                match capture {
                    Some("key") => current_key = text.trim().to_string(),
                    Some("value") => {
                        match current_key.as_str() {
                            "Title" => cur.title = text,
                            "UserName" => cur.username = text,
                            "Password" => cur.password = text,
                            "URL" => cur.url = text,
                            "Notes" => cur.notes = text,
                            "otp" => cur.otp = text,
                            _ => {}
                        }
                        current_key.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("XML: {e}")),
            _ => {}
        }
        buf.clear();
    }
    Ok(records)
}
/// Проверить, является ли путь профилем Firefox / файлом его хранилища.
fn is_firefox_profile_path(path: &Path) -> bool {
    if path.is_dir() {
        return path.join("key4.db").is_file() || path.join("logins.json").is_file();
    }
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some("logins.json") | Some("key4.db") | Some("logins.db")
    ) && path
        .parent()
        .map(|d| d.join("key4.db").is_file())
        .unwrap_or(false)
}

/// Расшифровать профиль Firefox через встроенный NSS (key4.db + logins.json/logins.db).
fn import_firefox_profile(path: &Path) -> Result<(Vec<ImportedRecord>, Vec<String>), String> {
    let dir = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(Path::new("."))
    };
    let (logins, errs) = crate::firefox_nss::read_firefox_logins(dir, "");
    let mut recs = Vec::new();
    let mut errors = errs;
    for l in logins {
        if let Some(e) = l.error {
            errors.push(format!("{}: {e}", l.url));
            continue;
        }
        if l.url.is_empty() || (l.username.is_empty() && l.password.is_empty()) {
            continue;
        }
        let title = registrable_domain(&l.url).unwrap_or_else(|| l.url.clone());
        recs.push(ImportedRecord {
            title,
            username: l.username,
            password: l.password,
            url: l.url,
            notes: "Firefox NSS: расшифровано через key4.db".into(),
            otp: String::new(),
        });
    }
    if recs.is_empty() && !errors.is_empty() {
        return Err(errors.join("; "));
    }
    Ok((recs, errors))
}

/// Firefox `logins.json` без шифрованных секретов: открытые поля hostname/time; NSS-секреты
/// требуют key4.db и не извлекаются встроенным импортом (только внешний модуль/ручной экспорт).
pub fn parse_firefox_logins_json(content: &str) -> Result<Vec<ImportedRecord>, String> {
    let v: serde_json::Value = serde_json::from_str(content).map_err(|e| format!("JSON: {e}"))?;
    let Some(logins) = v.get("logins").and_then(|l| l.as_array()) else {
        return Err("не найден массив logins (ожидался Firefox logins.json)".into());
    };
    let mut out = Vec::new();
    for l in logins {
        let host = l.get("hostname").and_then(|s| s.as_str()).unwrap_or("");
        if host.is_empty() {
            continue;
        }
        // Зашифрованные NSS-поля не являются открытым текстом и пропускаются как пароль.
        out.push(ImportedRecord {
            title: registrable_domain(host).unwrap_or_else(|| host.to_string()),
            username: String::new(),
            password: String::new(),
            url: host.to_string(),
            notes: "Импортировано из Firefox logins.json (учётные данные NSS зашифрованы — требуется расшифровка key4.db)".into(),
            otp: String::new(),
        });
    }
    Ok(out)
}

/// Импортировать записи из указанных файлов в открытое хранилище с дедупликацией.
pub fn import_files(vault: &mut Vault, paths: &[String], group_path: &[String]) -> ImportSummary {
    let mut summary = ImportSummary::default();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for e in vault.list_entries() {
        let dom = registrable_domain(&e.url).unwrap_or_else(|| e.url.to_lowercase());
        seen.insert((dom, e.username.to_lowercase()));
    }
    for p in paths {
        let path = Path::new(p);
        if is_firefox_profile_path(path) {
            match import_firefox_profile(path) {
                Ok((records, errs)) => {
                    summary
                        .errors
                        .extend(errs.into_iter().map(|e| format!("{p}: {e}")));
                    for r in records {
                        summary.total_parsed += 1;
                        let dom =
                            registrable_domain(&r.url).unwrap_or_else(|| r.url.to_lowercase());
                        if !seen.insert((dom, r.username.to_lowercase())) {
                            summary.skipped_duplicates += 1;
                            continue;
                        }
                        let mut fields = BTreeMap::new();
                        fields.insert(F_TITLE.to_string(), r.title);
                        if !r.username.is_empty() {
                            fields.insert(F_USERNAME.to_string(), r.username);
                        }
                        if !r.password.is_empty() {
                            fields.insert(F_PASSWORD.to_string(), r.password);
                        }
                        if !r.url.is_empty() {
                            fields.insert(F_URL.to_string(), r.url);
                        }
                        if !r.notes.is_empty() {
                            fields.insert(F_NOTES.to_string(), r.notes);
                        }
                        let input = EntryInput {
                            fields,
                            tags: vec!["imported".into(), "firefox".into()],
                            group_path: group_path.to_vec(),
                            group_uuid: None,
                            uuid: None,
                            entry_type: Some("login".into()),
                            favorite: false,
                        };
                        match vault.create_entry(&input) {
                            Ok(_) => summary.imported += 1,
                            Err(e) => summary.errors.push(format!("{p}: {e}")),
                        }
                    }
                    continue;
                }
                Err(e) => {
                    // Профиль без key4.db или fallback на сырой JSON — продолжаем обычным путём.
                    if !path.is_dir()
                        && path.file_name().and_then(|n| n.to_str()) == Some("logins.json")
                    {
                        let lower = e.to_lowercase();
                        if !lower.contains("key4.db") {
                            summary.errors.push(format!("{p}: {e}"));
                        }
                    } else {
                        summary.errors.push(format!("{p}: {e}"));
                        continue;
                    }
                }
            }
        } else if path.is_dir() {
            summary.errors.push(format!(
                "{p}: папка не похожа на профиль Firefox (нет key4.db/logins.json)"
            ));
            continue;
        }
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                summary.errors.push(format!("{p}: {e}"));
                continue;
            }
        };
        let lower_name = p.to_lowercase();
        let trimmed = content.trim_start();
        let parsed: Result<Vec<ImportedRecord>, String> =
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                if content.contains("\"items\"") {
                    parse_bitwarden_json(&content)
                } else if content.contains("\"logins\"") {
                    parse_firefox_logins_json(&content)
                } else {
                    // Произвольный JSON-массив записей.
                    serde_json::from_str::<Vec<ImportedRecord>>(&content)
                        .map_err(|e| format!("JSON: {e}"))
                }
            } else if trimmed.starts_with('<') || lower_name.ends_with(".xml") {
                parse_keepass_xml(&content)
            } else {
                Ok(parse_csv(&content))
            };
        match parsed {
            Ok(records) => {
                for r in records {
                    summary.total_parsed += 1;
                    let dom = registrable_domain(&r.url).unwrap_or_else(|| r.url.to_lowercase());
                    let key = (dom, r.username.to_lowercase());
                    if !seen.insert(key) {
                        summary.skipped_duplicates += 1;
                        continue;
                    }
                    let mut fields = BTreeMap::new();
                    fields.insert(
                        F_TITLE.to_string(),
                        if r.title.is_empty() {
                            "Импорт".into()
                        } else {
                            r.title
                        },
                    );
                    if !r.username.is_empty() {
                        fields.insert(F_USERNAME.to_string(), r.username);
                    }
                    if !r.password.is_empty() {
                        fields.insert(F_PASSWORD.to_string(), r.password);
                    }
                    if !r.url.is_empty() {
                        fields.insert(F_URL.to_string(), r.url);
                    }
                    if !r.notes.is_empty() {
                        fields.insert(F_NOTES.to_string(), r.notes);
                    }
                    if !r.otp.is_empty() {
                        fields.insert(F_OTP.to_string(), r.otp);
                    }
                    let input = EntryInput {
                        fields,
                        tags: vec!["imported".into()],
                        group_path: group_path.to_vec(),
                        group_uuid: None,
                        uuid: None,
                        entry_type: Some("login".into()),
                        favorite: false,
                    };
                    match vault.create_entry(&input) {
                        Ok(_) => summary.imported += 1,
                        Err(e) => summary.errors.push(format!("{p}: {e}")),
                    }
                }
            }
            Err(e) => summary.errors.push(format!("{p}: {e}")),
        }
    }
    if summary.imported > 0 {
        if let Err(e) = vault.save_atomic() {
            summary.errors.push(format!("save: {e}"));
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parses_quoted_fields_and_header() {
        let csv = "name,url,username,password,note\n\"GitHub, Inc.\",https://github.com,octo,\"p,w\"\"d\",hello\nExample,https://example.com/,user2,pass2,\n";
        let recs = parse_csv(csv);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].title, "GitHub, Inc.");
        assert_eq!(recs[0].password, "p,w\"d");
        assert_eq!(recs[1].url, "https://example.com/");
    }

    #[test]
    fn csv_without_header_uses_chrome_columns() {
        let csv = "GitHub,https://github.com,octo,secret,\n";
        let recs = parse_csv(csv);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, "GitHub");
        assert_eq!(recs[0].username, "octo");
        assert_eq!(recs[0].password, "secret");
    }

    #[test]
    fn bitwarden_json_parsed() {
        let json = r#"{"items":[{"name":"GitHub","notes":"n","login":{"username":"octo","password":"pw","totp":"otpauth://totp/x?secret=JBSWY3DPEHPK3PXP","uris":[{"uri":"https://github.com"}]}},{"name":"NoLogin"}]}"#;
        let recs = parse_bitwarden_json(json).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, "GitHub");
        assert_eq!(recs[0].otp, "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP");
    }

    #[test]
    fn keepass_xml_parsed() {
        let xml = r#"<?xml version="1.0"?><KeePassFile><Root><Group><Entry><String><Key>Title</Key><Value>GitHub</Value></String><String><Key>UserName</Key><Value>octo</Value></String><String><Key>Password</Key><Value>secret</Value></String><String><Key>URL</Key><Value>https://github.com</Value></String></Entry></Group></Root></KeePassFile>"#;
        let recs = parse_keepass_xml(xml).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].title, "GitHub");
        assert_eq!(recs[0].username, "octo");
        assert_eq!(recs[0].password, "secret");
    }

    #[test]
    fn firefox_logins_skip_encrypted_secrets() {
        let json = r#"{"nextId":2,"logins":[{"hostname":"https://example.com","encryptedUsername":"MDoEEPg","encryptedPassword":"MDoEEPg"}]}"#;
        let recs = parse_firefox_logins_json(json).unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].password, "");
        assert_eq!(recs[0].title, "example.com");
    }

    #[test]
    fn import_files_deduplicates_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let csv_path = dir.path().join("passwords.csv");
        std::fs::write(
            &csv_path,
            "name,url,username,password\nGitHub,https://github.com,octo,secret\nGitHub dup,https://www.github.com/login,octo,other\nExample,https://example.com/,user,pw\n",
        )
        .unwrap();
        let mut vault = Vault::new_in_memory("pw").unwrap();
        let summary = import_files(
            &mut vault,
            &[csv_path.to_string_lossy().to_string()],
            &["Imported".into()],
        );
        assert_eq!(summary.total_parsed, 3);
        assert_eq!(summary.imported, 2);
        assert_eq!(summary.skipped_duplicates, 1);
        assert_eq!(vault.list_entries().len(), 2);
    }
}
