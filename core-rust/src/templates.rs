//! Шаблоны записей документов РФ и типовых карточек (v1.2+).
//! Поля строго соответствуют `KDBX_SCHEMA.md` (константы из `schema.rs`).

use crate::schema::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EntryTemplate {
    pub id: String,
    pub title: String,
    pub description: String,
    pub entry_type: String,
    pub fields: BTreeMap<String, String>,
    pub tags: Vec<String>,
}

fn template(
    id: &str,
    title: &str,
    description: &str,
    entry_type: EntryType,
    tags: &[&str],
    fields: &[(&str, &str)],
) -> EntryTemplate {
    let mut map = BTreeMap::new();
    map.insert(F_TITLE.to_string(), title.to_string());
    map.insert(F_TYPE.to_string(), entry_type.as_str().to_string());
    for (k, v) in fields {
        map.insert((*k).to_string(), (*v).to_string());
    }
    EntryTemplate {
        id: id.to_string(),
        title: title.to_string(),
        description: description.to_string(),
        entry_type: entry_type.as_str().to_string(),
        fields: map,
        tags: tags.iter().map(|t| (*t).to_string()).collect(),
    }
}

/// Список шаблонов документов РФ и типовых записей.
pub fn document_templates() -> Vec<EntryTemplate> {
    vec![
        template(
            "passport_rf",
            "Паспорт РФ",
            "Серия, номер, дата выдачи, код подразделения, ФИО",
            EntryType::Document,
            &["документ", "паспорт"],
            &[
                (F_DOC_SUBTYPE, "passport_rf"),
                (F_DOC_SERIES, ""),
                (F_DOC_NUMBER, ""),
                (F_DOC_ISSUE_DATE, ""),
                (F_DOC_ISSUER_CODE, ""),
                (F_DOC_ISSUER_NAME, ""),
                (F_DOC_FULL_NAME, ""),
            ],
        ),
        template(
            "snils",
            "СНИЛС",
            "Номер СНИЛС (11 цифр, контрольная сумма)",
            EntryType::Document,
            &["документ", "снилс"],
            &[
                (F_DOC_SUBTYPE, "snils"),
                (F_DOC_NUMBER, ""),
                (F_DOC_FULL_NAME, ""),
            ],
        ),
        template(
            "inn",
            "ИНН",
            "ИНН физлица (12 цифр) или организации (10 цифр)",
            EntryType::Document,
            &["документ", "инн"],
            &[
                (F_DOC_SUBTYPE, "inn"),
                (F_DOC_NUMBER, ""),
                (F_DOC_FULL_NAME, ""),
            ],
        ),
        template(
            "driver_license",
            "Водительское удостоверение",
            "Серия/номер ВУ, категории, даты выдачи и окончания",
            EntryType::Document,
            &["документ", "ву"],
            &[
                (F_DOC_SUBTYPE, "driver_license"),
                (F_DOC_SERIES, ""),
                (F_DOC_NUMBER, ""),
                (F_DOC_ISSUE_DATE, ""),
                (F_DOC_ISSUER_NAME, ""),
                (F_DOC_FULL_NAME, ""),
            ],
        ),
        template(
            "bank_card",
            "Банковская карта",
            "Номер, держатель, срок действия, CVV/PIN, банк",
            EntryType::Card,
            &["карта", "банк"],
            &[
                (F_CARD_NUMBER, ""),
                (F_CARD_HOLDER, ""),
                (F_CARD_EXP_MONTH, ""),
                (F_CARD_EXP_YEAR, ""),
                (F_CARD_CVV, ""),
                (F_CARD_PIN, ""),
                (F_CARD_BANK, ""),
            ],
        ),
        template(
            "wifi",
            "Wi-Fi сеть",
            "SSID, тип защиты, пароль",
            EntryType::Wifi,
            &["wifi"],
            &[
                (F_WIFI_SSID, ""),
                (F_WIFI_AUTH_TYPE, "WPA2"),
                (F_WIFI_HIDDEN, "false"),
            ],
        ),
        template(
            "recovery_codes",
            "2FA recovery-коды",
            "Резервные коды восстановления 2FA",
            EntryType::Note,
            &["2fa", "recovery"],
            &[(F_NOTE_SUBTYPE, "recovery_codes")],
        ),
    ]
}

/// Найти шаблон по идентификатору.
pub fn template_by_id(id: &str) -> Option<EntryTemplate> {
    document_templates().into_iter().find(|t| t.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn templates_have_valid_schema_and_required_ids() {
        let list = document_templates();
        assert!(list.len() >= 7);
        assert!(list.iter().any(|t| t.id == "passport_rf"));
        assert!(list.iter().any(|t| t.id == "bank_card"));
        for t in &list {
            assert_eq!(
                t.fields.get(F_TITLE).map(String::as_str),
                Some(t.title.as_str())
            );
            let parsed = EntryType::from_code(&t.entry_type);
            assert_eq!(parsed.as_str(), t.entry_type);
            // Шаблоны не должны содержать секретов/паролей по умолчанию.
            assert!(t
                .fields
                .get(F_PASSWORD)
                .map(|v| v.is_empty())
                .unwrap_or(true));
            assert!(t
                .fields
                .get(F_CARD_CVV)
                .map(|v| v.is_empty())
                .unwrap_or(true));
        }
    }

    #[test]
    fn template_by_id_returns_expected_fields() {
        let t = template_by_id("passport_rf").unwrap();
        assert_eq!(t.entry_type, "document");
        assert_eq!(
            t.fields.get(F_DOC_SUBTYPE).map(String::as_str),
            Some("passport_rf")
        );
        assert!(template_by_id("nope").is_none());
    }
}
