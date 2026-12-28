//! Сопоставление доменов (`eTLD+1`), нормализация IDN/Punycode, защита от фишинга.

use idna::domain_to_ascii;
use url::Url;

/// Многоуровневые публичные суффиксы (подмножество PSL, достаточное для автозаполнения).
const MULTI_LABEL_SUFFIXES: &[&str] = &[
    // Страновые:
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "me.uk",
    "net.uk",
    "ltd.uk",
    "plc.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "id.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "ed.jp",
    "gr.jp",
    "com.br",
    "net.br",
    "org.br",
    "gov.br",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "co.nz",
    "net.nz",
    "org.nz",
    "co.za",
    "org.za",
    "co.in",
    "net.in",
    "org.in",
    "com.mx",
    "org.mx",
    "com.tr",
    "com.sg",
    "com.hk",
    "com.tw",
    "co.kr",
    "or.kr",
    "com.ar",
    "com.ua",
    "co.il",
    "com.pl",
    "com.co",
    "com.pe",
    "com.ve",
    "com.ph",
    "com.my",
    "com.vn",
    "co.th",
    "co.id",
    "com.sa",
    "com.eg",
    "com.ng",
    "com.pk",
    "co.ae",
    "com.es",
    "com.pt",
    "com.gr",
    "com.ro",
    "com.cy",
    "com.by",
    "com.kz",
    "com.uz",
    "co.uz",
    "com.ge",
    "com.am",
    "com.az",
    "com.md",
    "co.at",
    "or.at",
    "co.ru",
    "com.ru",
    "net.ru",
    "org.ru",
    "pp.ru",
    // Частные (private) суффиксы хостингов:
    "github.io",
    "githubusercontent.com",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "vercel.app",
    "netlify.app",
    "herokuapp.com",
    "azurewebsites.net",
    "cloudfront.net",
    "amazonaws.com",
    "appspot.com",
    "blogspot.com",
    "wordpress.com",
    "tumblr.com",
    "fly.dev",
    "onrender.com",
    "firebaseapp.com",
    "web.app",
    "glitch.me",
    "surge.sh",
    "now.sh",
];

/// Проверка, что строка — IPv4/IPv6-адрес.
pub fn is_ip(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Извлечь ASCII-хост (Punycode) из URL или голого домена.
pub fn normalize_host(input: &str) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    let candidate = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = Url::parse(&candidate).ok()?;
    let host_raw = url.host_str()?.trim_end_matches('.').to_lowercase();
    if host_raw.is_empty() {
        return None;
    }
    if is_ip(&host_raw) {
        return Some(host_raw);
    }
    let ascii = domain_to_ascii(&host_raw).ok()?;
    let ascii = ascii.trim_end_matches('.').to_lowercase();
    if ascii.is_empty() {
        None
    } else {
        Some(ascii)
    }
}

/// `eTLD+1` (registrable domain) для хоста/URL. Для IP возвращает сам IP.
pub fn registrable_domain(input: &str) -> Option<String> {
    let host = normalize_host(input)?;
    if is_ip(&host) {
        return Some(host);
    }
    let labels: Vec<&str> = host.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() <= 1 {
        return Some(host);
    }
    let last2 = if labels.len() >= 2 {
        format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1])
    } else {
        String::new()
    };
    let take = if labels.len() >= 3 && MULTI_LABEL_SUFFIXES.contains(&last2.as_str()) {
        3
    } else {
        2
    };
    let start = labels.len().saturating_sub(take);
    Some(labels[start..].join("."))
}

/// Совпадает ли URL записи с URL/доменом страницы по `eTLD+1`.
pub fn domain_matches(entry_url: &str, page_url: &str) -> bool {
    match (registrable_domain(entry_url), registrable_domain(page_url)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Хост содержит Punycode-метку (`xn--`).
pub fn is_punycode(host: &str) -> bool {
    host.to_ascii_lowercase()
        .split('.')
        .any(|l| l.starts_with("xn--"))
}

/// Человекочитаемая Unicode-форма хоста (для предупреждения о хомографах).
pub fn unicode_host(host: &str) -> Option<String> {
    idna::domain_to_unicode(host).0.into()
}

/// Список доменов записи: основной `URL` + `KP2A_URL_*` поля.
pub fn entry_domains(fields: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in fields {
        if k == "URL" || k.starts_with("KP2A_URL_") {
            if let Some(d) = registrable_domain(v) {
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

/// Какой домен записи соответствует странице (для автозаполнения в браузере/Android).
pub fn match_entry_domain(
    fields: &std::collections::BTreeMap<String, String>,
    page_url: &str,
) -> bool {
    entry_domains(fields)
        .iter()
        .any(|d| registrable_domain(page_url).as_deref() == Some(d.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registrable_domain_basic() {
        assert_eq!(
            registrable_domain("https://www.example.com/login").unwrap(),
            "example.com"
        );
        assert_eq!(
            registrable_domain("https://login.example.co.uk/path").unwrap(),
            "example.co.uk"
        );
        assert_eq!(registrable_domain("example.com").unwrap(), "example.com");
        assert_eq!(
            registrable_domain("https://sub.user.github.io/repo").unwrap(),
            "user.github.io"
        );
        assert_eq!(
            registrable_domain("http://192.168.1.1:8080/").unwrap(),
            "192.168.1.1"
        );
    }

    #[test]
    fn punycode_and_cyrillic_domains() {
        let host = normalize_host("https://президент.рф/").unwrap();
        assert_eq!(host, "xn--d1abbgf6aiiy.xn--p1ai");
        assert!(is_punycode(&host));
        assert_eq!(
            registrable_domain("https://президент.рф/").unwrap(),
            "xn--d1abbgf6aiiy.xn--p1ai"
        );
    }

    #[test]
    fn phishing_subdomain_does_not_match() {
        assert!(domain_matches(
            "https://example.com/login",
            "https://accounts.example.com/"
        ));
        assert!(!domain_matches(
            "https://example.com/login",
            "https://example.com.evil.com/"
        ));
        assert!(!domain_matches(
            "https://example.com/login",
            "https://examp1e.com/"
        ));
        assert!(!domain_matches(
            "https://example.com",
            "https://example.com@evil.org/"
        ));
    }

    #[test]
    fn entry_domain_matching_with_kp2a() {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("URL".to_string(), "https://example.com".to_string());
        fields.insert("KP2A_URL_1".to_string(), "https://example.de".to_string());
        assert!(match_entry_domain(&fields, "https://app.example.de/x"));
        assert!(!match_entry_domain(&fields, "https://example.de.evil.net/"));
    }
}
