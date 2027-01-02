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

/// Режим сопоставления URL записи со страницей (совместим с настройками Bitwarden/Proton).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UriMatchMode {
    /// Совпадение eTLD+1 (режим по умолчанию).
    Domain,
    /// Точное совпадение хоста (поддомены не подходят).
    Host,
    /// Совпадает origin (схема+хост+порт) и путь страницы начинается с пути записи.
    StartsWith,
    /// Полное совпадение нормализованного URL без фрагмента.
    Exact,
    /// Регулярное выражение (без учёта регистра, лимит 1 МиБ) по URL страницы.
    Regex,
    /// Никогда не сопоставлять (блокирует автозаполнение для записи).
    Never,
}

impl UriMatchMode {
    /// Разбор числового кода (0..5) или имени режима.
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "0" | "domain" | "base_domain" => Self::Domain,
            "1" | "host" => Self::Host,
            "2" | "starts_with" | "startswith" | "prefix" => Self::StartsWith,
            "3" | "exact" => Self::Exact,
            "4" | "regex" | "regexp" | "regular_expression" => Self::Regex,
            "5" | "never" => Self::Never,
            _ => Self::Domain,
        }
    }
}

fn host_of(url: &Url) -> String {
    url.host_str()
        .unwrap_or("")
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

fn clean_url(input: &str) -> Option<String> {
    let url = Url::parse(input.trim()).ok()?;
    let mut out = format!("{}://{}", url.scheme(), host_of(&url));
    if let Some(port) = url.port() {
        out.push_str(&format!(":{port}"));
    }
    out.push_str(url.path());
    if let Some(query) = url.query() {
        out.push('?');
        out.push_str(query);
    }
    Some(out)
}

/// Оценка совпадения URL записи со страницей для заданного режима.
/// Возвращает `Some(score)` (чем больше — тем точнее) или `None` при несовпадении.
pub fn score_url_match(entry_url: &str, page_url: &str, mode: UriMatchMode) -> Option<u32> {
    let entry_clean = entry_url.trim();
    let page_clean = page_url.trim();
    match mode {
        UriMatchMode::Never => None,
        UriMatchMode::Domain => {
            if domain_matches(entry_clean, page_clean) {
                Some(900)
            } else {
                None
            }
        }
        UriMatchMode::Host => {
            let a = normalize_host(entry_clean)?;
            let b = normalize_host(page_clean)?;
            if a == b {
                Some(900)
            } else {
                None
            }
        }
        UriMatchMode::StartsWith => {
            let e = Url::parse(entry_clean).ok()?;
            let p = Url::parse(page_clean).ok()?;
            let same_origin = e.scheme() == p.scheme()
                && host_of(&e) == host_of(&p)
                && e.port_or_known_default() == p.port_or_known_default();
            if same_origin && p.path().starts_with(e.path()) {
                Some(850)
            } else {
                None
            }
        }
        UriMatchMode::Exact => {
            let e = clean_url(entry_clean)?;
            let p = clean_url(page_clean)?;
            if e == p {
                Some(1000)
            } else {
                None
            }
        }
        UriMatchMode::Regex => {
            if entry_clean.is_empty() || entry_clean.len() > 1024 * 1024 {
                return None;
            }
            let re = regex::RegexBuilder::new(entry_clean)
                .case_insensitive(true)
                .size_limit(1024 * 1024)
                .build()
                .ok()?;
            if re.is_match(page_clean) {
                Some(700)
            } else {
                None
            }
        }
    }
}

/// Список доменов записи: основной `URL` + `URL_n` (KeePassDX) + `KP2A_URL_*` поля.
pub fn entry_domains(fields: &std::collections::BTreeMap<String, String>) -> Vec<String> {
    let mut out = Vec::new();
    for (k, v) in fields {
        if is_url_field(k) {
            if let Some(d) = registrable_domain(v) {
                if !out.contains(&d) {
                    out.push(d);
                }
            }
        }
    }
    out
}

fn is_url_field(key: &str) -> bool {
    key == "URL"
        || key.starts_with("KP2A_URL_")
        || (key.starts_with("URL_") && key[4..].chars().all(|c| c.is_ascii_digit()))
}

fn url_match_mode_for(
    fields: &std::collections::BTreeMap<String, String>,
    key: &str,
) -> UriMatchMode {
    if key == "URL" {
        return fields
            .get("VaultCore.UriMatch")
            .map(|v| UriMatchMode::parse(v))
            .unwrap_or(UriMatchMode::Domain);
    }
    let suffix = key
        .strip_prefix("KP2A_URL_")
        .or_else(|| key.strip_prefix("URL_"))
        .unwrap_or("");
    fields
        .get(&format!("VaultCore.UriMatch.{suffix}"))
        .map(|v| UriMatchMode::parse(v))
        .unwrap_or(UriMatchMode::Domain)
}

/// Лучшее совпадение URL-полей записи со страницей с учётом режимов `VaultCore.UriMatch*`.
pub fn match_entry_urls(
    fields: &std::collections::BTreeMap<String, String>,
    page_url: &str,
) -> Option<u32> {
    let mut best: Option<u32> = None;
    for (k, v) in fields {
        if !is_url_field(k) || v.trim().is_empty() {
            continue;
        }
        let mode = url_match_mode_for(fields, k);
        if let Some(score) = score_url_match(v, page_url, mode) {
            best = Some(best.map_or(score, |b| b.max(score)));
        }
    }
    best
}

/// Какой домен записи соответствует странице (для автозаполнения в браузере/Android).
pub fn match_entry_domain(
    fields: &std::collections::BTreeMap<String, String>,
    page_url: &str,
) -> bool {
    match_entry_urls(fields, page_url).is_some()
}

// ===================== Сетевая защита (SSRF) =====================

/// Глобально маршрутизируемый IP-адрес (не private/loopback/link-local/multicast и т.п.).
pub fn is_global_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let blocked = v4.is_unspecified()
                || v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (64..=127).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 240;
            !blocked
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_global_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            let blocked = v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] == 0x2001 && seg[1] == 0x0db8);
            !blocked
        }
    }
}

/// Хост URL — литеральный глобальный IP или публичное доменное имя (без `localhost`/`.local`).
pub fn url_host_is_public(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return false;
    }
    let ip_candidate = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = ip_candidate.parse::<std::net::IpAddr>() {
        return is_global_ip(ip);
    }
    !(host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host == "metadata.google.internal")
}

/// Резолвит хост и убеждается, что ВСЕ полученные адреса — глобальные (защита от DNS SSRF).
pub fn resolve_public_host(host: &str, port: u16) -> Result<Vec<std::net::IpAddr>, String> {
    use std::net::ToSocketAddrs;
    let host_clean = host.trim().trim_matches(['[', ']']);
    if let Ok(ip) = host_clean.parse::<std::net::IpAddr>() {
        return if is_global_ip(ip) {
            Ok(vec![ip])
        } else {
            Err(format!("адрес {ip} не является публичным"))
        };
    }
    let addrs: Vec<std::net::IpAddr> = (host_clean, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS {host_clean}: {e}"))?
        .map(|s| s.ip())
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS {host_clean}: нет адресов"));
    }
    if let Some(bad) = addrs.iter().find(|ip| !is_global_ip(**ip)) {
        return Err(format!(
            "DNS {host_clean} указывает на непубличный адрес {bad}"
        ));
    }
    Ok(addrs)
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
    fn entry_domain_matching_with_kp2a_and_url_n() {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("URL".to_string(), "https://example.com".to_string());
        fields.insert("KP2A_URL_1".to_string(), "https://example.de".to_string());
        fields.insert("URL_1".to_string(), "https://example.fr/path".to_string());
        assert!(match_entry_domain(&fields, "https://app.example.de/x"));
        assert!(match_entry_domain(&fields, "https://sub.example.fr/"));
        assert!(!match_entry_domain(&fields, "https://example.de.evil.net/"));
        assert_eq!(
            entry_domains(&fields),
            vec!["example.de", "example.com", "example.fr"]
        );
    }

    #[test]
    fn url_match_modes_behave_like_browser_managers() {
        use UriMatchMode::*;
        // Domain: eTLD+1, поддомены подходят, чужой домен — нет.
        assert_eq!(
            score_url_match("https://bank.com/login", "https://app.bank.com/", Domain),
            Some(900)
        );
        assert_eq!(
            score_url_match("https://bank.com.evil.com/", "https://bank.com/", Domain),
            None
        );
        // Host: только точный хост.
        assert_eq!(
            score_url_match("https://bank.com/", "https://app.bank.com/", Host),
            None
        );
        assert_eq!(
            score_url_match("https://bank.com/", "https://bank.com/login", Host),
            Some(900)
        );
        // StartsWith: origin совпадает, путь страницы начинается с пути записи.
        assert_eq!(
            score_url_match(
                "https://bank.com/app/",
                "https://bank.com/app/settings",
                StartsWith
            ),
            Some(850)
        );
        assert_eq!(
            score_url_match(
                "https://bank.com/app/",
                "https://bank.com.evil.com/app/",
                StartsWith
            ),
            None
        );
        // Exact: полное совпадение (фрагмент игнорируется).
        assert_eq!(
            score_url_match(
                "https://bank.com/login?x=1#frag",
                "https://bank.com/login?x=1",
                Exact
            ),
            Some(1000)
        );
        assert_eq!(
            score_url_match("https://bank.com/login", "https://bank.com/login2", Exact),
            None
        );
        // Regex: без учёта регистра.
        assert_eq!(
            score_url_match(
                r"^https://login\.example\.com/",
                "https://LOGIN.example.com/x",
                Regex
            ),
            Some(700)
        );
        assert_eq!(
            score_url_match(
                r"^https://login\.example\.com/",
                "https://example.com/",
                Regex
            ),
            None
        );
        // Never блокирует запись даже при совпадении домена.
        assert_eq!(
            score_url_match("https://bank.com/", "https://bank.com/", Never),
            None
        );
        // Режим из поля VaultCore.UriMatch применяется к URL записи.
        let mut fields = std::collections::BTreeMap::new();
        fields.insert("URL".to_string(), "https://bank.com/".to_string());
        fields.insert("VaultCore.UriMatch".to_string(), "5".to_string());
        assert!(match_entry_urls(&fields, "https://bank.com/").is_none());
        fields.insert("VaultCore.UriMatch".to_string(), "exact".to_string());
        assert!(match_entry_urls(&fields, "https://bank.com/").is_some());
        assert!(match_entry_urls(&fields, "https://bank.com/login").is_none());
    }

    #[test]
    fn ssrf_guard_blocks_private_and_local_targets() {
        use std::net::IpAddr;
        for blocked in [
            "127.0.0.1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "224.0.0.1",
            "100.64.0.1",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_global_ip(ip), "{blocked} must be blocked");
        }
        for allowed in ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_global_ip(ip), "{allowed} must be global");
        }
        let url = Url::parse("https://example.com/favicon.ico").unwrap();
        assert!(url_host_is_public(&url));
        for bad in [
            "http://127.0.0.1/x",
            "http://localhost/x",
            "http://a.localhost/x",
            "http://printer.local/x",
            "http://[::1]/x",
            "http://169.254.169.254/latest/meta-data",
        ] {
            let u = Url::parse(bad).unwrap();
            assert!(!url_host_is_public(&u), "{bad} must be blocked");
        }
        // DNS-резолв localhost всегда даёт loopback → запрещён.
        assert!(resolve_public_host("localhost", 443).is_err());
        assert!(resolve_public_host("127.0.0.1", 443).is_err());
        assert_eq!(
            resolve_public_host("8.8.8.8", 443).unwrap(),
            vec!["8.8.8.8".parse::<IpAddr>().unwrap()]
        );
    }
}
