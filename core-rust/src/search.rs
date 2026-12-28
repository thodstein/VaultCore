//! Fuzzy Search + исправление раскладки RU/EN.

use crate::kdbx::EntryView;

/// Таблица соответствия RU (ЙЦУКЕН) → EN (QWERTY) по физическим клавишам.
const RU_KEYS: &str = "йцукенгшщзхъфывапролджэячсмитьбю.ё";
const EN_KEYS: &str = "qwertyuiop[]asdfghjkl;'zxcvbnm,./`";

/// Перевести строку, набранную в русской раскладке, в английскую.
pub fn ru_layout_to_en(input: &str) -> String {
    translate_layout(input, RU_KEYS, EN_KEYS)
}

/// Перевести строку, набранную в английской раскладке, в русскую.
pub fn en_layout_to_ru(input: &str) -> String {
    translate_layout(input, EN_KEYS, RU_KEYS)
}

fn translate_layout(input: &str, from: &str, to: &str) -> String {
    let from_chars: Vec<char> = from.chars().collect();
    let to_chars: Vec<char> = to.chars().collect();
    input
        .chars()
        .map(|c| {
            let lower = c.to_lowercase().next().unwrap_or(c);
            if let Some(pos) = from_chars.iter().position(|&k| k == lower) {
                let mapped = to_chars[pos];
                if c.is_uppercase() {
                    mapped.to_uppercase().next().unwrap_or(mapped)
                } else {
                    mapped
                }
            } else {
                c
            }
        })
        .collect()
}

/// Расстояние Левенштейна (по Unicode-символам).
pub fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// Оценка нечёткого совпадения (0 — нет совпадения, чем больше — тем лучше).
pub fn fuzzy_score(query: &str, candidate: &str) -> i32 {
    let q = query.trim().to_lowercase();
    if q.is_empty() {
        return 1;
    }
    let c = candidate.to_lowercase();
    if c.is_empty() {
        return 0;
    }
    let variants = [q.clone(), ru_layout_to_en(&q), en_layout_to_ru(&q)];
    let mut best = 0i32;
    for v in &variants {
        if v == &c {
            best = best.max(1000);
        } else if c.starts_with(v.as_str()) {
            best = best.max(800 - (c.chars().count() as i32 - v.chars().count() as i32).abs());
        } else if c.contains(v.as_str()) {
            best = best.max(600 - (c.chars().count() as i32 - v.chars().count() as i32).abs());
        } else if let Some(score) = subsequence_score(v, &c) {
            best = best.max(score);
        }
        let qlen = v.chars().count();
        if qlen >= 3 {
            let words: Vec<&str> = c
                .split(|ch: char| !ch.is_alphanumeric())
                .filter(|w| !w.is_empty())
                .collect();
            for w in words {
                let d = levenshtein(v, w);
                let threshold = if qlen <= 4 { 1 } else { 2 };
                if d <= threshold {
                    best = best.max(450 - (d as i32) * 100);
                }
            }
        }
    }
    best
}

fn subsequence_score(query: &str, candidate: &str) -> Option<i32> {
    let q: Vec<char> = query.chars().collect();
    let c: Vec<char> = candidate.chars().collect();
    let mut qi = 0usize;
    let mut score = 0i32;
    let mut last_pos: Option<usize> = None;
    for (ci, ch) in c.iter().enumerate() {
        if qi >= q.len() {
            break;
        }
        if *ch == q[qi] {
            if last_pos.map(|p| ci == p + 1).unwrap_or(true) {
                score += 10;
            } else {
                score += 4;
            }
            last_pos = Some(ci);
            qi += 1;
        }
    }
    if qi == q.len() {
        Some(score.max(1))
    } else {
        None
    }
}

/// Поиск по записям: заголовок, логин, URL, заметки, теги; с исправлением раскладки.
pub fn search_entries(entries: &[EntryView], query: &str) -> Vec<EntryView> {
    if query.trim().is_empty() {
        return entries.to_vec();
    }
    let mut scored: Vec<(i32, &EntryView)> = entries
        .iter()
        .filter_map(|e| {
            let mut s = fuzzy_score(query, &e.title) * 4;
            s = s.max(fuzzy_score(query, &e.username) * 3);
            s = s.max(fuzzy_score(query, &e.url) * 2);
            s = s.max(fuzzy_score(query, &e.notes));
            for t in &e.tags {
                s = s.max(fuzzy_score(query, t) * 2);
            }
            for (k, v) in &e.fields {
                if k != "Password" {
                    s = s.max(fuzzy_score(query, v) / 2);
                }
            }
            if s > 0 {
                Some((s, e))
            } else {
                None
            }
        })
        .collect();
    scored.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then(a.1.title.to_lowercase().cmp(&b.1.title.to_lowercase()))
    });
    scored.into_iter().map(|(_, e)| e.clone()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(title: &str, user: &str, url: &str) -> EntryView {
        EntryView {
            title: title.into(),
            username: user.into(),
            url: url.into(),
            ..Default::default()
        }
    }

    #[test]
    fn layout_translation_both_ways() {
        // "привет" набрано в русской раскладке -> в английской получается "ghbdtn".
        assert_eq!(ru_layout_to_en("привет"), "ghbdtn");
        assert_eq!(ru_layout_to_en("Приветики"), "Ghbdtnbrb");
        // "ghbdtn" набрано в английской раскладке -> в русской "привет".
        assert_eq!(en_layout_to_ru("ghbdtn"), "привет");
        assert_eq!(en_layout_to_ru("Ghbdtnbrb"), "Приветики");
    }

    #[test]
    fn fuzzy_finds_typo_and_case() {
        assert!(fuzzy_score("githb", "GitHub") > 0);
        assert!(fuzzy_score("GITHUB", "github") >= 800);
        assert_eq!(fuzzy_score("zzzzzz", "github"), 0);
    }

    #[test]
    fn search_corrects_layout() {
        let entries = vec![
            entry("GitHub", "octocat", "https://github.com"),
            entry("Почта", "user@mail.ru", "https://mail.ru"),
            entry("Банк", "client", "https://bank.example"),
        ];
        // "пщрщ" в EN-раскладке => "gogo"? Проверим реальный кейс: "github" набранный в RU: "пшерги"
        let res = search_entries(&entries, "пшерги");
        assert_eq!(res.first().map(|e| e.title.as_str()), Some("GitHub"));
        // "рудз" в EN-раскладке соответствует "hele"? Используем "ифтп": en->ru даёт "bank".
        let res2 = search_entries(&entries, ",fyr");
        assert_eq!(res2.first().map(|e| e.title.as_str()), Some("Банк"));
        let res3 = search_entries(&entries, "gitub");
        assert_eq!(res3.first().map(|e| e.title.as_str()), Some("GitHub"));
    }

    #[test]
    fn empty_query_returns_all() {
        let entries = vec![entry("A", "", ""), entry("B", "", "")];
        assert_eq!(search_entries(&entries, "  ").len(), 2);
    }
}
