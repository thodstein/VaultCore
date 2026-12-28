//! Бесконфликтное слияние KDBX-баз (`merge_vaults`) по `SYNC_PROTOCOL.md` §6:
//! - объединение `<DeletedObjects>` (`max(DeletionTime)`);
//! - защита от зомби-записей (`DeletedTime >= LastModificationTime`);
//! - детерминированный выбор победителя по `LastModificationTime` (+ hash tie-break);
//! - сохранение проигравших ревизий в `<History>` с дедупликацией;
//! - сходимость (CRDT-like) вне зависимости от порядка синхронизации.

use chrono::NaiveDateTime;
use keepass::db::{Database, Entry, EntryId, Group, GroupId, History, Times};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

/// Статистика слияния.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeStats {
    pub entries_added: usize,
    pub entries_updated: usize,
    pub entries_removed_zombie: usize,
    pub conflicts_preserved: usize,
    pub groups_added: usize,
    pub deleted_objects: usize,
}

fn ts_key(ts: Option<NaiveDateTime>) -> i64 {
    ts.map(|t| t.and_utc().timestamp()).unwrap_or(i64::MIN)
}

fn content_hash(entry: &Entry) -> String {
    crate::kdbx::entry_content_hash(entry)
}

fn history_key(entry: &Entry) -> (i64, String) {
    (ts_key(entry.times.last_modification), content_hash(entry))
}

/// Копирование полей записи (без вложенной истории).
fn overwrite_entry(dst: &mut Entry, src: &Entry) {
    dst.fields = src.fields.clone();
    dst.tags = src.tags.clone();
    dst.times = src.times.clone();
    dst.custom_data = src.custom_data.clone();
}

fn copy_history(dst: &mut Entry, versions: Vec<Entry>) {
    let mut h = History::default();
    // add_entry вставляет в начало, поэтому добавляем в обратном порядке,
    // чтобы получить детерминированный отсортированный список.
    for v in versions.into_iter().rev() {
        let mut v = v;
        v.history = None;
        h.add_entry(v);
    }
    dst.history = Some(h);
}

fn collect_versions(entries: &[Entry]) -> Vec<Entry> {
    entries
        .iter()
        .map(|e| {
            let mut c = e.clone();
            c.history = None;
            c
        })
        .collect()
}

fn group_hash(group: &Group) -> String {
    let mut h = Sha256::new();
    h.update(group.name.as_bytes());
    h.update([0u8]);
    if let Some(n) = &group.notes {
        h.update(n.as_bytes());
    }
    h.update([0u8]);
    let mut tags = group.tags.clone();
    tags.sort();
    for t in tags {
        h.update(t.as_bytes());
        h.update([0u8]);
    }
    hex::encode(h.finalize())
}

fn deleted_union(a: &Database, b: &Database) -> BTreeMap<Uuid, NaiveDateTime> {
    let mut map = BTreeMap::new();
    for (u, t) in a.deleted_objects.iter().chain(b.deleted_objects.iter()) {
        let ts = t.unwrap_or_else(Times::epoch);
        map.entry(*u)
            .and_modify(|cur: &mut NaiveDateTime| {
                if ts > *cur {
                    *cur = ts;
                }
            })
            .or_insert(ts);
    }
    map
}

fn group_parent_in_target(other: &Database, target: &Database, gid: GroupId) -> GroupId {
    let root_id = target.root().id();
    match other.group(gid).and_then(|g| g.parent().map(|p| p.id())) {
        Some(pid) if pid != other.root().id() && target.group(pid).is_some() => pid,
        _ => root_id,
    }
}

fn entry_parent_in_target(other: &Database, target: &Database, parent: GroupId) -> GroupId {
    let root_id = target.root().id();
    if parent == other.root().id() || target.group(parent).is_none() {
        root_id
    } else {
        parent
    }
}

/// Слить `other` в `target` (in-place). Результат идемпотентен и сходится при любом порядке.
pub fn merge_databases(target: &mut Database, other: &Database) -> MergeStats {
    let mut stats = MergeStats::default();
    let deleted = deleted_union(target, other);

    // ---------- Группы ----------
    let other_root_uuid = other.root().id().uuid();
    let other_groups: Vec<(GroupId, Group)> = other
        .iter_all_groups()
        .map(|g| (g.id(), (*g).clone()))
        .collect();

    // Pass 1: создать отсутствующие группы.
    for (gid, g) in &other_groups {
        if gid.uuid() == other_root_uuid {
            continue;
        }
        if target.group(*gid).is_none() {
            if let Ok(mut new_group) = target.root_mut().add_group_with_id(*gid) {
                new_group.name = g.name.clone();
                new_group.notes = g.notes.clone();
                new_group.tags = g.tags.clone();
                new_group.times = g.times.clone();
                new_group.custom_data = g.custom_data.clone();
                stats.groups_added += 1;
            }
        }
    }

    // Pass 2: детерминированно объединить атрибуты и родителей групп.
    for (gid, src) in &other_groups {
        if gid.uuid() == other_root_uuid {
            continue;
        }
        let Some(dst_ref) = target.group(*gid) else {
            continue;
        };
        let dst = (*dst_ref).clone();
        let src_mod = ts_key(src.times.last_modification);
        let dst_mod = ts_key(dst.times.last_modification);
        let src_wins =
            src_mod > dst_mod || (src_mod == dst_mod && group_hash(src) > group_hash(&dst));
        let desired_parent = group_parent_in_target(other, target, *gid);
        let cur_parent = target.group(*gid).and_then(|g| g.parent().map(|p| p.id()));

        if src_wins {
            if let Some(mut gm) = target.group_mut(*gid) {
                gm.name = src.name.clone();
                gm.notes = src.notes.clone();
                gm.tags = src.tags.clone();
                gm.times = src.times.clone();
                gm.custom_data = src.custom_data.clone();
                if cur_parent != Some(desired_parent) {
                    let _ = gm.move_to(desired_parent);
                }
            }
        } else {
            let src_loc = ts_key(src.times.location_changed);
            let dst_loc = ts_key(dst.times.location_changed);
            if src_loc > dst_loc && cur_parent != Some(desired_parent) {
                if let Some(mut gm) = target.group_mut(*gid) {
                    let _ = gm.move_to(desired_parent);
                }
            }
        }
    }

    // ---------- Записи ----------
    let other_entries: Vec<(Entry, GroupId)> = other
        .iter_all_entries()
        .map(|e| {
            let pid = e.parent().id();
            ((*e).clone(), pid)
        })
        .collect();
    for (src, src_parent) in &other_entries {
        let uuid = src.id().uuid();
        let src_mod = ts_key(src.times.last_modification);
        let tomb = deleted.get(&uuid).map(|t| ts_key(Some(*t)));

        // Зомби: удаление не раньше последнего изменения.
        if let Some(del_ts) = tomb {
            if del_ts >= src_mod {
                let existing_mod = target
                    .entry(EntryId::from_uuid(uuid))
                    .map(|e| ts_key(e.times.last_modification));
                if let Some(m) = existing_mod {
                    if m <= del_ts {
                        if let Some(existing) = target.entry_mut(EntryId::from_uuid(uuid)) {
                            existing.remove();
                            stats.entries_removed_zombie += 1;
                        }
                    }
                }
                continue;
            }
        }

        match target.entry(EntryId::from_uuid(uuid)) {
            None => {
                let gid = entry_parent_in_target(other, target, *src_parent);
                let Some(mut group) = target.group_mut(gid) else {
                    continue;
                };
                let Ok(mut dst) = group.add_entry_with_id(EntryId::from_uuid(uuid)) else {
                    continue;
                };
                overwrite_entry(&mut dst, src);
                let history = src
                    .history
                    .as_ref()
                    .map(|h| collect_versions(h.get_entries()))
                    .unwrap_or_default();
                copy_history(&mut dst, history);
                stats.entries_added += 1;
            }
            Some(existing_ref) => {
                let existing = (*existing_ref).clone();
                let dst_mod = ts_key(existing.times.last_modification);
                let src_hash = content_hash(src);
                let dst_hash = content_hash(&existing);
                let same_content = src_hash == dst_hash;
                let src_wins = if src_mod != dst_mod {
                    src_mod > dst_mod
                } else {
                    src_hash > dst_hash
                };

                // Объединить истории (дедупликация по timestamp + content hash).
                let mut versions: Vec<Entry> = Vec::new();
                let mut seen: BTreeSet<(i64, String)> = BTreeSet::new();
                let existing_hist = existing
                    .history
                    .as_ref()
                    .map(|h| collect_versions(h.get_entries()))
                    .unwrap_or_default();
                let src_hist = src
                    .history
                    .as_ref()
                    .map(|h| collect_versions(h.get_entries()))
                    .unwrap_or_default();
                for v in existing_hist.into_iter().chain(src_hist) {
                    let k = history_key(&v);
                    if seen.insert(k) {
                        versions.push(v);
                    }
                }
                if !same_content {
                    // Проигравшая текущая ревизия сохраняется в истории.
                    let loser = if src_wins { &existing } else { src };
                    let mut loser_clone = loser.clone();
                    loser_clone.history = None;
                    let k = history_key(&loser_clone);
                    if seen.insert(k) {
                        versions.push(loser_clone);
                    }
                    stats.conflicts_preserved += 1;
                }
                // Победившая текущая версия не дублируется в истории.
                let winner_key = history_key(if src_wins { src } else { &existing });
                versions.retain(|v| history_key(v) != winner_key);
                versions.sort_by_key(history_key);

                if src_wins && !same_content {
                    let gid = entry_parent_in_target(other, target, *src_parent);
                    let cur_parent = target
                        .entry(EntryId::from_uuid(uuid))
                        .map(|e| e.parent().id());
                    if let Some(mut dst) = target.entry_mut(EntryId::from_uuid(uuid)) {
                        overwrite_entry(&mut dst, src);
                        if cur_parent != Some(gid) {
                            let _ = dst.move_to(gid);
                        }
                        copy_history(&mut dst, versions);
                    }
                    stats.entries_updated += 1;
                } else if let Some(mut dst) = target.entry_mut(EntryId::from_uuid(uuid)) {
                    copy_history(&mut dst, versions);
                }
            }
        }
    }

    // ---------- Финальная зачистка зомби в target ----------
    let zombies: Vec<Uuid> = target
        .iter_all_entries()
        .filter_map(|e| {
            let u = e.id().uuid();
            deleted.get(&u).and_then(|t| {
                if ts_key(Some(*t)) >= ts_key(e.times.last_modification) {
                    Some(u)
                } else {
                    None
                }
            })
        })
        .collect();
    for u in zombies {
        if let Some(e) = target.entry_mut(EntryId::from_uuid(u)) {
            e.remove();
            stats.entries_removed_zombie += 1;
        }
    }

    target.deleted_objects = deleted.into_iter().map(|(u, t)| (u, Some(t))).collect();
    stats.deleted_objects = target.deleted_objects.len();
    target.remove_unused_attachments();
    stats
}

/// Слить две базы в новую (без изменения исходных).
pub fn merge_vaults(a: &Database, b: &Database) -> Database {
    let mut out = a.clone();
    merge_databases(&mut out, b);
    out
}

/// Каноническая запись для отпечатка: (uuid, modified, content_hash, history_keys).
type CanonicalEntry = (String, i64, String, Vec<(i64, String)>);

/// Каноническое представление базы для проверки сходимости (не зависит от порядка).
pub fn canonical_fingerprint(db: &Database) -> String {
    let mut entries: Vec<CanonicalEntry> = db
        .iter_all_entries()
        .map(|e| {
            let mut hist: Vec<(i64, String)> = e
                .history
                .as_ref()
                .map(|h| h.get_entries().iter().map(history_key).collect())
                .unwrap_or_default();
            hist.sort();
            (
                e.id().uuid().to_string(),
                ts_key(e.times.last_modification),
                content_hash(&e),
                hist,
            )
        })
        .collect();
    entries.sort();
    let root_uuid = db.root().id().uuid();
    let groups: Vec<(String, String)> = {
        let mut g: Vec<(String, String)> = db
            .iter_all_groups()
            .filter(|gr| gr.id().uuid() != root_uuid)
            .map(|gr| (gr.id().uuid().to_string(), gr.name.clone()))
            .collect();
        g.sort();
        g
    };
    let deleted: Vec<(String, i64)> = {
        let mut d: Vec<(String, i64)> = db
            .deleted_objects
            .iter()
            .map(|(u, t)| (u.to_string(), ts_key(*t)))
            .collect();
        d.sort();
        d
    };
    let payload = serde_json::json!({
        "entries": entries,
        "groups": groups,
        "deleted": deleted,
    });
    let mut h = Sha256::new();
    h.update(payload.to_string().as_bytes());
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kdbx::{EntryInput, Vault};

    fn ts(s: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S").unwrap()
    }

    fn new_vault() -> Vault {
        Vault::new_in_memory("pw").expect("create")
    }

    #[test]
    fn merge_union_deleted_objects_max_timestamp() {
        let mut a = Database::new();
        let mut b = Database::new();
        let u = Uuid::new_v4();
        a.deleted_objects.insert(u, Some(ts("2026-01-01T10:00:00")));
        b.deleted_objects.insert(u, Some(ts("2026-02-01T10:00:00")));
        let m = merge_vaults(&a, &b);
        assert_eq!(
            m.deleted_objects.get(&u),
            Some(&Some(ts("2026-02-01T10:00:00")))
        );
    }

    #[test]
    fn merge_adds_new_entries_and_groups() {
        let mut a = new_vault();
        let mut b = new_vault();
        a.create_entry_at(
            &EntryInput::new("A entry")
                .field("Password", "pa")
                .group(&["Work"]),
            ts("2026-01-01T10:00:00"),
        )
        .unwrap();
        b.create_entry_at(
            &EntryInput::new("B entry")
                .field("Password", "pb")
                .group(&["Personal", "Mail"]),
            ts("2026-01-02T10:00:00"),
        )
        .unwrap();
        let mut merged = a.database().clone();
        let stats = merge_databases(&mut merged, b.database());
        // В `a` уже была своя запись; из `b` добавляется одна запись и две группы (Personal, Mail).
        assert_eq!(stats.entries_added, 1);
        assert_eq!(stats.groups_added, 2);
        assert_eq!(merged.num_entries(), 2);
        let n: Vec<_> = merged
            .iter_all_entries()
            .map(|e| e.get_title().unwrap().to_string())
            .collect();
        assert!(n.contains(&"A entry".to_string()) && n.contains(&"B entry".to_string()));
        // Идемпотентность.
        let f1 = canonical_fingerprint(&merged);
        merge_databases(&mut merged, b.database());
        assert_eq!(f1, canonical_fingerprint(&merged));
    }

    #[test]
    fn newer_wins_and_loser_goes_to_history() {
        let mut a = new_vault();
        let uuid = Uuid::new_v4().to_string();
        let mut inp = EntryInput::new("Login").field("Password", "old-pass");
        inp.uuid = Some(uuid.clone());
        a.set_clock_override(Some(ts("2026-01-01T10:00:00")));
        a.create_entry(&inp).unwrap();
        let mut b = a.database().clone();
        let mut other = a.database().clone();
        {
            let eid = EntryId::from_uuid(Uuid::parse_str(&uuid).unwrap());
            let mut e = other.entry_mut(eid).unwrap();
            e.set_protected("Password", "new-pass");
            e.times.last_modification = Some(ts("2026-01-03T10:00:00"));
        }
        let stats = merge_databases(&mut b, &other);
        assert_eq!(stats.entries_updated, 1);
        assert_eq!(stats.conflicts_preserved, 1);
        let e = b
            .entry(EntryId::from_uuid(Uuid::parse_str(&uuid).unwrap()))
            .unwrap();
        assert_eq!(e.get("Password"), Some("new-pass"));
        let hist: Vec<_> = e
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|h| h.get("Password").unwrap().to_string())
            .collect();
        assert_eq!(hist, vec!["old-pass".to_string()]);
        // Повторное слияние идемпотентно.
        let before = canonical_fingerprint(&b);
        merge_databases(&mut b, &other);
        assert_eq!(before, canonical_fingerprint(&b));
    }

    #[test]
    fn tombstone_prevents_zombie_resurrection() {
        let mut a = new_vault();
        let mut b = new_vault();
        let uuid_str = Uuid::new_v4().to_string();
        let mut inp = EntryInput::new("Secret").field("Password", "x");
        inp.uuid = Some(uuid_str.clone());
        a.set_clock_override(Some(ts("2026-01-01T10:00:00")));
        a.create_entry(&inp).unwrap();
        *b.database_mut() = a.database().clone();
        // На A запись удалена позже.
        a.set_clock_override(Some(ts("2026-01-05T10:00:00")));
        a.delete_entry(&uuid_str).unwrap();
        let uuid = Uuid::parse_str(&uuid_str).unwrap();
        // На B запись осталась (более старая ревизия): слияние в обе стороны.
        let merged_ba = merge_vaults(b.database(), a.database());
        assert!(
            merged_ba.entry(EntryId::from_uuid(uuid)).is_none(),
            "zombie must not resurrect"
        );
        assert!(merged_ba.deleted_objects.contains_key(&uuid));
        let merged_ab = merge_vaults(a.database(), b.database());
        assert!(merged_ab.entry(EntryId::from_uuid(uuid)).is_none());
        assert_eq!(
            canonical_fingerprint(&merged_ab),
            canonical_fingerprint(&merged_ba)
        );
    }

    #[test]
    fn three_peer_convergence_in_any_order() {
        let mut base = new_vault();
        let mut shared = EntryInput::new("Shared account")
            .field("UserName", "user")
            .field("Password", "initial");
        shared.uuid = Some("11111111-1111-4111-8111-111111111111".into());
        let mut doomed = EntryInput::new("To delete").field("Password", "bye");
        doomed.uuid = Some("22222222-2222-4222-8222-222222222222".into());
        base.set_clock_override(Some(ts("2026-01-01T10:00:00")));
        base.create_entry(&shared).unwrap();
        base.create_entry(&doomed).unwrap();

        let mut phone1 = base.database().clone();
        let mut pc = base.database().clone();
        let mut phone2 = base.database().clone();

        let shared_id =
            EntryId::from_uuid(Uuid::parse_str("11111111-1111-4111-8111-111111111111").unwrap());
        let doomed_id =
            EntryId::from_uuid(Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap());
        let doomed_uuid = Uuid::parse_str("22222222-2222-4222-8222-222222222222").unwrap();

        // Снимок текущей версии в историю (как это делает update_entry на устройстве).
        fn push_previous(entry: &mut Entry) {
            let mut snap = entry.clone();
            snap.history = None;
            let h = entry.history.get_or_insert_with(History::default);
            if !h
                .get_entries()
                .iter()
                .any(|v| history_key(v) == history_key(&snap))
            {
                h.add_entry(snap);
            }
        }

        // Телефон 1: конфликтующее изменение пароля + новая запись.
        {
            let mut e = phone1.entry_mut(shared_id).unwrap();
            push_previous(&mut e);
            e.set_protected("Password", "phone1-pass");
            e.times.last_modification = Some(ts("2026-01-03T10:00:00"));
            let mut g = phone1.root_mut();
            let mut e2 = g.add_entry();
            e2.set_unprotected("Title", "Phone1 only");
            e2.times.last_modification = Some(ts("2026-01-03T11:00:00"));
        }
        // ПК: изменение того же пароля ещё позже (победитель) + удаление doomed.
        {
            let mut e = pc.entry_mut(shared_id).unwrap();
            push_previous(&mut e);
            e.set_protected("Password", "pc-pass-wins");
            e.times.last_modification = Some(ts("2026-01-04T10:00:00"));
            pc.entry_mut(doomed_id).unwrap().remove();
            pc.deleted_objects
                .insert(doomed_uuid, Some(ts("2026-01-04T12:00:00")));
        }
        // Телефон 2: своё изменение общей записи (раньше ПК) + новая заметка.
        {
            let mut e = phone2.entry_mut(shared_id).unwrap();
            push_previous(&mut e);
            e.set_protected("Password", "phone2-pass");
            e.times.last_modification = Some(ts("2026-01-02T10:00:00"));
            let mut g = phone2.root_mut();
            let mut e2 = g.add_entry();
            e2.set_unprotected("Title", "Phone2 only");
            e2.times.last_modification = Some(ts("2026-01-02T11:00:00"));
        }

        // Порядок 1: Phone1 <-> PC по BT, затем PC <-> Phone2 по Wi-Fi.
        let mut pc_a = pc.clone();
        merge_databases(&mut pc_a, &phone1);
        merge_databases(&mut pc_a, &phone2);
        let mut p1_a = phone1.clone();
        merge_databases(&mut p1_a, &pc_a);
        let mut p2_a = phone2.clone();
        merge_databases(&mut p2_a, &pc_a);

        // Порядок 2: Phone2 <-> Phone1, затем Phone1 <-> PC.
        let mut p1_b = phone1.clone();
        merge_databases(&mut p1_b, &phone2);
        let mut pc_b = pc.clone();
        merge_databases(&mut pc_b, &p1_b);
        let mut p2_b = phone2.clone();
        merge_databases(&mut p2_b, &pc_b);
        let mut p1_b2 = p1_b.clone();
        merge_databases(&mut p1_b2, &pc_b);

        // Порядок 3: PC <-> Phone2, затем PC <-> Phone1 (обратный).
        let mut pc_c = pc.clone();
        merge_databases(&mut pc_c, &phone2);
        merge_databases(&mut pc_c, &phone1);
        let mut p1_c = phone1.clone();
        merge_databases(&mut p1_c, &pc_c);
        let mut p2_c = phone2.clone();
        merge_databases(&mut p2_c, &pc_c);

        let f_pc_a = canonical_fingerprint(&pc_a);
        for (name, db) in [
            ("p1_a", &p1_a),
            ("p2_a", &p2_a),
            ("pc_b", &pc_b),
            ("p1_b2", &p1_b2),
            ("p2_b", &p2_b),
            ("pc_c", &pc_c),
            ("p1_c", &p1_c),
            ("p2_c", &p2_c),
        ] {
            assert_eq!(f_pc_a, canonical_fingerprint(db), "divergence at {name}");
        }

        // Все три устройства: победитель pc-pass-wins, оба проигравших варианта в истории.
        let winner = pc_a.entry(shared_id).unwrap();
        assert_eq!(winner.get("Password"), Some("pc-pass-wins"));
        let hist: BTreeSet<String> = winner
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|h| h.get("Password").unwrap().to_string())
            .collect();
        assert!(hist.contains("phone1-pass"), "history: {hist:?}");
        assert!(hist.contains("phone2-pass"), "history: {hist:?}");
        assert!(hist.contains("initial"), "history: {hist:?}");

        // Зомби-запись удалена на всех устройствах, deleted_objects сохранён.
        for db in [&pc_a, &p1_a, &p2_a] {
            assert!(db.entry(doomed_id).is_none());
            assert!(db.deleted_objects.contains_key(&doomed_uuid));
        }
        // Все независимые записи на месте.
        let titles: BTreeSet<String> = pc_a
            .iter_all_entries()
            .map(|e| e.get_title().unwrap_or("").to_string())
            .collect();
        assert!(titles.contains("Phone1 only"));
        assert!(titles.contains("Phone2 only"));
        assert!(!titles.contains("To delete"));
    }

    #[test]
    fn merge_is_commutative_on_content_for_same_timestamp_conflict() {
        let mut a = new_vault();
        let mut b = new_vault();
        let mut i1 = EntryInput::new("Same").field("Password", "x");
        i1.uuid = Some("33333333-3333-4333-8333-333333333333".into());
        a.set_clock_override(Some(ts("2026-01-01T10:00:00")));
        a.create_entry(&i1).unwrap();
        let mut i2 = EntryInput::new("Same").field("Password", "y");
        i2.uuid = Some("33333333-3333-4333-8333-333333333333".into());
        b.set_clock_override(Some(ts("2026-01-01T10:00:00")));
        b.create_entry(&i2).unwrap();
        let ab = merge_vaults(a.database(), b.database());
        let ba = merge_vaults(b.database(), a.database());
        assert_eq!(canonical_fingerprint(&ab), canonical_fingerprint(&ba));
    }
}
