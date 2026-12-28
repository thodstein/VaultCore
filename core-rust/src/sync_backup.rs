//! Резервные каналы синхронизации и бэкапов (`SYNC_PROTOCOL.md` §3, `SPEC.md` §4.6):
//! - `FileWatcher` (Syncthing-совместимая папка): отслеживание изменений `.kdbx`;
//! - USB `adb reverse tcp:18443 tcp:18443`;
//! - холодный бэкап на USB/OTG: ротация копий `vault_YYYYMMDD_HHMMSS.kdbx` и
//!   инкрементальное SHA-256 зеркало зашифрованного `media-vault/`.

use crate::crypto::{atomic_replace, sha256_hex};
use crate::error::{CoreError, CoreResult};
use crate::media_vault::REAL_DIR;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Отчёт о холодном бэкапе.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BackupReport {
    pub vault_copy: Option<String>,
    pub vault_copies_total: usize,
    pub media_files_copied: usize,
    pub media_files_skipped: usize,
    pub media_bytes_copied: u64,
    pub errors: Vec<String>,
}

/// Сделать ротационный бэкап `vault.kdbx` в `backup_dir` (`vault_YYYYMMDD_HHMMSS.kdbx`),
/// оставив не более `max_copies` самых свежих копий.
pub fn backup_vault(vault_path: &Path, backup_dir: &Path, max_copies: usize) -> CoreResult<String> {
    if !vault_path.is_file() {
        return Err(CoreError::NotFound(format!(
            "база {} не найдена",
            vault_path.display()
        )));
    }
    fs::create_dir_all(backup_dir)?;
    let stamp = Utc::now().format("%Y%m%d_%H%M%S").to_string();
    let prefix = format!("vault_{stamp}");
    let mut max_suffix = 0u32;
    if let Ok(rd) = fs::read_dir(backup_dir) {
        for entry in rd.filter_map(|e| e.ok()) {
            let n = entry.file_name().to_string_lossy().to_string();
            if let Some(rest) = n.strip_prefix(&prefix) {
                if rest != ".kdbx" {
                    if let Some(num) = rest
                        .strip_prefix('_')
                        .and_then(|r| r.strip_suffix(".kdbx"))
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        max_suffix = max_suffix.max(num);
                    }
                }
            }
        }
    }
    let base_name = format!("{prefix}.kdbx");
    let name = if !backup_dir.join(&base_name).exists() && max_suffix == 0 {
        base_name
    } else {
        format!("{prefix}_{}.kdbx", max_suffix.saturating_add(1))
    };
    let dst = backup_dir.join(&name);
    let tmp = backup_dir.join(format!("{name}.tmp"));
    fs::copy(vault_path, &tmp)?;
    // Проверяем, что копия побайтно совпадает с источником, затем атомарно публикуем.
    let src_bytes = fs::read(vault_path)?;
    let tmp_bytes = fs::read(&tmp)?;
    if src_bytes != tmp_bytes {
        let _ = fs::remove_file(&tmp);
        return Err(CoreError::Crypto(
            "контрольная сумма копии vault.kdbx не совпадает".into(),
        ));
    }
    atomic_replace(&tmp, &dst)?;
    prune_backups(backup_dir, max_copies)?;
    Ok(dst.to_string_lossy().to_string())
}

/// Оставить в каталоге не более `max_copies` файлов `vault_*.kdbx` (самые новые по имени).
pub fn prune_backups(backup_dir: &Path, max_copies: usize) -> CoreResult<usize> {
    let mut backups: Vec<PathBuf> = fs::read_dir(backup_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| {
                    p.extension().and_then(|e| e.to_str()) == Some("kdbx")
                        && p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|n| n.starts_with("vault_"))
                            .unwrap_or(false)
                })
                .collect()
        })
        .unwrap_or_default();
    backups.sort();
    let mut removed = 0usize;
    while backups.len() > max_copies {
        if let Some(old) = backups.first() {
            if fs::remove_file(old).is_ok() {
                removed += 1;
            }
        }
        if backups.is_empty() {
            break;
        }
        backups.remove(0);
    }
    Ok(removed)
}

/// Зеркалировать зашифрованные блобы `media-vault/` (`*.vcm`, `*.vct`) в целевой каталог.
/// Копируются только отсутствующие или изменившиеся файлы (сравнение SHA-256).
pub fn mirror_media_dir(
    media_base: &Path,
    target_media_dir: &Path,
) -> CoreResult<(usize, usize, u64)> {
    let src = media_base.join(REAL_DIR);
    if !src.is_dir() {
        return Ok((0, 0, 0));
    }
    fs::create_dir_all(target_media_dir)?;
    let mut copied = 0usize;
    let mut skipped = 0usize;
    let mut copied_bytes = 0u64;
    for entry in fs::read_dir(&src)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !(name.ends_with(".vcm") || name.ends_with(".vct")) || name.ends_with(".tmp") {
            continue;
        }
        let dst = target_media_dir.join(&name);
        let src_bytes = fs::read(&path)?;
        let same = dst.is_file()
            && fs::metadata(&dst).map(|m| m.len()).unwrap_or(u64::MAX) == src_bytes.len() as u64
            && fs::read(&dst)
                .map(|d| sha256_hex(&d) == sha256_hex(&src_bytes))
                .unwrap_or(false);
        if same {
            skipped += 1;
            continue;
        }
        let tmp = target_media_dir.join(format!(".{name}.mirror.tmp"));
        fs::write(&tmp, &src_bytes)?;
        atomic_replace(&tmp, &dst)?;
        copied += 1;
        copied_bytes += src_bytes.len() as u64;
    }
    Ok((copied, skipped, copied_bytes))
}

/// Полный холодный бэкап: KDBX + зеркало `media-vault/` (для USB/OTG/папки).
pub fn backup_all(
    vault_path: &Path,
    media_base: &Path,
    target_dir: &Path,
    max_vault_copies: usize,
) -> CoreResult<BackupReport> {
    fs::create_dir_all(target_dir)?;
    let mut report = BackupReport::default();
    match backup_vault(vault_path, target_dir, max_vault_copies) {
        Ok(p) => {
            report.vault_copy = Some(p);
        }
        Err(e) => report.errors.push(format!("vault: {e}")),
    }
    report.vault_copies_total = fs::read_dir(target_dir)
        .map(|rd| {
            rd.filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_string_lossy().starts_with("vault_")
                        && e.file_name().to_string_lossy().ends_with(".kdbx")
                })
                .count()
        })
        .unwrap_or(0);
    let media_target = target_dir.join(REAL_DIR);
    match mirror_media_dir(media_base, &media_target) {
        Ok((c, s, b)) => {
            report.media_files_copied = c;
            report.media_files_skipped = s;
            report.media_bytes_copied = b;
        }
        Err(e) => report.errors.push(format!("media: {e}")),
    }
    Ok(report)
}

/// Снимок файлов `.kdbx` в папке (Syncthing/FileWatcher): путь → (размер, mtime, SHA-256).
pub type FolderSnapshot = BTreeMap<String, (u64, i64, String)>;

/// Сканировать папку на `.kdbx` (без рекурсии в `vault-backups` и скрытые каталоги).
pub fn scan_kdbx_folder(folder: &Path) -> CoreResult<FolderSnapshot> {
    let mut out = FolderSnapshot::new();
    if !folder.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.ends_with(".kdbx") || name.ends_with(".tmp") {
            continue;
        }
        let meta = entry.metadata()?;
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let hash = sha256_hex(&fs::read(&path)?);
        out.insert(
            path.to_string_lossy().to_string(),
            (meta.len(), mtime, hash),
        );
    }
    Ok(out)
}

/// `FileWatcher` (Syncthing-совместимая папка): при каждом `poll()` возвращает
/// новые или изменившиеся `.kdbx`-файлы с момента предыдущего сканирования.
#[derive(Debug, Default)]
pub struct FileWatcher {
    folder: PathBuf,
    previous: FolderSnapshot,
    initialized: bool,
}

impl FileWatcher {
    pub fn new(folder: impl AsRef<Path>) -> Self {
        Self {
            folder: folder.as_ref().to_path_buf(),
            previous: FolderSnapshot::new(),
            initialized: false,
        }
    }

    pub fn folder(&self) -> &Path {
        &self.folder
    }

    /// Один опрос папки. При первом вызове возвращает пустой список (базовая линия),
    /// при последующих — только добавленные/изменённые файлы.
    pub fn poll(&mut self) -> CoreResult<Vec<String>> {
        let current = scan_kdbx_folder(&self.folder)?;
        let mut changed = Vec::new();
        if self.initialized {
            for (path, meta) in &current {
                match self.previous.get(path) {
                    Some(prev) if prev.2 == meta.2 => {}
                    _ => changed.push(path.clone()),
                }
            }
        }
        self.previous = current;
        self.initialized = true;
        changed.sort();
        Ok(changed)
    }

    /// Сбросить базовую линию (например, после успешного merge).
    pub fn reset(&mut self) {
        self.previous.clear();
        self.initialized = false;
    }
}

/// Аргументы команды `adb reverse tcp:18443 tcp:18443` (чистая функция для тестов).
pub fn adb_reverse_args(serial: Option<&str>) -> Vec<String> {
    let mut args = Vec::new();
    if let Some(s) = serial.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-s".to_string());
        args.push(s.to_string());
    }
    args.push("reverse".to_string());
    args.push("tcp:18443".to_string());
    args.push("tcp:18443".to_string());
    args
}

/// Выполнить `adb reverse tcp:18443 tcp:18443` (USB-резервный канал к локальному mTLS-серверу).
pub fn enable_adb_reverse(serial: Option<&str>) -> CoreResult<String> {
    let args = adb_reverse_args(serial);
    let output = Command::new("adb").args(&args).output().map_err(|e| {
        CoreError::NotFound(format!(
            "adb не найден ({e}). Установите Android Platform Tools или включите USB-туннель вручную."
        ))
    })?;
    if !output.status.success() {
        return Err(CoreError::InvalidFormat(format!(
            "adb reverse завершился с кодом {}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::media_vault::{MediaKind, MediaVault};

    #[test]
    fn backup_vault_rotates_and_mirrors_media_incrementally() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("source");
        fs::create_dir_all(&base).unwrap();
        let vault_path = base.join("vault.kdbx");
        fs::write(&vault_path, b"fake kdbx bytes v1").unwrap();
        let media = MediaVault::open_real(&base, [9u8; 32]).unwrap();
        let id1 = uuid::Uuid::new_v4().to_string();
        let id2 = uuid::Uuid::new_v4().to_string();
        media
            .encrypt_bytes(&id1, MediaKind::Photo, b"photo-1-bytes")
            .unwrap();
        media
            .encrypt_bytes(&id2, MediaKind::Video, b"video-2-bytes")
            .unwrap();

        let target = dir.path().join("usb");
        let report = backup_all(&vault_path, &base, &target, 2).unwrap();
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(report.vault_copy.is_some());
        assert_eq!(report.vault_copies_total, 1);
        assert_eq!(report.media_files_copied, 2);
        assert_eq!(report.media_files_skipped, 0);
        assert!(report.media_bytes_copied > 0);
        let mirrored = target.join(REAL_DIR);
        assert!(mirrored.join(format!("{id1}.photo.vcm")).is_file());
        assert!(mirrored.join(format!("{id2}.video.vcm")).is_file());
        // Копия KDBX идентична источнику.
        let copy_path = report.vault_copy.unwrap();
        assert_eq!(fs::read(&copy_path).unwrap(), b"fake kdbx bytes v1");

        // Повторный бэкап: медиа не перекопируется.
        let r2 = backup_all(&vault_path, &base, &target, 2).unwrap();
        assert_eq!(r2.media_files_copied, 0);
        assert_eq!(r2.media_files_skipped, 2);

        // Изменился один блоб — копируется только он.
        let _id3 = uuid::Uuid::new_v4().to_string();
        let id1_path = media.root().join(format!("{id1}.photo.vcm"));
        let mut bytes = fs::read(&id1_path).unwrap();
        bytes.push(0xAA);
        fs::write(&id1_path, &bytes).unwrap();
        let r3 = backup_all(&vault_path, &base, &target, 2).unwrap();
        assert_eq!(r3.media_files_copied, 1);
        assert_eq!(r3.media_files_skipped, 1);

        // Ротация: не больше 2 копий vault_*.kdbx.
        for i in 0..4 {
            fs::write(&vault_path, format!("fake kdbx bytes v{}", i + 2)).unwrap();
            let p = backup_vault(&vault_path, &target, 2).unwrap();
            // Уникальность в пределах одной секунды обеспечивается суффиксом _N.
            assert!(Path::new(&p).is_file());
        }
        let copies = fs::read_dir(&target)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with("vault_"))
            .count();
        assert_eq!(copies, 2);
    }

    #[test]
    fn file_watcher_detects_new_and_modified_kdbx_only() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("syncthing");
        fs::create_dir_all(&folder).unwrap();
        let mut watcher = FileWatcher::new(&folder);
        // Первый poll — базовая линия.
        assert!(watcher.poll().unwrap().is_empty());
        let a = folder.join("personal.kdbx");
        fs::write(&a, b"one").unwrap();
        fs::write(folder.join("notes.txt"), b"ignore").unwrap();
        let changed = watcher.poll().unwrap();
        assert_eq!(changed.len(), 1);
        assert!(changed[0].ends_with("personal.kdbx"));
        // Без изменений — пусто.
        assert!(watcher.poll().unwrap().is_empty());
        // Изменение содержимого — снова в списке.
        fs::write(&a, b"two").unwrap();
        assert_eq!(watcher.poll().unwrap().len(), 1);
        // После reset — новая базовая линия.
        watcher.reset();
        assert!(watcher.poll().unwrap().is_empty());
    }

    #[test]
    fn adb_reverse_args_shape() {
        assert_eq!(
            adb_reverse_args(None),
            vec![
                "reverse".to_string(),
                "tcp:18443".to_string(),
                "tcp:18443".to_string()
            ]
        );
        assert_eq!(
            adb_reverse_args(Some("ABC123")),
            vec![
                "-s".to_string(),
                "ABC123".to_string(),
                "reverse".to_string(),
                "tcp:18443".to_string(),
                "tcp:18443".to_string()
            ]
        );
        assert_eq!(adb_reverse_args(Some("  ")), adb_reverse_args(None));
    }
}
