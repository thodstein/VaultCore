//! Потоковый криптодвижок Медиа-сейфа (`.vcm`, `OCR_AND_MEDIA_VAULT_SPEC.md` §2.3):
//! - XChaCha20-Poly1305 чанками по 1 МиБ, файлы до 4 ГиБ;
//! - заголовок `VCM1` (128 байт) с обёрнутым `FileKey`;
//! - Random-Access Seek (`read_range`) без записи расшифрованных данных на диск;
//! - зашифрованные превью `.vct`, статистика Storage Dashboard, изоляция Duress-профилей.

use crate::crypto::{atomic_replace, random_bytes, sha256_hex};
use crate::error::{CoreError, CoreResult};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Размер чанка шифрования — 1 МиБ.
pub const CHUNK_SIZE: usize = 1_048_576;
/// Размер заголовка `.vcm`.
pub const HEADER_SIZE: usize = 128;
/// Размер тега Poly1305.
pub const TAG_SIZE: usize = 16;
/// Максимальный размер одного файла — 4 ГиБ.
pub const MAX_FILE_SIZE: u64 = 4096 * 1024 * 1024;
/// Сигнатура формата.
pub const MAGIC: &[u8; 4] = b"VCM1";
/// Сигнатура зашифрованного превью.
pub const PREVIEW_MAGIC: &[u8; 4] = b"VCT1";
/// Имя каталога реального Медиа-сейфа.
pub const REAL_DIR: &str = "media-vault";
/// Имя каталога фейкового (Duress) Медиа-сейфа.
pub const DECOY_DIR: &str = "media-decoy";

/// Тип медиа-файла (влияет на суффикс файла и статистику).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaKind {
    Photo,
    Video,
    Other,
}

impl MediaKind {
    fn suffix(&self) -> &'static str {
        match self {
            MediaKind::Photo => ".photo.vcm",
            MediaKind::Video => ".video.vcm",
            MediaKind::Other => ".vcm",
        }
    }
}

/// Метаданные `.vcm`-блоба.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcmMeta {
    pub id: String,
    pub original_size: u64,
    pub chunk_size: u32,
    pub chunk_count: u32,
    pub file_size: u64,
    pub created_at: u64,
}

/// Метаданные альбома и тегов медиа-блоба (хранятся в зашифрованном `.vmi`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaLabels {
    #[serde(default)]
    pub album: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Статистика для Storage Dashboard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageStats {
    pub vault_dir: String,
    pub is_decoy: bool,
    pub media_files: usize,
    pub photo_files: usize,
    pub video_files: usize,
    pub photo_bytes: u64,
    pub video_bytes: u64,
    pub other_media_bytes: u64,
    pub total_media_bytes: u64,
    pub preview_files: usize,
    pub preview_bytes: u64,
    pub disk_available_bytes: u64,
    pub quota_bytes: Option<u64>,
}

struct ParsedHeader {
    meta: VcmMeta,
    base_nonce: [u8; 16],
    file_key: Zeroizing<[u8; 32]>,
}

/// Медиа-сейф, привязанный к каталогу и 32-байтному мастер-ключу.
pub struct MediaVault {
    root: PathBuf,
    master_key: Zeroizing<[u8; 32]>,
    is_decoy: bool,
    max_file_size: u64,
    quota_bytes: Option<u64>,
}

impl std::fmt::Debug for MediaVault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MediaVault")
            .field("root", &self.root)
            .field("is_decoy", &self.is_decoy)
            .finish()
    }
}

fn header_aad(prefix24: &[u8], base_nonce: &[u8], created_at: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(24 + 16 + 8);
    aad.extend_from_slice(prefix24);
    aad.extend_from_slice(base_nonce);
    aad.extend_from_slice(&created_at.to_be_bytes());
    aad
}

fn chunk_nonce(base_nonce: &[u8; 16], index: u64) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(base_nonce);
    n[16..24].copy_from_slice(&index.to_be_bytes());
    n
}

fn chunk_aad(index: u64, is_last: bool) -> Vec<u8> {
    let mut aad = Vec::with_capacity(13);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&index.to_be_bytes());
    aad.push(u8::from(is_last));
    aad
}

fn read_until_full(reader: &mut dyn Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0usize;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

fn sanitize_profile(profile: &str) -> String {
    let clean: String = profile
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() {
        "default".into()
    } else {
        clean
    }
}

impl MediaVault {
    /// Открыть/создать Медиа-сейф в каталоге `root` с данным мастер-ключом.
    pub fn open(root: impl AsRef<Path>, master_key: [u8; 32]) -> CoreResult<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        // Маркер «не индексировать в галереях ОС».
        let nomedia = root.join(".nomedia");
        if !nomedia.exists() {
            let _ = fs::write(&nomedia, b"");
        }
        Ok(Self {
            root,
            master_key: Zeroizing::new(master_key),
            is_decoy: false,
            max_file_size: MAX_FILE_SIZE,
            quota_bytes: None,
        })
    }

    /// Открыть реальный профиль: `<base_root>/media-vault`.
    pub fn open_real(base_root: impl AsRef<Path>, master_key: [u8; 32]) -> CoreResult<Self> {
        Self::open(base_root.as_ref().join(REAL_DIR), master_key)
    }

    /// Открыть изолированный фейковый профиль Duress: `<base_root>/media-decoy`.
    /// Реальный каталог `media-vault/` при этом недоступен из этого объекта.
    pub fn open_decoy(base_root: impl AsRef<Path>, decoy_master_key: [u8; 32]) -> CoreResult<Self> {
        let mut v = Self::open(base_root.as_ref().join(DECOY_DIR), decoy_master_key)?;
        v.is_decoy = true;
        Ok(v)
    }

    /// Открыть профиль по строковому идентификатору: `"real"` → `media-vault/`,
    /// любой другой (`"decoy"`, UUID ложной базы) → отдельный изолированный каталог.
    pub fn open_profile(
        base_root: impl AsRef<Path>,
        profile_id: &str,
        master_key: [u8; 32],
    ) -> CoreResult<Self> {
        let base = base_root.as_ref();
        if profile_id == "real" {
            Self::open_real(base, master_key)
        } else {
            let dir = base.join(format!("{}-{}", DECOY_DIR, sanitize_profile(profile_id)));
            let mut v = Self::open(dir, master_key)?;
            v.is_decoy = true;
            Ok(v)
        }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn is_decoy(&self) -> bool {
        self.is_decoy
    }

    /// Установить пользовательскую квоту (ГБ; 0 = без ограничений) и лимит файла.
    pub fn set_limits(&mut self, max_file_size_mb: u64, quota_gb: u64) {
        self.max_file_size = max_file_size_mb
            .saturating_mul(1024 * 1024)
            .clamp(1, MAX_FILE_SIZE);
        self.quota_bytes = if quota_gb == 0 {
            None
        } else {
            Some(quota_gb.saturating_mul(1024 * 1024 * 1024))
        };
    }

    fn file_path(&self, id: &str, kind: MediaKind) -> PathBuf {
        self.root.join(format!("{id}{}", kind.suffix()))
    }

    fn locate(&self, id: &str) -> CoreResult<(PathBuf, MediaKind)> {
        for kind in [MediaKind::Photo, MediaKind::Video, MediaKind::Other] {
            let p = self.file_path(id, kind);
            if p.exists() {
                return Ok((p, kind));
            }
        }
        Err(CoreError::NotFound(format!("медиа-блоб {id}")))
    }

    fn parse_id(id: &str) -> CoreResult<String> {
        let _: Uuid = Uuid::parse_str(id).map_err(|e| {
            CoreError::InvalidFormat(format!("id медиа-блоба должен быть UUID: {e}"))
        })?;
        Ok(id.to_string())
    }

    /// Начать потоковую запись `.vcm`: заголовок дописывается только в `finish()`,
    /// поэтому при обрыве/отмене (Drop) временный файл удаляется и битый блоб не появляется.
    pub fn start_stream(&self, id: &str, kind: MediaKind) -> CoreResult<VcmStreamWriter> {
        let id = Self::parse_id(id)?;
        let file_key = Zeroizing::new(random_key32()?);
        let key_nonce_vec = random_bytes(24)?;
        let mut key_nonce = [0u8; 24];
        key_nonce.copy_from_slice(&key_nonce_vec);
        let base_nonce_vec = random_bytes(16)?;
        let mut base_nonce = [0u8; 16];
        base_nonce.copy_from_slice(&base_nonce_vec);
        let created_at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let final_path = self.file_path(&id, kind);
        let tmp_path = self.root.join(format!("{id}.vcm.tmp"));
        let mut out = File::create(&tmp_path)?;
        out.write_all(&[0u8; HEADER_SIZE])?;

        Ok(VcmStreamWriter {
            id,
            final_path,
            tmp_path,
            out: Some(out),
            master_key: self.master_key.clone(),
            max_file_size: self.max_file_size,
            file_key,
            key_nonce,
            base_nonce,
            created_at,
            index: 0,
            original_size: 0,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK_SIZE)),
            finished: false,
        })
    }

    /// Зашифровать поток в `.vcm` (чанки 1 МиБ, до 4 ГиБ).
    pub fn encrypt_reader(
        &self,
        id: &str,
        kind: MediaKind,
        reader: &mut dyn Read,
    ) -> CoreResult<VcmMeta> {
        let mut writer = self.start_stream(id, kind)?;
        let mut buf = Zeroizing::new(vec![0u8; CHUNK_SIZE]);
        loop {
            let n = read_until_full(reader, &mut buf[..])?;
            if n == 0 {
                break;
            }
            writer.push(&buf[..n])?;
        }
        writer.finish()
    }

    /// Зашифровать срез байтов в памяти.
    pub fn encrypt_bytes(&self, id: &str, kind: MediaKind, data: &[u8]) -> CoreResult<VcmMeta> {
        let mut cursor = std::io::Cursor::new(data);
        self.encrypt_reader(id, kind, &mut cursor)
    }

    fn read_header(&self, path: &Path, id: &str) -> CoreResult<ParsedHeader> {
        let mut f = File::open(path)?;
        let mut header = [0u8; HEADER_SIZE];
        f.read_exact(&mut header)
            .map_err(|_| CoreError::InvalidFormat("файл меньше заголовка VCM1".into()))?;
        if &header[0..4] != MAGIC {
            return Err(CoreError::InvalidFormat("неверная сигнатура VCM1".into()));
        }
        if header[4] != 1 {
            return Err(CoreError::InvalidFormat(format!(
                "версия .vcm {} не поддерживается",
                header[4]
            )));
        }
        let original_size = u64::from_be_bytes(header[8..16].try_into().unwrap_or([0; 8]));
        let chunk_size = u32::from_be_bytes(header[16..20].try_into().unwrap_or([0; 4]));
        let chunk_count = u32::from_be_bytes(header[20..24].try_into().unwrap_or([0; 4]));
        let created_at = u64::from_be_bytes(header[112..120].try_into().unwrap_or([0; 8]));
        if chunk_size as usize != CHUNK_SIZE {
            return Err(CoreError::InvalidFormat(format!(
                "неподдерживаемый размер чанка {chunk_size}"
            )));
        }
        if original_size > MAX_FILE_SIZE {
            return Err(CoreError::InvalidFormat(
                "размер оригинала превышает 4 ГиБ".into(),
            ));
        }
        let expected_chunks = if original_size == 0 {
            0
        } else {
            original_size.div_ceil(CHUNK_SIZE as u64)
        };
        if expected_chunks != chunk_count as u64 {
            return Err(CoreError::InvalidFormat(
                "число чанков не соответствует размеру оригинала".into(),
            ));
        }
        let mut base_nonce = [0u8; 16];
        base_nonce.copy_from_slice(&header[96..112]);
        let mut key_nonce = [0u8; 24];
        key_nonce.copy_from_slice(&header[24..48]);
        let aad = header_aad(&header[0..24], &base_nonce, created_at);
        let wrap_cipher = XChaCha20Poly1305::new((&*self.master_key).into());
        let raw_key = Zeroizing::new(
            wrap_cipher
                .decrypt(
                    XNonce::from_slice(&key_nonce),
                    Payload {
                        msg: &header[48..96],
                        aad: &aad,
                    },
                )
                .map_err(|_| {
                    CoreError::Crypto(
                        "неверный мастер-ключ Медиа-сейфа или повреждённый заголовок".into(),
                    )
                })?,
        );
        if raw_key.len() != 32 {
            return Err(CoreError::Crypto("неожиданная длина FileKey".into()));
        }
        let mut file_key = Zeroizing::new([0u8; 32]);
        file_key.copy_from_slice(&raw_key);
        let file_size = fs::metadata(path)?.len();
        let expected_size =
            HEADER_SIZE as u64 + original_size + chunk_count as u64 * TAG_SIZE as u64;
        if file_size != expected_size {
            return Err(CoreError::InvalidFormat(format!(
                "размер файла {file_size} не равен ожидаемому {expected_size}"
            )));
        }
        Ok(ParsedHeader {
            meta: VcmMeta {
                id: id.to_string(),
                original_size,
                chunk_size,
                chunk_count,
                file_size,
                created_at,
            },
            base_nonce,
            file_key,
        })
    }

    fn decrypt_chunk(
        file_key: &[u8; 32],
        base_nonce: &[u8; 16],
        chunk_index: u64,
        chunk_count: u32,
        ciphertext: &[u8],
    ) -> CoreResult<Zeroizing<Vec<u8>>> {
        let is_last = chunk_index + 1 == chunk_count as u64;
        let nonce = chunk_nonce(base_nonce, chunk_index);
        let aad = chunk_aad(chunk_index, is_last);
        let cipher = XChaCha20Poly1305::new(file_key.into());
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| {
                CoreError::Crypto(format!("аутентификация чанка {chunk_index} не пройдена"))
            })?;
        Ok(Zeroizing::new(plain))
    }

    /// Метаданные блоба (проверяет мастер-ключ и целостность заголовка).
    pub fn meta(&self, id: &str) -> CoreResult<VcmMeta> {
        let (path, _) = self.locate(id)?;
        Ok(self.read_header(&path, id)?.meta)
    }

    /// Random-Access Seek: расшифровать только нужные чанки и вернуть `len` байт с `offset`.
    /// Ничего не пишется на диск; расшифрованные чанки затираются при освобождении.
    pub fn read_range(&self, id: &str, offset: u64, len: usize) -> CoreResult<Zeroizing<Vec<u8>>> {
        if len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let (path, _) = self.locate(id)?;
        let hdr = self.read_header(&path, id)?;
        let total = hdr.meta.original_size;
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| CoreError::InvalidFormat("переполнение offset+len".into()))?;
        if offset >= total || end > total {
            return Err(CoreError::InvalidFormat(format!(
                "диапазон {offset}..{end} вне размера файла {total}"
            )));
        }
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        let mut f = File::open(&path)?;
        let first_chunk = offset / CHUNK_SIZE as u64;
        let last_chunk = (end - 1) / CHUNK_SIZE as u64;
        let mut cipher_buf = vec![0u8; CHUNK_SIZE + TAG_SIZE];
        for idx in first_chunk..=last_chunk {
            let chunk_start = idx * CHUNK_SIZE as u64;
            let plain_len = (total - chunk_start).min(CHUNK_SIZE as u64) as usize;
            let cipher_len = plain_len + TAG_SIZE;
            let file_off = HEADER_SIZE as u64 + idx * (CHUNK_SIZE as u64 + TAG_SIZE as u64);
            f.seek(SeekFrom::Start(file_off))?;
            f.read_exact(&mut cipher_buf[..cipher_len])?;
            let plain = Self::decrypt_chunk(
                &hdr.file_key,
                &hdr.base_nonce,
                idx,
                hdr.meta.chunk_count,
                &cipher_buf[..cipher_len],
            )?;
            if plain.len() != plain_len {
                return Err(CoreError::Crypto(
                    "неожиданная длина расшифрованного чанка".into(),
                ));
            }
            let chunk_end = chunk_start + plain_len as u64;
            let from = offset.max(chunk_start) - chunk_start;
            let to = end.min(chunk_end) - chunk_start;
            out.extend_from_slice(&plain[from as usize..to as usize]);
            // `plain` — Zeroizing, затрётся при выходе из итерации.
        }
        if out.len() != len {
            return Err(CoreError::Crypto(
                "не удалось собрать запрошенный диапазон".into(),
            ));
        }
        Ok(out)
    }

    /// Потоково расшифровать весь файл в произвольный Writer (например, HTTP Range-ответ).
    pub fn decrypt_to_writer(
        &self,
        id: &str,
        offset: u64,
        len: usize,
        writer: &mut dyn Write,
    ) -> CoreResult<usize> {
        let mut remaining = len;
        let mut pos = offset;
        let mut written = 0usize;
        while remaining > 0 {
            let step = remaining.min(CHUNK_SIZE);
            let part = self.read_range(id, pos, step)?;
            writer.write_all(&part)?;
            written += part.len();
            pos += step as u64;
            remaining -= step;
        }
        Ok(written)
    }

    /// Расшифровать файл целиком в память (только для небольших превью/тестов).
    pub fn decrypt_all(&self, id: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
        let meta = self.meta(id)?;
        self.read_range(id, 0, meta.original_size as usize)
    }

    /// Удалить блоб (и его превью/метки).
    pub fn remove(&self, id: &str) -> CoreResult<()> {
        let (path, _) = self.locate(id)?;
        fs::remove_file(path)?;
        let preview = self.root.join(format!("{id}.vct"));
        if preview.exists() {
            let _ = fs::remove_file(preview);
        }
        let labels = self.root.join(format!("{id}.vmi"));
        if labels.exists() {
            let _ = fs::remove_file(labels);
        }
        Ok(())
    }

    /// Список всех медиа-блобов в каталоге.
    pub fn list_media(&self) -> CoreResult<Vec<VcmMeta>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            let id = if let Some(id) = name.strip_suffix(".photo.vcm") {
                id.to_string()
            } else if let Some(id) = name.strip_suffix(".video.vcm") {
                id.to_string()
            } else if let Some(id) = name.strip_suffix(".vcm") {
                if name.ends_with(".vcm.tmp") {
                    continue;
                }
                id.to_string()
            } else {
                continue;
            };
            if let Ok(m) = self.meta(&id) {
                out.push(m);
            }
        }
        out.sort_by(|a, b| b.created_at.cmp(&a.created_at).then(a.id.cmp(&b.id)));
        Ok(out)
    }

    // ---------- Зашифрованные WebP-превью (.vct) ----------

    fn preview_cipher(&self) -> XChaCha20Poly1305 {
        // Отдельный ключ превью: SHA-256(master_key || "VCT-preview").
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(*self.master_key);
        h.update(b"VCT-preview-v1");
        let key = h.finalize();
        XChaCha20Poly1305::new(&key)
    }

    /// Сохранить зашифрованное превью (`.vct`).
    pub fn put_preview(&self, id: &str, webp_bytes: &[u8]) -> CoreResult<()> {
        let id = Self::parse_id(id)?;
        let nonce_vec = random_bytes(24)?;
        let cipher = self.preview_cipher();
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_vec),
                Payload {
                    msg: webp_bytes,
                    aad: b"VCT1",
                },
            )
            .map_err(|_| CoreError::Crypto("ошибка шифрования превью".into()))?;
        let mut blob = Vec::with_capacity(4 + 24 + ct.len());
        blob.extend_from_slice(PREVIEW_MAGIC);
        blob.extend_from_slice(&nonce_vec);
        blob.extend_from_slice(&ct);
        let path = self.root.join(format!("{id}.vct"));
        let tmp = self.root.join(format!("{id}.vct.tmp"));
        fs::write(&tmp, &blob)?;
        atomic_replace(&tmp, &path)?;
        Ok(())
    }

    /// Расшифровать превью (живёт только в RAM).
    pub fn get_preview(&self, id: &str) -> CoreResult<Zeroizing<Vec<u8>>> {
        let path = self.root.join(format!("{id}.vct"));
        let blob = fs::read(&path).map_err(|_| CoreError::NotFound(format!("превью {id}")))?;
        if blob.len() < 4 + 24 + TAG_SIZE || &blob[0..4] != PREVIEW_MAGIC {
            return Err(CoreError::InvalidFormat("некорректный .vct".into()));
        }
        let cipher = self.preview_cipher();
        let plain = cipher
            .decrypt(
                XNonce::from_slice(&blob[4..28]),
                Payload {
                    msg: &blob[28..],
                    aad: b"VCT1",
                },
            )
            .map_err(|_| CoreError::Crypto("не удалось расшифровать превью".into()))?;
        Ok(Zeroizing::new(plain))
    }

    /// Очистить кэш превью (Storage Dashboard).
    pub fn clear_previews(&self) -> CoreResult<usize> {
        let mut removed = 0usize;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            if entry.path().extension().and_then(|e| e.to_str()) == Some("vct")
                && fs::remove_file(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Статистика для Storage Dashboard.
    pub fn storage_stats(&self) -> CoreResult<StorageStats> {
        let mut media_files = 0usize;
        let mut photo_files = 0usize;
        let mut video_files = 0usize;
        let mut photo_bytes = 0u64;
        let mut video_bytes = 0u64;
        let mut other_media_bytes = 0u64;
        let mut preview_files = 0usize;
        let mut preview_bytes = 0u64;
        for entry in fs::read_dir(&self.root)? {
            let entry = entry?;
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            let len = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if name.ends_with(".photo.vcm") {
                photo_files += 1;
                photo_bytes += len;
                media_files += 1;
            } else if name.ends_with(".video.vcm") {
                video_files += 1;
                video_bytes += len;
                media_files += 1;
            } else if name.ends_with(".vcm") && !name.ends_with(".tmp") {
                other_media_bytes += len;
                media_files += 1;
            } else if name.ends_with(".vct") {
                preview_files += 1;
                preview_bytes += len;
            }
        }
        let disk_available_bytes = fs2::available_space(&self.root).unwrap_or(0);
        let total_media_bytes = photo_bytes + video_bytes + other_media_bytes;
        Ok(StorageStats {
            vault_dir: self.root.to_string_lossy().to_string(),
            is_decoy: self.is_decoy,
            media_files,
            photo_files,
            video_files,
            photo_bytes,
            video_bytes,
            other_media_bytes,
            total_media_bytes,
            preview_files,
            preview_bytes,
            disk_available_bytes,
            quota_bytes: self.quota_bytes,
        })
    }

    /// Укладывается ли добавление `extra_bytes` в квоту (если она задана).
    pub fn fits_quota(&self, extra_bytes: u64) -> CoreResult<bool> {
        let stats = self.storage_stats()?;
        match self.quota_bytes {
            Some(q) => Ok(stats.total_media_bytes + extra_bytes <= q),
            None => Ok(true),
        }
    }

    /// SHA-256 зашифрованного файла (для синхронизации/дедупликации).
    pub fn blob_sha256(&self, id: &str) -> CoreResult<String> {
        let (path, _) = self.locate(id)?;
        let data = fs::read(path)?;
        Ok(sha256_hex(&data))
    }

    // ---------- Зашифрованные альбомы/теги (.vmi) ----------

    fn labels_cipher(&self) -> XChaCha20Poly1305 {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(*self.master_key);
        h.update(b"VMI-labels-v1");
        let key = h.finalize();
        XChaCha20Poly1305::new(&key)
    }

    /// Сохранить альбом и теги блоба в зашифрованном виде (`.vmi`).
    pub fn set_labels(&self, id: &str, album: &str, tags: &[String]) -> CoreResult<MediaLabels> {
        let id = Self::parse_id(id)?;
        // Метки можно ставить только существующему блобу.
        let _ = self.locate(&id)?;
        let mut clean_tags: Vec<String> = Vec::new();
        for t in tags {
            let t = t.trim();
            if !t.is_empty() && !clean_tags.iter().any(|x| x == t) {
                clean_tags.push(t.to_string());
            }
        }
        let labels = MediaLabels {
            album: album.trim().to_string(),
            tags: clean_tags,
        };
        let plain = serde_json::to_vec(&labels)
            .map_err(|e| CoreError::InvalidFormat(format!("labels JSON: {e}")))?;
        let nonce_vec = random_bytes(24)?;
        let ct = self
            .labels_cipher()
            .encrypt(
                XNonce::from_slice(&nonce_vec),
                Payload {
                    msg: &plain,
                    aad: b"VMI1",
                },
            )
            .map_err(|_| CoreError::Crypto("ошибка шифрования меток медиа".into()))?;
        let mut blob = Vec::with_capacity(4 + 24 + ct.len());
        blob.extend_from_slice(b"VMI1");
        blob.extend_from_slice(&nonce_vec);
        blob.extend_from_slice(&ct);
        let path = self.root.join(format!("{id}.vmi"));
        let tmp = self.root.join(format!("{id}.vmi.tmp"));
        fs::write(&tmp, &blob)?;
        atomic_replace(&tmp, &path)?;
        Ok(labels)
    }

    /// Прочитать альбом и теги блоба (пустые, если меток ещё нет).
    pub fn get_labels(&self, id: &str) -> CoreResult<MediaLabels> {
        let id = Self::parse_id(id)?;
        let path = self.root.join(format!("{id}.vmi"));
        if !path.exists() {
            return Ok(MediaLabels::default());
        }
        let blob = fs::read(&path)?;
        if blob.len() < 4 + 24 + TAG_SIZE || &blob[0..4] != b"VMI1" {
            return Err(CoreError::InvalidFormat("повреждён .vmi".into()));
        }
        let plain = Zeroizing::new(
            self.labels_cipher()
                .decrypt(
                    XNonce::from_slice(&blob[4..28]),
                    Payload {
                        msg: &blob[28..],
                        aad: b"VMI1",
                    },
                )
                .map_err(|_| CoreError::Crypto("не удалось расшифровать метки медиа".into()))?,
        );
        serde_json::from_slice(&plain)
            .map_err(|e| CoreError::InvalidFormat(format!("labels JSON: {e}")))
    }
}

/// Потоковый писатель `.vcm`: принимает произвольные порции открытых данных
/// (например, из камеры/сокета/пайпа) и шифрует их чанками по 1 МиБ без буферизации
/// файла на диске. Завершается атомарной публикацией заголовка и файла.
pub struct VcmStreamWriter {
    id: String,
    final_path: PathBuf,
    tmp_path: PathBuf,
    out: Option<File>,
    master_key: Zeroizing<[u8; 32]>,
    max_file_size: u64,
    file_key: Zeroizing<[u8; 32]>,
    key_nonce: [u8; 24],
    base_nonce: [u8; 16],
    created_at: u64,
    index: u64,
    original_size: u64,
    buf: Zeroizing<Vec<u8>>,
    finished: bool,
}

impl VcmStreamWriter {
    fn encrypt_and_write(&mut self, plain: &[u8], is_last: bool) -> CoreResult<()> {
        let cipher = XChaCha20Poly1305::new((&*self.file_key).into());
        let nonce_bytes = chunk_nonce(&self.base_nonce, self.index);
        let aad = chunk_aad(self.index, is_last);
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plain,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Crypto("ошибка шифрования чанка .vcm".into()))?;
        let out = self
            .out
            .as_mut()
            .ok_or_else(|| CoreError::InvalidFormat("поток .vcm уже закрыт".into()))?;
        out.write_all(&ct)?;
        self.index += 1;
        Ok(())
    }

    /// Добавить порцию открытых данных. Полные чанки уходят на диск сразу.
    pub fn push(&mut self, mut data: &[u8]) -> CoreResult<()> {
        if self.finished {
            return Err(CoreError::InvalidFormat("поток .vcm уже завершён".into()));
        }
        let new_size = self
            .original_size
            .checked_add(self.buf.len() as u64)
            .and_then(|v| v.checked_add(data.len() as u64))
            .ok_or_else(|| CoreError::InvalidFormat("переполнение размера .vcm".into()))?;
        if new_size > self.max_file_size {
            self.abort();
            return Err(CoreError::InvalidFormat(format!(
                "файл превышает лимит {} байт",
                self.max_file_size
            )));
        }
        while !data.is_empty() {
            // Держим в буфере максимум CHUNK_SIZE+1 байт: лишний байт доказывает,
            // что предыдущий чанк не последний, и переносится в начало следующего.
            let room = (CHUNK_SIZE + 1) - self.buf.len();
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() > CHUNK_SIZE {
                let extra = self.buf[CHUNK_SIZE];
                let chunk = Zeroizing::new(self.buf[..CHUNK_SIZE].to_vec());
                self.encrypt_and_write(&chunk, false)?;
                self.original_size += CHUNK_SIZE as u64;
                drop(chunk);
                self.buf.clear();
                self.buf.push(extra);
            }
        }
        Ok(())
    }

    /// Завершить запись: зашифровать последний чанк, записать заголовок и атомарно опубликовать файл.
    pub fn finish(mut self) -> CoreResult<VcmMeta> {
        if self.finished {
            return Err(CoreError::InvalidFormat("поток .vcm уже завершён".into()));
        }
        let pending = std::mem::take(&mut *self.buf);
        let chunk_cipher_result = if pending.is_empty() {
            Ok(())
        } else {
            self.encrypt_and_write(&pending, true)
        };
        // Zeroizing-буфер `pending` затрётся при выходе из функции.
        chunk_cipher_result?;
        self.original_size += pending.len() as u64;
        let chunk_count = u32::try_from(self.index)
            .map_err(|_| CoreError::InvalidFormat("слишком много чанков .vcm".into()))?;

        let mut header = vec![0u8; HEADER_SIZE];
        header[0..4].copy_from_slice(MAGIC);
        header[4] = 1;
        header[8..16].copy_from_slice(&self.original_size.to_be_bytes());
        header[16..20].copy_from_slice(&(CHUNK_SIZE as u32).to_be_bytes());
        header[20..24].copy_from_slice(&chunk_count.to_be_bytes());
        header[24..48].copy_from_slice(&self.key_nonce);
        header[96..112].copy_from_slice(&self.base_nonce);
        header[112..120].copy_from_slice(&self.created_at.to_be_bytes());

        let aad = header_aad(&header[0..24], &self.base_nonce, self.created_at);
        let wrap_cipher = XChaCha20Poly1305::new((&*self.master_key).into());
        let wrapped = wrap_cipher
            .encrypt(
                XNonce::from_slice(&self.key_nonce),
                Payload {
                    msg: &*self.file_key,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Crypto("не удалось обернуть FileKey".into()))?;
        if wrapped.len() != 48 {
            return Err(CoreError::Crypto(
                "неожиданная длина обёрнутого ключа".into(),
            ));
        }
        header[48..96].copy_from_slice(&wrapped);

        if let Some(mut out) = self.out.take() {
            out.seek(SeekFrom::Start(0))?;
            out.write_all(&header)?;
            out.sync_all()?;
        }
        atomic_replace(&self.tmp_path, &self.final_path)?;
        self.finished = true;
        let file_size = fs::metadata(&self.final_path)?.len();
        Ok(VcmMeta {
            id: self.id.clone(),
            original_size: self.original_size,
            chunk_size: CHUNK_SIZE as u32,
            chunk_count,
            file_size,
            created_at: self.created_at,
        })
    }

    fn abort(&mut self) {
        self.out.take();
        let _ = fs::remove_file(&self.tmp_path);
        self.finished = true;
    }
}

impl Drop for VcmStreamWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.abort();
        }
    }
}

fn random_key32() -> CoreResult<[u8; 32]> {
    let bytes = random_bytes(32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Записать `.vcm` из существующего файла (удобно для импорта фото/видео).
pub fn import_file(
    vault: &MediaVault,
    id: &str,
    kind: MediaKind,
    src: &Path,
) -> CoreResult<VcmMeta> {
    let mut f = File::open(src)?;
    vault.encrypt_reader(id, kind, &mut f)
}

/// Открыть `.vcm`-файл в режиме только чтения для проверки сигнатуры.
pub fn is_vcm_file(path: &Path) -> bool {
    let Ok(mut f) = OpenOptions::new().read(true).open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    f.read_exact(&mut magic).is_ok() && &magic == MAGIC
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn key(seed: u8) -> [u8; 32] {
        [seed; 32]
    }

    #[test]
    fn roundtrip_small_and_empty_files() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(1)).unwrap();
        let id = Uuid::new_v4().to_string();
        let data = b"hello media vault".repeat(100);
        let meta = vault.encrypt_bytes(&id, MediaKind::Photo, &data).unwrap();
        assert_eq!(meta.original_size, data.len() as u64);
        assert_eq!(meta.chunk_count, 1);
        assert_eq!(
            meta.file_size,
            HEADER_SIZE as u64 + data.len() as u64 + TAG_SIZE as u64
        );
        assert_eq!(vault.decrypt_all(&id).unwrap().as_slice(), data.as_slice());
        assert_eq!(vault.meta(&id).unwrap(), meta);

        let empty_id = Uuid::new_v4().to_string();
        let m2 = vault
            .encrypt_bytes(&empty_id, MediaKind::Other, &[])
            .unwrap();
        assert_eq!(m2.chunk_count, 0);
        assert_eq!(m2.original_size, 0);
        assert_eq!(vault.decrypt_all(&empty_id).unwrap().len(), 0);
    }

    #[test]
    fn streaming_multichunk_random_access_seek_matches_source() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(2)).unwrap();
        let id = Uuid::new_v4().to_string();
        // 2.5 чанка → 3 чанка (последний неполный).
        let size = CHUNK_SIZE * 2 + 123_456;
        let data: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let meta = vault
            .encrypt_reader(&id, MediaKind::Video, &mut Cursor::new(&data))
            .unwrap();
        assert_eq!(meta.chunk_count, 3);
        assert_eq!(meta.original_size, size as u64);
        // Шифротекст не содержит открытых данных.
        let raw = fs::read(vault.root().join(format!("{id}.video.vcm"))).unwrap();
        assert!(!raw.windows(16).any(|w| w == &data[..16]));
        assert!(is_vcm_file(&vault.root().join(format!("{id}.video.vcm"))));

        // Полная расшифровка.
        let all = vault.decrypt_all(&id).unwrap();
        assert_eq!(all.as_slice(), data.as_slice());

        // Произвольные диапазоны, пересекающие границы чанков.
        let cases = [
            (0u64, 1usize),
            (0, CHUNK_SIZE),
            (CHUNK_SIZE as u64 - 5, 10),
            (CHUNK_SIZE as u64, 32),
            (CHUNK_SIZE as u64 * 2 - 1, 2),
            (size as u64 - 10, 10),
            (size as u64 - 1, 1),
            (1_234_567, 3_000_000.min(size - 1_234_567)),
        ];
        for (off, len) in cases {
            let got = vault.read_range(&id, off, len).unwrap();
            assert_eq!(
                got.as_slice(),
                &data[off as usize..off as usize + len],
                "offset={off} len={len}"
            );
        }
        // Выход за границы — ошибка.
        assert!(vault.read_range(&id, 0, size + 1).is_err());
        assert!(vault.read_range(&id, size as u64, 1).is_err());
        assert!(vault.read_range(&id, size as u64 - 1, 2).is_err());
        // Потоковая отдача диапазона.
        let mut out = Vec::new();
        let n = vault
            .decrypt_to_writer(&id, CHUNK_SIZE as u64 - 3, 10, &mut out)
            .unwrap();
        assert_eq!(n, 10);
        assert_eq!(out.as_slice(), &data[CHUNK_SIZE - 3..CHUNK_SIZE + 7]);
    }

    #[test]
    fn tampering_any_chunk_or_header_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(3)).unwrap();
        let id = Uuid::new_v4().to_string();
        let data: Vec<u8> = (0..(CHUNK_SIZE + 500)).map(|i| (i % 256) as u8).collect();
        vault.encrypt_bytes(&id, MediaKind::Video, &data).unwrap();
        let path = vault.root().join(format!("{id}.video.vcm"));
        let orig = fs::read(&path).unwrap();

        // Меняем байт во втором чанке.
        let mut tampered = orig.clone();
        let idx = HEADER_SIZE + CHUNK_SIZE + TAG_SIZE + 10;
        tampered[idx] ^= 0xff;
        fs::write(&path, &tampered).unwrap();
        assert!(
            vault.read_range(&id, 0, 10).is_ok(),
            "первый чанк не должен ломаться"
        );
        assert!(
            vault.read_range(&id, CHUNK_SIZE as u64, 10).is_err(),
            "второй чанк должен не пройти AEAD"
        );

        // Меняем заголовок (wrapped key).
        let mut bad_hdr = orig.clone();
        bad_hdr[60] ^= 0xff;
        fs::write(&path, &bad_hdr).unwrap();
        assert!(vault.meta(&id).is_err());

        // Чужой мастер-ключ не расшифровывает файл.
        fs::write(&path, &orig).unwrap();
        let other = MediaVault::open(dir.path().join("mv"), key(99)).unwrap();
        assert!(other.meta(&id).is_err());
        assert!(other.read_range(&id, 0, 1).is_err());
    }

    #[test]
    fn chunk_index_is_bound_via_aad_and_nonce() {
        // Перестановка двух зашифрованных чанков должна ломать расшифровку.
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(4)).unwrap();
        let id = Uuid::new_v4().to_string();
        let data: Vec<u8> = (0..(CHUNK_SIZE * 2)).map(|i| (i % 251) as u8).collect();
        vault.encrypt_bytes(&id, MediaKind::Video, &data).unwrap();
        let path = vault.root().join(format!("{id}.video.vcm"));
        let mut raw = fs::read(&path).unwrap();
        let chunk_len = CHUNK_SIZE + TAG_SIZE;
        let c0 = raw[HEADER_SIZE..HEADER_SIZE + chunk_len].to_vec();
        let c1 = raw[HEADER_SIZE + chunk_len..HEADER_SIZE + 2 * chunk_len].to_vec();
        raw[HEADER_SIZE..HEADER_SIZE + chunk_len].copy_from_slice(&c1);
        raw[HEADER_SIZE + chunk_len..HEADER_SIZE + 2 * chunk_len].copy_from_slice(&c0);
        fs::write(&path, &raw).unwrap();
        assert!(vault.read_range(&id, 0, 16).is_err());
    }

    #[test]
    fn labels_are_encrypted_roundtrip_and_removed_with_blob() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(17)).unwrap();
        let id = Uuid::new_v4().to_string();
        vault
            .encrypt_bytes(&id, MediaKind::Photo, b"photo-bytes")
            .unwrap();
        assert_eq!(vault.get_labels(&id).unwrap(), MediaLabels::default());
        let saved = vault
            .set_labels(
                &id,
                " Отпуск ",
                &["море".into(), " семья ".into(), "море".into(), "".into()],
            )
            .unwrap();
        assert_eq!(saved.album, "Отпуск");
        assert_eq!(saved.tags, vec!["море".to_string(), "семья".to_string()]);
        // Сырой файл не содержит открытых меток.
        let raw = fs::read(vault.root().join(format!("{id}.vmi"))).unwrap();
        assert_eq!(&raw[0..4], b"VMI1");
        assert!(!raw
            .windows("Отпуск".len())
            .any(|w| w == "Отпуск".as_bytes()));
        assert_eq!(vault.get_labels(&id).unwrap(), saved);
        // Порча тега ломает расшифровку.
        let mut tampered = raw.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        fs::write(vault.root().join(format!("{id}.vmi")), &tampered).unwrap();
        assert!(vault.get_labels(&id).is_err());
        // Удаление блоба удаляет и метки.
        vault.remove(&id).unwrap();
        assert!(!vault.root().join(format!("{id}.vmi")).exists());
    }

    #[test]
    fn previews_are_encrypted_and_clearable() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(5)).unwrap();
        let id = Uuid::new_v4().to_string();
        let webp = b"RIFF....WEBPVP8 fake-preview-bytes".to_vec();
        vault.put_preview(&id, &webp).unwrap();
        let on_disk = fs::read(vault.root().join(format!("{id}.vct"))).unwrap();
        assert_eq!(&on_disk[0..4], PREVIEW_MAGIC);
        assert!(!on_disk.windows(webp.len()).any(|w| w == webp.as_slice()));
        assert_eq!(vault.get_preview(&id).unwrap().as_slice(), webp.as_slice());
        let stats = vault.storage_stats().unwrap();
        assert_eq!(stats.preview_files, 1);
        assert!(stats.preview_bytes > 0);
        assert_eq!(vault.clear_previews().unwrap(), 1);
        assert!(vault.get_preview(&id).is_err());
    }

    #[test]
    fn storage_stats_categorize_photos_videos_and_quota() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = MediaVault::open(dir.path().join("mv"), key(6)).unwrap();
        vault.set_limits(4096, 0);
        vault
            .encrypt_bytes(&Uuid::new_v4().to_string(), MediaKind::Photo, &[1u8; 1000])
            .unwrap();
        vault
            .encrypt_bytes(&Uuid::new_v4().to_string(), MediaKind::Photo, &[2u8; 2000])
            .unwrap();
        vault
            .encrypt_bytes(&Uuid::new_v4().to_string(), MediaKind::Video, &[3u8; 5000])
            .unwrap();
        let s = vault.storage_stats().unwrap();
        assert_eq!(s.media_files, 3);
        assert_eq!(s.photo_files, 2);
        assert_eq!(s.video_files, 1);
        // Размер на диске = открытый размер + заголовок + теги Poly1305.
        assert_eq!(
            s.photo_bytes,
            1000 + 2000 + 2 * (HEADER_SIZE as u64 + TAG_SIZE as u64)
        );
        assert_eq!(s.video_bytes, 5000 + HEADER_SIZE as u64 + TAG_SIZE as u64);
        assert_eq!(
            s.total_media_bytes,
            s.photo_bytes + s.video_bytes + s.other_media_bytes
        );
        assert!(s.quota_bytes.is_none());
        assert!(vault.fits_quota(1024).unwrap());
        assert_eq!(vault.list_media().unwrap().len(), 3);
        // Квота 1 ГиБ: 4 ГиБ файл не влезет.
        vault.set_limits(4096, 1);
        assert!(!vault.fits_quota(2 * 1024 * 1024 * 1024).unwrap());
    }

    #[test]
    fn duress_decoy_vault_is_fully_isolated_from_real() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        let real = MediaVault::open_real(base, key(10)).unwrap();
        let real_id = Uuid::new_v4().to_string();
        real.encrypt_bytes(&real_id, MediaKind::Video, b"real secret video")
            .unwrap();
        assert_eq!(real.root().to_path_buf(), base.join(REAL_DIR));

        // Ложный профиль: свой каталог и свой ключ.
        let decoy = MediaVault::open_decoy(base, key(20)).unwrap();
        assert!(decoy.is_decoy());
        assert_eq!(decoy.root().to_path_buf(), base.join(DECOY_DIR));
        assert!(decoy.list_media().unwrap().is_empty());
        assert!(decoy.read_range(&real_id, 0, 4).is_err());
        assert!(decoy.storage_stats().unwrap().media_files == 0);
        // В каталоге decoy нет файлов реального сейфа.
        assert!(!decoy.root().join(format!("{real_id}.video.vcm")).exists());

        // Даже если скопировать файл в decoy-каталог, чужой ключ его не откроет.
        fs::copy(
            real.root().join(format!("{real_id}.video.vcm")),
            decoy.root().join(format!("{real_id}.video.vcm")),
        )
        .unwrap();
        assert!(decoy.meta(&real_id).is_err());
        assert!(decoy.read_range(&real_id, 0, 4).is_err());

        // Профиль по строковому id: "real" vs произвольный decoy-id.
        let p_real = MediaVault::open_profile(base, "real", key(30)).unwrap();
        assert!(!p_real.is_decoy());
        let p_decoy = MediaVault::open_profile(base, "fake-vault-uuid", key(30)).unwrap();
        assert!(p_decoy.is_decoy());
        assert_ne!(p_real.root(), p_decoy.root());
        // Реальный и фейковый каталоги не пересекаются.
        assert!(!p_real.root().starts_with(p_decoy.root()));
        assert!(p_decoy.list_media().unwrap().is_empty());
    }

    #[test]
    fn zero_byte_and_invalid_ids_and_limits() {
        let dir = tempfile::tempdir().unwrap();
        let mut vault = MediaVault::open(dir.path().join("mv"), key(7)).unwrap();
        assert!(vault
            .encrypt_bytes("not-a-uuid", MediaKind::Photo, b"x")
            .is_err());
        vault.set_limits(1, 0); // 1 МиБ
        let big = vec![0u8; 1024 * 1024 + 1];
        let id = Uuid::new_v4().to_string();
        assert!(vault.encrypt_bytes(&id, MediaKind::Other, &big).is_err());
        // Неудачная попытка не оставляет временных файлов.
        assert!(fs::read_dir(vault.root()).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".tmp")));
        // Ровно лимит — можно.
        assert!(vault
            .encrypt_bytes(&id, MediaKind::Other, &big[..1024 * 1024])
            .is_ok());
    }

    #[test]
    fn streaming_writer_handles_arbitrary_push_sizes_and_abort() {
        let dir = tempfile::tempdir().unwrap();
        let vault = MediaVault::open(dir.path().join("mv"), key(11)).unwrap();
        let id = Uuid::new_v4().to_string();
        // 2*CHUNK_SIZE + 777 байт, пушим порциями 1, 7, 4096, остаток.
        let size = CHUNK_SIZE * 2 + 777;
        let data: Vec<u8> = (0..size).map(|i| ((i * 17 + 3) % 256) as u8).collect();
        let mut w = vault.start_stream(&id, MediaKind::Video).unwrap();
        let mut pos = 0usize;
        for step in [1usize, 7, 4096, 65536, 1] {
            if pos >= size {
                break;
            }
            let end = (pos + step).min(size);
            w.push(&data[pos..end]).unwrap();
            pos = end;
        }
        while pos < size {
            let end = (pos + 333_333).min(size);
            w.push(&data[pos..end]).unwrap();
            pos = end;
        }
        let meta = w.finish().unwrap();
        assert_eq!(meta.chunk_count, 3);
        assert_eq!(meta.original_size, size as u64);
        assert_eq!(vault.decrypt_all(&id).unwrap().as_slice(), data.as_slice());
        assert!(vault.read_range(&id, CHUNK_SIZE as u64 - 2, 4).is_ok());

        // Точное кратное CHUNK_SIZE: последний полный чанк помечается is_last.
        let id2 = Uuid::new_v4().to_string();
        let exact = vec![9u8; CHUNK_SIZE];
        let mut w2 = vault.start_stream(&id2, MediaKind::Photo).unwrap();
        w2.push(&exact[..10]).unwrap();
        w2.push(&exact[10..]).unwrap();
        let m2 = w2.finish().unwrap();
        assert_eq!(m2.chunk_count, 1);
        assert_eq!(
            vault.decrypt_all(&id2).unwrap().as_slice(),
            exact.as_slice()
        );

        // Обрыв без finish() не оставляет временных и финальных файлов.
        let id3 = Uuid::new_v4().to_string();
        {
            let mut w3 = vault.start_stream(&id3, MediaKind::Photo).unwrap();
            w3.push(b"partial").unwrap();
        }
        assert!(!vault.root().join(format!("{id3}.vcm.tmp")).exists());
        assert!(!vault.root().join(format!("{id3}.photo.vcm")).exists());
        assert!(vault.meta(&id3).is_err());
    }
}
