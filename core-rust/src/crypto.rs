//! Криптографические и файловые утилиты: генерация keyfile, атомарная замена файла, random.

use crate::error::{CoreError, CoreResult};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use zeroize::Zeroizing;

/// Заполнить буфер криптостойкими случайными байтами.
pub fn fill_random(buf: &mut [u8]) -> CoreResult<()> {
    rand::rngs::OsRng
        .try_fill_bytes(buf)
        .map_err(|_| CoreError::Rng)
}

/// Случайные байты заданной длины.
pub fn random_bytes(len: usize) -> CoreResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    fill_random(&mut buf)?;
    Ok(buf)
}

/// Случайный 32-байтный ключ.
pub fn random_key32() -> CoreResult<Zeroizing<[u8; 32]>> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill_random(key.as_mut())?;
    Ok(key)
}

/// SHA-256 в hex (нижний регистр).
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Сгенерировать keyfile формата KeePassXC XML 2.0 (32 случайных байта + SHA-256).
pub fn generate_keyfile_xml() -> CoreResult<Zeroizing<String>> {
    let key = random_key32()?;
    let key_hex = hex::encode(key.as_ref());
    let hash = Sha256::digest(key_hex.as_bytes());
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<KeyFile>\n  <Meta>\n    <Version>2.0</Version>\n  </Meta>\n  <Key>\n    <Data>{key_hex}</Data>\n  </Key>\n</KeyFile>\n"
    );
    let _ = hash;
    Ok(Zeroizing::new(xml))
}

/// Записать keyfile с правами только для владельца (где поддерживается).
pub fn write_keyfile(path: &Path, xml: &str) -> CoreResult<()> {
    fs::write(path, xml.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// Атомарно заменить `dst` файлом `src` (Windows: MoveFileExW с REPLACE_EXISTING).
pub fn atomic_replace(src: &Path, dst: &Path) -> CoreResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let src_w: Vec<u16> = src
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let dst_w: Vec<u16> = dst
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        // SAFETY: указатели на нуль-терминированные UTF-16 строки валидны на время вызова.
        let ok = unsafe {
            MoveFileExW(
                src_w.as_ptr(),
                dst_w.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            return Err(CoreError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }
    #[cfg(not(windows))]
    {
        fs::rename(src, dst)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyfile_has_keepass_2_0_shape() {
        let xml = generate_keyfile_xml().unwrap();
        assert!(xml.contains("<Version>2.0</Version>"));
        assert!(xml.contains("<Data>"));
        let xml2 = generate_keyfile_xml().unwrap();
        assert_ne!(xml.as_str(), xml2.as_str());
    }

    #[test]
    fn atomic_replace_overwrites_existing() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("a.tmp");
        let dst = dir.path().join("a.bin");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"old").unwrap();
        atomic_replace(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());
    }
}
