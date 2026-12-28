//! Безопасность Windows: DPAPI/Windows Hello Quick Unlock, анти-захват экрана,
//! умный буфер обмена с очисткой, офлайн-OCR (Windows.Media.Ocr).

use base64::Engine;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Защитить/распаковать данные через Windows DPAPI (привязка к учётной записи пользователя).
#[cfg(windows)]
pub fn dpapi_protect(data: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        if ok == 0 {
            return Err(format!(
                "CryptProtectData: {}",
                std::io::Error::last_os_error()
            ));
        }
        let slice = std::slice::from_raw_parts(out.pbData, out.cbData as usize);
        let result = slice.to_vec();
        windows_sys::Win32::Foundation::LocalFree(out.pbData as *mut _);
        Ok(result)
    }
}

#[cfg(windows)]
pub fn dpapi_unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    unsafe {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        let ok = CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out,
        );
        if ok == 0 {
            return Err(format!(
                "CryptUnprotectData: {}",
                std::io::Error::last_os_error()
            ));
        }
        let slice = std::slice::from_raw_parts(out.pbData, out.cbData as usize);
        let result = slice.to_vec();
        windows_sys::Win32::Foundation::LocalFree(out.pbData as *mut _);
        Ok(result)
    }
}

#[cfg(not(windows))]
pub fn dpapi_protect(_data: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI доступен только на Windows".into())
}

#[cfg(not(windows))]
pub fn dpapi_unprotect(_data: &[u8]) -> Result<Vec<u8>, String> {
    Err("DPAPI доступен только на Windows".into())
}

fn quick_unlock_path() -> PathBuf {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    base.join("VaultCore").join("quick-unlock.dat")
}

/// Подтверждение личности через Windows Hello (если доступно на устройстве).
#[cfg(windows)]
pub fn windows_hello_verify() -> Result<(), String> {
    use windows::core::HSTRING;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    let availability = UserConsentVerifier::CheckAvailabilityAsync()
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;
    if availability != UserConsentVerifierAvailability::Available {
        return Err("Windows Hello недоступен на этом устройстве".into());
    }
    let result = UserConsentVerifier::RequestVerificationAsync(&HSTRING::from(
        "Подтвердите личность для быстрой разблокировки VaultCore",
    ))
    .map_err(|e| e.to_string())?
    .get()
    .map_err(|e| e.to_string())?;
    if result == UserConsentVerificationResult::Verified {
        Ok(())
    } else {
        Err("Windows Hello: подтверждение не пройдено".into())
    }
}

#[cfg(not(windows))]
pub fn windows_hello_verify() -> Result<(), String> {
    Err("Windows Hello доступен только на Windows".into())
}

/// Включить быструю разблокировку: мастер-пароль шифруется DPAPI и привязывается к пути базы.
pub fn enable_quick_unlock(vault_path: &str, password: &str) -> Result<(), String> {
    let protected = dpapi_protect(password.as_bytes())?;
    let json = serde_json::json!({
        "vault_path": vault_path,
        "blob": base64::engine::general_purpose::STANDARD.encode(protected),
        "method": "dpapi+windows-hello",
    });
    let path = quick_unlock_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(&path, serde_json::to_vec(&json).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    Ok(())
}

pub fn quick_unlock_available() -> bool {
    quick_unlock_path().exists()
}

pub fn disable_quick_unlock() {
    let _ = std::fs::remove_file(quick_unlock_path());
}

/// Расшифровать мастер-пароль для быстрой разблокировки (после проверки Windows Hello).
pub fn load_quick_unlock(vault_path: &str) -> Result<Zeroizing<String>, String> {
    let raw =
        std::fs::read(quick_unlock_path()).map_err(|_| "Quick Unlock не настроен".to_string())?;
    let json: serde_json::Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    let stored_path = json
        .get("vault_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if stored_path != vault_path {
        return Err("Quick Unlock привязан к другому файлу базы".into());
    }
    let blob = json
        .get("blob")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "повреждён quick-unlock.dat".to_string())?;
    let protected = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .map_err(|e| e.to_string())?;
    let plain = Zeroizing::new(dpapi_unprotect(&protected)?);
    let s =
        String::from_utf8(plain.to_vec()).map_err(|_| "некорректный мастер-пароль".to_string())?;
    Ok(Zeroizing::new(s))
}

/// Проверка Windows Hello перед быстрой разблокировкой (если Hello недоступен — только DPAPI).
pub fn hello_gate() -> Result<(), String> {
    match windows_hello_verify() {
        Ok(()) => Ok(()),
        Err(e) if e.contains("недоступен") || e.contains("only") => Ok(()),
        Err(e) => Err(e),
    }
}

/// Анти-захват экрана: SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE).
#[cfg(windows)]
pub fn exclude_from_capture(hwnd: isize) -> Result<(), String> {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE,
    };
    let ok =
        unsafe { SetWindowDisplayAffinity(hwnd as *mut core::ffi::c_void, WDA_EXCLUDEFROMCAPTURE) };
    if ok == 0 {
        Err(format!(
            "SetWindowDisplayAffinity: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
pub fn exclude_from_capture(_hwnd: isize) -> Result<(), String> {
    Err("доступно только на Windows".into())
}

/// Скопировать значение в буфер обмена и очистить его через `clear_after_sec` секунд
/// (если в буфере всё ещё лежит наше значение).
pub fn copy_sensitive(value: &str, clear_after_sec: u64) -> Result<String, String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    clipboard
        .set_text(value.to_string())
        .map_err(|e| e.to_string())?;
    let owned = value.to_string();
    let secs = clear_after_sec.clamp(5, 300);
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(secs));
        if let Ok(mut cb) = arboard::Clipboard::new() {
            if let Ok(current) = cb.get_text() {
                if current == owned {
                    let _ = cb.set_text(String::new());
                }
            }
        }
    });
    Ok(format!("буфер обмена будет очищен через {secs} с"))
}

/// Локальный офлайн-OCR Windows.Media.Ocr по байтам изображения (PNG/JPEG/BMP).
#[cfg(windows)]
pub fn ocr_image_bytes(data: &[u8]) -> Result<String, String> {
    use windows::core::HSTRING;
    use windows::Globalization::Language;
    use windows::Graphics::Imaging::BitmapDecoder;
    use windows::Media::Ocr::OcrEngine;
    use windows::Storage::Streams::{DataWriter, InMemoryRandomAccessStream};

    let stream = InMemoryRandomAccessStream::new().map_err(|e| e.to_string())?;
    let writer = DataWriter::CreateDataWriter(&stream).map_err(|e| e.to_string())?;
    writer.WriteBytes(data).map_err(|e| e.to_string())?;
    writer
        .StoreAsync()
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;
    writer
        .FlushAsync()
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;
    writer.DetachStream().map_err(|e| e.to_string())?;
    stream.Seek(0).map_err(|e| e.to_string())?;

    let decoder = BitmapDecoder::CreateAsync(&stream)
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;
    let bitmap = decoder
        .GetSoftwareBitmapAsync()
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;

    // Пытаемся создать движок для русского, затем для английского, затем по профилю пользователя.
    let engine = Language::CreateLanguage(&HSTRING::from("ru-RU"))
        .ok()
        .and_then(|l| OcrEngine::TryCreateFromLanguage(&l).ok())
        .or_else(|| {
            Language::CreateLanguage(&HSTRING::from("en-US"))
                .ok()
                .and_then(|l| OcrEngine::TryCreateFromLanguage(&l).ok())
        })
        .or_else(|| OcrEngine::TryCreateFromUserProfileLanguages().ok())
        .ok_or_else(|| "Windows.Media.Ocr недоступен (нет языковых пакетов OCR)".to_string())?;
    let result = engine
        .RecognizeAsync(&bitmap)
        .map_err(|e| e.to_string())?
        .get()
        .map_err(|e| e.to_string())?;
    let text = result.Text().map_err(|e| e.to_string())?;
    Ok(text.to_string())
}

#[cfg(not(windows))]
pub fn ocr_image_bytes(_data: &[u8]) -> Result<String, String> {
    Err("Windows.Media.Ocr доступен только на Windows".into())
}
