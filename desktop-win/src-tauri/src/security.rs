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

/// Пометить текущее содержимое буфера как секретное: формат
/// `ExcludeClipboardContentFromMonitorProcessing` (Windows 10 2004+ / 11) исключает
/// его из облачного журнала и мониторинга буфера (SPEC.md §4.1).
#[cfg(windows)]
fn mark_clipboard_excluded() {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
    };
    use windows_sys::Win32::System::Memory::{
        GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE,
    };
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return;
        }
        let name: Vec<u16> = "ExcludeClipboardContentFromMonitorProcessing\0"
            .encode_utf16()
            .collect();
        let fmt = RegisterClipboardFormatW(name.as_ptr());
        if fmt != 0 {
            let hmem = GlobalAlloc(GMEM_MOVEABLE, 4);
            if !hmem.is_null() {
                let ptr = GlobalLock(hmem) as *mut u32;
                if !ptr.is_null() {
                    *ptr = 0;
                    let _ = GlobalUnlock(hmem);
                    // При успехе владение памятью переходит буферу обмена.
                    if SetClipboardData(fmt, hmem).is_null() {
                        let _ = GlobalFree(hmem);
                    }
                } else {
                    let _ = GlobalFree(hmem);
                }
            }
        }
        CloseClipboard();
    }
}

#[cfg(not(windows))]
fn mark_clipboard_excluded() {}

/// Принудительно вывести окно на передний план перед Windows Hello.
#[cfg(windows)]
pub fn bring_to_foreground(hwnd: isize) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BringWindowToTop, SetForegroundWindow, ShowWindow, SW_RESTORE, SW_SHOW,
    };
    unsafe {
        let h = hwnd as *mut core::ffi::c_void;
        let _ = ShowWindow(h, SW_RESTORE);
        let _ = ShowWindow(h, SW_SHOW);
        let _ = BringWindowToTop(h);
        let _ = SetForegroundWindow(h);
    }
}

#[cfg(not(windows))]
pub fn bring_to_foreground(_hwnd: isize) {}

/// Скопировать значение в буфер обмена и очистить его через `clear_after_sec` секунд
/// (если в буфере всё ещё лежит наше значение).
pub fn copy_sensitive(value: &str, clear_after_sec: u64) -> Result<String, String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    clipboard
        .set_text(value.to_string())
        .map_err(|e| e.to_string())?;
    mark_clipboard_excluded();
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

/// Резервный офлайн-OCR на Rust `ocrs` (ONNX-модели вшиты в бинарник, латиница).
/// Используется, если Windows.Media.Ocr недоступен (нет языкового пакета) или не Windows.
pub fn ocrs_ocr_bytes(data: &[u8]) -> Result<String, String> {
    use ocrs::{ImageSource, OcrEngine, OcrEngineParams};
    static DET_MODEL: &[u8] = include_bytes!("../resources/ocrs/text-detection.onnx");
    static REC_MODEL: &[u8] = include_bytes!("../resources/ocrs/text-recognition.onnx");
    let detection_model =
        rten::Model::load_static_slice(DET_MODEL).map_err(|e| format!("ocrs det: {e}"))?;
    let recognition_model =
        rten::Model::load_static_slice(REC_MODEL).map_err(|e| format!("ocrs rec: {e}"))?;
    let engine = OcrEngine::new(OcrEngineParams {
        detection_model: Some(detection_model),
        recognition_model: Some(recognition_model),
        ..Default::default()
    })
    .map_err(|e| format!("ocrs engine: {e}"))?;
    let img = image::load_from_memory(data)
        .map_err(|e| format!("ocrs image: {e}"))?
        .to_rgb8();
    let img_source = ImageSource::from_bytes(img.as_raw(), img.dimensions())
        .map_err(|e| format!("ocrs input: {e}"))?;
    let input = engine
        .prepare_input(img_source)
        .map_err(|e| format!("ocrs prepare: {e}"))?;
    let word_rects = engine
        .detect_words(&input)
        .map_err(|e| format!("ocrs detect: {e}"))?;
    let line_rects = engine.find_text_lines(&input, &word_rects);
    let line_texts = engine
        .recognize_text(&input, &line_rects)
        .map_err(|e| format!("ocrs recognize: {e}"))?;
    let mut lines = Vec::new();
    for line in line_texts.iter().flatten() {
        let text = line.to_string();
        if !text.trim().is_empty() {
            lines.push(text);
        }
    }
    Ok(lines.join("\n"))
}

/// Локальный офлайн-OCR Windows.Media.Ocr по байтам изображения (PNG/JPEG/BMP).
#[cfg(windows)]
fn ocr_windows_bytes(data: &[u8]) -> Result<String, String> {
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

/// Локальный офлайн-OCR: сначала Windows.Media.Ocr (WinRT), при ошибке — встроенный `ocrs`.
pub fn ocr_image_bytes(data: &[u8]) -> Result<String, String> {
    #[cfg(windows)]
    {
        if let Ok(text) = ocr_windows_bytes(data) {
            if !text.trim().is_empty() {
                return Ok(text);
            }
        }
    }
    ocrs_ocr_bytes(data)
}

/// Захват экрана (все мониторы) в PNG для OCR-снайпера области.
#[cfg(windows)]
pub fn capture_screen_png() -> Result<(u32, u32, Vec<u8>), String> {
    use windows_sys::Win32::Graphics::Gdi::{
        BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, DeleteDC, DeleteObject, GetDC,
        GetDIBits, ReleaseDC, SelectObject, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS,
        SRCCOPY,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN,
    };
    let width = unsafe { GetSystemMetrics(SM_CXVIRTUALSCREEN) };
    let height = unsafe { GetSystemMetrics(SM_CYVIRTUALSCREEN) };
    let x = unsafe { GetSystemMetrics(SM_XVIRTUALSCREEN) };
    let y = unsafe { GetSystemMetrics(SM_YVIRTUALSCREEN) };
    if width <= 0 || height <= 0 {
        return Err("не удалось определить размер экрана".into());
    }
    let mut rgba = vec![0u8; width as usize * height as usize * 4];
    unsafe {
        let screen_dc = GetDC(std::ptr::null_mut());
        if screen_dc.is_null() {
            return Err("GetDC: нет доступа к экрану".into());
        }
        let mem_dc = CreateCompatibleDC(screen_dc);
        if mem_dc.is_null() {
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            return Err("CreateCompatibleDC".into());
        }
        let bmp = CreateCompatibleBitmap(screen_dc, width, height);
        if bmp.is_null() {
            let _ = DeleteDC(mem_dc);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            return Err("CreateCompatibleBitmap".into());
        }
        let old = SelectObject(mem_dc, bmp);
        let copied = BitBlt(mem_dc, 0, 0, width, height, screen_dc, x, y, SRCCOPY);
        let mut bmi: BITMAPINFO = std::mem::zeroed();
        bmi.bmiHeader = BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height,
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            biSizeImage: 0,
            biXPelsPerMeter: 0,
            biYPelsPerMeter: 0,
            biClrUsed: 0,
            biClrImportant: 0,
        };
        let mut bgra = vec![0u8; rgba.len()];
        if copied != 0 {
            GetDIBits(
                mem_dc,
                bmp,
                0,
                height as u32,
                bgra.as_mut_ptr() as *mut core::ffi::c_void,
                &mut bmi,
                DIB_RGB_COLORS,
            );
        }
        SelectObject(mem_dc, old);
        let _ = DeleteObject(bmp);
        let _ = DeleteDC(mem_dc);
        ReleaseDC(std::ptr::null_mut(), screen_dc);
        if copied == 0 {
            return Err("BitBlt: не удалось захватить экран".into());
        }
        for i in (0..rgba.len()).step_by(4) {
            rgba[i] = bgra[i + 2];
            rgba[i + 1] = bgra[i + 1];
            rgba[i + 2] = bgra[i];
            rgba[i + 3] = 255;
        }
    }
    let img = image::RgbaImage::from_raw(width as u32, height as u32, rgba)
        .ok_or_else(|| "буфер экрана повреждён".to_string())?;
    let mut out = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .map_err(|e| format!("PNG: {e}"))?;
    Ok((width as u32, height as u32, out))
}

#[cfg(not(windows))]
pub fn capture_screen_png() -> Result<(u32, u32, Vec<u8>), String> {
    Err("захват экрана доступен только на Windows".into())
}

/// Распознать QR/штрихкоды из изображения (офлайн, rqrr).
pub fn decode_qr_bytes(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(img) = image::load_from_memory(data) else {
        return out;
    };
    let gray = img.to_luma8();
    let (w, h) = gray.dimensions();
    let mut prepared =
        rqrr::PreparedImage::prepare_from_greyscale(w as usize, h as usize, |x, y| {
            gray.get_pixel(x as u32, y as u32).0[0]
        });
    for grid in prepared.detect_grids() {
        if let Ok((_, content)) = grid.decode() {
            if !out.contains(&content) {
                out.push(content);
            }
        }
    }
    out
}

/// Заголовок активного окна (для Auto-Type по домену/заголовку).
#[cfg(windows)]
pub fn foreground_window_title() -> String {
    use windows_sys::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowTextW};
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return String::new();
        }
        let mut buf = [0u16; 512];
        let n = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
        if n <= 0 {
            return String::new();
        }
        String::from_utf16_lossy(&buf[..n as usize])
    }
}

#[cfg(not(windows))]
pub fn foreground_window_title() -> String {
    String::new()
}

/// Ввод текста через SendInput (Unicode), с Tab/Enter между полями.
#[cfg(windows)]
pub fn auto_type_text(username: &str, password: &str) -> Result<(), String> {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
        SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE,
        VK_RETURN, VK_TAB,
    };
    fn send_key(vk: u16, scan: u16, flags: u32) -> bool {
        let input = INPUT {
            r#type: INPUT_KEYBOARD,
            Anonymous: INPUT_0 {
                ki: KEYBDINPUT {
                    wVk: vk,
                    wScan: scan,
                    dwFlags: flags,
                    time: 0,
                    dwExtraInfo: 0,
                },
            },
        };
        unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) == 1 }
    }
    fn send_text(text: &str) -> Result<(), String> {
        let units: Vec<u16> = text.encode_utf16().collect();
        // Небольшие паузы между символами защищают от потери ввода в RDP/медленных приложениях.
        for chunk in units.chunks(16) {
            let mut inputs = Vec::with_capacity(chunk.len() * 2);
            for &unit in chunk {
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: 0,
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
                inputs.push(INPUT {
                    r#type: INPUT_KEYBOARD,
                    Anonymous: INPUT_0 {
                        ki: KEYBDINPUT {
                            wVk: 0,
                            wScan: unit,
                            dwFlags: KEYEVENTF_UNICODE | KEYEVENTF_KEYUP,
                            time: 0,
                            dwExtraInfo: 0,
                        },
                    },
                });
            }
            let sent = unsafe {
                SendInput(
                    inputs.len() as u32,
                    inputs.as_ptr(),
                    std::mem::size_of::<INPUT>() as i32,
                )
            };
            if sent != inputs.len() as u32 {
                return Err(format!("SendInput: отправлено {sent} из {}", inputs.len()));
            }
            std::thread::sleep(std::time::Duration::from_millis(8));
        }
        Ok(())
    }
    if !username.is_empty() {
        send_text(username)?;
    }
    if !password.is_empty() {
        let _ = send_key(VK_TAB, 0, 0);
        let _ = send_key(VK_TAB, 0, KEYEVENTF_KEYUP);
        std::thread::sleep(std::time::Duration::from_millis(30));
        send_text(password)?;
    }
    let _ = send_key(VK_RETURN, 0, 0);
    let _ = send_key(VK_RETURN, 0, KEYEVENTF_KEYUP);
    Ok(())
}

#[cfg(not(windows))]
pub fn auto_type_text(_username: &str, _password: &str) -> Result<(), String> {
    Err("Auto-Type доступен только на Windows".into())
}
