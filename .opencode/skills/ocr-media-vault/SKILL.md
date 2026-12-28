---
name: Offline OCR & Media Vault
description: Правила офлайн-OCR (0 GMS, PP-OCRv4 в APK 12-15 МБ, Windows.Media.Ocr/ocrs, zxing-cpp, ocr_parser) и Медиа-сейфа (.vcm 1 МиБ чанки, Media3 EncryptedVcmDataSource, loopback Range)
---

# Offline OCR & Media Vault

Источник истины — `OCR_AND_MEDIA_VAULT_SPEC.md`.

## OCR

- 0 байт в интернет, 0 зависимостей от Google Play Services / ML Kit.
- Android: модели `PP-OCRv4` (`det` + `rec_cyrillic` + `rec_latin`, ~12–15 МБ) вшиваются в `android-app/app/src/main/assets/ocr/`
  и работают через ONNX Runtime Mobile / NCNN; QR/штрихкоды — `zxing-cpp`. Кадры `ImageAnalysis` живут только в RAM.
- Windows: `Windows.Media.Ocr` (WinRT), резерв `ocrs` (Rust), QR — `rxing`.
- Семантический разбор — строго в `core-rust/src/ocr_parser.rs` (`parse_ocr_text`), проверки:
  Луна (карты), MRZ ICAO 9303 контрольные цифры, СНИЛС (9+2), ИНН (10/12), БИК `04…` + 20-значный счёт,
  Wi-Fi SSID/пароль, логин/URL/пароль, recovery-коды (≥3).
- Результат: `OcrCandidate { doc_type, confidence: Validated | NeedsReview, fields по KDBX_SCHEMA }`.

## Медиа-сейф

- `vault.kdbx` — только мелкие вложения ≤ 10 МБ (предупреждение при базе > 25 МБ) + 32-байтный `VaultCore.MediaVault.MasterKey`.
- Тяжёлое — в `media-vault/` (`.nomedia`), формат `.vcm` (заголовок 128 Б `VCM1`, XChaCha20-Poly1305, чанки 1 МиБ, до 4 ГиБ),
  превью `.vct` (320×320 WebP, зашифрованы).
- Просмотр без записи на диск: Android Media3 `EncryptedVcmDataSource` (1–2 чанка в RAM, zeroize при закрытии),
  Windows loopback `127.0.0.1:<port>` HTTP 206 `Range` + одноразовый Bearer-токен.
- Duress Password: отдельная база + отдельный `media-decoy*`; реальный `media-vault/` скрыт полностью.
- Storage Dashboard: `MediaVault::storage_stats()` (фото/видео/превью/свободно на диске/квота), `clear_previews()`.
