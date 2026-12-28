---
name: VaultCore Core Invariants
description: Инварианты core-rust - KDBX 4.1/AES-256-CBC/ChaCha20+HMAC, Argon2id, Zeroizing, ProtectInMemory, атомарная запись, merge с DeletedObjects/History, формат .vcm и VCBT-фрейминг
---

# VaultCore Core Invariants

## KDBX и ключи

- Формат: KDBX 4.1 (чтение 4.0), только `AES-256-CBC` или `ChaCha20` + блочный `HMAC-SHA256`; Twofish
  отвергается при открытии (`core-rust/src/kdbx.rs::ensure_supported`).
- KDF новых баз: `Argon2id { memory: 64 MiB, iterations: 3, parallelism: 4, version 13 }`.
- Мастер-пароль + опциональный keyfile (XML 2.0 / 32-байтный бинарный). Ключ хранится в `Zeroizing`.
- `ProtectInMemory="True"` обязателен для полей из `core-rust/src/schema.rs::PROTECTED_FIELDS`
  (Password, otp, KPEX_PASSKEY_PRIVATE_KEY_PEM, Card.Number/CVV/PIN, SSH ключи, SeedPhrase, MediaVault.MasterKey,
  Doc.Number, Doc.ExtraJson). В KDBX пишутся через `EntryMut::set_protected`.
- Атомарная запись: `vault.kdbx.tmp` → повторное открытие и проверка HMAC → `MoveFileExW(REPLACE_EXISTING)` /
  rename; перед сохранением — ротация `vault-backups/vault_YYYYMMDD_HHMMSS.kdbx` (хранится 5).
- Удаление: `UUID` + UTC `DeletionTime` обязательно в `db.deleted_objects`.

## Слияние (`merge.rs`)

- `DeletedObjects`: `max(DeletionTime)`; зомби удаляется при `DeletionTime >= LastModificationTime`.
- Победитель: позже `LastModificationTime`; при равенстве — лексикографически больший SHA-256 канонического
  содержимого (`entry_content_hash`) — tie-break детерминирован.
- Проигравшая ревизия попадает в `<History>` (дедупликация по `(timestamp, hash)`, сортировка детерминирована).
- Тест `three_peer_convergence_in_any_order` прогоняет 3 порядка синхронизации и сверяет `canonical_fingerprint`.

## Bluetooth (`sync_bt_frame.rs`)

- SPP UUID `a7e3c901-8b42-4d19-9f50-76a4b12e8c01`; кадр `VCBT | ver | opcode | seq u32 BE | len u32 BE | payload ≤ 32 KiB | CRC32`.
- Поверх RFCOMM: X25519 (статический ключ = identity; `cert_sha256 = SHA-256(pubkey)`), HKDF-SHA256,
  XChaCha20-Poly1305 с раздельными ключами направлений и счётчиками; проверка pinning, порядка и replay.

## Медиа-сейф (`media_vault.rs`)

- `.vcm`: 128-байтный заголовок `VCM1`, `FileKey` 32B обёрнут XChaCha20-Poly1305 мастер-ключом
  (AAD = header[0..24] || base_nonce || created_at), `file_base_nonce` 16B, чанки 1 МиБ.
- Nonce чанка = `base_nonce(16) || chunk_index u64 BE`; AAD = `"VCM1" || index u64 BE || is_last u8`.
- `read_range(offset, len)` расшифровывает только нужные чанки, ничего не пишет на диск.
- Лимит 4 ГиБ на файл; `quota_bytes`; Duress-профиль (`open_decoy` / `open_profile(non-"real")`) живёт в
  отдельном каталоге `media-decoy*` и не видит реальный `media-vault/`.
