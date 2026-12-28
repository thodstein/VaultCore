---
name: VaultCore Sync Protocol
description: Контракт синхронизации - trusted_peers.json, режимы all/selected, Smart Transport Fallback Wi-Fi -> Bluetooth -> Мобильная сеть, порт 18443, mDNS, WebDAV, раздельные тумблеры трафика
---

# VaultCore Sync Protocol

Источник истины — `SYNC_PROTOCOL.md`; реализация реестра устройств — `core-rust/src/sync_peers.rs`.

## Модель

- По любому каналу передаются только зашифрованные `.kdbx`, `.vcm`, `.vct` (+ mTLS/Noise поверх).
- `trusted_peers.json`: `sync_mode` (`all` | `selected`), `mobile_data_policy`, `peers[]`, `webdav_profiles[]`.
- Действующие устройства: `enabled && (mode == all || selected)`.
- Индивидуальные правила: `sync_vaults` (пусто = все базы), `sync_media`, `allowed_transports` (пусто = все).
- Политика по умолчанию: KDBX по мобильной сети — ВКЛ; медиа по мобильной сети — ВЫКЛ; медиа по Bluetooth — ВЫКЛ.
- `select_transport(forced=...)` проверяет политику и доступность; для медиа по BT/мобильной сети без разрешения — ошибка.
- Приоритет авто: `Wi-Fi` (mDNS `_vaultcore._tcp.local.`, порт 18443) → `Bluetooth` (RFCOMM) → `MobileVpn` → `WebDav` → `P2pQuic`.

## Wi-Fi/VPN REST (mTLS)

- `GET /api/v1/status?vault=`, `GET /api/v1/pull?vault=` (`If-None-Match`, 304), `POST /api/v1/push?vault=` (`If-Match`, 409 → pull+merge+retry).
- Медиа: `GET /api/v1/media/manifest`, `GET/PUT/DELETE /api/v1/media/blob/{id}` (`Range`, `Content-Range`, `X-Content-SHA256`).
- Сопряжение: QR JSON v3 с `cert_sha256`, `pair_token` (TTL 120 c), `lan_hosts`, `vpn_host`, `bt_mac`.

## Проверки

- `cargo test -p core-rust sync_peers` — fallback, политика медиа, режимы all/selected.
- `cargo test -p core-rust sync_bt_frame` — фрейминг, CRC, pinning, tamper/replay.
