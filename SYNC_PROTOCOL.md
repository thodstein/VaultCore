# SYNC_PROTOCOL.md — Контракт мульти-транспортной (Wi-Fi, Bluetooth, Мобильная сеть) и мульти-устройственной синхронизации (v5)

## 1. Общая модель (Zero-Knowledge, Multi-Device, Multi-Transport)
Синхронизация в VaultCore — **полностью автономная (Zero-Knowledge, без сторонних облачных аккаунтов и подписок)**. По любому каналу (Wi-Fi, Bluetooth, 4G/5G) передаются **исключительно зашифрованные файлы `.kdbx`, `.vcm` и `.vct`**, дополнительно защищённые сквозным шифрованием транспорта (mTLS / Noise).

Синхронизация разделена на два логических контура:
1. **Быстрый контур KDBX (`vault.kdbx`):** мгновенный обмен с трехсторонним слиянием и секцией `<DeletedObjects>`.
2. **Инкрементальный контур Медиа-сейфа (`media-vault/`):** дельта-синхронизация зашифрованных `.vcm` и `.vct` блобов по SHA-256 с докачкой (`Range`) и Smart Offload.

---

## 2. Реестр доверенных устройств и режимы выбора («На все» или «По выбору»)

Каждое устройство хранит локальный реестр доверенных узлов `trusted_peers.json`:

```json
{
  "sync_mode": "all",
  "mobile_data_policy": {
    "allow_kdbx_over_cellular": true,
    "allow_media_over_cellular": false,
    "allow_media_over_bluetooth": false
  },
  "peers": [
    {
      "device_id": "win-mechrevo-uuid",
      "device_name": "Ноутбук Mechrevo",
      "platform": "windows",
      "cert_sha256": "HEX_SHA256_CERT_FINGERPRINT",
      "enabled": true,
      "selected": true,
      "transports": {
        "lan_hosts": ["192.168.1.45"],
        "lan_port": 18443,
        "bt_mac": "AA:BB:CC:DD:EE:FF",
        "vpn_host": "10.8.0.2",
        "vpn_port": 18443,
        "iroh_node_id": null
      },
      "sync_vaults": ["personal.kdbx", "work.kdbx"],
      "sync_media": true,
      "last_sync_utc": "2026-12-27T08:00:00Z"
    }
  ],
  "webdav_profiles": [
    {
      "id": "home-router-dav",
      "name": "Домашний роутер / Nextcloud",
      "url": "https://dav.example.org/vaultcore/",
      "enabled": true,
      "sync_vaults": ["personal.kdbx"],
      "sync_media": false
    }
  ]
}
```

### Два режима выбора целевых устройств в UI:
1. **«Синхронизировать со всеми устройствами» (`sync_mode = "all"`):**
   - Оркестратор перебирает все устройства с `enabled = true` (плюс активные WebDAV-профили) и выполняет обмен с каждым доступным узлом, автоматически выбирая самый быстрый канал для каждого пира.
   - Устройства, которые сейчас оффлайн, мягко помечаются статусом «Не в сети (синхронизируется при подключении)» без блокировки остальных.
2. **«Выбрать конкретные устройства» (`sync_mode = "selected"`):**
   - Пользователь отмечает галочками нужные устройства (например, только «Ноутбук Mechrevo» или «Рабочий ПК» + «Планшет»).
   - Для каждого устройства можно индивидуально задать:
     * какие базы Multi-Vault синхронизировать (`sync_vaults`);
     * синхронизировать ли Медиа-сейф (`sync_media`);
     * какие каналы разрешены для данного пира (Wi-Fi / Bluetooth / Мобильная сеть).

### Первичное сопряжение (QR-код со всеми транспортами):
Десктоп или главный смартфон генерирует одноразовый QR-код (TTL = 120 сек):
```json
{
  "v": 3,
  "device_id": "win-mechrevo-uuid",
  "device_name": "Ноутбук Mechrevo",
  "platform": "windows",
  "lan_hosts": ["192.168.1.45"],
  "vpn_host": "10.8.0.2",
  "port": 18443,
  "bt_mac": "AA:BB:CC:DD:EE:FF",
  "cert_sha256": "HEX_SHA256_OF_SERVER_DER_CERT",
  "pair_token": "32_BYTE_RANDOM_BASE64URL",
  "vault_uuid": "kdbx-root-uuid"
}
```
Сопряжение может пройти по Wi-Fi (`POST /api/v1/pair`) **или напрямую по Bluetooth**, сразу обмениваясь отпечатками сертификатов (`cert_sha256`) для последующей взаимной аутентификации (pinning).

---

## 3. Матрица 3 основных транспортов и Smart Transport Fallback

При запуске синхронизации с устройством `Peer` оркестратор в `core-rust` автоматически проверяет каналы по приоритету скорости (либо использует выбранный пользователем вручную канал):

| Приоритет | Транспорт | Когда работает | Протокол и шифрование | Политика для KDBX и Медиа-сейфа |
| :---: | :--- | :--- | :--- | :--- |
| **1** | **Wi-Fi (LAN / Hotspot / Wi-Fi Direct)** | Одна сеть Wi-Fi или точка доступа телефона | mDNS `_vaultcore._tcp.local.` + HTTPS mTLS (порт `18443`, ECDSA P-256 pinning) | Полная синхронизация: `vault.kdbx` + дельта-синхронизация больших видео `.vcm` |
| **2** | **Bluetooth (RFCOMM / SPP)** | В дороге, без интернета и без общего Wi-Fi роутера | Android `BluetoothSocket` ↔ Windows Win32 Winsock `AF_BTH` / `BTHPROTO_RFCOMM` (SPP UUID `a7e3c901-8b42-4d19-9f50-76a4b12e8c01`) + прикладное E2E (Noise / TLS 1.3 over stream с pinning `cert_sha256`) | По умолчанию: `vault.kdbx` (0.5–3 сек) + превью `.vct`. Тяжёлые `.vcm` видео — только по явному подтверждению пользователя |
| **3** | **Мобильная сеть (4G/5G / Интернет)** | Телефон и ПК далеко друг от друга (за NAT / CGNAT) | **A)** Прямой mTLS через VPN/Mesh (`vpn_host:18443`: WireGuard / AmneziaWG / Tailscale); **B)** Асинхронный WebDAV (работает при выключенном ПК); **C)** P2P QUIC NAT-traversal (`iroh`, v1.2+) | По умолчанию: `vault.kdbx` **разрешён** (десятки КБ); Медиа-сейф **выключен** (включается вручную) |
| **4 (Резерв)** | **USB (ADB) / Syncthing / OTG** | Кабель USB-C или доверенная флешка | `adb reverse tcp:18443 tcp:18443` (тот же mTLS REST API) / FileWatcher / SHA-256 зеркало | Полная синхронизация KDBX и Медиа-сейфа |

---

## 4. Спецификация транспорта Wi-Fi / VPN (HTTPS + mTLS REST API)

### 4.1. Контур паролей (`vault.kdbx`)
| Метод и путь | Назначение | Заголовки / Тело | Ответ |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/status?vault={id}` | Метаданные базы KDBX | — | `200 OK`: `{ "vault_uuid", "etag_sha256", "size_bytes", "last_modified_utc", "schema_version": 3 }` |
| `GET /api/v1/pull?vault={id}` | Скачивание `vault.kdbx` | Опц. `If-None-Match: <etag>` | `200 OK` (`application/octet-stream` + `ETag`) или `304` |
| `POST /api/v1/push?vault={id}` | Загрузка `vault.kdbx` под Mutex Lock | `If-Match: <expected_etag>` | `200 OK` (`new_etag`) или `409 Conflict` → клиент делает `pull` + локальный `merge` + повторный `push` |

### 4.2. Контур Медиа-сейфа (`media-vault/`) — дельта-синхронизация с докачкой
| Метод и путь | Назначение | Поддержка докачки | Ответ |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/media/manifest` | Список блобов: `[{ "id", "kind": "vcm|vct", "size_bytes", "sha256", "deleted_at" }]` | — | `200 OK` JSON |
| `GET /api/v1/media/blob/{id}` | Скачивание отсутствующего `.vcm` / `.vct` | **Да (`Range: bytes=N-`)** | `200 OK` или `206 Partial Content` |
| `PUT /api/v1/media/blob/{id}` | Загрузка нового `.vcm` / `.vct` | **Да (`Content-Range` / `Upload-Offset`)** | `201 Created` / `200 OK` после сверки `X-Content-SHA256` |
| `DELETE /api/v1/media/blob/{id}` | Пометка tombstone (без «воскрешения») | — | `204 No Content` |

---

## 5. Спецификация Bluetooth RFCOMM транспорта (без Wi-Fi и интернета)
- **SPP Service UUID:** `a7e3c901-8b42-4d19-9f50-76a4b12e8c01` (имя SDP-сервиса: `VaultCoreSync`).
- **Защита поверх Bluetooth (Zero-Trust к стеку BT ОС):** сразу после открытия RFCOMM-сокета выполняется прикладное рукопожатие (Noise `XX` с верификацией статических ключей / TLS 1.3 поверх байтового потока с проверкой `cert_sha256`).
- **Бинарный фрейминг (в `core-rust/src/sync_bt_frame.rs`):**
  - `[Magic "VCBT" (4B)] [Version (1B)] [Opcode (1B)] [SeqNo (4B)] [PayloadLen (4B)] [Payload (<= 32 KiB)] [CRC32 (4B)]`
  - Поддерживаемые `Opcode`: `HELLO`, `PAIR`, `STATUS`, `PULL_REQ`, `PULL_CHUNK`, `PUSH_INIT`, `PUSH_CHUNK`, `PUSH_COMMIT`, `MEDIA_MANIFEST`, `MEDIA_BLOB_RANGE`, `ACK`, `ERR`.
- **Платформенная реализация:**
  - **Android:** `BluetoothAdapter.listenUsingRfcommWithServiceRecord` / `createRfcommSocketToServiceRecord` (работает на чистом Android и Huawei EMUI/HarmonyOS без GMS).
  - **Windows (Rust в `desktop-win`):** нативные вызовы Win32 Winsock `AF_BTH` / `BTHPROTO_RFCOMM` + `WSASetServiceW` для регистрации SDP-записи.

---

## 6. Алгоритм слияния `vault.kdbx` и сходимость на нескольких устройствах (Multi-Peer Convergence)
1. **Объединение `<DeletedObjects>`:** `DeletedMap[UUID] = max(DeletionTime_A, DeletionTime_B)`.
2. **Защита от зомби-записей:** если `UUID` есть в `DeletedMap` и `DeletedMap[UUID] >= Entry.LastModificationTime`, запись удаляется окончательно.
3. **Детерминированный merge по `UUID`:** побеждает запись с более поздним `LastModificationTime`, а проигравшая версия сохраняется в `<History>` (с дедупликацией по timestamp).
4. **Группы, иконки, вложения:** объединяются по UUID/хэшу; перемещение группы выигрывает по `LocationChanged`.
5. **Свойство сходимости (CRDT-like Convergence):** в каком бы порядке ни синхронизировались устройства (например, Телефон 1 ↔ ПК по Bluetooth → ПК ↔ Телефон 2 по Wi-Fi → Телефон 1 ↔ Рабочий ПК через мобильную сеть/WebDAV), итоговая база на всех устройствах детерминированно сходится к одному и тому же консистентному состоянию без потерь.
6. **Атомарная запись:** `vault.kdbx.tmp` → проверка заголовка + HMAC → атомарный rename + локальный бэкап перед каждой синхронизацией.

---

## 7. P2P QUIC (`iroh`) — Android-клиент и Windows-узел

- Узел (сервер) работает в `desktop-win/src-tauri/src/p2p_iroh.rs`: `Endpoint` с ALPN `vaultcore/p2p/1`, Ed25519 `node_id` хранится в `transports.iroh_node_id` записи устройства; соединения с неподтверждённым `node_id` закрываются.
- Кадрирование поверх QUIC bi-stream: запрос `[u32 BE len][JSON {method,target,headers}]` + `[u32 BE len][body]`; ответ `[u32 BE len][JSON {status,headers:[[k,v],...]}]` + `[u32 BE len][body]`.
- Клиент: `core-rust/src/p2p_client.rs` (iroh 1.7, `tls-ring`) с UniFFI-функциями `p2p_generate_secret`, `p2p_node_id`, `p2p_client_open` / `p2p_client_request` / `p2p_client_close`. Используется Android-приложением (`sync/IrohClient.kt`, ветка `P2P_QUIC` в `SyncEngine`) и доступен как Rust API.
- Политика трафика: `P2P_QUIC` относится к мобильным транспортам (`isCellular`), поэтому медиа по нему разрешено только при `allow_media_over_cellular = true`; KDBX — по умолчанию. Учитываются `allowed_transports` устройства и общий `selectTransport` (Wi-Fi → Bluetooth → VPN → WebDAV → P2P QUIC).
- Один запрос — одно QUIC-соединение (connect → open_bi → запрос/ответ → close), таймаут 60 с; идентичность Android хранится в приватном хранилище приложения и вносится в `trusted_peers.json` ПК как `iroh_node_id`.
