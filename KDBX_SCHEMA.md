# KDBX_SCHEMA.md — Единая схема полей KDBX 4.1 для VaultCore (v5)

Чтобы база `vault.kdbx` на 100% открывалась и корректно редактировалась в **VaultCore (Android/Windows)**, **KeePassXC** и **KeePassDX**, все стандартные и кастомные атрибуты должны строго следовать этой схеме.

## 1. Общие правила формата KDBX 4.1

- **Шифр контейнера:** `AES-256-CBC` (UUID `31C1F2E6-BF71-4350-BE58-05216AFC5AFF`) или `ChaCha20` (UUID `D6038A2B-8B6F-4CB5-A524-339A31DBB59A`).
- **Целостность:** стандартный блочный `HMAC-SHA256` (KDBX 4.x).
- **KDF:** `Argon2id` (UUID `9E298B19-56DB-4773-B23D-FC3EC6F0A1E6`). Стартовые параметры: `Memory = 64 MiB`, `Iterations = 3`, `Parallelism = 4`.
- **Защита в RAM (`ProtectInMemory="True"`):** обязательна для `Password`, `otp`, `KPEX_PASSKEY_PRIVATE_KEY_PEM`, `VaultCore.Card.Number`, `VaultCore.Card.CVV`, `VaultCore.Card.PIN`, `VaultCore.SSH.PrivateKey`, `VaultCore.SSH.Passphrase`, `VaultCore.GPG.PrivateKey`, `VaultCore.GPG.Passphrase`, `VaultCore.Note.SeedPhrase`, `VaultCore.MediaVault.MasterKey`.
- **Удаление:** при окончательном удалении записи её `UUID` и UTC-время `DeletionTime` **обязательно** записываются в `<DeletedObjects>`.

---

## 2. Таблица типов записей и имен полей

### 2.1. Логин / Аккаунт (`VaultCore.Type = "login"` или поле отсутствует)

| Имя поля в KDBX                 | ProtectInMemory | Назначение и совместимость                                         |
| :------------------------------ | :-------------: | :----------------------------------------------------------------- |
| `Title`                         |       Нет       | Название сервиса                                                   |
| `UserName`                      |       Нет       | Логин / Email / Телефон                                            |
| `Password`                      |     **Да**      | Пароль                                                             |
| `URL`                           |       Нет       | Основной URL (`https://...`)                                       |
| `KP2A_URL_1`, `KP2A_URL_2`, ... |       Нет       | Дополнительные домены                                              |
| `URL_1`, `URL_2`, ...           |       Нет       | Дополнительные URL (совместимость KeePassDX)                       |
| `VaultCore.UriMatch`, `VaultCore.UriMatch.<N>` | Нет | Режим сопоставления URL: `0`/domain, `1`/host, `2`/starts_with, `3`/exact, `4`/regex, `5`/never |
| `AndroidApp`                    |       Нет       | Пакет приложения `androidapp://package.name` (`AndroidApp_1`, ...) |
| `AndroidApp Signature`          |       Нет       | SHA-256 сертификата подписи APK (base64url без `=` или hex; несколько — через `##SIG##`) |
| `otp`                           |     **Да**      | URI `otpauth://totp/...`, `otpauth://hotp/...` или `steam://...`   |
| `TimeOtp-Secret-Base32` / `-Hex` / `-Base64` / `TimeOtp-Secret` | **Да** | Секрет TOTP KeePass 2.47+; при пустом `otp` синтезируется `otpauth://`-URI |
| `TimeOtp-Period`, `TimeOtp-Length`, `TimeOtp-Algorithm` | Нет | Период (30), число цифр (6), алгоритм (`HMAC-SHA-1/256/512` или XML-dsig URI) |
| `Notes`                         |       Нет       | Заметки (Markdown)                                                 |
| `VaultCore.Pinned`              |       Нет       | `"true"` / `"false"`                                               |
| `VaultCore.PasswordRules`       |       Нет       | JSON правил генерации пароля под сайт                              |
| `VaultCore.ChangePasswordUrl`   |       Нет       | Ссылка на страницу смены пароля                                    |
| `VaultCore.LastUsed`            |       Нет       | ISO-8601 UTC timestamp                                             |

### 2.2. Passkey / WebAuthn (стандарт KeePassXC)

| Имя поля в KDBX                | ProtectInMemory | Назначение                   |
| :----------------------------- | :-------------: | :--------------------------- |
| `KPEX_PASSKEY_CREDENTIAL_ID`   |       Нет       | Base64URL Credential ID      |
| `KPEX_PASSKEY_PRIVATE_KEY_PEM` |     **Да**      | Приватный ключ в PEM-формате |
| `KPEX_PASSKEY_RELYING_PARTY`   |       Нет       | Relying Party ID (домен)     |
| `KPEX_PASSKEY_USERNAME`        |       Нет       | Имя пользователя Passkey     |
| `KPEX_PASSKEY_USER_HANDLE`     |       Нет       | Base64URL User Handle        |

### 2.3. Банковская карта (`VaultCore.Type = "card"`)

| Имя поля в KDBX           | ProtectInMemory | Назначение                                       |
| :------------------------ | :-------------: | :----------------------------------------------- |
| `Title`                   |       Нет       | Название карты                                   |
| `VaultCore.Card.Number`   |     **Да**      | Номер карты (только цифры, валидируется по Луну) |
| `VaultCore.Card.Holder`   |       Нет       | Имя держателя                                    |
| `VaultCore.Card.ExpMonth` |       Нет       | Месяц (`01`–`12`)                                |
| `VaultCore.Card.ExpYear`  |       Нет       | Год (`YYYY`)                                     |
| `VaultCore.Card.CVV`      |     **Да**      | CVV / CVC                                        |
| `VaultCore.Card.PIN`      |     **Да**      | ПИН-код                                          |
| `VaultCore.Card.Bank`     |       Нет       | Название банка / реквизиты                       |

### 2.4. Документы РФ (`VaultCore.Type = "document"`)

| Имя поля в KDBX            | ProtectInMemory | Назначение                                                                                           |
| :------------------------- | :-------------: | :--------------------------------------------------------------------------------------------------- |
| `VaultCore.Doc.SubType`    |       Нет       | `passport_rf`, `intl_passport`, `snils`, `inn`, `oms`, `driver_license`, `bank_requisites`, `custom` |
| `VaultCore.Doc.Series`     |       Нет       | Серия                                                                                                |
| `VaultCore.Doc.Number`     |     **Да**      | Номер                                                                                                |
| `VaultCore.Doc.IssueDate`  |       Нет       | Дата выдачи (`YYYY-MM-DD`)                                                                           |
| `VaultCore.Doc.IssuerCode` |       Нет       | Код подразделения                                                                                    |
| `VaultCore.Doc.IssuerName` |       Нет       | Кем выдан                                                                                            |
| `VaultCore.Doc.FullName`   |       Нет       | ФИО                                                                                                  |
| `VaultCore.Doc.ExtraJson`  |     **Да**      | Дополнительные поля (MRZ, БИК, корр. счет, категории ВУ)                                             |

### 2.5. Wi-Fi сеть (`VaultCore.Type = "wifi"`)

| Имя поля в KDBX           | ProtectInMemory | Назначение                     |
| :------------------------ | :-------------: | :----------------------------- |
| `VaultCore.Wifi.SSID`     |       Нет       | Имя сети                       |
| `Password`                |     **Да**      | Пароль Wi-Fi                   |
| `VaultCore.Wifi.AuthType` |       Нет       | `WPA`, `WPA3`, `WEP`, `nopass` |
| `VaultCore.Wifi.Hidden`   |       Нет       | `"true"` / `"false"`           |

### 2.6. SSH / GPG ключи

**SSH** (`VaultCore.Type = "ssh_key"`):

| Имя поля в KDBX            | ProtectInMemory | Назначение |
| :------------------------- | :-------------: | :--------- |
| `VaultCore.SSH.PublicKey`  |       Нет       | Открытый ключ |
| `VaultCore.SSH.PrivateKey` |     **Да**      | Закрытый ключ OpenSSH (Ed25519/ECDSA/RSA, в т.ч. зашифрованный) |
| `VaultCore.SSH.Passphrase` |     **Да**      | Парольная фраза |
| `VaultCore.SSH.AutoLoad`   |       Нет       | `"true"` (по умолчанию) / `"false"` — отдавать ли ключ SSH-агенту |

**GPG** (`VaultCore.Type = "gpg_key"`):

| Имя поля в KDBX | ProtectInMemory | Назначение |
| :--- | :---: | :--- |
| `VaultCore.GPG.PublicKey` | Нет | Открытый ключ (для справки/экспорта) |
| `VaultCore.GPG.PrivateKey` | **Да** | Приватный ключ OpenSSH, PKCS#1/PKCS#8 PEM (RSA или Ed25519) |
| `VaultCore.GPG.Passphrase` | **Да** | Парольная фраза (для OpenSSH-формата) |
| `VaultCore.GPG.Keygrip` | Нет | Опциональное переопределение keygrip (40 hex); по умолчанию — как в libgcrypt |
| `VaultCore.GPG.AutoLoad` | Нет | `"true"` (по умолчанию) / `"false"` — отдавать ли ключ GPG-агенту |

### 2.7. Защищенная заметка (`VaultCore.Type = "note"`)

| Имя поля в KDBX             |   ProtectInMemory    | Назначение                                                 |
| :-------------------------- | :------------------: | :--------------------------------------------------------- |
| `Title`                     |         Нет          | Заголовок                                                  |
| `Notes`                     | **Да** (опционально) | Markdown-текст, чек-листы recovery-кодов                   |
| `VaultCore.Note.SubType`    |         Нет          | `markdown`, `recovery_codes`, `seed_phrase`, `license_key` |
| `VaultCore.Note.SeedPhrase` |        **Да**        | BIP-39 фраза (12/24 слова)                                 |

### 2.8. Служебная запись привязки Медиа-сейфа (`VaultCore.Type = "media_vault_config"`)

Хранится в скрытой/служебной группе `VaultCore System` внутри `vault.kdbx` (у ложной Duress-базы — свой отдельный `Id` и свой отдельный пустой каталог):

| Имя поля в KDBX                      | ProtectInMemory | Назначение                                                                       |
| :----------------------------------- | :-------------: | :------------------------------------------------------------------------------- |
| `VaultCore.MediaVault.Id`            |       Нет       | UUID привязанного каталога `media-vault/`                                        |
| `VaultCore.MediaVault.MasterKey`     |     **Да**      | 32-байтный случайный ключ (Base64) для расшифровки File Keys                     |
| `VaultCore.MediaVault.IndexRef`      |       Нет       | UUID зашифрованного индекс-файла альбомов/тегов/состояния выгрузки (`offloaded`) |
| `VaultCore.MediaVault.MaxFileSizeMb` |       Нет       | Лимит одного файла в МБ (по умолчанию `4096` = 4 ГБ)                             |
| `VaultCore.MediaVault.QuotaGb`       |       Нет       | Пользовательская квота в ГБ (`0` = без ограничений, только объем диска)          |

---

## 3. Вложения KDBX (Binaries) vs Медиа-сейф

- **Мелкие сканы/ключи в KDBX:** жесткий лимит **10 МБ на файл**, предупреждение при общем размере `vault.kdbx > 25 МБ`, опциональное сжатие фото в WebP.
- **Тяжелые фото и видео:** автоматически маршрутизируются в **Медиа-сейф (`media-vault/`)** — лимит до **4 ГБ на один файл** (см. `OCR_AND_MEDIA_VAULT_SPEC.md`).
