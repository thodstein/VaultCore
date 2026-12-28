# RELEASING_SECRETS.md — Настройка ключей подписи и GitHub Secrets для VaultCore

Чтобы автообновление на **Android** (APK) и **Windows** (Tauri Updater) работало без потери данных и без ошибок проверки подписи, репозиторий **публичный**, а все приватные ключи подписи хранятся **исключительно в GitHub Secrets**.

---

## 1. Почему постоянный ключ подписи критичен
- **Android:** ОС проверяет цифровую подпись APK при каждом обновлении. Если потерять `vaultcore-release.jks` и сгенерировать новый, Android **запретит обновление поверх установленного приложения** — придётся удалять VaultCore вместе с локальным хранилищем.
- **Windows (Tauri Updater):** перед установкой клиент сверяет подпись скачанного инсталлятора с публичным ключом `pubkey`, вшитым в `tauri.conf.json`.

---

## 2. Какие 6 секретов используются в `.github/workflows/release.yml`

| Имя секрета в GitHub | Платформа | Назначение |
| :--- | :--- | :--- |
| `ANDROID_KEYSTORE_BASE64` | Android | Файл `vaultcore-release.jks`, закодированный в Base64 |
| `ANDROID_KEYSTORE_PASSWORD` | Android | Пароль к хранилищу ключей (`storePassword`) |
| `ANDROID_KEY_ALIAS` | Android | Псевдоним ключа (`vaultcore`) |
| `ANDROID_KEY_PASSWORD` | Android | Пароль к приватному ключу (`keyPassword`) |
| `TAURI_SIGNING_PRIVATE_KEY` | Windows | Содержимое приватного ключа Ed25519 Tauri Updater |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | Windows | Пароль от приватного ключа Tauri Updater |

> **Что безопасно хранить в публичном коде:** только публичный ключ Tauri (`vaultcore-tauri.key.pub`) внутри `desktop-win/src-tauri/tauri.conf.json` → `plugins.updater.pubkey`.

---

## 3. Автоматическая настройка за 1 минуту (PowerShell, 0 Python)

1. Убедитесь, что установлены **JDK 17/21** (`keytool`) и **GitHub CLI (`gh`)**.
2. Авторизуйтесь и создайте публичный репозиторий (если ещё не создан):
   ```powershell
   gh auth login
   gh repo create VaultCore --public
   ```
3. Запустите скрипт из корня проекта:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-release-keys.ps1 -Repo "thodstein/VaultCore"
   ```
4. Вставьте выведенный публичный ключ в `desktop-win/src-tauri/tauri.conf.json`:
   ```json
   {
     "bundle": {
       "createUpdaterArtifacts": true
     },
     "plugins": {
       "updater": {
         "pubkey": "ВСТАВИТЬ_ПУБЛИЧНЫЙ_КЛЮЧ_ИЗ_ВЫВОДА_СКРИПТА",
         "endpoints": [
           "https://github.com/thodstein/VaultCore/releases/latest/download/latest.json"
         ]
       }
     }
   }
   ```
5. Скопируйте `%USERPROFILE%\VaultCore_Release_Secrets_BACKUP\` на офлайн-флешку.

---

## 4. Выпуск нового релиза (триггер `.github/workflows/release.yml`)
```powershell
git tag v1.0.0
git push origin v1.0.0
```
Workflow автоматически:
1. Проверит политику Zero-Python и Zero-Secrets;
2. Соберёт `core-rust` через `cargo-ndk` и подпишет `VaultCore-1.0.0-android-universal.apk` постоянным Keystore;
3. Соберёт и подпишет Windows MSI/NSIS инсталляторы через Tauri 2;
4. Сформирует единый манифест **`latest.json`** (совместимый с Tauri Updater и Android Updater) и `SHA256SUMS.txt` на чистом `jq` без Python;
5. Опубликует релиз во вкладке **Releases**.
