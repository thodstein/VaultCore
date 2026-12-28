---
name: VaultCore Release (APK + Windows + latest.json)
description: Release VaultCore via GitHub Actions (release.yml) - signed APK, signed Tauri MSI/NSIS, SHA256SUMS.txt, latest.json; 6 signing secrets and version rules
---

# VaultCore Release

Адаптировано из BodyBuildHealth `apk-release` под VaultCore (`release.yml`, `RELEASING_SECRETS.md`).

## Факты

- Репозиторий **публичный**; все 6 ключей подписи — только в GitHub Secrets:
  `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`,
  `TAURI_SIGNING_PRIVATE_KEY`, `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`.
- Публичный ключ Tauri (`tauri.conf.json → plugins.updater.pubkey`) — не секрет; генерируется
  `scripts/setup-release-keys.ps1` (PowerShell, 0 Python), бэкап ключей — в `%USERPROFILE%\VaultCore_Release_Secrets_BACKUP\`
  (никогда не коммитить; паттерн `*SECRETS_BACKUP*` в policy-guard).
- Триггер релиза: тег `v*.*.*` (например `v1.0.0-rc.1` или `v1.0.0`) или `workflow_dispatch` с `tag`.
- `release.yml` собирает:
  - `VaultCore-<version>-android-universal.apk` (через `cargo ndk` + Gradle `assembleRelease` с env-подписью);
  - Windows MSI/NSIS + `.sig` Tauri Updater (`bundle.createUpdaterArtifacts: true`);
  - `latest.json` (`version`, `notes`, `pub_date`, `platforms.windows-x86_64{signature,url,sha256}`,
    `platforms.android-universal{url,sha256,size_bytes,min_sdk:29}`);
  - `SHA256SUMS.txt`.
- `build-windows` мягко пропускается, если `desktop-win/package.json` ещё не существует (Android-first).
- `build-android` падает рано, если нет `ANDROID_KEYSTORE_BASE64` или `android-app/gradlew`.
- APK подписывается v2/v3 (нет `META-INF/*.RSA`): проверять `apksigner verify --print-certs`, не `keytool -jarfile`.

## Как выпускать

1. Прогнать локальные ворота: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings`,
   `cargo test --all-features` (в `core-rust/`), затем проверки своего модуля (см. `testing-workflow`).
2. Убедиться, что в git нет `.kdbx` вне `tests/fixtures/`, `.jks`, `.key`, `.vcm`, `.vct`, `.env`.
3. `git tag v1.0.0-rc.1 && git push origin v1.0.0-rc.1` → дождаться workflow → проверить Release:
   APK + MSI/NSIS + `latest.json` + `SHA256SUMS.txt`.

## Правила версий

- `core-rust/Cargo.toml` и `android-app` versionName/versionCode берутся из тега (`vX.Y.Z` → X.Y.Z).
- versionCode = `major*1e6 + minor*1e3 + patch` (не уменьшать).
- Тестовый прогон: `v1.0.0-rc.1` не должен публиковаться как стабильный; финальный — `v1.0.0`.
