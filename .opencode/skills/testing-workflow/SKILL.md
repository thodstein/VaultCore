---
name: VaultCore Testing Workflow
description: Какие проверки гонять по зонам VaultCore (core-rust, desktop-win, android-app, browser-ext, browser-importer), известные ловушки Windows/сборки и таймауты
---

# Testing Workflow (VaultCore)

Адаптировано из BodyBuildHealth `testing-workflow`.

## Матрица проверок

| Зона                | Команды                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `core-rust/`        | `cargo fmt --all -- --check`; `cargo clippy --all-targets --all-features -- -D warnings`; `cargo test --all-features` (включая `p2p_client` loopback, `ssh_agent`, `gpg_agent`, `audit`, `domain`, `totp`) |
| `desktop-win/`      | `pnpm install --frozen-lockfile`; `pnpm run typecheck`; `pnpm run lint`; `pnpm run build`; `src-tauri`: `cargo clippy --all-targets -- -D warnings`, `cargo test` (включая named-pipe тесты `agent_server`); `pnpm tauri build` |
| `android-app/`      | `./gradlew lint testDebugUnitTest assembleRelease --no-daemon` (в release нужны 4 env `ANDROID_KEYSTORE_*`)                                                                           |
| `browser-ext/`      | `pnpm install --frozen-lockfile`; `pnpm run typecheck`; `pnpm run lint`; `pnpm test`; `pnpm run build`                                                                               |
| `browser-importer/` | `go vet ./...`; `go test ./...`; `go build ./...`                                                                                                                                     |
| Policy              | 0 секретов (`.kdbx` только в `tests/fixtures/`; нет `.jks/.key/.vcm/.vct/.env`); `python tools/upstream/sync_upstream.py --check`; Python разрешён |

## Ловушки (доказано на этом окружении)

- **Windows + Android:** `ANDROID_HOME`/`ANDROID_SDK_ROOT` по умолчанию не заданы — SDK лежит в
  `C:\Users\<user>\AppData\Local\Android\Sdk` (NDK 28.2 / 30.0, build-tools 35/36). Для `cargo ndk` задать
  `ANDROID_HOME` и `NDK_HOME` (или `ANDROID_NDK_HOME`) в сессии.
- **JDK:** `JAVA_HOME=D:\tools\jdk-21`; Gradle wrapper качать не нужно, если установлен `gradle` — но в CI
  используется `./gradlew`, который должен лежать в `android-app/`.
- **Node 24 + pnpm 9:** `pnpm install --frozen-lockfile` требует закоммиченный `pnpm-lock.yaml`.
- **Rust-крейт `keepass 0.18.11`:** сохраняет только KDBX 4.x; для чтения 4.0/4.1 достаточно `Database::open`,
  запись — `Database::save` с `DatabaseKey` (пароль + `with_keyfile`). `DeletedObjects` — публичное поле
  `db.deleted_objects: HashMap<Uuid, Option<NaiveDateTime>>`.
- **`cargo clippy --all-targets --all-features`** включает `cli`-фичу UniFFI (`uniffi-bindgen` бинарь); без неё
  `cargo run --bin uniffi-bindgen` не соберётся.
- **Тесты, зависящие от времени:** KDBX хранит время с точностью до секунды; для детерминированных тестов
  merge используйте `Vault::set_clock_override` / `create_entry_at` / `update_entry_at`.
- **Python:** разрешён для служебных скриптов/инструментов и проверок (например `python tools/upstream/sync_upstream.py --check`); проверки кода — Rust/Go/pnpm/Gradle/PowerShell/Bash.
- **iroh на Android:** `cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 --platform 29 -o ..\android-app\app\src\main\jniLibs build --release` после добавления `iroh` холодно собирается 10–25 мин и требует памяти; на 8 ГБ запускать последовательно (`CARGO_BUILD_JOBS=1..2`, `--max-workers=1`), не параллелить с Gradle. Тест loopback в `core-rust/src/p2p_client.rs` офлайн (`presets::Minimal` + `127.0.0.1:0`).
- **SSH/GPG-агенты:** `desktop-win` тесты создают реальные named pipes; для ручной проверки SSH — `ssh-add -L` при запущенном агенте (pipe `\\.\pipe\openssh-ssh-agent` или `vaultcore-ssh-agent`). Keygrip Ed25519/RSA сверены с GnuPG 2.4.9 (векторы в `gpg_agent` тестах).
