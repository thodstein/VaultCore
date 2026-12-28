---
name: VaultCore Testing Workflow
description: Какие проверки гонять по зонам VaultCore (core-rust, desktop-win, android-app, browser-ext, browser-importer), известные ловушки Windows/сборки и таймауты
---

# Testing Workflow (VaultCore)

Адаптировано из BodyBuildHealth `testing-workflow`.

## Матрица проверок

| Зона                | Команды                                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `core-rust/`        | `cargo fmt --all -- --check`; `cargo clippy --all-targets --all-features -- -D warnings`; `cargo test --all-features`                                                                 |
| `desktop-win/`      | `pnpm install --frozen-lockfile`; `pnpm run typecheck`; `pnpm run lint`; `pnpm run build`; `src-tauri`: `cargo clippy --all-targets -- -D warnings`, `cargo test`; `pnpm tauri build` |
| `android-app/`      | `./gradlew lint testDebugUnitTest assembleRelease --no-daemon` (в release нужны 4 env `ANDROID_KEYSTORE_*`)                                                                           |
| `browser-ext/`      | `pnpm install --frozen-lockfile`; `pnpm run typecheck`; `pnpm run lint`; `pnpm run build`                                                                                             |
| `browser-importer/` | `go vet ./...`; `go test ./...`; `go build ./...`                                                                                                                                     |
| Policy              | `git ls-files '*.py' '*.pyw'` пусто; `.kdbx` только в `tests/fixtures/`; нет `.jks/.key/.vcm/.vct/.env`                                                                               |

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
- **Кэш uv/pip не нужен:** Python запрещён; любые проверки — только Rust/Go/pnpm/Gradle/PowerShell/Bash.
