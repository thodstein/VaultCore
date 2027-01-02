---
name: Professional App Quality (VaultCore)
description: Definition of Done и quality gates для VaultCore - доказательства, ноль заглушек, реальные проверки сборки/тестов, безопасность по умолчанию
---

# Professional App Quality (VaultCore)

Адаптировано из BodyBuildHealth `professional-quality`.

## Definition of Done

1. Критерии приёмки этапа выполнены и подтверждены командами (лог, exit code, артефакт).
2. Изменения в каноническом источнике; нет дублирующей логики в UI/ядре.
3. Покрыты happy path, ошибки, пустые состояния, offline-поведение; негативные тесты (tamper, replay, неверный пароль).
4. Ошибки не проглатываются: `Result` → пользователю понятное сообщение; никаких `unwrap()` на входных данных.
5. Безопасность по умолчанию: секреты только в `Zeroizing`, экраны защищены (`FLAG_SECURE`/`WDA_EXCLUDEFROMCAPTURE`),
   буфер обмена очищается, телеметрии и сети без явного действия нет.
6. Нет секретов в git (policy-guard), нет `.kdbx` вне `tests/fixtures/`; Python разрешён для служебных скриптов и инструментов.
7. Diff просмотрен: нет отладочных print, закомментированного кода, TODO вместо реализации.

## Гейты

- `core-rust`: fmt + clippy `-D warnings` + `cargo test --all-features`.
- `desktop-win`: `pnpm typecheck && pnpm lint && cargo clippy -- -D warnings && pnpm tauri build`.
- `android-app`: `./gradlew lint testDebugUnitTest assembleRelease`.
- `browser-ext`: `pnpm typecheck && pnpm lint && pnpm build`.
- `browser-importer`: `go vet ./... && go test ./... && go build`.
