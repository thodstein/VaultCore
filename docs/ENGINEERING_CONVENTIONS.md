# Инженерные соглашения VaultCore (адаптировано из BodyBuildHealth)

Источник: публичный репозиторий https://github.com/thodstein/BodyBuildHealth (изучен на Этапе 0: `AGENTS.md`, `.opencode/skills/*`, `.opencode/commands/*`, `.github/workflows/*`, `tools/he-verify`, `vitest.config.ts`).

## Что перенесено и как адаптировано

| Паттерн BodyBuildHealth                                                          | Как применено в VaultCore                                                                                                                                                                           |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Короткий `AGENTS.md` + подробные навыки в `.opencode/skills/<id>/SKILL.md`       | `AGENTS.md` (жёсткие правила) + `.opencode/skills/`: `vaultcore-core`, `sync-protocol`, `ocr-media-vault`, `testing-workflow`, `apk-release`, `professional-quality`, `self-learning`               |
| Нативная проверка политик без Node/Python (`tools/he-verify` на Rust)            | `policy-guard` в `.github/workflows/ci.yml`: `git ls-files` на Python/секреты; `cargo fmt/clippy/test/audit`; в перспективе `tools/vc-verify` (Rust) для локальных guard-проверок                   |
| Никаких заглушек и «честный» DoD: каждая проверка подтверждается логом/exit code | `professional-quality/SKILL.md`; фикстура `tests/fixtures/test_vault.kdbx` генерируется Rust-утилитой и проверяется интеграционными тестами                                                         |
| Скилы как документация решений и ловушек (evidence-based)                        | `docs/AGENTS-MEMORY.md` + `.opencode/skills/testing-workflow/SKILL.md` (ловушки Windows/NDK/keepass)                                                                                                |
| Осторожность с секретами: ключи только в GitHub Secrets, бэкап вне репозитория   | `RELEASING_SECRETS.md`, `scripts/setup-release-keys.ps1`, паттерны `.gitignore` (`*.kdbx` кроме `tests/fixtures`, `*.vcm`, `*.vct`, `*.jks`, `*.key`, `.env*`, `*SECRETS_BACKUP*`) и `policy-guard` |
| Разделение релизных единиц и «Android-first» при блокировках Windows             | `desktop-win` мягко пропускается `release.yml`, если ещё не готов; `android-app` — главный приоритет; `browser-importer` — отдельный опциональный Go-модуль (Уровень 1B), не входит в MSI           |
| Проверки по зонам (type-check, целевые тесты, визуальные маркеры APK)            | Матрица `testing-workflow/SKILL.md`: Rust/Go/Gradle/pnpm по каталогам                                                                                                                               |
| `/max` — режим максимального выполнения с проверками до зелёного                 | Этапы `STAGE_PROMPTS.md` выполняются с прогоном всех ворот; отчёт содержит реальные результаты команд                                                                                               |
| Skills с `name`/`description` во frontmatter                                     | Все `.opencode/skills/*/SKILL.md` оформлены по тому же формату                                                                                                                                      |

## Специфичные для VaultCore ограничения (усилены относительно BodyBuildHealth)

- **0 Python** в любом виде (включая CI-скрипты и вспомогательные утилиты).
- **0 секретов** в коде и истории Git; реальные `.kdbx` запрещены вне `tests/fixtures/`.
- **Zero-Knowledge**: никакой телеметрии, сеть — только по явному действию (синхронизация/обновления).
- **Zeroize** для ключей/паролей/чанков; `ProtectInMemory="True"` для полей из `KDBX_SCHEMA.md`.
- **KDBX 4.1** (чтение 4.0), только `AES-256-CBC`/`ChaCha20` + `HMAC-SHA256`, `Argon2id`.
- **Медиа-сейф** отделён от `vault.kdbx` (`.vcm`, чанки 1 МиБ, до 4 ГиБ, seek без записи на диск).
