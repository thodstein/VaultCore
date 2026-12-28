---
name: Self-learning (VaultCore memory)
description: Куда записывать выученные факты и процедуры VaultCore: docs/AGENTS-MEMORY.md и .opencode/skills/<id>/SKILL.md; без дублей и секретов
---

# Self-learning в VaultCore

Перенесено из BodyBuildHealth `self-learning`, адаптировано под VaultCore.

## Куда что писать

| Что выучено                                                 | Куда                                                |
| ----------------------------------------------------------- | --------------------------------------------------- |
| Факт/ловушка/инвариант (1–2 предложения, с доказательством) | `docs/AGENTS-MEMORY.md`                             |
| Процедура (3+ шага)                                         | `.opencode/skills/<id>/SKILL.md` (создать/обновить) |
| Жёсткое правило для всех агентов                            | `AGENTS.md` (кратко, без истории)                   |
| Длинное исследование/отчёт                                  | `docs/*.md`, ссылка из памяти                       |

## Формат факта

`- [area] факт. Источник: path:line или команда/URL.` — area из: `core`, `kdbx`, `crypto`, `sync`, `ocr`, `media`, `desktop`, `android`, `ext`, `importer`, `tests`, `ci`, `process`.

## Правила

- Секреты, пароли, реальные `.kdbx`, ключи и персональные данные в память не попадают никогда.
- Перед записью проверить, нет ли уже такого факта: `rg "<ключевые слова>" docs/AGENTS-MEMORY.md .opencode/skills AGENTS.md`.
- Факт без доказательства не записывать.
- В этом окружении инструменты `project_learn`/`project_learn_skill` могут быть не подключены — тогда запись идёт напрямую в файлы (Edit/Write), без коммита без явной просьбы.
