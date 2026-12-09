# cs2-guard

Ультралёгкий фоновый демон на Rust под Windows x64 (`#![windows_subsystem = "windows"]`), который автоматически изолирует тяжёлые фоновые процессы (IDE, языковые серверы, WSL/Docker) на выделенные ядра CPU и минимальные приоритеты на время игры в CS2, а после выхода мгновенно возвращает исходные настройки.

## Ключевые особенности

- **Безопасность для античитов:** отслеживание `cs2.exe` и сбор метрик идут исключительно через `NtQuerySystemInformation(SystemProcessInformation)` без единого вызова `OpenProcess` к CS2, Steam, Faceit AC и жёстко зашитому системному белому списку.
- **Ограничение целых деревьев процессов:** при активной игре демон находит корневые процессы из `target_tree_roots` (и одиночные `target_processes`), строит дерево потомков с защитой от устаревших `ppid` (`child.create_time >= parent.create_time`) и переводит их на заданные ядра (`affinity_cores`), `IDLE_PRIORITY_CLASS` и I/O-приоритет `VeryLow` (`NtSetInformationProcess`, class `33`).
- **Защита от гонок и наследования:**
  - Повторная сверка открытого хендла (`QueryFullProcessImageNameW` + `GetProcessTimes`) защищает от PID reuse.
  - Потомки, порождённые уже ограниченным деревом во время игры, не «залипают» в `Idle` после выхода — оригиналы наследуются от родителя или сбрасываются к системным.
  - Состояние хранится атомарно в `state.json` (откат срабатывает даже после аварийного перезапуска демона).
- **Hot-reload без перезапуска:** изменения в `rules.json` подхватываются на лету по `mtime` (включая переприменение ядер/приоритетов посреди активной игры).
- **Чёрный ящик (`logs/blackbox.jsonl`):** во время игры фиксирует всплески CPU и I/O от неограниченных процессов в ротируемый JSONL-лог для диагностики микрофризов.
- **Минимальный оверхед:** ~`0.0065%` CPU в простое (замер за 60 с на 16-поточном Ryzen 7 7700), синглтон через `CreateMutexW`, прямые зависимости — только `windows-sys`, `serde` и `serde_json`.

## Структура проекта

- `src/main.rs` — основной цикл демона, синглтон, hot-reload конфига и управление переходами `inactive <-> active`.
- `src/snapshot.rs` — переиспользуемый снимок процессов через `NtQuerySystemInformation(5)`, построение дерева целей и защищённый список.
- `src/throttle.rs` — применение и восстановление affinity, CPU/IO приоритетов и защита от PID reuse / наследования.
- `src/blackbox.rs` — телеметрия всплесков CPU/I/O в ротируемый `logs/blackbox.jsonl`.
- `src/config.rs`, `src/state.rs`, `src/logging.rs` — конфиг, атомарный `state.json` и ротация `logs/guard.log`.
- `rules.json` — эталонный конфиг.
- `scripts/` — PowerShell-скрипты сборки/деплоя, установки в Планировщик Windows (`RunLevel Highest`), проверки статуса и удаления.
- `AGENTS.md` — регламент диагностики лагов и настройки `dist/rules.json` без пересборки кода.

## Сборка и запуск

Требования: Windows x64, Rust (`x86_64-pc-windows-gnu` / `msvc`), PowerShell 7.

```powershell
# Юнит-тесты и релизная сборка
cargo test --release
cargo build --release

# Развёртывание в dist\ и установка задачи Планировщика CS2Guard (потребует UAC)
pwsh -NoProfile -File scripts\deploy.ps1
pwsh -NoProfile -File scripts\install.ps1

# Проверка статуса, affinity/priority и хвостов логов
pwsh -NoProfile -File scripts\status.ps1
```
