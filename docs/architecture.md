# Архитектура `codex-py`

> Утверждённая архитектурная спецификация Python-клона OpenAI Codex (пересмотрена с учётом требований надёжности протокола, честной модели безопасности, вертикальной поставки и кроссплатформенного CI).

## 1. Зафиксированные архитектурные решения

| Решение | Выбор | Обоснование |
|---|---|---|
| **Desktop GUI** | **Python host/UI (`PySide6` + `qasync`)**; на поздних этапах — опциональные изолированные `QWebEngineView`-компоненты | Нативная кроссплатформенность (Windows, macOS, Linux), LGPL-лицензия. Desktop MVP строится на чистых нативных Qt-виджетах (включая простой нативный Diff Viewer); тяжёлые WebEngine-компоненты (Monaco, `xterm.js`, Preview Browser) вынесены на Этапы 4–6. |
| **Собственный SDK** | **Да (`codex-sdk`, SDK-first)** | CLI, Desktop App, CI-скрипты и E2E-тесты работают поверх одного типизированного клиента (`Codex` / `AsyncCodex`) и JSON-RPC 2.0 без дублирования агентного цикла. |
| **LLM-провайдеры (Этап 1)** | **OpenAI-compatible (локальные модели: Ollama, LM Studio, vLLM, OpenRouter) + OpenAI Responses API** через `ProviderCapabilities` | Возможность разрабатывать и тестировать ядро на локальных моделях с первого дня при полной совместимости с современным Responses API. |
| **Целевые ОС и Python** | **Windows, macOS, Linux**; базовый runtime зафиксирован в `.python-version` (`3.12`) | Предсказуемые готовые колёса для `PySide6`, `PyInstaller`/`Nuitka` и системных расширений. Кроссплатформенный CI работает с Этапа 0. |
| **Стратегия поставки** | **Core-first по зависимостям, Vertical-slice по поставке** | Быстрый сквозной Walking Skeleton и Headless MVP раньше наращивания глубины фич. |
| **Безопасность и Sandbox** | **Сквозной трек с Этапа 1**; на Windows — нативный **Rust/Win32 sandbox helper** | Этапы 0–3 честно маркируются как `Trusted Local Development Mode`. Unattended/Automation и Extensions (`Hooks`/`Plugins`) не запускаются без верифицированной изоляции. |

---

## 2. Базовые инварианты

1. **`thread != process`**: тред — персистентное состояние (`JSONL` rollout как источник истины + перестраиваемый `SQLite`-индекс в `~/.codex-py/`), независимое от процесса клиента.
2. **`chat != sandbox`**: права и изоляция вычисляются на каждый вызов инструмента, а не «один раз на чат».
3. **Единый типизированный и упорядоченный поток событий**: `Thread → Turn → ThreadItem` с монотонным `seq` на тред одинаково питает CLI `exec --json`, TUI, Desktop UI и SDK.
4. **Три ортогональные плоскости безопасности**:
   - **Project Trust** — допуск проектных `.codex/config.toml`, hooks, rules и repo MCP (ключи `model_provider`, `model_providers`, `openai_base_url`, `notify`, `otel` запрещены в проектном конфиге всегда).
   - **Permission Profiles & OS Sandbox** — реальная изоляция ФС/процессов/сети, а не просто проверка строк путей.
   - **Approval Policy** — `on-request` (по умолчанию) | `never` (`never` не отключает песочницу, а запрещает эскалацию; при обрыве клиента активный approval переводится в **`cancel` / fail-closed**).

---

## 3. Слои и монорепозиторий (`uv` workspace)

```mermaid
flowchart TD
    subgraph Clients["Клиенты / Поверхности"]
        Desktop["codex-desktop (PySide6 + qasync; WebEngine опционально позже)"]
        CLI["codex-cli (Typer + exec --json + TUI)"]
        Scripts["Скрипты / CI / Тесты"]
    end

    subgraph SDK["SDK-слой"]
        PySDK["codex-sdk (Codex / AsyncCodex)"]
        Transport["Transport: InProcess | Stdio JSONL | WebSocket (Этап 2)"]
        PySDK --> Transport
    end

    Desktop --> PySDK
    CLI --> PySDK
    Scripts --> PySDK

    subgraph ControlPlane["codex-server (Headless App Server)"]
        RPC["JSON-RPC 2.0 Router (c_* / s_* IDs)"]
        Threads["Thread & Turn Manager + Bounded Event Queues"]
        Approvals["Approval State Machine (Fail-Closed on Disconnect)"]
        Worktrees["Git Worktree & Checkpoint Manager (Этап 4)"]
        Scheduler["Automations Scheduler (Этап 6)"]
    end

    Transport --> RPC
    RPC --> Threads
    RPC --> Approvals
    RPC --> Scheduler
    Threads --> Worktrees

    subgraph Engine["codex-core (Pure Async Python)"]
        Loop["Agent Loop (Sequential Mutating Tools, Iteration-Boundary Steer)"]
        Providers["Provider Adapters + Capability Matrix"]
        Tools["Built-in Tools + Process-Tree Kill + Output Limits"]
        Security["Trust + Path Canonicalization + Execpolicy + OS Sandbox"]
        Config["Layered Config + AGENTS.md"]
        Ext["Extensions: MCP, Skills, Hooks, Subagents (Этап 5)"]
        Store["Persistence: JSONL Rollout (SoT) + SQLite Index (Этап 2)"]
    end

    Threads --> Loop
    Loop --> Providers
    Loop --> Tools
    Loop --> Security
    Loop --> Config
    Loop --> Ext
    Threads --> Store
```

*(Примечание: `SSHTransport` осознанно вынесен в `Future / v2` и не входит в ближайшие этапы.)*

### Границы пакетов
- **`packages/codex-protocol`** — единственная точка правды для Pydantic v2 схем (JSON-RPC 2.0, события с `seq`, `ToolExecutionStatus`, `ProviderCapabilities`, конфиг). Без внутренних зависимостей.
- **`packages/codex-core`** — асинхронное ядро агента. Зависит только от `codex-protocol`. Ничего не знает о Qt, TUI и WebSockets.
- **`packages/codex-server`** — headless JSON-RPC 2.0 демон (`stdio`, далее `ws://127.0.0.1`), управление очередями событий, approvals, PTY, worktrees.
- **`packages/codex-sdk`** — клиентский API (`AsyncCodex`, синхронный `Codex` с Этапа 2) поверх абстракции `Transport`.
- **`packages/codex-cli`** — отдельный CLI (`codex-py`: `exec --json`, `doctor`, `app-server`, далее `review`, `resume`, `fork`, TUI).
- **`packages/codex-desktop`** — Desktop App (`PySide6 + qasync`), подключён через optional extra `desktop` (`uv sync --extra desktop`).

---

## 4. Надёжность протокола и Backpressure (`codex-protocol` / `codex-server`)

### Контракты JSON-RPC 2.0
- **Разделение пространств ID**: клиентские запросы используют префикс `c_<n>`, серверные (approvals, user input) — `s_<n>`, чтобы исключить коллизии в двунаправленном канале.
- **Handshake**: `initialize` (`client_info`, `capabilities`) → `InitializeResult` (`protocol_version`, `server_info`, `capabilities`) → уведомление `initialized`.
- **Порядок и догрузка событий**: каждое событие `ProtocolEvent` имеет монотонный `seq: int` (в рамках `thread_id`) и `schema_version: int`. При переподключении (Этап 2, WebSocket) клиент запрашивает `thread/subscribe(thread_id, after_seq=...)`.
- **Идемпотентность**: `turn/start` принимает `idempotency_key`; каждый tool call имеет стабильный `tool_call_id`, каждый approval — стабильный `approval_id`.
- **Отмена и таймауты**: клиент может отменить RPC-запрос или прервать `turn` (`turn/interrupt`), что гарантированно завершает дерево дочерних процессов.
- **Политика approval при обрыве клиента**: строго **fail-closed (`cancel`)** — при разрыве соединения с клиентом незавершённый approval отменяется, а `turn` прерывается.

### Жизненный цикл Tool Call и Crash Recovery
Каждый инструмент проходит конечный автомат `ToolExecutionStatus`:
`planned → awaiting_approval → running → completed | failed | declined | unknown`

- Перед запуском side-effecting tool в JSONL синхронно записывается состояние `running` (`flush + fsync`).
- Если процесс упал между `running` и `completed`, при восстановлении (`resume`) элемент получает статус **`unknown`**.
- **Инвариант**: `unknown` side-effecting tool calls **никогда не перезапускаются молча** — ядро сообщает модели и пользователю о неопределённом исходе и требует явного решения.

### Истинный Backpressure (отдельно от UI render throttling)
- Ограниченные очереди событий (`asyncio.Queue(maxsize=...)`) между `codex-core` и клиентами.
- Объединение последовательных `item.delta` при переполнении буфера стрима.
- Жёсткие лимиты вывода команд (`stdout`/`stderr`: лимит байт и строк в памяти, binary-safe декодирование с маркером truncation и опциональным сбросом полного вывода в файл).
- На уровне UI (CLI TUI / PySide6) дополнительно применяется render throttling (30–60 FPS).

---

## 5. Семантика данных, параллельности и провайдеров

### Source of Truth: JSONL + SQLite
- **JSONL rollout (`~/.codex-py/sessions/<thread_id>.jsonl`)** — единственный источник истины:
  - `schema_version` на каждой записи для миграций;
  - atomic line append + `flush/fsync` на границах (`turn.started`, `tool running/completed`, `turn.completed`);
  - advisory file lock на файл треда (защита от одновременной записи из двух процессов);
  - redaction известных секретов перед записью и политика retention.
- **SQLite (`~/.codex-py/state.sqlite`, Этап 2)** — исключительно производный индекс (списки тредов, FTS5-поиск, теги), который можно удалить и полностью перестроить из JSONL.

### Семантика `fork`, `revert` и Checkpoints
- **`fork` (матрица копирования)**:
  - *Копируется*: неизменяемый префикс событий истории до точки ветвления и базовые метаданные треда.
  - *НЕ копируется*: session-level allowlist approvals (fail-safe), активные/незавершённые/`unknown` tool calls.
  - *Файлы рабочей директории*: копируются **только** при явном `--worktree`.
- **`conversation revert` ≠ `filesystem restore`**:
  - `thread/revert` откатывает только историю диалога.
  - Восстановление файлов (`checkpoint restore`, Этап 4) — отдельная явная операция с **dirty-check защитой** (отказывается молча перезаписывать правки, сделанные пользователем после checkpoint).
  - Снапшот рабочего дерева учитывает tracked + untracked файлы (через временный git-индекс с уважением `.gitignore` и лимитом размера файлов, чтобы не захватывать `.venv`/`node_modules`).

### Параллельность tools, отмена и `steer`
- **Read-only tools** (`read_file`, `list_dir`, `grep_search`) — могут выполняться параллельно.
- **Мутирующие tools** (`write_file`, `apply_patch`, `run_command`) — выполняются **строго последовательно** под блокировкой workspace.
- **Отмена команды** убивает всё дерево процессов: на Windows — через **Win32 Job Objects** (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` / `TerminateJobObject`), на POSIX — через process groups (`start_new_session=True`, `SIGTERM` → `SIGKILL` на `-pgid`).
- **`steer`** (Этап 2) применяется **строго на границе итерации цикла** (после завершения текущего шага), не вмешиваясь в выполняющийся tool call.

### Provider Capability Matrix
Провайдеры описываются явной моделью `ProviderCapabilities`:
- `wire_api`: `responses` | `chat_completions`
- `streaming_tools`, `images`, `structured_outputs`, `reasoning`, `usage`, `cache_usage`, `cancellation`

Адаптер нормализует поток в единый `ModelChunk`, чтобы `codex-core` не знал о различиях между OpenAI Responses API и локальными OpenAI-compatible серверами (Ollama, LM Studio, vLLM, OpenRouter). HTTP/stream retry разрешён **только до начала первого side-effecting tool call**.

---

## 6. Модель безопасности и кроссплатформенный трек Sandbox

> [!WARNING]
> **Этапы 0–3 работают в режиме `Trusted Local Development Mode`.** Проверка путей в `read_file`/`write_file` и очистка env **не являются security boundary** при наличии `run_command` (shell может обращаться к любым файлам и сети). По умолчанию включён `approval_policy = "on-request"` для команд и записи; unattended/automation режим **запрещён** до завершения Этапа 4.

### Каноникализация путей (с Этапа 1)
Встроенные файловые инструменты обязаны резолвить реальный путь и проверять выход за workspace с учётом:
- `symlink` и Windows `junction` / reparse points;
- UNC-путей (`\\server\share`, `\\?\`);
- hardlinks и регистронезависимости ФС (Windows / macOS APFS);
- защищённых путей (`.git`, `.codex`, `.agents`, `.aws`, `**/*.env`).

### Матрица кроссплатформенной песочницы (сквозной трек с Этапа 1 → релиз в Этапе 4)

| ОС | Жизненный цикл процессов (Этап 1) | Целевая OS-изоляция (Spike Этап 1–2 → Релиз Этап 4) |
|---|---|---|
| **Windows** | Win32 Job Objects (гарантированный kill дерева процессов) | **Нативный Rust/Win32 sandbox helper** (Restricted Token / AppContainer + ACL/FS policy + Job Objects; fail-closed при недоступности) |
| **Linux** | POSIX process groups (`setsid` + `-pgid`) | `bubblewrap` (`bwrap`) + `seccomp` + опциональный локальный HTTP/SOCKS5 network proxy |
| **macOS** | POSIX process groups (`setsid` + `-pgid`) | Технический spike `sandbox-exec` (с проверкой ограничений современных версий macOS) и альтернативных механизмов изоляции |

### Изоляция Preview Browser (Этап 6)
Если встроенный Preview Browser (`QWebEngineView`) открывает `localhost` или внешние страницы, он запускается в **отдельном `QWebEngineProfile` с полным запретом `QWebChannel`** — ни одна просматриваемая веб-страница не может получить доступ к Python/SDK API.

---

## 7. Упаковка и дистрибуция (Windows / macOS / Linux)

- **Python**: зафиксирован `3.12` в `.python-version`.
- **CI (с Этапа 0)**: `.github/workflows/ci.yml` прогоняет `ruff`, `mypy --strict`, `pytest` и `codex-py doctor` на `ubuntu-latest`, `macos-latest`, `windows-latest`.
- **CLI / SDK**: чистые Python wheels (`uv tool install` / `pipx`), smoke-сборка уже в Этапе 2.
- **Desktop App**: ранний **PySide6 packaging spike** (`PyInstaller` / `Nuitka`) в Этапе 3 до наращивания сложных UI-фич; финальные подписанные инсталляторы (`.exe`/MSIX, `.app`/`.dmg`, AppImage/`.deb`) — в Этапе 6.
