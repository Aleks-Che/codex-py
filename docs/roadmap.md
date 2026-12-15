# План разработки `codex-py` (Core-First Dependencies, Vertical-Slice Delivery)

Принцип поставки: **зависимости растут от ядра к UI, но каждый этап даёт проверяемый сквозной результат**, а самые рискованные зоны (CI на 3 ОС, crash recovery, OS sandbox spike, упаковка PySide6) проверяются на ранних этапах.

---

## Этап 0. Каркас монорепозитория и контракт протокола *(выполнено)*
- [x] `uv` workspace с 6 пакетами (`protocol`, `core`, `server`, `sdk`, `cli`, `desktop`) и `.python-version` (`3.12`).
- [x] Настроены `ruff`, `mypy --strict`, `pytest`, `pytest-asyncio`.
- [x] `codex-protocol` с базовыми моделями + полями надёжности (`seq`, `schema_version`, `idempotency_key`, `tool_call_id`, `ToolExecutionStatus`, `ProviderCapabilities`, разделение `c_*`/`s_*` RPC ID).
- [x] GitHub Actions CI на `ubuntu-latest`, `macos-latest`, `windows-latest`.
- **DoD**: зелёный CI на 3 ОС (`ruff`, `mypy --strict`, `pytest`, `codex-py doctor`).

---

## Этап 0.5. Walking Skeleton (сквозной вертикальный срез) *(выполнено)*
**Цель**: до написания «глубокого» ядра замкнуть полный путь `CLI → SDK → Server → Core → FakeProvider → Tool → JSONL`.
- [x] Минимальный `AgentLoop` (`CodexEngine`) в `codex-core` + `FakeModelProvider` + `ReadFileTool` для детерминированных тестов.
- [x] `JsonlRolloutStore` (atomic append, `flush/fsync`, `schema_version`, advisory lock).
- [x] `StdioTransport` (JSONL поверх stdin/stdout) в `codex-server` и `codex-sdk` (в дополнение к `InProcessTransport`).
- [x] Минимальный `codex-py exec --json` и `codex-py app-server` в `codex-cli` (одна сессия, один активный `turn`).
- **Измеримый DoD**:
  - [x] E2E-тест прогоняет `codex-py exec --json` через `stdio` с `FakeProvider` и валидирует строгую монотонность `seq`, завершение `turn.completed` и валидный JSONL-файл на диске.

---

## Этап 1. Headless MVP (локальные модели + OpenAI Responses API) *(выполнено)*
**Цель**: первый реально полезный headless-агент (`Trusted Local Development Mode`).
1. **Конфигурация и инструкции**:
   - [x] Многослойный `config.toml` + `AGENTS.md` / `AGENTS.override.md` (обход от корня проекта к `cwd`, лимит 32 KiB) + `Project Trust` (`trust.toml`) с блокировкой `PROTECTED_PROJECT_CONFIG_KEYS`.
2. **Провайдеры и `ProviderCapabilities`**:
   - [x] **OpenAI-compatible адаптер** (`/v1/chat/completions`, стриминг + tool calls + `reasoning_content` для Ollama, LM Studio, vLLM, OpenRouter) — приоритет для локальной разработки и тестов.
   - [x] **OpenAI Responses API адаптер** (`/v1/responses`, SSE-стриминг, reasoning summaries, usage/cache).
   - [x] Нормализация событий в `ModelChunk`; retry строго до первого side-effecting tool call.
3. **6 базовых tools и безопасность локального режима**:
   - [x] `read_file`, `list_dir`, `grep_search` (read-only, параллельное выполнение в batch).
   - [x] `write_file`, `apply_patch`, `run_command` (мутирующие — строго последовательно под workspace lock).
   - [x] Каноникализация путей (symlinks, Windows junctions, UNC, hardlinks, case-insensitivity, защита `.git`/`.codex`/`.agents`/`.aws`/`.env`).
   - [x] Очистка env (`*KEY*`, `*SECRET*`, `*TOKEN*`).
   - [x] Кроссплатформенная отмена всего дерева процессов (Win32 Job Objects / POSIX `-pgid`) + жёсткие лимиты байт/строк и binary-safe truncation для `stdout`/`stderr`.
4. **Approvals и Interrupt**:
   - [x] `on-request` по умолчанию для `run_command` и записи файлов; двунаправленные `s_*` approvals; строго `fail-closed` (`cancel`) при обрыве клиента.
   - [x] `turn/interrupt` без `steer`, `fork`, `compaction` и `SQLite`.
5. **Параллельный технический spike #1 (OS Sandbox)**:
   - [x] Прототип нативного **Rust/Win32 sandbox helper** (`native/codex-win-sandbox/`: `--probe`, Job Objects + UI restrictions + `CreateRestrictedToken`, 9/9 live Win32-тестов) + отчёт и матрица возможностей (`docs/sandbox-spike.md`) для Windows, Linux (`bwrap`) и macOS (`sandbox-exec`).

- **Измеримый DoD**:
  - [x] Фиксированный набор fixture-задач проходит на mock Ollama (`/v1/chat/completions`) и mock Responses API (`/v1/responses`) поверх реального `codex-py exec --json --transport stdio`.
  - [x] Тест отмены `run_command` (spawn дочерних/внучатых процессов) подтверждает **0 orphaned processes** на Windows (Job Objects) / POSIX (`-pgid`).
  - [x] Тест на ~5 МБ `stdout` + бинарный вывод подтверждает bounded memory и корректное truncation.
  - [x] Тест обрыва клиента во время `s_1` approval подтверждает `cancel` (fail-closed) без выполнения команды.

---

## Этап 2. Надёжность, Crash Recovery и ежедневный CLI + SDK *(выполнено)*
**Цель**: промышленная устойчивость ядра и удобный ежедневный инструмент в терминале.
1. **Crash Recovery и Персистентность**:
   - [x] Полная машина состояний `ToolExecutionStatus` (`planned → awaiting_approval → running → completed | failed | declined | unknown`).
   - [x] Восстановление после падения процесса посреди tool call: переход в `unknown` без молчаливого перезапуска.
   - [x] Перестраиваемый **SQLite-индекс** (`SqliteThreadIndex` + FTS5, `rebuild_from_rollouts`) поверх JSONL.
   - [x] `thread/resume`, `thread/fork` (по зафиксированной матрице копирования), `thread/revert` (только история), `thread/archive`, `thread/delete`, `--ephemeral`.
2. **Контекст и управление диалогом**:
   - [x] `Context Compactor` (ручной `/compact` + автопорог 70%) и стабильный префикс для prompt caching.
   - [x] `turn/steer` (строго на границе итерации).
   - [x] `BoundedEventQueue` + delta coalescing (истинный backpressure).
3. **Полный SDK, WebSocket и TUI**:
   - [x] Синхронный фасад `Codex` + полный `AsyncCodex` (`TurnHandle`, `ExternalMessage`, `output_schema`).
   - [x] `WebSocketTransport` и `WebSocketAppServer` (`ws://127.0.0.1:<port>`, capability token, `/healthz`, `thread/subscribe(after_seq=...)`).
   - [x] Интерактивный TUI (`CodexTuiApp` на `Textual` + `Rich`): слэш-команды (`/model`, `/permissions`, `/plan`, `/diff`, `/review`, `/compact`, `/resume`, `/fork`, `/status`, `/init`), `@file`, команды `chat`, `review`, `threads`, `resume`, `fork`.
   - [x] Smoke-сборка CLI wheel (`uv build --package codex-cli`) проверена.

- **Измеримый DoD**:
  - [x] Crash-recovery тест подтверждает статус `unknown` и **0 повторных side-effect вызовов** при `resume`.
  - [x] Удаление `state.sqlite` и пересборка из JSONL восстанавливает 100% индекса и FTS5-поиска.
  - [x] Reconnect по WebSocket с `after_seq` не теряет и не дублирует события.

---

## Этап 3. Desktop MVP (нативный `PySide6`) + ранний Packaging Spike *(выполнено)*
**Цель**: быстрое, отзывчивое кроссплатформенное десктопное приложение без перегруза WebEngine.
1. **Packaging Spike (в начале этапа!)**:
   - [x] Кроссплатформенный PyInstaller spec (`packaging/codex-desktop.spec`, исключающий тяжёлый `QtWebEngine`), скрипт сборки и smoke-проверки (`packaging/build_desktop.py --smoke-test`), CI workflow (`.github/workflows/desktop-packaging.yml` на Windows/macOS/Linux) и отчёт (`docs/packaging-spike.md`).
2. **Нативный Qt UI (без `QWebEngineView` на MVP)**:
   - [x] Левый сайдбар (`ProjectSidebarWidget`): проекты (папки и multi-folder workspaces), параллельные треды со статусами (`idle` / `running` / `needs_approval` / `error`), поиск.
   - [x] Центральный чат (`ChatPanelWidget`): сворачиваемые `reasoning` и `commandExecution`, интерактивные карточки approval (`Allow once` / `Allow for session` / `Decline` / `Cancel` + redirect), вставка файлов/скриншотов и `@file`.
   - [x] Правая панель (`NativeDiffPanelWidget`): список изменённых файлов + **нативный Diff Viewer** (`QPlainTextEdit` + `DiffSyntaxHighlighter` и отправка выделенных строк как inline-комментарий в чат).
   - [x] Верхняя панель и нижний статус-бар (`CodexMainWindow`): модель, провайдер, режим (`Default` / `Plan` / `Goal`), заполнение контекста (%), токены, переключение Dark/Light темы.
   - [x] `RenderThrottler` (30–60 FPS coalescing) поверх bounded queues SDK.

- **Измеримый DoD**:
  - [x] `codex-py-desktop --smoke-exit` стартует под `QT_QPA_PLATFORM=offscreen` с кодом 0 без импортов `QtWebEngine`.
  - [x] Параллельный стрим в 3 тредах с 300 быстрыми дельтами сохраняет 100% текста без кросс-тредовой порчи при многократном сжатии числа UI-обновлений (`flushes_emitted << deltas_received`).

---

## Этап 4. Изоляция (OS Sandbox) и параллельная разработка *(выполнено)*
**Цель**: превратить локальный режим в реальную security boundary и добавить мощные git-инструменты.
1. **Hardened OS Sandbox & Execpolicy** *(до подключения Hooks/Plugins!)*:
   - [x] Именованные профили (`permissions.py`: `[permissions.<name>]`, `extends` с проверкой циклов, `:read-only`, `:workspace`, `:danger-full-access`).
   - [x] `.rules` execpolicy парсер (`execpolicy.py`: безопасный AST-разбор `prefix_rule` + разбор shell-цепочек `&&`, `||`, `|`, `;` и эскалация unsafe-синтаксиса `$(...)`).
   - [x] OS-бэкенды (`sandbox.py`): `WindowsRustSandboxBackend` (интеграция с нативным Rust/Win32 helper `codex-win-sandbox.exe`, fail-closed), `LinuxBwrapSandboxBackend` (`bwrap`), `MacOSSeatbeltSandboxBackend` (`sandbox-exec`).
   - [x] Локальный HTTP/CONNECT network proxy (`network_proxy.py`: `DomainMatcher` exact/`*.`/`**`, `deny` wins, защита от private IP / DNS rebinding).
   - [x] `AutoReviewGate` (`auto_review.py`: fail-closed LLM guardian с лимитом последовательных отказов).
2. **Git Worktrees и Checkpoints**:
   - [x] `WorktreeManager` (`worktrees.py`: detached worktrees, `.worktreeinclude` + `AGENTS.override.md`, conflict-safe `handoff_to_main`, `prune_old_worktrees`).
   - [x] `CheckpointManager` (`checkpoints.py`): отдельный от `conversation revert` механизм `filesystem restore` с **dirty-check защитой** (`DirtyWorkspaceError`) и пропуском `.venv`/`node_modules`/крупных файлов.
3. **Режимы `Plan Mode` (read-only) и `Goal Mode` (цикл верификации)**:
   - [x] Строгий read-only `WorkMode.PLAN` (блокировка мутирующих tools + `PlanItem`) и `WorkMode.GOAL` (цикл верификации до `exit_code == 0`), интеграция `ExecPolicyEngine` в `CodexEngine`.
4. **Безопасный встроенный PTY-терминал**:
   - [x] Кроссплатформенный `PtyManager` (`pty_backend.py`: очистка секретов env, bounded buffer, Win32 Job Objects / POSIX `pty`+`-pgid`) и JSON-RPC методы `terminal/*` в `codex-server`.

- **Измеримый DoD**:
  - [x] Security-тесты подтверждают блокировку `FORBIDDEN`-команд, 403 на private IP / запрещённые домены в `LocalNetworkProxy`, fail-closed `AutoReviewGate` и живое выполнение через `WindowsRustSandboxBackend`.
  - [x] Dirty-check тест подтверждает отказ `CheckpointManager.restore_checkpoint` перезаписать ручную правку (`DirtyWorkspaceError`) без явного `force=True`.

---

## Этап 5. Экосистема расширений (поверх верифицированной безопасности) *(выполнено)*
1. **MCP Client** (`mcp_client.py`):
   - [x] STDIO и Streamable HTTP клиент, allow/deny списки (`disabled_tools` приоритетнее `enabled_tools`), per-tool approval mode, `output_token_limit` и адаптер в `Tool`.
2. **Skills (`SKILL.md`)** (`skills.py`):
   - [x] Прогрессивная загрузка (только frontmatter `name`/`description` в индекс с лимитом `max_tokens`, тело и `scripts/`/`references/` по `$skill` или `/<skill>`).
3. **Hooks** (`hooks.py`):
   - [x] `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PermissionRequest`, `PostToolUse`, `PreCompact`, `Stop` + fail-closed SHA-256 trust pinning (`HookTrustStore`, `HookTrustError`).
4. **Subagents** (`subagents.py`):
   - [x] Роли `.codex/agents/*.toml` (только для trusted-проектов), встроенные роли `default`/`worker`/`explorer`, `SpawnAgentTool`/`WaitAgentTool`/`CloseAgentTool`, строгое наследование ограничений безопасности родителя (`validate_child_security_inheritance`).
5. **Plugins** (`plugins.py`):
   - [x] `PluginManager`: локальная установка бандлов `.codex-plugin/plugin.json` (`Skills + MCP + Hooks + Subagents`), `enable`/`disable`, `remove`.

- **Измеримый DoD**:
  - [x] Изменение файла хука или его скрипта на 1 байт немедленно инвалидирует SHA-256 trust и блокирует выполнение (`HookTrustError`) до повторного подтверждения.
  - [x] Тест subagent подтверждает невозможность повысить права относительно родительского треда (`SubagentSecurityError` + блокировка записи в read-only режиме).

---

## Этап 6. Продвинутые функции, изолированный WebEngine и дистрибуция *(выполнено)*
1. **Automations (Scheduled Tasks)** (`codex-server/automations.py`):
   - [x] `AutomationScheduler` с поддержкой RFC 5545 RRULE и cron, запуском в изолированном git worktree, **строгим fail-closed gate на `OS_SANDBOXED`** (`AutomationSecurityError`), Triage-инбоксом и JSON-RPC методами `automations/*`.
2. **Memories (opt-in)** (`codex-core/memories.py`):
   - [x] `MemoryStore` (по умолчанию `enabled=False`) с автоматическим редактированием секретов (`redact_secrets`: `sk-`, `ghp_`, `AKIA`, `Bearer`, `password`, PEM-блоки), `recall` и экстракцией из событий.
3. **Опциональные WebEngine-компоненты и Triage UI в Desktop** (`codex-desktop/widgets/`):
   - [x] `IsolatedPreviewBrowserWidget` (`web_preview.py`): lazy-import, отдельный off-the-record `QWebEngineProfile`, **0 `QWebChannel`**, строгий валидатор `http`/`https` (блокирует `file://`, `javascript:`, `data:`) и снятие PNG-скриншотов.
   - [x] `web_components.py`: CSP-защищённые и XSS-безопасные HTML-шаблоны для опциональных Monaco Diff Editor и `xterm.js`.
   - [x] `AutomationsTriageWidget` (`triage_panel.py`): нативный PySide6 Triage-инбокс и управление расписаниями.
4. **Кроссплатформенный Release CI** (`.github/workflows/release.yml` + `README.md`):
   - [x] Сборка всех 6 Python wheels + release-бинарника `codex-win-sandbox.exe` + Desktop-бандлов на Windows/macOS/Linux с `--smoke-test`, SHA-256 контрольными суммами и публикацией GitHub Release по тегу `v*.*.*`.
