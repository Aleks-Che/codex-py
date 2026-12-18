# План разработки `codex-py` (Core-First Dependencies, Vertical-Slice Delivery)

Принцип поставки: **зависимости растут от ядра к UI, но каждый этап даёт проверяемый сквозной результат**, а самые рискованные зоны (CI на 3 ОС, crash recovery, OS sandbox spike, упаковка PySide6) проверяются на ранних этапах.

Статусы готовности в этом плане:
- **`prototype`** — рабочий технический прототип без полных security/production гарантий;
- **`implemented`** — функциональность реализована с unit-тестами;
- **`integration-tested`** — подтверждена сквозными и негативными тестами;
- **`release-ready`** — готова к поставке и проверена в CI/release pipeline на целевых ОС.

---

## Этап 0. Каркас монорепозитория и контракт протокола *(выполнено)*
- [x] `uv` workspace с 6 пакетами (`protocol`, `core`, `server`, `sdk`, `cli`, `desktop`) и `.python-version` (`3.12`).
- [x] Настроены `ruff`, `mypy --strict`, `pytest`, `pytest-asyncio`.
- [x] `codex-protocol` с базовыми моделями + полями надёжности (`seq`, `schema_version`, `idempotency_key`, `tool_call_id`, `ToolExecutionStatus`, `ProviderCapabilities`, разделение `c_*`/`s_*` RPC ID).
- [x] GitHub Actions CI на `ubuntu-latest`, `macos-latest`, `windows-latest`.
- **DoD**: зелёный CI на 3 ОС (`uv sync --frozen`, `ruff`, `mypy --strict` по всем 6 пакетам включая `codex-desktop`, `pytest --cov`, `codex-py doctor`, clean wheel smoke, Rust `clippy`/`cargo test` на Windows).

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
   - [x] Кроссплатформенная отмена дерева процессов (Windows: гарантированно через Win32 Job Objects `CREATE_SUSPENDED` → проверенный `AssignProcessToJobObject` → `NtResumeProcess`; POSIX без sandbox: best-effort через `-pgid`) + жёсткие лимиты байт/строк и binary-safe truncation для `stdout`/`stderr`.
4. **Approvals и Interrupt**:
   - [x] `on-request` по умолчанию для `run_command` и записи файлов; двунаправленные `s_*` approvals; строго `fail-closed` (`cancel`) при обрыве клиента.
   - [x] `turn/interrupt` без `steer`, `fork`, `compaction` и `SQLite`.
5. **Параллельный технический spike #1 (OS Sandbox)**:
   - [x] Прототип нативного **Rust/Win32 sandbox helper** (`native/codex-win-sandbox/`: `--probe`, Job Objects + UI restrictions + `CreateRestrictedToken`, 9/9 live Win32-тестов) + отчёт и матрица возможностей (`docs/sandbox-spike.md`) для Windows, Linux (`bwrap`) и macOS (`sandbox-exec`).

- **Измеримый DoD**:
  - [x] Фиксированный набор fixture-задач проходит на mock Ollama (`/v1/chat/completions`) и mock Responses API (`/v1/responses`) поверх реального `codex-py exec --json --transport stdio`.
  - [x] Тест отмены `run_command` (spawn дочерних/внучатых процессов) подтверждает **0 orphaned processes** на Windows (Job Objects) и корректную best-effort очистку process group на POSIX (`-pgid`).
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

## Этап 4. Изоляция (OS Sandbox) и параллельная разработка *(Windows — `integration-tested`; Linux/macOS live CI — `implemented`, ожидает зелёного прогона GitHub Actions)*
**Цель**: превратить локальный режим в реальную security boundary и добавить мощные git-инструменты.
1. **Hardened OS Sandbox & Execpolicy** *(до подключения Hooks/Plugins!)*:
   - [x] Именованные профили (`permissions.py`: `[permissions.<name>]`, полная цепочка `extends` с проверкой циклов, `:read-only`, `:workspace`, `:danger-full-access`), явные `readable_roots` / `sandbox_extra_*` (защищённые в `PROTECTED_PROJECT_CONFIG_KEYS`), `PathGuard` с жёстким запретом записи при `READ_ONLY` и команды управления путями (`codex-py permissions grant-path/revoke-path/list-paths`, TUI `/permissions grant/revoke/paths`, RPC `permissions/*Path`, Desktop Settings) (`integration-tested`).
   - [x] `.rules` execpolicy парсер (`execpolicy.py`: безопасный AST-разбор `prefix_rule`, разбор shell-цепочек `&&`, `||`, `|`, `;`, эскалация одиночного `&` и небезопасного синтаксиса до `PROMPT`, обязательное прохождение `PROMPT` через `approval_gate` fail-closed) (`integration-tested`).
   - [x] Единый путь выполнения команд (`execute_sandboxed_command()` в `sandbox.py`) с fail-closed проверкой `enforces_isolation()` во всех точках запуска (`RunCommandTool`, goal verification, `workflow.py`, `visual_qa.py`, `automations.py`) (`integration-tested`).
   - [x] **Windows AppContainer + Scoped DACLs + блокировка сети** в `native/codex-win-sandbox` (чистый Rust/Win32 FFI, 0 внешних крейтов: `CreateAppContainerProfile`/`DeriveAppContainerSidFromAppContainerName`, `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES` с 0 сетевых capabilities, `SE_DACL_PROTECTED` для `--read-only-path` и `--deny-path`, lossless RAII-очистка ACE, живой негативный `--probe`, `--derive-sid`) (`integration-tested`).
   - [x] Локальный HTTP/CONNECT network proxy (`network_proxy.py`: `DomainMatcher` exact/`*.`/`**`, `deny` wins, защита от private IP / CGNAT / DNS rebinding, строгий HTTP body framing, POSIX UDS, Win32 Named Pipe bridge с SDDL для AppContainer SID, `ManagedSandboxProxy`) и его проброс внутрь OS-бэкендов (`bwrap --unshare-net` + UDS-шим, macOS Seatbelt `(allow network-outbound (remote ip "localhost:<port>"))`, Windows AppContainer `--network proxy-pipe`) + материализация `denied_globs` на всех 3 ОС (`integration-tested`).
   - [x] `AutoReviewGate` (`auto_review.py`: fail-closed LLM guardian с per-`(thread_id, turn_id)` счётчиком последовательных отказов) (`integration-tested`).
2. **Git Worktrees и Checkpoints**:
   - [x] `WorktreeManager` (`worktrees.py`: detached worktrees, `.worktreeinclude` + `AGENTS.override.md`, проверка managed metadata и `repo_root`, атомарный `handoff_to_main` с lock и rollback, `prune_old_worktrees`) (`integration-tested`).
   - [x] `CheckpointManager` (`checkpoints.py`: отдельный от `conversation revert` механизм `filesystem restore` с `lstat`/symlink dirty-check, SHA-256 preflight всех payload и атомарным rollback) (`integration-tested`).
3. **Режимы `Plan Mode` / `Review Mode` (read-only) и `Goal Mode` (цикл верификации)**:
   - [x] Строгий read-only `WorkMode.PLAN`/`REVIEW` (блокировка мутирующих встроенных tools, MCP tools и эскалации через subagents) и `WorkMode.GOAL` (цикл верификации до `exit_code == 0`), интеграция `ExecPolicyEngine` в `CodexEngine` (`integration-tested`).
4. **Безопасный встроенный PTY-терминал**:
   - [x] Кроссплатформенный `PtyManager` (`pty_backend.py`: динамически обновляемая политика очистки env, bounded buffer, Win32 Job Objects / POSIX `pty`+`-pgid`) и JSON-RPC методы `terminal/*` в `codex-server` (`integration-tested`).

- **Измеримый DoD**:
  - [x] Негативные security-тесты подтверждают fail-closed блокировку `OS_SANDBOXED` при провале probe, `READ_ONLY` запрет записи, блокировку `FORBIDDEN`/`PROMPT` и `REDIRECT`/missing-gate без side effects, 403 на private IP/CGNAT и запрещённые домены в `LocalNetworkProxy`, fail-closed `AutoReviewGate`.
  - [x] Dirty-check и integrity тесты подтверждают отказ `CheckpointManager.restore_checkpoint` перезаписать ручную правку или symlink и полный rollback при ошибке.
  - [x] Живые негативные и позитивные OS-тесты на Windows (`tests/integration/test_os_sandbox_negative.py`: 26/26 passed на Windows 10 AppContainer — чтение `$HOME`, запись в `:read-only` и вне `writable_roots`, цикл `grant-path`/`revoke-path`, защита существующих и отсутствующих relative/absolute/`..` `.git`/`.codex`/`.agents` и `.env`, descendant RW regrade поверх ancestor RO, fail-closed отклонение NTFS junction escapes, сохранение replacement-директорий по `DirIdentity` при recovery, идемпотентный конкурентный `--recover-acl-journal` и громкий fail при повреждении каталога журналов, восстановление DACL при timeout, `asyncio.CancelledError` и конкурентных запусках с разделённым `--lock-timeout-ms`, точный `timed_out` через `--status-file` и streaming fallback `CODEX_SANDBOX_STATUS:` даже при малом `max_output_bytes`, блокировка прямого egress, `curl.exe` через `HTTP_PROXY` Named Pipe shim с `200`/`403` и E2E `AutomationScheduler`).
  - [ ] Зелёный удалённый CI-прогон `.github/workflows/ci.yml` (`Verify` и `os-sandbox-negative` на `ubuntu-latest`, `macos-latest`, `windows-latest`) после публикации исправлений.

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

## Этап 6. Продвинутые функции, изолированный WebEngine и дистрибуция *(частично выполнено: `integration-tested`; подписанные нативные инсталляторы — отложены до сертификатов)*
1. **Automations (Scheduled Tasks)** (`codex-server/automations.py`):
   - [x] `AutomationScheduler` с поддержкой RFC 5545 RRULE и cron, per-task lock, backoff и очисткой orphan worktree при сбое, Triage-инбоксом, JSON-RPC `automations/*` и **строгим fail-closed gate на enforcing `OS_SANDBOXED`** (`AutomationSecurityError`), подтверждённый живым AppContainer-тестом (`integration-tested`).
2. **Memories (opt-in) и Session Retention (opt-in)** (`codex-core/memories.py`, `rollout.py`, `engine.py`):
   - [x] `MemoryStore` (по умолчанию `enabled=False`) с автоматическим редактированием секретов (`redact_secrets` / `redact_data`: `sk-`, `ghp_`, `AKIA`, `Bearer`, quoted-значения с пробелами/экранированием, URL credentials, PEM-блоки), `recall` и экстракцией из событий (`integration-tested`).
   - [x] Opt-in политика retention (`session_retention_days`, `max_retained_sessions`, `retention_archived_only` — выключена по умолчанию, защищена в `PROTECTED_PROJECT_CONFIG_KEYS`, с защитой активных/заблокированных тредов, синхронизацией SQLite, `codex-py threads prune --dry-run`, RPC `thread/prune` и настройками в Desktop UI) (`integration-tested`).
3. **Опциональные WebEngine-компоненты и Triage UI в Desktop** (`codex-desktop/widgets/`):
   - [x] `IsolatedPreviewBrowserWidget` (`web_preview.py`): lazy-import, отдельный off-the-record `QWebEngineProfile`, **0 `QWebChannel`**, строгий валидатор `http`/`https` (блокирует `file://`, `javascript:`, `data:`) и снятие PNG-скриншотов (`integration-tested`).
   - [x] `web_components.py`: CSP-защищённые и XSS-безопасные HTML-шаблоны для опциональных Monaco Diff Editor и `xterm.js` (`implemented`).
   - [x] `AutomationsTriageWidget` (`triage_panel.py`): нативный PySide6 Triage-инбокс и управление расписаниями (`integration-tested`).
4. **Кроссплатформенный Release CI** (`.github/workflows/release.yml` + `README.md`):
   - [x] Сборка всех 6 Python wheels (включая `win_amd64` wheel `codex-core` с `codex-win-sandbox.exe`) + release-бинарника `codex-win-sandbox.exe` + **неподписанных** Desktop-архивов (`.zip` / `.tar.gz`) на Windows/macOS/Linux с post-copy smoke-проверкой из постороннего `cwd` с очищенным `PATH`, SHA-256 контрольными суммами и публикацией GitHub Release по тегу `v*.*.*` (`integration-tested`).
   - [ ] Подпись кода и нативные инсталляторы (Authenticode/MSIX, Apple codesign/notarization, Linux AppImage/GPG) — подготовлены в `release.yml` как закомментированные опциональные hooks (требуют сертификатов/секретов).
