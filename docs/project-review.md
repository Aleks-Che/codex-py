# Ревью проекта `codex-py`

**Дата:** 2026-12-18  
**Проверенный коммит:** `1b2c514`  
**Область:** документация, шесть Python-пакетов, Rust sandbox helper, CLI/Desktop, SDK/Server, тесты и CI/CD.

## 1. Резюме

Проект содержит большой объём полезной работы: разделение на пакеты, типизированный протокол, синхронный и асинхронный SDK, CLI/TUI, Desktop, JSONL/SQLite-хранилище, провайдеры LLM, расширения и подробную документацию. Статические проверки и большой набор тестов находятся в хорошем состоянии.

**Однако текущую версию нельзя считать production-ready и нельзя позиционировать Этап 4 как реализованную security boundary.** Наиболее важные проблемы:

1. `OS_SANDBOXED` не подключён к обычному пути выполнения shell-команд; команды запускаются напрямую на хосте.
2. Есть fail-open ветки approvals: `REDIRECT` выполняет исходную операцию, а переданный в сервер `CodexEngine` может остаться без approval gate.
3. Read-only ограничения обходятся через файловые инструменты, MCP и субагентов.
4. Crash recovery, idempotency и обработка обрыва транспорта имеют сценарии повторного side effect, параллельных turn и бесконечного ожидания.
5. Часть документации сообщает о завершённых гарантиях, которые тестируются только на уровне построения аргументов, а не реальных негативных сценариев.

Приоритет исправлений: **сначала закрыть security fail-open и отключить неработающие режимы, затем восстановление/транспорт, после этого функциональные и инженерные замечания.**

## 2. Что было проверено

| Проверка | Результат |
|---|---|
| `uv run pytest -q` | **377 passed, 1 skipped**; всего собрано 378 тестов |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, 73 исходных файла |
| `uv pip check` | Конфликтов зависимостей нет |
| `uv build --all-packages` | Все 6 пакетов собрались в sdist и wheel |
| `uv run codex-py doctor` | Успешный handshake, protocol 2.0.0 |
| `cargo test --manifest-path native/codex-win-sandbox/Cargo.toml` | **9 passed** |
| `cargo clippy ... -- -D warnings` | Успешно |

Дополнительно выполнены ручные проверки:

- `RunCommandTool` с `OS_SANDBOXED + READ_ONLY` **успешно создал файл вне workspace** и вернул `is_error=False`.
- `WriteFileTool` с `READ_ONLY` **успешно создал файл в workspace**.
- Непосредственно через Windows helper в режиме `read-only` удалось прочитать и перезаписать файл вне заданного workspace.
- После повторного открытия rollout флаг `archived` изменился с `True` на `False`.
- Windows sandbox helper с `type "путь"` завершился синтаксической ошибкой `cmd.exe`; вариант без кавычек выполнился.

`pytest-cov` в dev-зависимостях отсутствует, поэтому фактический процент покрытия получить штатной командой нельзя.

## 3. Критические замечания

### C1. `OS_SANDBOXED` фактически не применяется к командам

**Код:**  
`packages/codex-core/src/codex_core/tools.py:886-913`  
`packages/codex-core/src/codex_core/process.py:276-319`  
`packages/codex-core/src/codex_core/sandbox.py:283-310`  
`packages/codex-server/src/codex_server/automations.py:356-379,470-484`

`RunCommandTool` проверяет только `cwd` через `PathGuard`, после чего вызывает `run_command_bounded()` напрямую. Он не вычисляет effective permission profile, не вызывает `select_sandbox_backend()` и не использует `SandboxCommandSpec`. Shell получает полный доступ к файлам и сети пользователя. Аналогичные прямые вызовы есть в goal verification, hooks, workflow и Visual QA.

Automation лишь проверяет наличие backend, после чего запускает обычный engine turn с `ApprovalPolicy.NEVER`. Наличие бинарника sandbox поэтому используется как разрешение на unattended execution, хотя сама команда в sandbox не попадает.

**Последствие:** обход главной заявленной security boundary, включая автоматический запуск side effects без approvals. Подтверждено ручной записью вне workspace при `OS_SANDBOXED + READ_ONLY`.

**Исправление:** ввести единый execution service, который перед каждым побочным запуском вычисляет профиль, проверяет backend живым негативным probe и запускает именно обёрнутую команду. При отсутствии или ошибке backend запрещать spawn. До реализации следует запретить `OS_SANDBOXED` и automations, а не сообщать об успешной изоляции.

### C2. Approval pipeline содержит fail-open ветки

**Код:**  
`packages/codex-core/src/codex_core/engine.py:2316-2321,2336-2408`  
`packages/codex-core/src/codex_core/workflow.py:1030-1081`  
`packages/codex-server/src/codex_server/server.py:447-454,511-520`  
`packages/codex-protocol/src/codex_protocol/security.py:31-38`

Есть два независимых сценария:

- Engine отклоняет только `CANCEL` и `DECLINE`. `ApprovalDecision.REDIRECT`, доступный в Desktop UI, попадает в `RUNNING`, и исходная опасная операция выполняется.
- `CodexAppServer(engine=CodexEngine(...))` не устанавливает серверный approval gate во внешний engine. Поскольку у engine по умолчанию `approval_gate=None`, мутирующие tools пропускают approval даже при `ON_REQUEST`. Lazy construction сервера ведёт себя иначе и создаёт gate.

**Исправление:** продолжать выполнение только после явных `ACCEPT` или `ACCEPT_FOR_SESSION`; остальные решения обрабатывать fail-closed. Для внешнего engine без gate устанавливать серверный gate при инициализации, сохраняя явно переданный пользовательский gate. Добавить сквозные тесты, доказывающие отсутствие side effect, а не только возвращаемый статус.

## 4. Высокий приоритет: безопасность и целостность данных

### H1. Файловые инструменты не применяют `READ_ONLY` и неправильно обрабатывают наследование профилей

**Код:** `tools.py:25-35,701-713,795-815`, `security.py:149-169`, `permissions.py:168-229` (все пути относительно `packages/codex-core/src/codex_core/`).

`_build_path_guard()` игнорирует `writable_roots`, legacy `sandbox_mode` и полный `extends`-chain. Он читает только непосредственный custom profile. В результате `WriteFileTool` и `ApplyPatchTool` разрешают запись при `READ_ONLY`, а родительские `read_only_paths`/`denied_globs` могут потеряться.

**Исправление:** всегда использовать `resolve_permission_profile()` и запрещать запись, если effective writable roots не разрешают целевой путь. Нужны execution-тесты для built-in и унаследованных профилей.

### H2. Даже после подключения backends их политики не образуют заявленную изоляцию

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:101-130,160-200,230-280`  
`native/codex-win-sandbox/src/main.rs:598-615,700-702,713-843`  
`docs/sandbox-spike.md:102-110`

- Windows helper применяет restricted token и Job Object, но не AppContainer/DACL и не network restrictions. `writable_roots`, `read_only_paths` и network profile сводятся к одному почти не влияющему на доступ `mode`.
- Linux монтирует `/` read-only, поэтому host secrets остаются доступны для чтения. macOS начинает с `(allow default)` и ограничивает в основном запись и сеть.
- `denied_globs` в sandbox backends не используются; `.git` на Linux лишь read-only, а не недоступен для чтения.
- При `network.enabled=True` Linux просто убирает `--unshare-net`, macOS выдаёт `(allow network*)`. `allow_domains`, `deny_domains`, `block_private_ips` к выполнению не подключены; `LocalNetworkProxy` тестируется отдельно.

**Исправление:** до реализации реальных ограничений backend должен fail-closed, а не считаться доступным по факту наличия файла. Добавить живые негативные тесты на чтение `$HOME`, запись вне roots, protected paths, запрещённые домены и private IP на каждой ОС.

### H3. Plan/Review read-only обходится через MCP и субагентов

**Код:**  
`packages/codex-core/src/codex_core/mcp_client.py:567-579`  
`packages/codex-core/src/codex_core/subagents.py:718-727,827-831,994-1003`  
`packages/codex-core/src/codex_core/engine.py:2282-2293`

`McpToolAdapter` приравнивает `approval_mode="auto"` к `is_mutating=False`. Удаляющий или изменяющий данные MCP tool поэтому разрешён в Plan/Review. Отдельно `SpawnAgentTool.is_mutating=False`, а read-only наследование проверяет persistent `sandbox_mode`, но не текущий `WorkMode` родителя. Plan-родитель может создать worker с `WorkMode.DEFAULT`, который изменит файлы.

**Исправление:** отделить approval от mutability; неизвестные MCP tools считать мутирующими. Передавать effective parent `WorkMode` в spawn/send_input и принудительно наследовать read-only.

### H4. Execpolicy обходится одиночным `&`, а `PROMPT` не исполняется

**Код:**  
`packages/codex-core/src/codex_core/execpolicy.py:43-50,133-141,372-396`  
`packages/codex-core/src/codex_core/engine.py:2295-2321`

`split_shell_chain()` разбирает `&&`, `||`, `|`, `;`, но не одиночный `&`. Строка `echo safe & rm -rf victim` может получить `ALLOW` по префиксу `echo`, хотя обе shells выполняют вторую команду. Кроме того, engine проверяет только `FORBIDDEN`; verdict `PROMPT` не создаёт approval request.

**Исправление:** одиночный `&` и неподдерживаемая shell-грамматика должны как минимум эскалировать в `PROMPT`. `PROMPT` обязан проходить через gate и fail-closed при его отсутствии. Нужны execution-тесты на POSIX и Windows.

### H5. Hook trust pin может относиться не к тому коду, который запускается

**Код:** `packages/codex-core/src/codex_core/hooks.py:100-113,135-163,342-355`.

`script_path` хешируется относительно `source_file`, а непрозрачная `command` выполняется с workspace в качестве `cwd`. Например, можно проверить один `hook.py`, а выполнить другой `hook.py` из workspace. Если `script_path` не указан, внешний скрипт из `command` вообще не покрывается pin.

**Исправление:** выполнять именно проверенный artifact или его неизменяемую проверенную копию; непроверяемые внешние executable inputs отклонять. Добавить тесты с одинаковыми именами скриптов и с изменением скрипта после trust.

### H6. Checkpoint restore может перезаписать файл через symlink и оставить частично восстановленное дерево

**Код:** `packages/codex-core/src/codex_core/checkpoints.py:157-184,279-324`.

Symlinks исключаются из текущих hashes. Если заменить snapshotted `a` symlink на другой workspace-файл `b`, dirty-check не заметит изменение. При restore `a.resolve()` укажет на `b`, и содержимое `b` будет перезаписано.

Независимо restore удаляет файлы до проверки наличия всех payload. Отсутствующий payload приводит к ошибке после части удалений/записей. Хеш `expected_digest` сравнивается с текущим workspace, но сам сохранённый payload перед восстановлением не проверяется.

**Исправление:** dirty-check через `lstat`, запрет symlink components в destination, preflight всех payload и их SHA-256 до любых изменений, атомарная замена и rollback.

### H7. Git diff может отправить внешний файл LLM-провайдеру

**Код:**  
`packages/codex-core/src/codex_core/git_commit.py:240-257,460-464,560-565,698-706`.

Synthetic diff для untracked файла использует `read_bytes()` без `lstat` и containment check. Untracked symlink на внешний secret будет прочитан и попадёт в prompt. `read_file_diff_pair()` также принимает absolute/`../` `rel_path`; для `kind="create"` возможно прямое чтение вне репозитория.

**Исправление:** canonical containment относительно Git toplevel, запрет absolute/traversal, обработка symlink через `lstat`/`readlink`, чтение только regular files внутри репозитория.

### H8. Повреждение plugin registry fail-open и заново включает расширения

**Код:** `packages/codex-core/src/codex_core/plugins.py:112-129,231-265`.

Ошибка чтения `registry.json` превращается в `{}`, а незарегистрированный plugin по умолчанию получает `enabled=True`. Удаление или повреждение registry поэтому активирует ранее отключённые hooks, MCP, skills и agent roles; вручную скопированный bundle тоже включается автоматически.

**Исправление:** unregistered plugins отключать по умолчанию; повреждённый существующий registry обрабатывать fail-closed. Обновление plugin должно быть транзакционным: сейчас старая версия удаляется до `move()` новой (`plugins.py:169-181`).

### H9. Нарушены границы безопасности и владения субагентов

**Код:**  
`packages/codex-core/src/codex_core/subagents.py:483-492,677-692,844-857,906-916,949-960,1051-1054`.

- Отдельный параметр `provider` напрямую меняет `child_cfg.model_provider`, обходя проверку `requested_overrides["model_provider"]`. При `fork_context=True` это может отправить историю родителя unintended external provider.
- `wait`, `send_input`, `steer/interrupt` и `close` не проверяют `parent_thread_id`. Один parent при знании child ID может читать результат, вмешиваться в инструкции или закрывать чужого agent.

**Исправление:** запретить provider, отличный от родительского, и проверять владение во всех manager-операциях. Ошибки авторизации должны быть неотличимы от not found.

### H10. Worktree handoff не проверяет репозиторий назначения и применяет patch не атомарно

**Код:** `packages/codex-core/src/codex_core/worktrees.py:474-490,569-603`.

Diff из произвольного Git root может быть применён к другому произвольному root. Managed metadata и соответствие `repo_root` не проверяются. При совпадающих путях возможна модификация неправильного checkout. `git apply` вызывается без `--atomic`, поэтому multi-file patch может остаться частично применённым при ошибке.

**Исправление:** требовать валидные managed metadata и каноническое совпадение source/target repository; использовать `git apply --atomic` и сериализацию записи в target.

### H11. Гарантия уничтожения дерева процессов не выполняется в ряде случаев

**Код:** `packages/codex-core/src/codex_core/process.py:184-220,245-273,295-319`.

- Windows: Boolean результат `job.assign_pid()` игнорируется; shell запускается до assignment. Ошибка Job API оставляет команду работающей, а ранний descendant может не попасть в job.
- POSIX: descendant, вызвавший `setsid`/`start_new_session=True`, покидает исходную PGID и переживает оба `killpg`. Комментарий о «detached grandchildren» неверен.

**Исправление:** на Windows suspended create → проверенный assign → resume → fail/terminate при ошибке. Для недоверенных Linux-команд нужны PID namespace/reaping init или cgroup; process groups следует документировать лишь как best effort.

### H12. Секреты сохраняются в rollout, а redaction memories пропускает quoted values с пробелами

**Код:**  
`packages/codex-core/src/codex_core/engine.py:1146-1183`  
`packages/codex-core/src/codex_core/rollout.py:115-141`  
`packages/codex-core/src/codex_core/memories.py:28-39,76-86`  
`docs/architecture.md:123-129`

`_emit()` записывает события без redaction, хотя архитектура обещает удаление известных секретов и retention policy. Prompts, команды и output с credentials могут остаться в JSONL и SQLite FTS.

В memories pattern для `password = "Super Secret Pass99"` заменяет только начало значения, оставляя большую часть секрета в Markdown и recall.

**Исправление:** централизованная редакция перед любым persistence/indexing, политика retention, ограничительные permissions файлов. Для quoted assignment сопоставлять значение целиком до соответствующей закрывающей кавычки и тестировать escaped quotes.

## 5. Высокий приоритет: надёжность Core, Server и SDK

### R1. Преждевременный нормальный EOF принимается за успешный ответ модели

**Код:** `packages/codex-core/src/codex_core/providers.py:895-924,1005-1080,1097-1106`.

Chat Completions принимает EOF после текста без `finish_reason`/`[DONE]`; Responses принимает EOF после текста без `response.completed`. `response.incomplete` не обрабатывается. Turn может завершиться `COMPLETED` с обрезанным ответом; накопленный tool call также может быть финализирован без terminal event.

**Исправление:** всегда требовать валидное terminal-событие; incomplete/missing completion считать ошибкой с сохранением partial output для диагностики и корректной retry-политики.

### R2. Crash recovery может забыть завершённый tool и повторить side effect

**Код:** `packages/codex-core/src/codex_core/engine.py:1352-1389,1797-1883,2422-2449`.

Если процесс упал после `ItemStatusChangedEvent(COMPLETED)`, но до `ItemCompletedEvent`, recovery видит terminal status и не выставляет `UNKNOWN`. Replay истории строится только по `ItemCompletedEvent`, поэтому вызов и результат исчезают, и модель может повторить мутирующую операцию.

**Исправление:** отдельно отслеживать наличие completed item; любой started call без него восстанавливать как `UNKNOWN` либо сохранять terminal status и результат одной атомарной записью.

### R3. Timeout interrupt снимает turn с учёта до фактического завершения

**Код:** `packages/codex-core/src/codex_core/engine.py:2158-2191,3506-3532,3555-3563`.

Если cancellation cleanup занимает больше пяти секунд, `interrupt_turn()` удаляет `_active_turns`, но исходная task ещё живёт. Можно запустить следующий turn на том же thread, получить гонки событий и два terminal event.

**Исправление:** не удалять active turn до `task.done()`; terminal event должен принадлежать одному владельцу. После timeout сообщать `interruption pending`, а не разрешать overlap.

### R4. Idempotency не переживает restart и ломается на SDK-повторах

**Код:**  
`packages/codex-core/src/codex_core/engine.py:1996-2005,2066-2069`  
`packages/codex-core/src/codex_core/rollout.py:254-256`  
`packages/codex-sdk/src/codex_sdk/client.py:469-481,666-673`

Соответствие key → turn хранится только в `_idempotency`. Новый engine повторно выполнит tools при повторе того же key. На SDK уже завершённый idempotent turn возвращается без событий, поэтому новый `TurnHandle.wait()` ждёт бесконечно. При конкурентных одинаковых ключах handles перезаписывают друг друга, и terminal event получает только последний.

**Исправление:** восстанавливать idempotency из rollout; дедуплицировать concurrent starts по `(thread_id,key)` и раздавать события всем подписчикам; для terminal turn возвращать сохранённый результат.

### R5. Одновременные WebSocket clients перезаписывают каналы друг друга

**Код:**  
`packages/codex-server/src/codex_server/websocket.py:144-151,215-216,273-280`  
`packages/codex-server/src/codex_server/server.py:536-543`

Каждое соединение заменяет глобальные notification/request sinks. Новый client может перехватить события и approvals предыдущего, а при отключении очистить sinks для всё ещё активного client. TurnHandle первого client может зависнуть.

**Исправление:** либо явно допускать только одного активного client и отклонять остальных, либо реализовать per-connection subscriptions и ownership для turn/approval. Текущий reconnect test закрывает первый client до создания второго и не покрывает проблему.

### R6. Обрыв транспорта оставляет активные turn streams ожидать бесконечно

**Код:**  
`packages/codex-sdk/src/codex_sdk/transport.py:303-367,505-560`  
`packages/codex-sdk/src/codex_sdk/client.py:180-205,277-287`  
`packages/codex-cli/src/codex_cli/main.py:729-750`

Read loops завершают только pending RPC futures. Существующие TurnHandle не получают ни ошибку, ни close. После падения stdio server или потери WebSocket `handle.wait()`/`stream()` и `codex-py exec` могут зависнуть навсегда; request timeout к ним не относится.

**Исправление:** добавить disconnect callback в transport contract, завершать все активные handles с `ConnectionError`, а CLI обрабатывать transport/timeout exceptions ненулевым выходом.

### R7. Пользовательский `on_event` может потерять terminal event или заблокировать RPC

**Код:**  
`packages/codex-sdk/src/codex_sdk/client.py:645-673`  
`packages/codex-sdk/src/codex_sdk/transport.py:346-349,546-549`  
`packages/codex-server/src/codex_server/server.py:616-629`

Callback вызывается до внутренней маршрутизации. Если он бросит исключение на terminal event, transport подавит ошибку, а TurnHandle останется открытым. Callback, который сам делает RPC, ожидает ответ через тот же reader task и создаёт deadlock. In-process reentrant subscribe может заблокироваться на уже удерживаемой delivery lock.

**Исправление:** сначала/независимо маршрутизировать события внутренним consumers; ошибки callback изолировать и логировать. Пользовательские callbacks выполнять через отдельный ordered dispatcher, не блокируя reader.

### R8. `config/update` не обновляет настройки, захваченные built-in tools

**Код:**  
`packages/codex-core/src/codex_core/engine.py:731-733,871-883`  
`packages/codex-core/src/codex_core/tools.py:841-843,886-912`  
`packages/codex-server/src/codex_server/server.py:664-672`

Tools сохраняют исходный `CodexConfig`. После update UI возвращает новые `permissions`, environment exclusions и `max_command_output_bytes`, но последующие tools используют старые значения. Ослабление или ужесточение security config поэтому не соответствует отображаемому состоянию.

**Исправление:** разрешать config на каждый вызов через текущий engine config либо атомарно пересоздавать все config-dependent компоненты, включая PTY.

### R9. Изменения thread metadata хранятся только в памяти и исчезают при rebuild/restart

**Код:**  
`packages/codex-core/src/codex_core/rollout.py:163-193`  
`packages/codex-core/src/codex_core/engine.py:1675-1684,2014-2028`  
`tests/unit/test_stage2_reliability.py:294-317`

`save_thread()` меняет только in-memory cache. `archive`, `provider`, `model`, `reasoning_effort` не записываются в JSONL source of truth. После reload архивированный thread снова активен, а provider/model могут вернуться к исходным. Существующий rebuild test не проверяет `archived`; ручная проверка подтвердила `True → False`.

**Исправление:** добавить durable metadata-updated event/snapshot и применять последнее состояние при reconstruction/rebuild.

### R10. История после LLM compaction восстанавливается иначе, чем была до restart

**Код:**  
`packages/codex-core/src/codex_core/compaction.py:429-461`  
`packages/codex-core/src/codex_core/engine.py:1797-1811`

Live compaction сохраняет выбранные user messages и summary с ролью `user`. Replay оставляет последние четыре сообщения и summary с ролью `system`. После restart меняются инструкции, роли и tool pairing.

**Исправление:** сохранять точный post-compaction snapshot либо полностью детерминированную структуру для идентичного replay. Сравнивать следующий provider request до и после fresh-engine resume.

### R11. Пустые heartbeat chunks отключают failover

**Код:**  
`packages/codex-core/src/codex_core/providers.py:854-875`  
`packages/codex-core/src/codex_core/failover.py:273-290`

При накоплении tool arguments provider выдаёт `ModelChunk()` для watchdog. Failover считает любой chunk output и после последующего stall запрещает переход на backup, хотя видимого output или executable tool ещё не было.

**Исправление:** различать keepalive и semantic output; heartbeat-only failure должна оставаться eligible for failover/cooldown.

### R12. Desktop shutdown имеет двух владельцев и не гарантирует завершение cleanup

**Код:**  
`packages/codex-desktop/src/codex_desktop/window.py:1675-1690,2763-2766`  
`packages/codex-desktop/src/codex_desktop/main.py:190-211`

`closeEvent()` запускает `shutdown_backend()` в background, а `_run_app().finally` вызывает его повторно. Второй вызов видит `_shutting_down=True` и возвращается, не дожидаясь первого. Loop может закрыться во время interrupt, rollout write, client close или server shutdown.

**Исправление:** один владелец shutdown либо общая сохранённая shutdown task, которую ожидают оба caller. Нужен тест с реальным close и замедленным `controller.close()`.

## 6. Функциональные замечания CLI, Windows и поставки

### F1. TUI `/model` и часть `/permissions` меняют отображение, но не server-side turn state

**Код:** `packages/codex-cli/src/codex_cli/tui.py:265-270,461,573-597`.

`/model` меняет локальную копию `Thread`, но следующий `turn_start()` не получает `model`/`provider`. Status bar показывает новую модель, а запрос идёт в старую. `/permissions` меняет локальный handler; после старта с `NEVER` возврат к `ON_REQUEST` не восстанавливает server gate, поскольку engine продолжает auto-approve.

**Исправление:** передавать актуальные model/provider/approval policy при каждом turn либо добавить RPC обновления thread. Тесты должны проверять фактический provider request и появление approval, а не только текст status bar.

### F2. `--base` допускает Git option injection с возможной перезаписью файла

**Код:** `packages/codex-cli/src/codex_cli/_helpers.py:90-115`.

Base подставляется в `git diff` как аргумент без `--end-of-options`. Значение вида `--output=<path>` распознаётся Git как опция, а не revision, и может создать или перезаписать файл.

**Исправление:** проверять ref через `git rev-parse --verify --end-of-options` и diff выполнять по полученному object ID либо использовать `--end-of-options` перед каждым ref.

### F3. Review и `/diff` не включают untracked files

**Код:** `packages/codex-cli/src/codex_cli/_helpers.py:90-131`.

Используются только `git diff` и `git diff --cached`; новые unstaged/untracked файлы отсутствуют. Review может сообщить «No diff content» при наличии новой реализации.

**Исправление:** добавить `git ls-files --others --exclude-standard -z` и bounded synthetic diffs для text, отдельные notices для binary; проверять return code staged diff.

### F4. Windows sandbox helper некорректно передаёт команды с кавычками в `cmd.exe`

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:117-131`  
`native/codex-win-sandbox/src/main.rs:221-267`.

Команда передаётся как один CRT-quoted argument после `cmd.exe /d /s /c`, но `cmd.exe` имеет собственные правила разбора `/c`. Ручной `type "C:\...\outside.txt"` завершился синтаксической ошибкой; без кавычек команда выполнилась. Это ломает обычные пути с пробелами и quoted arguments.

**Исправление:** формировать raw command tail по правилам `cmd.exe`, а не полагаться только на `CommandLineToArgvW`; добавить live-тесты с пробелами, вложенными кавычками и redirection.

### F5. Windows helper отсутствует в wheel, а Desktop release кладёт его не туда, где ищет resolver

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:79-97`  
`.github/workflows/release.yml:171-186`

Проверенный `codex_core-0.1.0-py3-none-any.whl` не содержит `_bin/codex-win-sandbox.exe`. Release копирует helper рядом с Desktop executable после smoke test, но resolver проверяет package `_bin`, repo paths и `PATH`, а не `Path(sys.executable).parent`. При запуске из другого `cwd` helper в дистрибутиве может быть «не найден».

**Исправление:** определить единый layout, явно искать executable-adjacent path, включать helper в Windows wheel/artifact и выполнять packaged smoke после его копирования из постороннего `cwd` с очищенным `PATH`.

## 7. Средний приоритет и дополнительные проблемы

| Замечание | Код и последствие | Рекомендация |
|---|---|---|
| Частичная последняя JSONL-строка блокирует всё восстановление | `rollout.py:115-127`: один truncated final record делает недоступным весь valid prefix | Игнорировать/карантинить только незавершённый final record; ошибки внутри файла по-прежнему считать fatal |
| SQLite list теряет metadata | `sqlite_index.py:117-131,158-175`: не сохраняются `reasoning_effort` и `worktree_path` | Добавить schema migration либо hydrate из JSONL |
| AutoReview denial streak общий для threads/turns | `auto_review.py:45-46,74-79,103-148`: третий unrelated denial может вернуть `CANCEL`; `reset()` нигде не вызывается | Состояние на `(thread_id,turn_id)`, синхронизация и cleanup |
| `ReadFileTool.max_bytes` не ограничивает чтение | `tools.py:46-65`: сначала `read_bytes()` всего файла | Потоковое bounded reading и range reads |
| Private-IP filter пропускает CGNAT | `network_proxy.py:45-60,129-139`: `100.64.0.0/10` проходит | Отклонять non-global или явно все special-purpose ranges |
| HTTP proxy некорректно обрабатывает body framing | `network_proxy.py:580-619`: chunked/ambiguous Content-Length может привести к hang/request desync | Использовать `h11` либо строго отклонять неподдерживаемый framing |
| Scheduler допускает duplicate runs и плохо обрабатывает setup failures | `automations.py:454-536`: нет per-task lock; worktree/start_thread вне `try`, возможны вечные retries и orphan worktree | Per-task running lock, общий lifecycle `try/finally`, backoff и cleanup |
| HTTP MCP принимает response чужого request | `mcp_client.py:102-146,500-521`: ID не сверяется строго, SSE fallback принимает любой result/error | Требовать JSON-RPC 2.0 и точное совпадение ID |
| Coalescing ограничен по количеству, но не по bytes | `server.py:122-132,184-231`: одно объединённое delta-сообщение растёт неограниченно и может превысить 16 MiB client limit | Byte-budget очереди и отдельного coalesced payload |
| Workflow tasks переживают server shutdown | `server.py:588-600`, `workflow.py:1883-1911`: отменяются только `_turn_tasks` | Добавить runner shutdown, cancel+gather всех background tasks |
| Sync callbacks и handshake/write имеют deadlock/cleanup риски | `sync_client.py:126-145`, `client.py:264-275`, `transport.py:211-253,432-472`: reentrant sync call блокирует loop; failed async handshake не закрывает transport; timeout не покрывает write lock | Worker executor для callbacks, close при handshake failure, единый deadline на write+response |
| PTY игнорирует custom environment policy | `server.py:447-455`, `pty_backend.py:298-300,366-373` | Передавать effective policy в `PtyManager` и обновлять её |
| JSON-RPC envelope не соответствует строгому JSON-RPC 2.0 | `rpc.py:46-66`, `websocket.py:226-236`, `stdio.py:125-135`: нет обязательного `jsonrpc`, допускаются некорректные responses, malformed JSON молча пропускается | Добавить envelope validation, exactly-one(result,error), `-32700` для parse errors |

## 8. Тестирование, CI и документация

### 8.1. Тесты подтверждают наличие API, но не ключевые негативные инварианты

`tests/unit/test_stage4_security.py:547-685` в основном проверяет argv/SBPL и простой `echo`. Нет execution-тестов, запрещающих внешние reads/writes, network egress и protected-path changes. Именно поэтому 377 зелёных тестов соседствуют с воспроизводимым отсутствием sandbox.

Минимальный обязательный набор перед повторной отметкой Этапа 4:

- запрет записи вне roots и любой записи в read-only;
- запрет чтения внешних secrets и denied paths;
- запрет direct network при domain allowlist/private-IP restrictions;
- отсутствие side effect для `REDIRECT`, missing gate, `PROMPT`, Plan/Review MCP/subagent;
- процессные negative tests для assignment failure и detached descendants;
- crash/fault injection между каждой парой durable events;
- transport loss, concurrent clients и reentrant callbacks с обязательным watchdog.

### 8.2. Нет измерения покрытия и часть компонентов не проверяется в обычном CI

- В `pyproject.toml:20-26` нет `pytest-cov` и threshold.
- `.github/workflows/ci.yml:32-33` исключает Desktop из mypy, хотя проект объявляет строгую проверку.
- Rust tests выполняются только в release workflow на Windows, а не в обычном CI; `cargo clippy` в workflows вообще не запускается.
- `uv sync --frozen || uv sync` в CI скрывает lockfile drift вместо воспроизводимого failure.
- Нет clean install/smoke теста собранных wheels и packaged sandbox из unrelated cwd.

### 8.3. Документация завышает готовность

`docs/roadmap.md:96-115` отмечает Этап 4 выполненным, хотя основной execution path не использует sandbox. `docs/sandbox-spike.md:102-110` при этом честно описывает Windows helper как prototype без FS/network boundary — документы противоречат друг другу.

`docs/architecture.md:181-186` обещает подписанные инсталляторы, но `.github/workflows/release.yml:188-237` содержит лишь закомментированные hooks, а фактически создаются ZIP/TAR.GZ (`:239-262`). Следует разделять статусы **prototype / implemented / integration-tested / release-ready** и не отмечать DoD без негативных тестов.

## 9. Рекомендуемый порядок работ

1. **P0 — безопасность:** временно запретить `OS_SANDBOXED` и automations; закрыть approval fail-open; блокировать read-only обходы; добавить негативные integration tests.
2. **P0/P1 — выполнение:** реализовать единый sandbox execution path, реальные FS/network policies и fail-closed probes на трёх ОС.
3. **P1 — надёжность:** исправить crash recovery, idempotency, interrupt ownership, transport disconnect и multi-client routing.
4. **P1 — целостность:** сделать durable metadata/compaction/idempotency, безопасный checkpoint/worktree restore и redaction.
5. **P2 — продукт:** исправить TUI settings, Git diff, Windows quoting и helper packaging.
6. **P2 — процесс:** добавить coverage и security/fault-injection suites, расширить CI, синхронизировать документацию с фактическими возможностями.

## 10. Положительные стороны

- Понятное разделение `protocol/core/server/sdk/cli/desktop` и строгие Pydantic-схемы.
- Ruff, strict mypy и зависимости находятся в согласованном состоянии.
- Есть unit, integration, E2E и живые native Win32 tests; все они проходят.
- JSONL + rebuildable SQLite — разумная базовая модель хранения, хотя отдельные metadata и crash cases требуют исправления.
- Документация подробно описывает целевые инварианты; её можно использовать как основу для обязательных conformance-тестов после приведения реализации в соответствие.
