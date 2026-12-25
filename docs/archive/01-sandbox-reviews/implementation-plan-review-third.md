# Третье ревью исправлений `R1–R12`

**Дата:** 2026-12-18  
**База:** `5d9e37428cfca3d4a85d93c469fa32fdb56b003a` + текущие unstaged-исправления  
**Предыдущее ревью:** `docs/implementation-plan-review-followup.md`

## 1. Вердикт

**Утверждение «все R1–R12 и очистка BaseSubprocessTransport исправлены» не подтверждается.** Штатные и новые регрессионные тесты проходят, но дополнительные isolated fault-injection/concurrency сценарии выявили **9 групп остаточных проблем**. `B1` остаётся открытым, поскольку текущие изменения ещё не закоммичены и не отправлены в GitHub.

Полностью подтверждены: **R1, R4, R7, R8, R9**. Частично исправлены: **R2, R3, R5, R6, R10, R11, R12**. Обычная очистка subprocess работает в последовательных прогонах без warning, но cancellation `StdioTransport.close()` остаётся небезопасной.

Все новые проверки использовали временные workspace/HOME/sessions_dir. Реальное пользовательское хранилище в этом проходе не использовалось.

## 2. Проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **659 passed, 4 skipped, 0 failed**; покрытие **82.37%** |
| Strict live Windows integration с release-helper и изолированным `--basetemp` | **16 passed, 0 failed** за 12.16s |
| Полный `uv run pytest -q --no-cov` с release-helper | Exit code 0, **2 skipped**, без финального transport warning |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `cargo test`, `cargo test --release` | По **31 passed, 0 failed** |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Дополнительные fault-injection/concurrency сценарии | Выявили T1–T9 ниже |

Один первоначальный параллельный запуск integration столкнулся с общим `.pytest_cache/tmp` и дал setup `FileExistsError`; после выделения уникального `--basetemp` все 16 тестов прошли. Это был конфликт параллельных pytest-процессов, а не sandbox regression.

## 3. Статус `R1–R12`

| ID | Статус | Итог |
|---|---|---|
| **R1 / C1** | **Исправлено** | Обычный/project-local `sys.executable` больше не доверен; executable-adjacent lookup ограничен frozen application |
| **R2 / H5** | **Частично** | ACL coordination работает, но lock timeout мешает выполнению, а placeholder lifecycle находится вне mutex; T1, T5 |
| **R3 / H5** | **Частично** | Обычная cancellation восстанавливает DACL; ошибка enumeration journal dir silently accepted; T2 |
| **R4 / H5** | **Исправлено** | Journal write ошибки пробрасываются до DACL mutation; unwritable-dir native тест проходит |
| **R5 / H4** | **Частично** | Absolute in-root и mkdir failure исправлены; `..` и concurrency с placeholders остаются; T1, T3 |
| **R6 / H7** | **Частично** | Exact-path downgrade исправлен; nested RO под inherited RW остаётся записываемым; T4 |
| **R7 / H11–H12** | **Исправлено** | Identity/stat/sequence/metadata повторно проверяются под canonical lock; same-engine/cross-store тесты проходят |
| **R8 / H12** | **Исправлено** | Canonical sidecar сохраняется, inode стабилен; replacement/deletion используют тот же lock |
| **R9 / H8** | **Исправлено** | Private subagent/thread profiles сохраняются при global и unrelated named updates |
| **R10 / M1** | **Частично** | Normal RPC round-trip работает, но явный conflict silently stripped и принят; T6 |
| **R11 / L2** | **Частично** | Recovery errors улучшены; normal cleanup/journal finalization errors по-прежнему подавляются; T8 |
| **R12** | **Частично** | Обычный `exit 124` исправлен; status-file write failure скрывает настоящий timeout; T9 |
| **Transport cleanup** | **Частично** | Normal close/sequential tests чистые; cancelled `StdioTransport.close()` теряет ownership и оставляет child alive; T7 |
| **B1** | **Открыто** | Требуется коммит/пуш и новый полностью зелёный run на 3 ОС |

---

## 4. Высокий приоритет

### T1 / R2+R5. Первый завершившийся helper удаляет placeholder, пока второй ожидает ACL mutex

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:1625-1643`  
`native/codex-win-sandbox/src/main.rs:3602-3627,3653-3672`

Python создаёт и удаляет missing-path placeholders вне `CrossProcessAclLock`. Native mutex удерживается только внутри helper на setup/run/restore. В результате lifecycle placeholder не входит в общую критическую секцию.

**Живой сценарий:** два `execute_sandboxed_command()` используют один workspace без исходного `.codex`:

1. A создаёт placeholders и занимает native ACL mutex.
2. B видит уже созданные paths и ожидает mutex.
3. A завершается, восстанавливает DACL и Python cleanup удаляет placeholder.
4. B входит в mutex; отсутствующий protected path пропускается.
5. B создаёт `.codex/config.toml`.

Фактический результат:

```text
writer_rc=0
target_exists=True
content='TAMPERED'
```

Штатный concurrency-тест с существующими `.git`/`.env` не покрывает missing-placeholder ownership.

**Исправление:** включить placeholder acquisition и cleanup в ту же cross-process координацию либо использовать reference-counted per-workspace placeholder ownership. Нельзя удалять placeholder, пока ожидающие/активные runs всё ещё ссылаются на него. Добавить именно missing-path + contention live regression.

### T2 / R3. Ошибка чтения journal directory превращается в успешный empty recovery

**Код:**  
`native/codex-win-sandbox/src/main.rs:2286-2290,4773-4780`  
`packages/codex-core/src/codex_core/sandbox.py:1507-1527,1742-1751`

Любая ошибка `fs::read_dir()` возвращает пустой successful `RecoveryReport`. Пустой `errors` даёт exit code 0, который Python принимает как завершённое recovery.

**Воспроизведение:** во время running command journal directory был переименован, а на исходном пути создан regular file; затем command cancelled. Сразу после cancellation:

```text
after_cancel_dacls_identical=False
stale_aces_after_cancel=[True, True]
journal_saved_count=1
```

Ручное recovery из переименованного каталога затем восстановило DACL.

**Исправление:** только `NotFound` означает empty journal. Остальные enumeration errors должны попадать в `RecoveryReport.errors`; Python обязан считать recovery failed/incomplete и повторять либо явно сообщать cleanup failure. Добавить live fault-injection test после cancellation.

### T3 / R5. In-root protected path с `..` silently пропускается

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:281-289,931-940,1185-1202`

Relative path, содержащий `..`, не нормализуется, а молча пропускается placeholder preparation. Для несуществующего результата Windows omit `--read-only-path`, Linux использует неэффективный `--ro-bind-try`.

**Воспроизведение:** при существующем `workspace/existing`, отсутствующем `.codex` и:

```python
read_only_paths=["existing/../.codex"]
```

команда создала `.codex/config.toml` с `exit_code=0`.

**Исправление:** лексически нормализовать in-root relative paths и проверить containment после resolution либо отклонять `..` через `SandboxUnavailableError` до spawn. Silent skip недопустим. Нужны Windows/Linux regressions.

### T4 / R6. Nested RO path не перекрывает inherited RW ancestor

**Код:**  
`packages/codex-core/src/codex_core/permissions.py:112-139`  
`packages/codex-core/src/codex_core/config_loader.py:688-698,735-747`  
`packages/codex-core/src/codex_core/security.py:208-235`

`_merge_root_layer()` сравнивает только exact canonical keys. Если parent имеет RW `external`, а child получает RO `external/nested`, RW ancestor остаётся и `PathGuard` разрешает запись.

**Воспроизведение:** `parent → mid → child`, RO grant на `external/nested`; `WriteFileTool` вернул `is_error=False` и создал `should_be_blocked.txt`. Тот же пробел воспроизводится через global extra RO под profile-inherited RW ancestor.

**Исправление:** реализовать nested path-specific RO precedence в enforcement либо отклонять downgrade, пока RW ancestor остаётся эффективным. Добавить nested exact/descendant tool-level тесты.

---

## 5. Средний приоритет

### T5 / R2. Child timeout одновременно является mutex queue timeout

**Код:**  
`native/codex-win-sandbox/src/main.rs:1756-1804,3658-3660`  
`packages/codex-core/src/codex_core/sandbox.py:1723-1735`

`config.timeout_ms` ограничивает и ожидание всех named mutexes, и выполнение child. Outer runner при этом имеет только command timeout + 5 секунд.

**Воспроизведение:** два одновременных двухсекундных commands в одном workspace:

```text
A: exit_code=1, timed_out=False
   "timed out after 2000 ms waiting for cross-process ACL mutex"
B: exit_code=124, timed_out=True
```

Mutex loser вообще не запустил команду.

**Исправление:** разделить queue/lock и execution deadlines. Outer budget должен покрывать lock wait + child execution + cleanup либо queue timeout должен передаваться как явный `timed_out` через status channel.

### T6 / R10. Явный RPC conflict silently принимается

**Код:** `packages/codex-server/src/codex_server/server.py:1082-1096,1100-1104`

При incoming `sandbox_mode='workspace-write'` handler может удалить значение до validation, если current mode implicit либо probe считает комбинацию incompatible. Это скрывает не только serialized default, но и намеренно переданный conflict.

**Прямой JSON-RPC сценарий:**

```json
{
  "config": {
    "default_permissions": ":read-only",
    "sandbox_mode": "workspace-write"
  }
}
```

вернул `is_error=False`; `sandbox_mode` был удалён. Это противоречит заявлению, что явные конфликты отклоняются с `-32602`.

Существующий conflict test проверяет противоположную комбинацию (`read-only` + `:workspace`) и не обнаруживает проблему.

**Исправление:** не изменять явный raw RPC input. Provenance следует передавать отдельным metadata полем/версией контракта либо выдавать отдельный patch API. Добавить обе комбинации explicit conflicts.

### T7 / Transport cleanup. Cancellation `StdioTransport.close()` оставляет живой child и теряет cleanup ownership

**Код:** `packages/codex-sdk/src/codex_sdk/transport.py:262-303`

`close()` очищает `_proc`, `_reader_task`, `_stderr_task` до нескольких unshielded awaits. При cancellation процесс может остаться живым, transport не закрывается, а повторный `close()` уже не имеет ссылок для завершения cleanup.

**Воспроизведение с реальным sleeping Python child:**

```text
close_cancelled=True
returncode_after_cancel=None
transport_proc_cleared=True
```

Reproducer вручную завершил child после проверки.

**Исправление:** сохранять cleanup references до завершения; весь termination/drain/transport close выполнять как shielded operation с `try/finally`, даже если caller cancelled. Добавить real-subprocess cancellation regression.

---

## 6. Низкий приоритет

### T8 / R11. Normal profile/journal cleanup failures остаются без сообщения

**Код:** `native/codex-win-sandbox/src/main.rs:2259-2267,2671-2699`

`delete_if_created_by_us().is_ok()` теряет конкретную ошибку. Journal removal/profile-only rewrite errors также игнорируются. При transient normal-path profile deletion failure helper может вернуть успешный child status, оставив profile. При failed journal rewrite stale DACL lists могут быть применены повторно после последующих legitimate ACL changes.

**Исправление:** добавить explicit `finish() -> Result` до возврата run outcome; `Drop` оставить fallback. Передавать structured cleanup failures и проверять сохранение оставшегося journal state.

### T9 / R12. Status-file write failure скрывает реальный timeout

**Код:**  
`native/codex-win-sandbox/src/main.rs:3848-3852`  
`packages/codex-core/src/codex_core/sandbox.py:1530-1541,1753-1756`

Status-file failure возвращает `Err` и теряет известный `ChildWaitOutcome`; Python при missing status использует `timed_out=False`.

**Воспроизведение:** status path перенаправлен под regular file, команда превысила native timeout 300ms. Helper напечатал `sandbox_timeout`, затем failed to create status directory; Python вернул:

```text
exit_code=1
timed_out=False
```

**Исправление:** не выбрасывать `ChildWaitOutcome` из-за reporting failure. Использовать inherited status pipe либо structured helper error, сохраняющий `timed_out`. Добавить real-timeout + unwritable-status regression.

---

## 7. B1 и приёмка

Текущие изменения находятся в working tree поверх `5d9e374` и ещё не имеют нового GitHub Actions run. Поэтому `docs/roadmap.md` должен продолжать содержать `[ ]` для удалённого CI. После пуша необходимо проверить:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

**Рекомендация:** сначала закрыть T1–T4 как security/data-integrity проблемы, затем T5–T7 и T8–T9. Только после этого публиковать и оценивать B1. Штатные зелёные тесты подтверждают правильность основных исправлений, но не перекрывают приведённые независимые воспроизведения.
