# Повторное ревью исправлений `implementation-plan-review.md`

**Дата:** 2026-12-18  
**Проверенный коммит:** `5d9e37428cfca3d4a85d93c469fa32fdb56b003a`  
**Базовое ревью:** `docs/implementation-plan-review.md`  
**Удалённый CI:** <https://github.com/Aleks-Che/codex-py/actions/runs/50274834026>

## 1. Вердикт

**Утверждение «все 20 замечаний исправлены» не подтверждается.** Многие первоначальные reproducers действительно закрыты, но остаются критический путь выполнения fake helper, живые нарушения DACL при concurrency/cancellation, незакрытые варианты H4/H7/H8/H11/H12/M1/L2 и красный удалённый CI.

- Полностью подтверждены исправлениями исходные сценарии: **H1, H2, H3, H9, H10, M2, M3, L1**.
- Исправлены и проходят локальный Windows-runtime, но не подтверждены зелёным кроссплатформенным CI: **H6, M4**.
- Частично исправлены либо имеют новые reachable-сценарии: **C1, H4, H5, H7, H8, H11, H12, M1, L2**.
- **B1 не закрыт:** новый опубликованный run содержит шесть завершённых failed jobs; macOS live job на момент проверки ещё ожидал runner.

Ниже перечислены только остаточные/новые проблемы. Исправленные сценарии и тестовые доказательства приведены в итоговой таблице.

## 2. Выполненные проверки

| Проверка | Результат независимого повтора |
|---|---|
| `QT_QPA_PLATFORM=offscreen uv run pytest tests/unit tests/e2e -q --cov` | **650 passed, 4 skipped, 0 failed**; покрытие **82.35%** |
| Strict live Windows integration с release-helper | **12 passed, 0 failed** за 9.82s |
| Полный локальный `uv run pytest -q --no-cov` с release-helper и strict sandbox | Exit code 0; integration включены, **2 skipped** |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `cargo test` и `cargo test --release` | По **27 passed, 0 failed** |
| Пять дополнительных повторов `cargo test` | Все успешны |
| `uv pip check`, `uv build --all-packages`, `codex-py doctor` | Успешно |
| RW→RO CLI, project custom profile, hand-written `:read-only`, bare-server retention | Первоначальные сценарии исправлены |
| GitHub Actions для `5d9e374` | **B1 остаётся открытым**, подробности ниже |

Pytest после успешного завершения также выводит non-fatal `Exception ignored in BaseSubprocessTransport.__del__` / `RuntimeError: Event loop is closed`. Это не меняет exit code, но указывает на оставшуюся проблему очистки subprocess transport в тестах.

---

## 3. Статус всех исходных замечаний

| ID | Статус | Результат повторной проверки |
|---|---|---|
| **B1** | **Не закрыто** | Новый run `50274834026` падает; см. раздел 4 |
| **C1** | **Частично, всё ещё exploitable** | CWD/PATH удалены, но project-local `sys.executable` остаётся доверенным; R1 |
| **H1** | **Исправлено** | Project `permissions`, trust/sandbox keys удаляются; внешние roots больше не появляются |
| **H2** | **Исходный сценарий исправлен** | External `read_only_path` отфильтрован Python и отклонён Rust; отдельная concurrency-проблема — R2 |
| **H3** | **Исправлено** | Truncation выбрасывает `SandboxUnavailableError` до spawn; повтор с `max_entries=1` fail-closed |
| **H4** | **Частично** | Relative placeholders работают; absolute in-root paths и ошибки preparation остаются fail-open; R5 |
| **H5** | **Частично** | Внутренний timeout восстанавливает DACL; cancellation, concurrency и journal write errors остаются; R2–R4 |
| **H6** | **Исправлено локально на Windows** | Native shim и обычный `curl.exe` работают; positive 200, negative 403 и direct-denial тесты проходят; remote CI красный |
| **H7** | **Частично** | Flat global/profile RW→RO исправлен; inherited RW обходит downgrade; R6 |
| **H8** | **Частично** | Mode escalation устранена, но update удаляет thread-private permission profiles; R9 |
| **H9** | **Исправлено** | Bare server создаёт engine с user config/storage и удаляет expired rollout |
| **H10** | **Исправлено** | Project storage redirect stripped; victim rollout/index сохраняются в изолированном тесте |
| **H11** | **Частично** | Pending-turn race закрыта; stale candidate snapshot удаляет уже завершённую новую историю; R7 |
| **H12** | **Частично** | Original lock race и `OSError` исправлены; stale metadata и sidecar unlink races остаются; R7–R8 |
| **M1** | **Частично** | Load/save/reload исправлены; полный RPC `config/read`→`config/update` ломается; R10 |
| **M2** | **Исправлено** | Dry-run → confirmation → prune → UI refresh подключены и проходят main-window тест |
| **M3** | **Исправлено структурно** | Graceful-skip удалён; strict probe/pytest обязателен; remote failures теперь видны как failures |
| **M4** | **Исправлено структурно и локально** | Выполняется реальный `scheduler.run_task_now()` с run_command и side-effect проверками; POSIX CI не подтверждён |
| **L1** | **Исправлено** | Unknown revoke profile возвращает invalid argument / JSON-RPC `-32602` |
| **L2** | **Частично** | Normal created-by-us deletion работает; ошибки удаления остаются потерянными; R11 |

Дополнительно найдено ложное определение обычного child exit `124` как timeout — R12.

---

## 4. B1 — новый опубликованный CI по-прежнему красный

**Workflow:** `.github/workflows/ci.yml:50-53,146-163,165-221`  
**Run:** <https://github.com/Aleks-Che/codex-py/actions/runs/50274834026>

Для `5d9e374` получены результаты:

| Job | Результат | Failed step |
|---|---|---|
| `Verify (ubuntu-latest)` | **failure** | `Unit & smoke tests with coverage (pytest)` |
| `Verify (windows-latest)` | **failure** | `Unit & smoke tests with coverage (pytest)` |
| `Verify (macos-latest)` | **failure** | `Unit & smoke tests with coverage (pytest)` |
| `Rust Windows Sandbox Helper` | **failure** | `cargo test`; clippy успешен |
| `Live OS Sandbox Negative Tests (windows-latest)` | **failure** | живой pytest после успешной release-сборки |
| `Live OS Sandbox Negative Tests (ubuntu-latest)` | **failure** | install/probe/strict pytest step |
| `Live OS Sandbox Negative Tests (macos-latest)` | **queued** на момент среза | результата ещё нет |

Публичные unauthenticated log endpoints возвращают 403, поэтому точные удалённые assertions из логов не получены. Доступные GitHub Check Runs API однозначно подтверждают failed steps.

**Исправление:** получить логи через authenticated GitHub CLI/UI, зафиксировать конкретные failed tests и устранить runner-specific причины. До полностью зелёного повторного run чекбокс `docs/roadmap.md:123` должен оставаться `[ ]` — текущая честная маркировка roadmap корректна.

---

## 5. Критический остаточный дефект

### R1 / C1. Project-local virtual environment по-прежнему позволяет подменить helper

**Код:** `packages/codex-core/src/codex_core/sandbox.py:539-576,593-629`

`resolve_binary()` считает каталог любого `sys.executable` доверенным и ищет рядом `codex-win-sandbox.exe`. При обычном source/`uv run` запуске это может быть:

```text
<untrusted-project>\.venv\Scripts\python.exe
<untrusted-project>\.venv\Scripts\codex-win-sandbox.exe
```

Fake helper из такого project-local venv выбирается без environment override и запускается через `--probe` на хосте. Это тот же arbitrary unsandboxed host code execution, что и исходный C1.

Существующий тест `tests/unit/test_review_sandbox_process.py:757-806` размещает `sys.executable` вне проекта и не покрывает этот путь.

**Исправление:** executable-adjacent lookup разрешать только для проверяемого frozen/packaged application, не для обычного Python interpreter/venv. Предпочитать bundled helper и ограничить остальные пути доверенными install roots. Добавить regression с `<project>/.venv/Scripts/python.exe` и fake helper.

---

## 6. Высокий приоритет

### R2 / H5. Параллельные helpers нарушают protected paths и оставляют невосстановимые ACL

**Код:**  
`native/codex-win-sandbox/src/main.rs:1679-1686,2292-2364,2641-2654`

Mutex процесс-local. Два helper процесса независимо snapshot/protect/restore одни и те же workspace paths.

**Живой сценарий:**

1. A и B работают в одном workspace с `.git` в `read_only_paths`.
2. B сохраняет уже изменённый A DACL как свой snapshot.
3. A завершается и восстанавливает исходный snapshot, пока B ещё выполняется.
4. Во время B запись в `.git` снова разрешена; после завершения B остаются stale ACE A.
5. Оба journal уже удалены, поэтому `--recover-acl-journal` сообщает `recovered=0`.

В воспроизведении B успешно записал `.git/config` со значением `TAMPERED_BY_B`; после двух successful runs остался `S-1-15-2-*` ACE. Тот же механизм применим к `deny_all()` и временному раскрытию `.env`.

**Исправление:** координировать владение ACL между процессами на весь setup/run/restore lifetime либо использовать cross-process shared state/reference counting и корректное merge/restore. Process-local mutex недостаточен.

### R3 / H5. asyncio cancellation по-прежнему оставляет DACL изменёнными до будущего recovery

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:1584-1600`  
`packages/codex-core/src/codex_core/process.py:441-453`  
`native/codex-win-sandbox/src/main.rs:3535-3536`

Grace period помогает внутреннему timeout, но cancellation не имеет shielded cleanup/recovery handler. Outer runner завершает helper, а journal recovery откладывается до следующего запуска helper.

**Живое воспроизведение:** после отмены running command workspace, `.git`, `.env` и nested file имели изменённые DACL; AppContainer ACE остались. Ручной `--recover-acl-journal` затем восстановил их.

**Исправление:** на cancellation и outer hard timeout дождаться завершения helper, затем в shielded finally выполнить checked journal recovery до возврата управления. Добавить живой cancellation-тест со сравнением DACL непосредственно после отмены.

### R5 / H4. Absolute in-root protected path можно создать; ошибки placeholder preparation fail-open

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:202-206,228-234,260-284,835-844,1097-1104`

Placeholder helper обрабатывает только relative paths. Absolute путь внутри writable root пропускается; Windows затем omit несуществующий protected path, а Linux использует неэффективный для absent source `--ro-bind-try`.

**Живое воспроизведение на Windows:** при `read_only_paths=[str((workspace/'.codex').resolve())]` команда `mkdir .codex && echo injected>.codex\config.toml` вернула `exit_code=0`, создала каталог и файл.

Дополнительно `resolve()`/`mkdir()` errors в preparation приводят лишь к `break`, после чего команда всё равно запускается. Cleanup errors подавляются.

**Исправление:** нормализовать и поддерживать absolute in-root protected paths; любой failed required placeholder должен вызывать `SandboxUnavailableError` до spawn. Добавить absolute-path и injected-`mkdir`-failure тесты.

### R6 / H7. Inherited RW root обходит RW→RO downgrade на child profile

**Код:**  
`packages/codex-core/src/codex_core/config_loader.py:735-747`  
`packages/codex-core/src/codex_core/permissions.py:287-302`

Grant удаляет путь из противоположного списка только непосредственного `profile_entry`; resolver затем заново объединяет ancestor writable roots.

**Воспроизведение:** parent содержит external directory в `writable_roots`, child extends parent. После `grant_permission_path(external, access='ro', profile='child')` resolved child всё равно имеет external RW root. `WriteFileTool` успешно создал `still_writable.txt`.

**Исправление:** реализовать path-specific override при разрешении inheritance либо отклонять downgrade, если inherited RW продолжает действовать. Не изменять молча ancestor, влияя на другие profiles. Добавить parent/child tool-level regression.

### R7 / H11–H12. Stale candidate snapshot позволяет удалить новую завершённую историю

**Код:**  
`packages/codex-core/src/codex_core/rollout.py:795-844,880-905,674-755`  
`packages/codex-core/src/codex_core/engine.py:1818-1842`

Eligibility вычисляется из старого `updated_at`/`archived`. Guard повторно проверяет только **текущие** pending/active turns, но перед unlink не сверяет generation, sequence, mtime или metadata.

**Same-engine воспроизведение:** candidate reconstruction поставлен на pause; новый `engine.run_turn()` запущен и полностью завершён; затем pruning продолжен. Так как turn уже не active, guard разрешил удаление. Итог:

```text
pruned=[target_thread]
skipped=[]
rollout_exists=false
index_exists=false
```

**Cross-store воспроизведение:** второй store записал и fsynced новый `TurnCompletedEvent` после scan, но до locked unlink; pruning удалил обновлённый rollout.

**Исправление:** под engine guard/store lock/canonical sidecar lock повторно прочитать metadata/generation и заново оценить eligibility. При изменении sequence/file identity/metadata пропустить candidate или перезапустить selection.

### R8 / H12. Canonical sidecar удаляется после освобождения lock

**Код:**  
`packages/codex-core/src/codex_core/rollout.py:454-468,701-709,741-753`

JSONL удаляется под canonical sidecar lock, но затем sidecar unlock/close и только после этого unlink. На POSIX другой writer может захватить old inode в этом окне; prune удаляет pathname, а следующий writer создаёт новый inode. Inode check нового descriptor не обнаруживает writer на уже unlinked old inode.

Особенно важно для replacement writes (`rollout.py:429-452`), которые полагаются только на sidecar; direct JSONL probe не закрывает этот сценарий.

**Исправление:** canonical stable sidecar не удалять при pruning/deletion. Допустим постоянный zero-byte lock artifact либо иной stable lock object с безопасным ownership protocol. Нужен POSIX inode-interleaving тест.

---

## 7. Средний приоритет

### R4 / H5. Ошибка записи ACL journal игнорируется перед мутацией DACL

**Код:** `native/codex-win-sandbox/src/main.rs:2265-2268,2271-2289,2303-2334,2653-2654`

`persist_journal()` отбрасывает ошибки `write_journal_atomic()`. Disk-full, permission или journal-directory failure не останавливают последующее изменение DACL. После hard kill recovery record может отсутствовать.

**Исправление:** возвращать `Result`, propagate через `track_granted()` и pre-mutation callback, не изменять DACL при failed journal write. Добавить тест с unwritable journal location.

### R9 / H8. Narrow update удаляет private permission profiles read-only subagents

**Код:**  
`packages/codex-core/src/codex_core/engine.py:947-962`  
`packages/codex-server/src/codex_server/server.py:942-953`  
`packages/codex-core/src/codex_core/subagents.py:129-146,945-946`

`update_permission_roots()` заменяет полный `permissions` catalog каждого cached thread catalog, полученным из global/persisted config. Read-only subagent использует private `__codex_subagent_readonly__` profile; unrelated global grant удаляет этот profile, оставляя `default_permissions` ссылающимся на него.

Последующее разрешение завершается `Unknown permission profile '__codex_subagent_readonly__'`. Это fail-closed, а не write escalation, но ломает active read-only subagents.

**Исправление:** обновлять только затронутые global roots/named profile и сохранять остальной per-thread catalog, включая private profiles. Добавить subagent + unrelated grant regression.

### R10 / M1. Полный RPC config round trip снова делает implicit `sandbox_mode` явным

**Код:**  
`packages/codex-server/src/codex_server/server.py:1026-1037`  
`packages/codex-protocol/src/codex_protocol/config.py:223`  
`packages/codex-core/src/codex_core/permissions.py:151-160`

`config/read` возвращает полный `model_dump()`; `config/update` валидирует этот полный dict. Поэтому default `sandbox_mode='workspace-write'` попадает в `model_fields_set`. Для `default_permissions=':read-only'` следующий resolve выбрасывает conflict.

**Исправление:** сохранять/передавать explicit-field provenance через RPC либо использовать контракт update, который не превращает serialized defaults в explicit values. Добавить именно `config/read`→`config/update`→resolve regression.

---

## 8. Низкий приоритет

### R11 / L2. Profile deletion errors теряются вместе с recovery journal

**Код:** `native/codex-win-sandbox/src/main.rs:1753-1759,2138-2155,2359-2363`

Normal `Drop` игнорирует `DeleteAppContainerProfile` HRESULT. Recovery игнорирует profile load/delete failure и может удалить journal. Normal journal удаляется до более позднего profile `Drop`.

Transient deletion failure поэтому оставляет per-run profile без ошибки и recovery record.

**Исправление:** выполнять checked explicit profile deletion, удалять journal только после успеха и включать failures в recovery result.

### R12 / регрессия H5. Обычный child exit code `124` маркируется как timeout

**Код:** `packages/codex-core/src/codex_core/sandbox.py:1594-1599`

Маппинг не отличает helper timeout от нормального завершения sandboxed program с кодом 124.

**Воспроизведение:**

```text
command: exit 124
result: exit_code=124, timed_out=True
```

Команда завершилась немедленно и deadline не наступал.

**Исправление:** передавать timeout через отдельный out-of-band status channel, а не перегружать child exit code.

---

## 9. Инцидент изоляции проверки H10

Во время дополнительного H10-теста первый probe был ошибочно запущен без временного `CODEX_PY_HOME` и применил retention к реальному `C:\Users\Aleks\.codex-py`.

Удалены:

- `C:\Users\Aleks\.codex-py\sessions\thr_fa1acb376275.jsonl`
- `C:\Users\Aleks\.codex-py\sessions\thr_d9b0f89876e3.jsonl`

Сообщённый освобождённый размер: **3 904 214 байт**. Последующая проверка подтвердила отсутствие обоих файлов. Исправленный повторный тест был полностью изолирован временным HOME и затрагивал только temporary data. Через Git эти JSONL не восстанавливаются; для восстановления нужны внешняя резервная копия/Windows File History или иная независимая копия.

## 10. Что можно признать успешно исправленным

- Удалены исходные CWD/PATH lookup и добавлен fail-closed `denied_globs` limit.
- Project custom permissions и storage redirect блокируются protected keys.
- Исходный external `read_only_path` escape закрыт как Python containment, так и Rust validation.
- Relative missing-path placeholders проходят живой Windows тест.
- Обычный native timeout проходит DACL comparison; normal created-by-us profile cleanup работает.
- Windows Named Pipe shim работает с обычным `curl.exe`, включая positive upstream, denied domains/CGNAT и direct egress checks.
- Flat RW→RO, unknown revoke profile, original per-thread mode escalation, bare-server retention и original pending-turn/held-lock reproducers закрыты.
- Desktop manual prune имеет реальный dry-run/confirmation/execution flow.
- Automation test стал структурным E2E, а Linux CI больше не превращает failed probe в зелёные skips.
- Roadmap теперь корректно отделяет локальный Windows результат от невыполненного кроссплатформенного CI DoD.

**Рекомендация по приёмке:** не закрывать общий план до устранения R1–R10 и получения полностью зелёного GitHub Actions run. R11–R12 и subprocess cleanup warning можно исправлять отдельным этапом, но они должны оставаться зарегистрированными.
