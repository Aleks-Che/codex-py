# Шестое ревью исправлений `U1a/U1b/U2a/U2b/U7`

**Дата:** 2026-12-18  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-fifth.md`

## 1. Вердикт

**Утверждение «все пять остаточных замечаний исправлены» не подтверждается.** Основные предложенные механизмы работают в штатных сценариях, но дополнительные fault-injection probes выявили **шесть открытых групп проблем**:

1. Stage 1 native recovery удаляет identity-less replacement staging directory.
2. Native rollback игнорирует cleanup failure и безвозвратно удаляет ownership из журнала.
3. Python post-claim cleanup удаляет replacement по mutable graveyard name.
4. Python rollback не является no-replace и при collision оставляет untracked graveyard, возвращая state-deleting `replaced`.
5. Windows shared-delete fallback возвращает `removed`, хотя внешний handle может отменить delete-pending; state уже удалён.
6. Unexpected inspection `OSError` классифицируется как `True`, но оба public resolver’а затем принимают обычный in-root path вместо fail-closed отказа.

При этом подтверждены важные частичные исправления: verified-handle Stage 2/3, нормальные Stage 1/2/3 recovery, исходный pre-check replacement, исходный cross-base managed-parent leak и absolute NTFS junction rejection.

**B1 остаётся открытым:** текущие пять изменений остаются uncommitted и не имеют собственного GitHub Actions run.

Все проверки использовали свежие временные workspace/HOME/state/journal dirs. Реальное пользовательское хранилище не использовалось. Исходный код в этом ревью не изменялся.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **682 passed, 4 skipped, 0 failed**; покрытие **82.05%** |
| Полный pytest с release-helper и изолированным `--basetemp` | Exit code 0, **2 skipped**, без transport warning |
| Strict live Windows integration с release-helper | **26 passed, 0 failed** |
| `cargo test`, `cargo test --release` | По **43 passed, 0 failed** |
| Два targeted release-прогона `win32_u1` | Каждый **3/3 passed**; штатные тесты не покрывают findings ниже |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Прежний cross-base managed-parent probe | `parent_leaked=False`, `state_files=0` |
| Прежние absolute NTFS junction probes | Оба resolver’а выбрасывают `SandboxUnavailableError` |
| Python Windows primary/fallback replacement probes | Основной путь блокирует rename/rmdir; fallback сохраняет replacement при rename |
| Дополнительные Stage 1/post-claim/rollback/delete-cancel/OSError probes | Воспроизвели открытые findings ниже |

Linux/macOS живые команды на этой Windows-машине не выполнялись. POSIX conclusions отмечены отдельно как static reasoning; Windows probes выполнялись на реальной файловой системе/Win32 API. WSL имеет только служебную `docker-desktop` среду, Docker engine недоступен, поэтому они не использовались как substitute для Linux/macOS acceptance.

Отдельный нештатный native-прогон reviewer с агрессивной `LOCALAPPDATA` изоляцией снова получил одну известную read-only/`%TEMP%` ошибку (`main.rs:7245-7265`). Основные debug/release suites, targeted U-tests и live integration прошли; этот isolation-sensitive результат не использовался для verdicts ниже.

## 3. Статус пунктов

| ID | Статус | Итог |
|---|---|---|
| **U1a** | **Частично / открыто** | Handle-based identity/DACL/delete для Stage 2/3 исправлены, но Stage 1 recovery удаляет replacement без identity |
| **U1b** | **Частично / открыто** | Staged creation и обычные crash stages работают, но Stage 1 replacement unsafe, а failed rollback cleanup забывается журналом |
| **U2a** | **Частично / открыто** | Исходный pre-check case исправлен; остаются post-claim race, rollback collision/no-replace и cancellable Windows fallback |
| **U2b** | **Исходный сценарий исправлен; связанный ownership дефект открыт** | Managed parent теперь сохраняется и reaping работает, но ошибочный Windows `removed` всё ещё удаляет state раньше фактического удаления |
| **U7** | **Частично / открыто** | Real absolute junctions отклоняются; unexpected inspection errors ещё принимаются public resolvers |

## 4. Высокий приоритет

### V1 / U1a+U1b. Stage 1 recovery удаляет replacement staging без сохранённой identity

**Код:**

- `native/codex-win-sandbox/src/main.rs:3825-3852` — Stage 1 сохраняется с `identity: None`, затем создаётся staging;
- `main.rs:2905-2943` — `delete_unindexed_staging_dir_by_handle()` проверяет только basename prefix и non-reparse directory type;
- `main.rs:2958-2961` — Stage 1 cleanup вызывает это удаление;
- `main.rs:10285-10352` — tests покрывают обычный staging и unrelated **target**, но не replacement **staging**.

Handle-based deletion исключает replacement после открытия handle, но не доказывает ownership объекта, который был заменён до открытия. Для Stage 1 expected identity отсутствует, поэтому любой пустой обычный каталог с подходящим именем считается удаляемым.

**Независимый live probe основной проверки:** создан настоящий dead-PID Stage 1 journal; staging directory удалён и создан заново с другой identity; запущен production release `--recover-acl-journal`:

```text
returncode=0
stdout={"recovered": 1, "skipped_alive": 0, "errors": []}
original_identity != replacement_identity
replacement_survived=False
journal_exists=False
```

Независимый native reviewer получил тот же результат с customized inheritance: replacement staging удалён, unrelated target сохранён, journal finalized. Это тот же data-integrity класс, что исходный U1a, только на менее предсказуемом staging path.

**Исправление:** Stage 1 recovery не должен удалять identity-less surviving object. Чтобы не вернуть crash leak, создание должно с самого начала использовать handle/delete-on-close protocol, а после успешного Stage 2 persist delete disposition можно снимать на том же handle. Либо необходимо консервативно сохранять Stage 1 survivor и явно документировать возможный leak. Добавить replacement-staging regression с проверкой identity и DACL.

### V2 / U2a. Post-claim verification отделена от `rmdir` по mutable graveyard name

**Код:**

- POSIX `dir_fd`: `packages/codex-core/src/codex_core/sandbox.py:1422-1464`;
- path-based fallback: `sandbox.py:1507-1521`.

После rename в graveyard код проверяет identity и затем отдельно вызывает `os.rmdir(graveyard_name, dir_fd=parent_fd)`/`graveyard.rmdir()`. `dir_fd` закрепляет parent, но не claimed child. Другой процесс может переименовать verified original из graveyard, создать там новый empty directory и позволить cleanup удалить replacement.

**Независимо воспроизведено основной проверкой** через interposition сразу после post-claim query:

```text
status='removed'
postclaim_replacement_created=True
replacement_identity_differs=True
graveyard_replacement_survived=False
verified_original_survived_hidden=True
target_exists=False
```

Reviewer получил эквивалентный direct-fallback результат. На POSIX тот же интервал существует статически между `:1423` и `:1463`; живой Linux/macOS probe не выполнялся.

**Исправление:** нельзя делать check-then-`rmdir` по изменяемому public graveyard name. Нужен механизм, привязывающий удаление к проверенному объекту; если платформа не предоставляет такой безопасный вариант, следует консервативно сохранять/quarantine объект с durable recovery state. Добавить interposition именно между post-claim verification и `rmdir`.

### V3 / U2a. Rollback без no-replace может удалить новый POSIX target или потерять ownership graveyard

**Код:**

- `dir_fd` rollback: `sandbox.py:1426-1460`, `:1466-1488`;
- path fallback: `sandbox.py:1507-1541`;
- state deletion на `replaced`: `sandbox.py:1604-1607`, `:1670-1673`, `:1769-1772`.

Rollback использует обычный `os.rename(graveyard, path)`:

1. На POSIX, если другой процесс успел создать empty `path`, rename может заменить этот directory, то есть удалить новый объект.
2. Если rollback сталкивается с destination или получает другой `OSError`, функция всё равно возвращает `replaced` либо исходный removal status. `replaced` заставляет callers удалить state, хотя claimed directory остаётся под untracked graveyard name.
3. `contextlib.suppress(OSError)` на `:1427-1433` дополнительно скрывает rollback failure.

**Независимый live direct-fallback collision probe основной проверки:**

```text
status='replaced'
rollback_collision_created=True
new_target_survived=True
untracked_graveyard_exists=True
claimed_directory_still_in_graveyard=True
```

Windows production использует handle-based implementation; этот probe воспроизводит общий POSIX-style fallback и ошибку возвращаемого статуса. POSIX overwrite нового empty target дополнительно следует из стандартной semantics обычного `rename`, но локально на Linux/macOS не выполнялся.

**Исправление:** использовать atomic no-replace rollback (`renameat2(RENAME_NOREPLACE)`/`renamex_np(RENAME_EXCL)` либо корректный platform wrapper). При rollback failure возвращать отдельный retryable/error outcome и сохранять state с original и graveyard locations. Нельзя преобразовывать failed rollback в state-deleting `replaced`. Добавить destination-collision и injected rollback-`OSError` regressions.

## 5. Средний приоритет

### V4 / U1b. Native failed rollback cleanup игнорируется и ownership удаляется из journal

**Код:**

- identity-query failure: `native/codex-win-sandbox/src/main.rs:3853-3856`;
- Stage 2 persist failure: `main.rs:3865-3874`;
- `MoveFileExW` failure/`ALREADY_EXISTS`: `main.rs:3886-3895`;
- Stage 3 persist failure: `main.rs:3941-3945`;
- последующая normal finalization: `main.rs:4140-4175`.

Во всех четырёх блоках результат cleanup отбрасывается, placeholder удаляется из in-memory journal и это удаление сохраняется. Если verified cleanup завершился ошибкой, staging/final target остаётся без recovery record; finalization может затем удалить журнал.

**Независимый live fault-injection native reviewer:** в изолированной временной копии текущего source был добавлен только test. Pre-move hook добавил файл в staging (гарантированный directory-not-empty при rollback) и создал target для `ALREADY_EXISTS`:

```text
ensure_placeholder_dir_with_hook(...) = Ok(...)
staging directory remains on disk
on-disk created_placeholders = []
AclGuard::finish() = Ok(...)
journal deleted
```

Текущий `ALREADY_EXISTS` regression `main.rs:10449-10518` использует empty staging, поэтому rollback всегда успешен и не покрывает этот путь.

**Исправление:** propagate/combine rollback errors и сохранять Stage 1/2/3 record до definitive safe cleanup outcome. Нельзя durably pop ownership после `Err`. Применить единообразно ко всем четырём блокам и добавить failed-`ALREADY_EXISTS` rollback regression с сохранением recoverable journal.

### V5 / U2a+U2b. Windows shared-delete fallback сообщает `removed` до irrevocable deletion

**Код:**

- fallback: `packages/codex-core/src/codex_core/sandbox.py:1246-1282`;
- disposition и unconditional `removed`: `sandbox.py:1318-1339`;
- state deletion/ancestor reaping: `sandbox.py:1769-1791`.

Если внешний handle с `DELETE` и `FILE_SHARE_DELETE` заставляет перейти на fallback, `SetFileInformationByHandle(FileDispositionInfo)` может успешно установить delete-pending, но внешний handle способен затем сбросить disposition. Helper уже вернул `removed`, а coordinated cleanup удалил state.

**Независимый live production-dispatcher probe основной проверки:**

```text
status='removed'
delete_pending_cancelled=True
directory_survived_after_cancel=True
identity_survived=True
```

Reviewer дополнительно подтвердил coordinated-state variant: после release `state=False`, после external cancel directory сохранилась с прежней identity и без recovery state. Это восстанавливает unowned-placeholder persistence и может нарушить pending ancestor cleanup.

Primary no-`FILE_SHARE_DELETE` path корректно блокирует rename/rmdir interposition; проблема относится именно к fallback и deferred delete-pending semantics.

**Исправление:** при initial sharing violation возвращать retryable `error` и сохранять unleased state вместо fallback с cancellable deletion, либо не сообщать `removed`, пока удаление не стало irrevocable. Добавить external-handle cancel-after-release regression.

### V6 / U7. Inspection `OSError` всё ещё принимается public resolvers

**Код:**

- boolean classification: `sandbox.py:229-268`;
- absolute validator: `sandbox.py:344-358`;
- relative/resolved-chain equivalents: `sandbox.py:391-410`, `:430-447`;
- public entry points: `sandbox.py:508-514`, `:630-635`.

`_is_symlink_or_reparse_point()` теперь возвращает `True` при unexpected inspection error, но callers трактуют `True` как подтверждённый link, вызывают `resolve()` и принимают путь, если resolved target остаётся in-root. Таким образом Boolean helper формально fail-closed, а фактические resolvers — нет.

**Независимый fault-injection probe основной проверки:** `Path.is_symlink()` выбрасывает `PermissionError` для обычного in-root component, последующий `resolve()` успешен:

```text
oserror_classification=True
resolver={'accepted': ['<temp>/workspace/ordinary/.codex']}
placeholders={'accepted': [(workspace, ['ordinary', '.codex'])]}
```

Новый test `tests/unit/test_review_sandbox_process.py:2539-2560` проверяет только Boolean helper, но не resolver/backend behavior. Продемонстрированный accepted path всё ещё проходит resolved-root checks; finding относится именно к нарушению заявленного inspection-error fail-closed contract.

**Исправление:** различить confirmed reparse point, missing/non-reparse entry и inspection failure. Unexpected inspection error должен непосредственно приводить к `SandboxUnavailableError` во validation paths. Добавить resolver и backend regressions, где inspection fails, а поздний `resolve()` succeeds.

## 6. Подтверждённые исправления

- **Native verified handles:** `main.rs:2185-2228` использует `FILE_FLAG_OPEN_REPARSE_POINT`, первоначально исключает `FILE_SHARE_DELETE`; identity проверяется на returned handle (`:2233-2249`). Delete использует `DELETE | FILE_READ_ATTRIBUTES` и `FileDispositionInfo` (`:2840-2902`), DACL — `GetSecurityInfo`/`SetSecurityInfo` на том же handle в normal и recovery paths.
- **Native Stage 2/3:** replacement checks, post-move recovery, обычный `ALREADY_EXISTS`, legacy no-identity preservation и shared-delete replacement tests проходят.
- **U2a original case:** replacement после pre-check теперь сохраняется с replacement identity; normal non-empty rollback сохраняет sentinel.
- **U2b original case:** state родителя сохраняется с `leases=[]`; после release B удаляются leaf и parent, state files отсутствуют. Missing-child variant также очищается final stale-state sweep. Nested ancestor/child lock не обнаружен: reaping начинается после release child lock (`sandbox.py:1789-1791`).
- **U7 absolute junction:** relative и absolute real NTFS junction paths отклоняются обоими resolvers и backends; live Windows integration проходит **26/26**.

## 7. Приёмка и B1

Для закрытия итерации необходимо исправить **V1–V6** и добавить regressions на точные interpositions выше, а не только на завершённый replacement до проверки. После этого требуются commit/push и успешный новый GitHub Actions run:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого ни полное закрытие пяти замечаний, ни B1 не подтверждены.
