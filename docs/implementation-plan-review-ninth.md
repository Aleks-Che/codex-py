# Девятое ревью исправлений `R8-1/R8-2` и `P8-1…P8-8`

**Дата:** 2026-12-18  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-eighth.md`

## 1. Вердикт

**Утверждение «все замечания исправлены» не подтверждается.**

Подтверждены исправления **P8-1, P8-3, P8-5, P8-7** и POSIX `0700` test regression. Новые direct R8 tests проходят, но дополнительные production/interposition probes выявили семь остаточных групп:

- **R9-1 / R8-1+R8-2:** native pending и verified crash records принимают ambiguous `NotFound`/`Replaced`, удаляя journal при hidden non-empty original;
- **R9-2 / R8-1:** `disp_ok=false` + `Matched` не выставляет `unconfirmed_post_drop`, поэтому rename после probe приводит к journal finalization;
- **R9-3:** present wrong-typed native JSON safety flags молча становятся `false`;
- **P9-1 / P8-2:** direct и restart rollback подвержены substitution после verification, но до rename;
- **P9-2 / P8-4:** `original_path` остаётся произвольным recovery destination;
- **P9-3 / P8-6:** legacy state без `forbidden_roots` может выбрать quarantine внутри workspace;
- **P9-4 / P8-8:** directory `fsync` errors подавляются, поэтому durability failure возвращает success.

**B1 остаётся открытым:** текущие изменения uncommitted и не имеют собственного GitHub Actions run.

Исходный код основной проверки не изменялся. Все probes использовали временные workspace/HOME/state/journal/quarantine dirs; реальное пользовательское хранилище не затрагивалось. Дополнительные reviewer interpositions были изолированы от рабочего source tree.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **698 passed, 4 skipped, 0 failed**; покрытие **81.40%** |
| Полный pytest с release-helper | Exit 0, **4 skipped** |
| `cargo test`, `cargo test --release` | По **52 passed, 0 failed** |
| Live Windows integration | **26 passed, 1 Linux-only skipped** |
| Новые Python P8/N1 tests | **9/9**, три повторных прогона |
| Новые native R8 tests | **2/2**, три повторных прогона |
| Python reviewer targeted selection | **11 passed**; full review test file без failures |
| `ruff`, `mypy` (73 файла), `clippy` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Настоящие Ubuntu/WSL Linux probes | Подтвердили исправления и воспроизвели P9-1/P9-3/P9-4 |
| Production native recovery probe | Воспроизвёл R9-1 |

Linux probes использовали реальный `sandbox.py`, импортированный read-only со stubs только для unrelated imports и отключённым bytecode writing. Выполнялись настоящие `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync` и ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Полный Linux pytest и live macOS не выполнялись; macOS conclusions остаются static до CI.

## 3. Статус пунктов восьмого ревью

| ID | Статус | Итог |
|---|---|---|
| **R8-1 / V8** | **Частично / открыто** | Direct post-drop regression исправлен, но `Matched` не маркируется unconfirmed, а crash recovery снова принимает ambiguous outcomes (R9-1/R9-2) |
| **R8-2 / V9** | **Частично / открыто** | Non-empty survivor по original path сохраняет pending journal; external rename → `NotFound`/`Replaced` финализирует ownership (R9-1) |
| **P8-1 / N2** | **Исправлено** | Restart disappearance переводится в `disappeared_after_claim`; manifest/state/graveyard сохраняются |
| **P8-2 / N2** | **Частично / открыто** | Mismatch до inspection не перемещается; substitution после verification всё ещё adopted (P9-1) |
| **P8-3 / N3+N1** | **Исправлено в production path** | Non-default registry failure возвращает `error`, target/identity/state сохранены, manifests не создаются |
| **P8-4 / N1** | **Частично / открыто** | Source containment/root privacy работают; arbitrary `original_path` rollback остаётся (P9-2) |
| **P8-5 / N1** | **Исправлено по safe contract** | Default `allow_posix_rmdir=False` сохраняет entry; unsafe opt-in явно ограничен offline maintenance |
| **P8-6 / N3** | **Частично / открыто** | Новые states выбирают root вне writable roots; legacy/no-root state не fail-closed (P9-3) |
| **P8-7 / N1** | **Исправлено** | Structured load сохраняет `pending_claim` при transient manifest read error |
| **P8-8 / N1+N3** | **Частично / открыто** | File fsync, atomic replace, 0600 и temp reconciliation работают; directory fsync errors подавляются (P9-4) |
| **POSIX 0700 test** | **Исправлено** | `qdir_rb` подготавливается через `_prepare_quarantine_dir()`; prepared-root Linux pruning прошёл |

## 4. Высокий приоритет — native

### R9-1 / R8-1+R8-2. Ambiguous `NotFound`/`Replaced` финализируют crash recovery

**Код:** `native/codex-win-sandbox/src/main.rs:3217-3221`, `:3233-3252`; recovery finalization `:3697-3705`, `:3721-3724`.

Identity-less `pending_create` принимает `NotFound` как auto-delete/pre-create outcome. Ordinary verified placeholders дополнительно принимают `Replaced`. Но NT не удаляет non-empty `FILE_DELETE_ON_CLOSE` directory; после hard kill handles закрыты, и surviving original можно переименовать до recovery. `NotFound`/`Replaced` на original path не доказывает уничтожение original.

**Production probe основной проверки** использовал корректную новую on-disk запись `{"path": <target>, "pending_create": true}`. Non-empty original с marker был переименован до recovery:

```text
returncode=0
stdout={"recovered": 1, "skipped_alive": 0, "errors": []}
journal_exists=False
hidden_original_survived=True
marker_survived=True
```

Независимый real-child probe без persistence failure успешно выполнил `ensure_placeholder_dir()`, persisted identity, добавил marker, был hard-killed, после чего original переименован:

```text
NotFound: recovered=1, errors=[], journal_exists=false, moved_exists=true
Replaced: recovered=1, errors=[], journal_exists=false,
          replacement_exists=true, moved_exists=true
```

При persistent journal failure + `disp_ok=false` + post-drop rename + hard kill on-disk запись остаётся `pending_create=true, identity=None`, поскольку transition persistence отбрасывается на `:4219`, `:4278`, `:4287`, `:4303`; recovery повторяет ownership loss.

Связанный retry defect: если unconfirmed original успешно удалён, но DACL restoration/journal rewrite fails, следующий retry видит `NotFound` и может удерживать unconfirmed journal бесконечно (`:3190-3213`, `:3331-3351`, `:3736-3748`). Нужна явная terminal/reconciled state machine, а не повторная неоднозначная классификация.

**Исправление:** не считать `NotFound`/`Replaced` доказательством deletion для pending/crash-recovered records без подтверждённого cleanup. Сохранять ambiguous records с явным operator reconciliation. Добавить successful-identity non-empty hard-kill → rename и persistent-failure/post-drop/hard-kill regressions.

### R9-2 / R8-1. `disp_ok=false` + `Matched` не сохраняет unconfirmed ownership

**Код:** `main.rs:4284-4287` и `:4674-4683`.

Если delete arming failed, но post-drop probe находит original (`Matched`), обе ветки сохраняют обычный `unconfirmed_post_drop=false`. Handle уже закрыт; rename сразу после probe теряет ownership.

**Live post-create persistence scenario:**

1. One-shot persist failure; placeholder становится non-empty.
2. `disp_ok=false`; probe возвращает `Matched`.
3. Следующий persist успешен, но записывает ordinary state.
4. Original переименован после return из `ensure_placeholder_dir()`.

```text
finish=Ok(())
journal_exists=false
moved_original_exists=true
```

Normal `finish()` с `ERROR_DIR_NOT_EMPTY` также сохраняет ordinary verified journal; rename после finish и dead-PID recovery дали `recovered=1`, `journal_exists=false`, `moved_original_exists=true`. Текущий R8-1 test переименовывает до probe и снимает persistence fault перед finish (`:12383-12397`), поэтому не покрывает эту последовательность.

**Исправление:** при любом `disp_ok == false` выставлять и durable сохранять `unconfirmed_post_drop=true` для `Matched`, `NotFound`, `Replaced` и probe error — в rollback и `cleanup_inner()`.

### R9-3. Wrong-typed JSON safety flags молча становятся `false`

**Код:** `main.rs:2669-2676`.

`pending_create` и `unconfirmed_post_drop` читаются через `as_bool().unwrap_or(false)`. Отсутствие поля необходимо для backward compatibility, но present wrong-typed value должен делать journal invalid. Сейчас `"unconfirmed_post_drop": "true"` принимается как `false`.

**Live probe:**

```text
parsed_ok=true
parsed_flag=Some(false)
recovered=1
journal_exists=false
moved_exists=true
```

**Исправление:** absent → `false`; present non-boolean → reject journal. Также отклонять противоречивые комбинации flags/identity/staging. Добавить malformed-flag recovery tests.

## 5. Высокий приоритет — Python rollback

### P9-1 / P8-2. Verified-only rollback не связывает rename с verified inode

**Код:**

- direct verification закрывает `entry_fd`: `packages/codex-core/src/codex_core/sandbox.py:2616-2618`, затем rollback `:2622-2623`;
- mutable-name rename: `:2413-2423`;
- recovery inspection закрывает FD `:2850-2853`, rename `:3078-3098`;
- manifest удаляется после success `:2448-2453`.

`qdir_fd` фиксирует parent quarantine directory, но **не фиксирует inode у `entry_name`**. Same-UID writer может переименовать verified original и создать replacement после проверки, но до `_rename_noreplace()`.

**Настоящий Linux direct `dir_fd` probe:**

```text
status='not_empty'
rename_calls=2
foreign_adopted=True
verified_original_hidden=True
original_marker_survived=True
manifest_survived=False
```

Original был сделан non-empty после claim, прошёл expected identity check, затем replacement внесён непосредственно перед rollback. Foreign replacement оказался в workspace, verified original сохранился под hidden name, manifest удалён.

Независимый reviewer воспроизвёл и restart recovery variant:

```text
rolled_back=1
foreign_adopted=true
verified_original_hidden=true
manifest_survives=false
```

Существующие tests заменяют entry **до inspection** и не покрывают этот более поздний интервал.

**Исправление:** в concurrent same-UID threat model не выполнять automatic non-empty rollback по mutable pathname. Сохранять такие entries как `rollback_failed` для offline handling либо ограничить rollback явно документированной maintenance паузой. Добавить direct и recovery interpositions непосредственно перед rollback rename.

## 6. Средний приоритет — recovery authorization и legacy state

### P9-2 / P8-4. `original_path` остаётся arbitrary recovery destination

**Код:** `sandbox.py:2782-2802`, rollback `:3078-3098`.

Новая validation правильно проверяет normalized absolute paths, source direct containment и manifest stem. Но `original_path` проходит только lexical absolute-path validation и не связывается с matching lease/`pending_claim` или persisted writable roots.

**Live Windows recovery probe независимого reviewer:** valid in-root `pending_claim` с matching non-empty entry указал unrelated external `original_path`:

```text
rolled_back=1
external_destination_created=true
qentry_survives=false
manifest_survives=false
```

Исходный out-of-root **source** deletion исправлен, но corrupted manifest всё ещё может переместить in-root entry в произвольный absent absolute destination. POSIX/macOS имеют тот же missing destination authorization statically.

**Исправление:** до любого rollback требовать matching lease/`pending_claim` association и авторизовать `original_path` через persisted writable roots. По возможности anchor destination parent через `dir_fd`. Orphaned/uncertain records сохранять без rename. Полный отказ от automatic rollback из P9-1 также устраняет эту операцию.

### P9-3 / P8-6. Legacy/no-root state снова допускает workspace-local quarantine

**Код:** backward-compatible load `sandbox.py:1527-1533`; selector fallback `:1931-2056`.

Новые coordinated states сохраняют и propagates `forbidden_roots`; это подтверждено. Но при отсутствии roots selector знает только `target.parent`/`target` и может выбрать HOME cache или ancestor внутри фактического workspace.

**Настоящий Linux probe без `forbidden_roots`, с `HOME=workspace`:**

```text
selected=<workspace>/.cache/codex-py-placeholder-quarantine-1000
selected_inside_workspace=True
```

Независимый forced-EXDEV legacy-state probe также завершился `status='quarantined'` с registered root внутри workspace.

**Исправление:** если concrete writable roots недоступны, fail-closed до non-default fallback, возвращая `error` с сохранением target/state. Нельзя угадывать workspace boundary по target ancestors. Добавить legacy-state regression.

## 7. Средний приоритет — durability

### P9-4 / P8-8. Directory `fsync(EIO)` подавляется и write возвращает success

**Код:** `sandbox.py:1350-1361`, caller `:1368-1392`.

Правильно реализованы exclusive `0600` temp, file `flush()` + `fsync()`, atomic `os.replace()`, directory fsync attempt и dead-PID temp reconciliation. Однако `_fsync_directory_best_effort()` перехватывает **любой** `OSError`, хотя comment говорит о virtual/pseudo filesystems. На Windows directory metadata flush отсутствует.

**Настоящий Linux probe:** первый file `fsync` выполнен реально, второй directory `fsync` получил injected `EIO`:

```text
returned_success=True
error=None
target_exists=True
fsync_calls=2
```

Таким образом manifest/root/state writer сообщает успешную «durable» запись после подтверждённого directory flush failure. Документация называет parent fsync best-effort, но это не выполняет требование P8-8 о durable pending intent/registration перед rename.

**Исправление:** подавлять только явно поддерживаемые unsupported-filesystem errors; `EIO` и другие unexpected failures должны пробрасываться. Нужно явно определить Windows durability semantics. Добавить fault-injection tests на file и directory fsync. Literal power-loss acceptance требует fault-filesystem/platform testing; PID-only temp liveness может conservatively задерживать cleanup при PID reuse, но не должен использоваться как доказательство безопасного удаления.

## 8. Подтверждённые исправления и повторённые probes

### Native

- Узкие R8-1 tests трижды прошли: при `disp_ok=false` и rename **до** post-drop probe `NotFound` сохраняет `unconfirmed_post_drop` и journal; более поздний `Matched` interval остаётся открыт (R9-2).
- Non-empty pre-journal survivor, оставшийся по original path, теперь сохраняет durable `pending_create` и не удаляется без identity.
- Atomic V7 collision, held-handle V8, empty V9 auto-delete и exclusive V10 regressions остаются зелёными.
- `write_file_atomic()` вызывает `File::sync_all()` перед replacement.

### Python / настоящий Linux

- **P8-1:** `phase='disappeared_after_claim'`, manifest/state/graveyard и hidden identity сохранены после recovery + lease sweep.
- **P8-2 immediate mismatch:** `phase='rollback_failed'`, replacement остаётся в quarantine, original path не создан, manifest сохранён.
- **P8-3:** exact non-default registry failure после реального `EXDEV`: `status='error'`, target/identity/state сохранены, fallback manifests отсутствуют.
- **Обычный N3:** реальный `EXDEV` завершился `status='quarantined'`, target удалён из workspace, non-default root зарегистрирован, manifest `verified_quarantined`.
- **P8-4 source containment:** out-of-root source и marker сохранены, original destination не создан, `errors=1`, manifest сохранён.
- **P8-5:** default pruning дал `skipped_policy=1` и сохранил entry; explicit offline `allow_posix_rmdir=True` затем удалил entry/manifest.
- **P8-6 new state:** selected root на том же device, зарегистрирован и находится вне workspace.
- **P8-7:** transient manifest `PermissionError` сохраняет pending marker, manifest и claimed entry.
- **P8-8 ordinary path:** два fsync calls, mode `0600`, корректный payload; dead-PID temp удалён, live-PID temp сохранён.
- Prepared `0700` quarantine root проходит recovery/pruning; прежняя test-mode проблема устранена.

## 9. Тестовое покрытие

Новый P8-3 test патчит `_register_quarantine_root` безусловно (`tests/unit/test_review_sandbox_process.py:4067-4068`, `:4102`). Поскольку default root registration вызывается до первого rename (`sandbox.py:2476-2479`), test может завершиться до фактического `EXDEV`. Production path независимо проверен точным non-default-only injection, но regression test следует сузить к non-default roots и явно assert одну failed cross-device rename attempt.

Для следующей итерации обязательны tests:

- native pending non-empty survivor → external rename → recovery;
- direct и recovery post-verification rollback substitution;
- arbitrary `original_path` destination rejection;
- legacy state без `forbidden_roots`;
- directory fsync `EIO` и unsupported-fs allowlist.

### Отдельный TEMP-isolation failure

Независимый native reviewer получил **51 passed, 1 failed** в debug suite с перенаправленным isolated `%TEMP%`. Основная проверка повторила точный test на фактическом source с временными HOME/TEMP/TMP/LOCALAPPDATA/journal:

```text
tests::win32_appcontainer_read_only_blocks_workspace_write
main.rs:7942: left=1, right=0
```

Команда read-only child `type ... > "%TEMP%\ro_read_check.txt"` завершилась с exit 1. Обычный debug suite без такого redirection прошёл 52/52. Это отдельный environment/isolation дефект вне исходных R8/P8 сценариев; его нужно расследовать и при необходимости исправить, а не скрывать сменой окружения.

## 10. Приёмка и B1

До закрытия необходимо исправить **R9-1…R9-3 и P9-1…P9-4**, повторить все прежние и новые probes и прогнать полный Linux/macOS suite. После успешной независимой приёмки выполнить commit/push и дождаться зелёных:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого ни полное закрытие замечаний восьмого ревью, ни B1 не подтверждены.
