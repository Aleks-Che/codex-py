# Тринадцатое ревью исправлений `P12-1…P12-3`

**Дата:** 2026-12-19  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-twelfth.md`

## 1. Вердикт

**P12-1 и P12-2 приняты в проверенном scope. Исходный P12-3 сценарий `successful unlink + failed directory fsync` исправлен, но общий retry/convergence lifecycle ещё не завершён.**

Независимые fault-injection probes подтвердили остаточные случаи:

- **P13-1:** если после удаления manifest не удаётся сохранить lease state без `pending_claim`, standalone recovery/pruning retry не обнаруживает запись и возвращает `scanned=0, errors=0`; последующий sweep создаёт phantom graveyard.
- **P13-2:** `FileNotFoundError` из `manifest_path.unlink()` возвращает `"removed"` без вызова directory fsync, хотя кодовый контракт и `docs/security.md` обещают успешный parent flush.
- **P13-3 (low):** malformed/oversized lease state без связанного manifest silently пропускается sweep без warning/error; overflow safety при этом работает, но corruption не surfaced.

Новых native defects не обнаружено; контрольный release suite зелёный. Unsafe arbitrary deletion в новых probes не наблюдалось.

**B1 остаётся открытым:** изменения uncommitted/unpushed, собственного зелёного GitHub Actions run для них нет.

Исходный код, тесты и спецификация во время ревью не изменялись. Все probes использовали свежие временные workspace/HOME/state/journal/quarantine dirs; реальное пользовательское хранилище не затрагивалось.

## 2. Независимые проверки

| Проверка | Результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` | **710 passed, 4 skipped**, покрытие **81.51%**, exit 0 |
| Полный `pytest` с release helper и `CODEX_REQUIRE_OS_SANDBOX=1` | **738 passed, 3 skipped**, 0 failures/errors (741 total), exit 0 |
| Focused `test_review_sandbox_process.py` + `test_stage4_security.py` | **82 passed, 2 skipped**, exit 0 |
| Live Windows `test_os_sandbox_negative.py` с release helper | **26 passed, 1 Linux-only skipped** |
| `cargo test --release` | **59/59 passed** |
| `ruff check .` | Успешно |
| `mypy packages` | 73 файла, успешно |
| `git diff --check` | Успешно; только предупреждения LF/CRLF |
| `uv pip check` | 57 совместимых packages |
| `uv build --all-packages` | Все sdist/wheels собраны |
| Настоящие Ubuntu/WSL2 Linux probes | P8–P12 baseline и заявленные P12 fixes подтверждены; P13-1/P13-2 воспроизведены |
| Независимый live Windows reviewer | P12-1/P12-2 и ordinary P12-3 подтверждены; compound P13-1 и ENOENT P13-2 воспроизведены; 17 focused P8–P11 tests зелёные |

Linux probes загружали настоящий `sandbox.py` со stubs только для unrelated imports. Использовались настоящие `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync`, `os.rmdir`, а также реальный ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Live macOS и live ReFS не выполнялись; NTFS не считается заменой ReFS.

Воспроизводимые probe/context artifacts: `.context-scout/thirteenth-linux-probes.py`, `.context-scout/thirteenth-reviewer-k31-windows-probes.py`, `.context-scout/thirteenth-task-context.txt`.

## 3. Статус исходных пунктов

| ID | Статус | Итог |
|---|---|---|
| **P12-1** | **Исправлено в проверенном scope** | Oversized timestamps/PIDs и >4300-digit JSON numbers отклоняются без `OverflowError`/`ValueError`; liveness fail closed |
| **P12-2** | **Исправлено в проверенном scope** | Whole-state validation выполняется до write/unlink; malformed saves дают `EINVAL` и сохраняют known-valid bytes |
| **P12-3** | **Исходный fault scenario исправлен; lifecycle частично открыт** | `unlink + fsync failure` очищает pending state и не создаёт phantom graveyard; failed state reconciliation остаётся P13-1 |
| **P8–P11** | **Без регрессий в проверенном scope** | Strict schema, checked unlink, registry, authorization, EXDEV и no-rollback probes продолжают работать |
| **Native** | **Контрольный suite зелёный** | **59/59**; расширенный прежний accepted scope **944/944** не повторялся |

## 4. Подтверждение P12-1

Проверены `created_at`, `verified_at`, `updated_at` со значениями `10**1000` и `-10**1000`, а также raw JSON integer из 5000 digits. Каждый loader вернул:

```text
("invalid", None)
```

PID `0x8000_0000`, `10**20`, `10**1000` отклонены до liveness. `_is_pid_alive()` для oversized values вернул `True` без исключения. Public recovery для oversized timestamp вернул `errors=1`, `scanned=0`; manifest bytes и quarantine entry сохранились.

Дополнительно подтверждены bounded identity и atomic-temp PID parsing, а также перехват `ValueError` от `json.loads` в state/manifest/root loaders.

## 5. Подтверждение P12-2

На настоящем Linux сначала записан known-valid state, затем вызваны saves со следующими malformed payloads:

- `leases=[[True, "invalid"]]`;
- oversized lease PID;
- `leases=[]` + relative `forbidden_roots`;
- `leases=[]` + relative `path`.

Все четыре случая вернули `OSError(EINVAL)`; исходные bytes сохранились, strict loader продолжил загружать прежний valid lease. Это подтверждает validation до обеих веток — atomic write и unlink.

## 6. Подтверждение исходного P12-3

POSIX pruning с successful entry removal + manifest unlink + injected directory `fsync(EIO)`:

```text
first:  scanned=1, pruned=0, errors=1
second: scanned=0, pruned=0, errors=0
pending_after_first=False
pending_after_second=False
phantom_graveyard=False
```

Реальный EXDEV probe:

```text
first_status='error'
original_preserved_after_fault=True
first_pending=False
second_status='quarantined'
target_removed_after_retry=True
phantom_graveyard=False
devices_differ=True
```

То есть premature fallback отсутствует, original сохраняется после fault, а следующий запуск завершает quarantine. Все семь callers различают `"removed"`, `"unlink_error"` и `"fsync_error"`; added regression test покрывает platform-specific recovery/pruning branches и entry-present/entry-missing cases.

## 7. P13-1 — failed pending-state reconciliation снова не retry-convergent

**Код:**

- `_clear_disposed_pending_claim`: `packages/codex-core/src/codex_core/sandbox.py:2514-2552`;
- missing-manifest reconciliation: `:2489-2501`;
- manifest-only recovery enumeration: `:3413-3425`;
- manifest-only pruning enumeration: `:3726-3738`;
- deferred disposed-state cleanup: `:3651-3655`, `:3901-3903`;
- аналогичная pre-claim cleanup save: `:2702-2720`.

### Reproducer

1. Создан valid lease state с `pending_claim` и valid `verified_quarantined` manifest.
2. Entry и manifest успешно удалены настоящими POSIX operations.
3. Только `_save_single_placeholder_state()` для state без `pending_claim` выбрасывает injected `EIO`.
4. Выполнены standalone pruning retry и полный sweep без дальнейших faults.

Настоящий Linux результат:

```text
first:  scanned=1, pruned=1, errors=1
second: scanned=0, pruned=0, errors=0
entry_exists=False
manifest_exists=False
pending_after_first=True
pending_after_second=True
graveyards_after_sweep=['.../state/quarantine/reap-dead']
last_graveyard_after_sweep='.../state/quarantine/reap-dead'
```

Независимый live Windows probe воспроизвёл compound case `post-unlink directory fsync failure + EACCES при save cleared state`:

```text
first: disposed=0, errors=2
manifest_exists=False
entry_exists=False
pending_after_first=True
standalone retry: scanned=0, errors=0
pending_after_retry=True
full sweep: pending_claim removed, phantom_graveyard=True
```

Pre-replace state-save failure сохранила исходные state bytes, но standalone retry всё равно остался blind. На direct unused-claim site дополнительно подтверждено in-memory/on-disk divergence: caller-owned object уже не содержит `pending_claim`, а on-disk state содержит; sweep затем создаёт phantom graveyard.

После первого вызова ошибка корректно surfaced, но durable `pending_claim` остался. Поскольку manifest уже отсутствует, standalone retry его не enumerate и ложно выглядит quiescent. `_sync_failed_pending_claim()` затем интерпретирует missing manifest + missing original как retained graveyard, не проверив, что `quarantine_path` тоже отсутствует и фактически dispose уже завершён.

Это lifecycle/metadata defect, а не продемонстрированный arbitrary deletion. Тот же общий deferred-cleanup design используется recovery и pruning; pre-claim cleanup также зависит от успешной записи state после confirmed manifest absence.

### Нужное исправление

- Сохранить durable disposal tracking до успешной очистки state и на standalone retry обрабатывать lease states с `pending_claim`, даже если manifest уже отсутствует; при необходимости повторить parent-directory flush.
- При checked absence и manifest, и quarantine entry не создавать graveyard: это completed disposal/pending-state flush, а не retained rollback artifact. Ошибки inspection должны оставаться fail closed.
- Не решать проблему молчаливым удалением state или воссозданием ненадёжного manifest. Caller-owned in-memory state следует менять только после успешной persistence либо восстанавливать при ошибке.
- Добавить regressions для pre-replace и post-replace/state-fsync failure после manifest removal на всех семи sites, standalone retry после снятия fault и отсутствие phantom graveyards.

## 8. P13-2 — `FileNotFoundError` обходит обещанный directory flush

**Код:** `sandbox.py:2434-2438`; контракт `:2424-2432`; документация `docs/security.md:52-55`.

Ветка:

```python
except FileNotFoundError:
    return "removed"
```

завершается до `_fsync_directory_durable()`. Настоящий Linux probe с отсутствующим manifest и injected `EIO` в directory flush вернул:

```text
status='removed'
directory_fsync_calls=0
```

Это противоречит описанию `"removed"`: «unlink succeeded or FileNotFoundError, **and parent directory flush succeeded**». При concurrent/прежнем unlink clean success не подтверждает durable absence; после crash теоретически возможен resurrected orphan manifest. Unsafe deletion не наблюдалось, но durability report неточен.

**Исправление:** направить `FileNotFoundError` в общий checked parent flush и возвращать `"fsync_error"` при его ошибке, либо явно изменить контракт/документацию, если durable absence не требуется. Добавить ENOENT + flush-failure regression и проверить counters/pending reconciliation.

## 9. P13-3 — malformed lease state silently stranded без observability

**Код:** `sandbox.py:1713-1724`, `:4054-4060`.

`_load_single_placeholder_state()` возвращает `None` и для отсутствующего, и для invalid state. `_sweep_stale_placeholder_states()` затем выполняет `continue` без warning или error report. Поэтому oversized lease PID корректно даёт zero mutation, но orphaned malformed state без associated manifest может оставаться незамеченным неограниченно долго. Прежняя рекомендация surface `errors += 1` для такого lease corruption не реализована; текущий P12 test проверяет сохранность bytes/target, но не observability.

Это **не reopen P12-1 overflow/liveness defect**: исключения и unsafe cleanup устранены. Проблема низкой severity относится к диагности и операционному recovery.

**Исправление:** использовать structured lease-load status (`missing`/`invalid`/`error`/`ok`), отличать invalid от missing и как минимум логировать warning; там, где API возвращает report, увеличивать `errors`. Добавить orphan malformed/oversized lease-state regression, проверяющий surfaced corruption и zero mutation.

## 10. Подтверждённые прежние свойства

- Ordinary malformed state/manifest fields отклоняются без normalization/mutation; absent optional manifest fields backward-compatible.
- Original P11 unlink failure сохраняет manifest/pending state, возвращает `errors=1`, suppress clean counters и допускает retry.
- Corrupt quarantine registry не перезаписывается; symlink/reparse roots отклоняются.
- `forbidden_roots` и original authorization fail closed.
- Post-claim non-empty/mismatch entries сохраняются без automatic rollback rename.
- Default POSIX pruning остаётся safe (`allow_posix_rmdir=False`); explicit `True` остаётся offline-only contract.
- Ordinary EXDEV использует registered same-filesystem root; registration failure сохраняет target/state.
- Старый disposal не очищает newer concurrent claim с другим manifest; live Windows junction quarantine root отклоняется с сохранением entry/manifest.
- Native release контрольный прогон зелёный.

## 11. Приёмка и B1

До закрытия Python acceptance нужно устранить **P13-1**, resolve **P13-2** и добавить observability для **P13-3**, повторить P8–P13 probes и regressions. Затем закоммитить/отправить изменения и дождаться зелёных:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

Live ReFS и live macOS остаются отдельными platform acceptance gaps. **B1 не закрывается** до принятия исправлений, commit/push и полного remote CI.
