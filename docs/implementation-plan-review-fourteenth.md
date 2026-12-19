# Четырнадцатое ревью исправлений `P13-1…P13-3`

**Дата:** 2026-12-19  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Финально проверенный snapshot `sandbox.py`:** SHA256 `d5d698ceec09eb739de916016f0eea4b97712b84b1eceedec93332b7032ce971`  
**Предыдущее ревью:** `docs/implementation-plan-review-thirteenth.md`

> Во время итерации `sandbox.py` и тесты изменялись. Findings были повторно проверены на указанном финальном snapshot; ранее воспроизведённые concurrency/write-ahead defects на нём уже исправлены. Ниже результаты отделены по snapshot.

## 1. Вердикт

**P13-2 и P13-3 приняты. Ordinary standalone P13-1 retries исправлены, но полный disposal lifecycle ещё не принят.**

На финальном snapshot остаются:

- **P14-1:** faulted recovery внутри full sweep всё ещё позволяет legacy missing-manifest heuristic создать phantom graveyard для уже удалённого entry.
- **P14-2:** удаление последней `pending_disposals.state` record имеет собственный unretryable post-unlink fsync gap; post-replace rewrite нескольких records имеет аналогичный durability gap.

Ранее дополнительно найденные **P14-3 concurrent duplicate counters** и **P14-4 indeterminate write-ahead state divergence** на финальном snapshot исправлены и больше не воспроизводятся.

Unsafe arbitrary deletion или survivor loss не наблюдались. Новых native defects не обнаружено.

**B1 остаётся открытым:** изменения uncommitted/unpushed, собственного зелёного GitHub Actions run для финального snapshot нет.

Исходный код, существующие тесты и спецификация ревьюером не изменялись. Использовались только свежие изолированные workspace/HOME/state/journal/quarantine dirs.

## 2. Независимые проверки финального snapshot

| Проверка | Результат |
|---|---|
| Полный unit/E2E `pytest --cov` | **713 passed, 4 skipped**, покрытие **81.54%**, exit 0 |
| Focused sandbox/security | **85 passed, 2 skipped**, exit 0 |
| Live Windows integration с release helper | **26 passed, 1 Linux-only skipped** |
| `cargo test --release` | **59/59 passed** |
| `ruff`, `mypy` (73 файла), `git diff --check` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Настоящие Ubuntu/WSL2 Linux probes | P8–P13 baselines подтверждены; P14-1/P14-2 воспроизведены; P14-3/P14-4 исправлены |
| Независимый live Windows follow-up | Полный review module **70 passed, 1 skipped**, focused P12–P14 **6/6**; оба residual findings подтверждены, concurrency/write-ahead fixes приняты |

Linux probes используют настоящий `sandbox.py`, `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync`, `os.rmdir`, threads для concurrency и реальный ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Live macOS и live ReFS не выполнялись.

## 3. Статус пунктов

| ID | Статус на финальном snapshot | Итог |
|---|---|---|
| **P13-1** | **Частично** | Ordinary standalone retry и caller state alignment работают; direct faulted full sweep и journal removal остаются P14-1/P14-2 |
| **P13-2** | **Исправлено в manifest scope** | ENOENT вызывает parent flush и возвращает `fsync_error` при ошибке |
| **P13-3** | **Исправлено** | Orphan malformed/oversized lease state даёт WARNING/errors и zero mutation |
| **P14-1** | **Открыто** | Full sweep после failed reconciliation создаёт nonexistent graveyard |
| **P14-2** | **Открыто** | Last journal unlink/post-replace rewrite fsync failure не имеет retry tracking |
| **P14-3** | **Исправлено на финальном snapshot** | Atomic completion winner: два concurrent retries дают суммарно `pruned=1` |
| **P14-4** | **Исправлено на финальном snapshot** | Disk-based reconciliation после attempted write: memory/disk оба без stale pending |
| **P8–P12** | **Без регрессий в проверенном scope** | Прежние schema/lifecycle/registry/EXDEV/no-rollback probes проходят |
| **Native** | **Контрольный suite зелёный** | **59/59** |

## 4. Подтверждённые исходные исправления

### P13-1 — ordinary standalone retry

Прежний реальный Linux state-clear reproducer:

```text
first:  scanned=1, pruned=0, errors=1
retry:  scanned=1, pruned=1, errors=0
pending_after_first=True
pending_after_retry=False
pending_disposals.state отсутствует после retry
graveyards_after_sweep=None
last_graveyard_after_sweep=None
```

Обычный `unlink + directory fsync failure` также converges, а clean counter появляется только на retry. Реальный EXDEV после cleanup fault сохраняет original и не запускает premature fallback; следующий вызов возвращает `quarantined`.

Corrupt `pending_disposals.state` не перезаписывается:

```text
corrupt_report: pruned=0, errors=2
registry_and_manifest_preserved=True
entry_exists_after_fault=False
repaired_report: scanned=1, pruned=1, errors=0
```

Entry уже удалён — это корректно surfaced partial progress; retained manifest обеспечивает rediscovery.

### P13-2/P13-3

```text
ENOENT: status='fsync_error', directory_fsync_calls=1
orphan state: status='invalid', recovery_errors=1, pruning_errors=1
warning_emitted=True, target_and_bytes_preserved=True
```

## 5. P14-1 — direct faulted full sweep создаёт phantom graveyard

**Код финального snapshot:**

- `_sync_failed_pending_claim`: `packages/codex-core/src/codex_core/sandbox.py:2764-2798`;
- pending journal collection/error: `:2943-3005`;
- full sweep вызывает recovery и затем legacy reconciliation: `:4681-4684`, `:4729-4774`;
- аналогичные `_sync_failed_pending_claim` callers: `:4634`, `:4744`, `:4868`, `:4940`;
- контракт: `docs/security.md:55`.

### Настоящий Linux reproducer

1. Созданы valid pending lease state и durable `pruned` disposal record.
2. Entry и manifest реально удалены; qdir flushed. Original отсутствует.
3. Первый save state без `pending_claim` во время recovery retry однократно выбрасывает `EIO`.
4. Тот же вызов `_sweep_stale_placeholder_states()` продолжается без успешного промежуточного retry.

Результат:

```text
entry_exists=False
manifest_exists=False
pending_after_sweep=False
graveyards=['.../state/quarantine/reap-dead']
last_graveyard='.../state/quarantine/reap-dead'
graveyard_path_exists=False
```

Независимый live Windows review получил тот же phantom после real entry deletion/manifest unlink с one-shot state-clear failure, а также при corrupt/unreadable pending journal. Следующий clean sweep сохранил тот же nonexistent path (`journal_records_after_first=1`, `graveyard_path_exists_after_second=False`). Добавленные тесты сначала выполняют successful recovery retry и только затем sweep, поэтому не покрывают этот порядок.

**Причина:** missing manifest + missing/replaced original безусловно становится graveyard; helper не проверяет checked existence `quarantine_path` и не учитывает failed/matching pending-disposal record.

**Исправление:** suppress legacy missing-manifest graveyard heuristic после recovery/journal errors. Перед записью graveyard требовать checked существование quarantine entry; при checked absence manifest+entry completed disposal должен reconciled через matching durable record. Inspection errors fail closed без новых metadata. Добавить direct faulted-full-sweep regressions для corrupt/read-error journal и pre-/post-replace state-save failures без предварительного successful retry.

## 6. P14-2 — journal removal сам имеет unretryable fsync gap

**Код:** `_remove_pending_disposal` `sandbox.py:2671-2709`; finalize callers `:3072-3098`, `:3312-3328`.

Для последней record функция выполняет:

```python
disposals_path.unlink()
_fsync_directory_durable(state_root)
```

Если fsync failed, journal уже отсутствует и больше не содержит retry instruction. Настоящий Linux probe с отказом именно второго state-root flush (post-journal-unlink):

```text
first:  scanned=0, cleaned_stale_pending=0, errors=1
journal_absent_after_first=True
second: scanned=0, cleaned_stale_pending=0, errors=0
state_root_sync_calls=2
```

Retry не повторяет failed flush и не наблюдает completed cleanup. Аналогично при multi-record rewrite `_atomic_write_json_durable()` может уже заменить journal без target record, а post-replace directory fsync вернуть ошибку; текущие bytes уже не содержат retry tracking.

**Impact:** durability/completion accounting gap и возможное resurrection stale journal после crash. Это отдельно от исправленного manifest ENOENT path; unsafe deletion не наблюдалось.

**Исправление:** нужен durable terminal protocol для самого journal, а не bare last-record unlink как единственное tracking state. Например, сохранять explicit completed/needs-removal marker до успешного parent flush и иметь deterministic restart rule для terminal journal. Покрыть last-record unlink и multi-record post-replace fsync failures, retry/counters и crash-resurrection semantics.

## 7. Исправленные на финальном snapshot P14-3/P14-4

### P14-3 — concurrent counters

На раннем snapshot два concurrent standalone retries одного record оба возвращали `pruned=1`, суммарно 2. Финальный `_remove_pending_disposal()` возвращает completion-winner bool, а retry updates используют `update_only_if_present=True`.

Повторный barrier-synchronized настоящий Linux probe:

```text
reports=[{scanned=1, pruned=1, errors=0}, {scanned=0, pruned=0, errors=0}]
total_pruned=1
tracking_exists=False
```

### P14-4 — indeterminate write-ahead state

На раннем snapshot post-replace save error + readback error давали `disk_pending=True`, `memory_pending=False`, `tracking_exists=False` и blind retry.

Финальный код добавляет `attempted_state_pending_claim` и `_reconcile_disposed_pending_claim_locked()` с обязательным disk read. Повторный настоящий Linux probe:

```text
status='error'
manifest_exists=False
disk_pending=False
memory_pending=False
tracking_exists=False
retry={scanned=0, pruned=0, errors=0}
```

Здесь retry quiescent корректен: оба state представления уже reconciled.

## 8. Приёмка и B1

До закрытия Python acceptance необходимо устранить **P14-1/P14-2**, сохранить fixes P14-3/P14-4 и повторить P8–P14 probes на стабильном snapshot. Затем нужны commit/push и зелёные:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

Live ReFS/macOS остаются отдельными platform acceptance gaps. **B1 не закрывается**.

Artifacts: `.context-scout/fourteenth-linux-probes.py`, `.context-scout/fourteenth-reviewer-k31-windows-probes.py`, `.context-scout/fourteenth-task-context.txt`.
