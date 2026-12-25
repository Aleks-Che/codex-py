# Пятнадцатое ревью — проверка частичного исправления P14

**Дата:** 2026-12-19  
**База:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие uncommitted changes  
**`sandbox.py` SHA256:** `d5d698ceec09eb739de916016f0eea4b97712b84b1eceedec93332b7032ce971`  
**Предыдущий отчёт:** `docs/implementation-plan-review-fourteenth.md`

## 1. Вердикт

**Заявленные частичные исправления подтверждены, но disposal lifecycle ещё не принят полностью.**

Hash `sandbox.py` совпадает с финальным snapshot четырнадцатого ревью. Поэтому независимый live Windows follow-up того snapshot остаётся применим; настоящие Linux probes повторены на текущем дереве.

| Сценарий | Статус |
|---|---|
| Atomic completion winner и запрет record resurrection при concurrent retries | **Подтверждено исправленным** |
| Disk-backed reconciliation после post-replace write-ahead/readback failure | **Подтверждено исправленным** |
| **P14-1 из моего четырнадцатого отчёта:** direct faulted full sweep → phantom graveyard | **Остаётся открытым** |
| **P14-2 из моего четырнадцатого отчёта:** last journal-record unlink + fsync failure → no retry/completion | **Остаётся открытым** |

Номера в пользовательском отчёте относятся к более ранним concurrency/write-ahead findings; выше статусы разведены по названиям сценариев.

## 2. Проверки

| Проверка | Независимый результат |
|---|---|
| Полный unit/E2E `pytest --cov` | **715 passed, 4 skipped**, покрытие **81.46%**, exit 0 |
| Focused sandbox/security | **87 passed, 2 skipped**, exit 0 |
| Live Windows integration с release helper | **26 passed, 1 Linux-only skipped** |
| Native release | **59/59 passed** |
| `ruff`, `mypy` (73 файла), `git diff --check` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Настоящие Ubuntu/WSL2 Linux P8–P14 probes | Заявленные partial fixes работают; оба residual scenarios воспроизводятся |

Live macOS/ReFS не выполнялись.

Все probes использовали только свежие изолированные dirs. Исходный код, существующие тесты и спецификация ревьюером не изменялись.

## 3. Подтверждённые частичные исправления

### Concurrent completion / no resurrection

Два barrier-synchronized настоящих Linux standalone retries одного record:

```text
reports=[
  {scanned=1, pruned=1, errors=0},
  {scanned=0, pruned=0, errors=0},
]
total_pruned=1
tracking_exists=False
```

`_remove_pending_disposal()` выбирает единственного winner; `update_only_if_present=True` предотвращает повторное появление записи из отставшего failed worker.

### Post-replace write-ahead/readback failure

Прежний compound probe теперь даёт:

```text
status='error'
manifest_exists=False
disk_pending=False
memory_pending=False
tracking_exists=False
retry={scanned=0, pruned=0, errors=0}
```

Retry quiescent корректен, поскольку disk и caller-owned state уже reconciled. `attempted_state_pending_claim` и обязательный disk read устраняют прежнюю зависимость от in-memory key.

## 4. Остаётся P14-1 — direct faulted full sweep создаёт persistent phantom

**Код:** `sandbox.py:2764-2798`, `:2943-3005`, `:4681-4684`, `:4729-4774`.

Настоящий Linux probe с completed disposal + one-shot state-clear `EIO` непосредственно внутри `_sweep_stale_placeholder_states()`:

```text
entry_exists=False
manifest_exists=False
pending_after_sweep=False
graveyards=['.../state/quarantine/reap-dead']
last_graveyard='.../state/quarantine/reap-dead'
graveyard_path_exists=False
```

Предыдущий независимый live Windows follow-up на том же source hash подтвердил, что phantom сохраняется и после следующего clean sweep. Successful standalone retry перед sweep эту ошибку маскирует; новые tests для concurrency/write-ahead не закрывают данный порядок.

**Нужно:** suppress legacy missing-manifest graveyard heuristic после recovery/journal errors, проверять checked existence quarantine entry перед graveyard recording и reconciled completed disposal через matching durable record. Добавить direct faulted-full-sweep tests без промежуточного successful retry.

## 5. Остаётся P14-2 — journal removal fsync failure не retry-convergent

**Код:** `sandbox.py:2671-2709`, callers `:3072-3098`, `:3312-3328`.

Настоящий Linux probe с failure именно post-journal-unlink state-root flush:

```text
first:  scanned=0, cleaned_stale_pending=0, errors=1
journal_absent_after_first=True
second: scanned=0, cleaned_stale_pending=0, errors=0
state_root_sync_calls=2
```

После первого вызова единственная retry record отсутствует. Retry не повторяет failed flush и не наблюдает completed cleanup. Multi-record post-replace fsync failure имеет аналогичный tracking gap.

**Нужно:** durable terminal protocol для самого journal и tests для last-record unlink + fsync failure и multi-record atomic rewrite + post-replace fsync failure.

## 6. Приёмка и B1

Новых регрессий в частичных fixes не найдено, но для полного Python acceptance остаются **faulted-full-sweep phantom** и **journal-removal durability**. После их исправления повторить P8–P14 probes на стабильном snapshot, затем commit/push и зелёные `Verify`, `Rust Windows Sandbox Helper`, `os-sandbox-negative` на Ubuntu/macOS/Windows.

Live ReFS/macOS остаются отдельными gaps. **B1 остаётся открытым.**

Artifacts: `.context-scout/fourteenth-linux-probes.py` (повторён без изменений на текущем source), `.context-scout/fifteenth-task-context.txt`.
