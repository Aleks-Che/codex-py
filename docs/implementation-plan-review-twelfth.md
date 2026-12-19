# Двенадцатое ревью исправлений `P11-1/P11-2`

**Дата:** 2026-12-19  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-eleventh.md`

## 1. Вердикт

**P11 acceptance не завершён.** Обычная strict schema validation и исходный unlink defect исправлены, но независимые probes подтвердили три новых edge-case группы:

- **P12-1:** oversized numeric fields вызывают `OverflowError` либо принимаются и падают в liveness;
- **P12-2:** `_save_single_placeholder_state()` может перезаписать valid state malformed in-memory data;
- **P12-3:** successful unlink + failed directory fsync не converges при standalone retry и оставляет `pending_claim`.

Новых native defects не обнаружено; контрольный release suite зелёный.

**B1 остаётся открытым:** изменения uncommitted, собственного GitHub Actions run нет.

Исходный код не изменялся. Все probes использовали свежие временные workspace/HOME/state/journal/quarantine dirs; реальное пользовательское хранилище не затрагивалось.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` | **707 passed, 4 skipped**, покрытие **81.51%** |
| Полный pytest с release-helper | Exit 0, **4 skipped** |
| Python P8–P11/N1 focused | **18/18 passed** |
| Повторные P11 tests | **2/2** в каждом прогоне |
| Контрольный native release | **59/59 passed** |
| Live Windows integration | **26 passed, 1 Linux-only skipped** |
| Python reviewer matrix | **84 manifest mutations + 88 state mutations**; selected live integration **6 passed** |
| `ruff`, `mypy` (73 файла), `git diff --check` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Настоящие Ubuntu/WSL Linux probes | Подтвердили исправления P11 и воспроизвели P12-1/P12-2/P12-3 |

Linux probes использовали реальный `sandbox.py`, read-only import со stubs только для unrelated imports и настоящие `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync`, ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Live macOS и live ReFS не выполнялись.

## 3. Статус исходных пунктов

| ID | Статус | Итог |
|---|---|---|
| **P11-1** | **Частично** | Ordinary wrong types, malformed lease entries, invalid phases, NaN/Infinity и absent optional fields обрабатываются; oversized numbers и save-side validation остаются |
| **P11-2** | **Исходный unlink defect исправлен** | Все 7 unlink-failure points сообщают errors, сохраняют pending state, suppress clean counters и успешно retry после retained manifest; post-unlink fsync convergence остаётся |
| **P8/P9/P10 lifecycle** | **Без регрессий в проверенном scope** | Prior recovery/pruning/registry/EXDEV/containment scenarios проходят |
| **Native** | **Контрольный suite зелёный** | **59/59**; прежний independent stress **944/944** |

## 4. P12-1 — oversized numeric fields выходят за пределы strict validation

**Код:** `packages/codex-core/src/codex_core/sandbox.py:2352-2366`, `:3367-3369`, `:3650`; `_is_pid_alive` `:840-875`; lease PID paths `:1603-1615`, `:1744-1760`.

### Timestamps

JSON integer `10**1000` в `created_at`/`verified_at`/`updated_at` вызывает `OverflowError` при `float(val)` вместо `("invalid", None)`. Recovery/pruning могут выбросить exception вместо error report.

### PID

Arbitrarily large positive PID проходит manifest validation. Последующий `OpenProcess`/`os.kill` conversion может выбросить `OverflowError`. Lease PIDs имеют аналогичный missing upper bound.

**Настоящий Linux probe:**

```text
timestamp_status=None
timestamp_error='OverflowError: int too large to convert to float'
pid_status='ok'
pid_accepted=True
pid_liveness_error='OverflowError: Python int too large to convert to C long'
```

Это availability/lifecycle failure; arbitrary deletion не наблюдалось.

**Исправление:** перехватывать numeric conversion overflow и возвращать invalid для timestamps. Ограничить manifest/lease PID portable supported range до liveness. `_is_pid_alive` должен быть defensive, но conversion overflow нельзя классифицировать как dead. Добавить regressions для каждого timestamp, manifest PID и lease PID с `errors += 1` и zero mutation.

## 5. P12-2 — save-side validation может заменить valid state malformed data

**Код:** `sandbox.py:1713-1731`; сравнить strict pruning `:1734-1762`.

`_save_single_placeholder_state()` проверяет только, что `leases` является list. Boolean/string PID, wrong arity, `None`, empty token и другие malformed fields могут быть записаны. При empty leases unlink branch может выполняться до validation остальных полей.

**Настоящий Linux probe:**

1. Записан known-valid state с `[1, "valid"]`.
2. Вызван save с `[[True, "invalid"]]`.
3. Save не выбросил error и заменил bytes.
4. Strict loader теперь отклоняет файл.

```text
save_error_errno=None
bytes_preserved=False
loader_rejects_after_save=True
```

Это internal consistency/defense-in-depth issue: malformed state может stranded placeholders/tracking. External bypass не продемонстрирован.

**Исправление:** использовать общий whole-state validator для load/save. Валидировать до atomic write или unlink; malformed state должен давать `EINVAL` с сохранением прежних bytes.

## 6. P12-3 — post-unlink directory-fsync failure не retry-convergent

**Код:** helper `sandbox.py:2375-2410`; callers `:2643`, `:3411`, `:3523`, `:3544`, `:3689`, `:3733`, `:3781`; manifest-only enumeration `:3343-3355`, `:3643-3655`; missing-manifest reconciliation `:2440-2453`.

После successful `unlink()` directory fsync failure возвращает false. Manifest уже отсутствует, поэтому следующий standalone recovery/pruning не находит запись и не завершает pending state.

**Настоящий Linux two-call probe:**

```text
first:  scanned=1, pruned=0, errors=1
second: scanned=0, pruned=0, errors=0
entry_exists=False
manifest_exists=False
pending_after_first=True
pending_after_second=True
```

Тот же pattern воспроизведён reviewer для pre-claim recovery и EXDEV unused-claim cleanup. EXDEV не переходит к fallback после cleanup failure, original сохраняется — это безопасно, но не convergent.

Поздний full sweep может вместо этого записать несуществующий path в `quarantined_graveyards`/`last_graveyard`, создавая phantom retained-graveyard metadata.

**Исправление:** вернуть richer result, различающий unlink failure и confirmed unlink + fsync failure. Либо сохранять durable disposal tracking для standalone retry flush, либо explicitly reconcile state после confirmed unlink, одновременно сообщая fsync error и suppressing clean counters. Нужны two-fault tests на всех 7 sites, retry convergence и отсутствие phantom graveyards. Документация должна отражать выбранную семантику.

## 7. Подтверждённые исправления

- Ordinary malformed lease/state/manifest fields отклоняются без mutation; absent optional fields остаются backward-compatible.
- Прежний P11-1 probe: `leases_after=None`, `manifest_status='invalid'`, нет verified/dead normalization.
- Все 7 manifest-removal points используют проверяемый helper.
- При retained manifest unlink failure: `pruned=0`, `errors=1`, entry удалён, manifest остался; следующий retry после устранения fault успешно удаляет manifest и очищает state.
- `FileNotFoundError` отделён от других unlink errors.
- Strict corrupt registry не перезаписывается; recovery/pruning сообщают errors.
- Malformed `forbidden_roots`, original authorization и ACCESS_DENIED flush обрабатываются fail closed.
- Automatic rollback rename отсутствует; non-empty/mismatch entries сохраняются.
- Ordinary EXDEV использует registered same-fs root; registration failure сохраняет target/state.
- Safe default POSIX pruning сохраняет entries; offline opt-in документирован.
- Native code остаётся в прежнем accepted scope: контрольный release **59/59**, прежний independent stress **944/944**.

## 8. Приёмка и B1

Для завершения необходимо исправить **P12-1…P12-3**, добавить oversized/save-side/two-fault regressions и повторить прежние probes. Затем выполнить commit/push и дождаться зелёных:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

Live ReFS и macOS остаются отдельными platform acceptance gaps. B1 не закрывается до удалённого CI.
