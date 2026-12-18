# Четвёртое ревью исправлений `T1–T9`

**Дата:** 2026-12-18  
**Проверенный коммит:** `2a0bf8e9c090e38ca5da88b5e69ce6c099a2b102`  
**Предыдущее ревью:** `docs/implementation-plan-review-third.md`

## 1. Вердикт

**Утверждение «все T1–T9 исправлены» не подтверждается.** Полностью закрыты **T5, T6, T7 и T8**, включая cancellation-safe SDK cleanup. Частично остаются **T1, T2, T3, T4 и T9**. Дополнительные isolated reproducers выявили **9 групп проблем U1–U9**.

**B1 остаётся открытым:** `main` содержит `2a0bf8e`, но на момент проверки находится `ahead 1`; новый коммит ещё не отправлен и не имеет GitHub Actions run.

Все проверки использовали свежие временные workspace/HOME/state dirs. Реальное пользовательское хранилище не использовалось.

## 2. Результаты проверок

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **670 passed, 4 skipped, 0 failed**; покрытие **82.21%** |
| Strict live Windows integration с release-helper | **21 passed, 0 failed** за 23.96s |
| `cargo test`, `cargo test --release` | По **37 passed, 0 failed** |
| Три дополнительных release-подряд | Каждый **37/37** |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `uv pip check`, `uv build --all-packages`, `codex-py doctor` | Успешно |
| Дополнительные concurrency/fault-injection сценарии | Выявили U1–U9 |

Linux/macOS живые команды на этой Windows-машине не выполнялись. Linux findings подтверждены direct lease/materialization reproductions и argv inspection; окончательная OS-проверка остаётся за B1.

## 3. Статус исходных пунктов

| ID | Статус | Итог |
|---|---|---|
| **T1** | **Частично** | Atomic same-path lifecycle работает, но replacement ownership и Linux cross-base/TMPDIR leases небезопасны; U1–U2 |
| **T2** | **Частично** | Enumeration errors исправлены; concurrent recovery одного journal неидемпотентен; U5 |
| **T3** | **Частично** | Original backend `existing/../.codex` исправлен; direct PathGuard, wildcard RW и portability gaps остаются; U3–U4, U7 |
| **T4** | **Частично** | Original nested RO bypass закрыт; descendant RW regrade блокируется materialized ancestor RO; U6 |
| **T5** | **Исправлено** | Lock/child deadlines разделены; contention и status tests проходят |
| **T6** | **Исправлено** | Оба explicit conflicts дают `-32602`; RPC/SDK provenance и persist/reload работают |
| **T7** | **Исправлено** | Repeated/concurrent/cancelled close завершают реальные child processes без warnings/leaks |
| **T8** | **Исправлено** | `AclGuard::finish()` передаёт cleanup errors; `Drop` остаётся fallback и не маскирует explicit result |
| **T9** | **Частично** | Fallback работает, пока bounded stderr не отбрасывает его; U8 |
| **B1** | **Открыто** | Требуются push и зелёный GitHub Actions run на 3 ОС |

---

## 4. Высокий приоритет

### U1 / T1. Recovery может удалить replacement directory, которую sandbox не создавал

**Код:** `native/codex-win-sandbox/src/main.rs:2031,2658-2667,3007-3016,3187-3197`

Journal содержит только placeholder path, но не filesystem identity. Normal cleanup и recovery вызывают `remove_dir` без проверки, что каталог всё ещё является созданным этим run объектом.

**Живое воспроизведение:**

1. Helper создал missing `.codex` и запустил child.
2. Helper был убит, journal остался.
3. Старый placeholder удалили и создали новый empty `.codex` как replacement.
4. `--recover-acl-journal` вернул `0`, `recovered=1` и удалил replacement: `replacement_exists_after_recovery=false`.

Non-empty replacement сохраняется, но может оставить recovery в цикле cleanup errors.

**Исправление:** сохранять volume/file identity каждого created directory и проверять её непосредственно перед normal/recovery deletion. При mismatch сохранить directory и снять ownership, а не удалять или бесконечно retry.

### U2 / T1. Linux leases не привязаны глобально к общему placeholder

**Код:** `packages/codex-core/src/codex_core/sandbox.py:785-824,899-955,2326-2347`

Lock/state filename вычисляется из writable `base`, а не из canonical protected resource. Если A использует `workspace`, а B — `workspace/nested`, оба защищают один `workspace/nested/.codex`, но получают разные state files.

B не записывает lease для существующего path, потому что его отдельный state не содержит placeholder A. После release A удаляет directory, пока B active/между acquisition и spawn.

**Воспроизведение:**

```text
state_files_while_both_active=['<base-A-hash>.json']
placeholder_before_A_release=True
placeholder_after_A_release_while_B_active=False
B_bind_flag_after_A_release=--ro-bind-try
```

Второй вариант: процессы с разными `TMPDIR`/`TEMP`/`TMP` используют разные `Path(tempfile.gettempdir())` и также не координируются.

**Исправление:** использовать единый stable state root и ключи по canonical placeholder path (с отдельными lock/state на ресурс), а не по writable base. Existing managed path должен получать lease независимо от того, через какой writable root его нашёл процесс. Добавить ancestor/descendant-base и different-TMPDIR regressions.

### U3 / T3. Direct file tools не нормализуют relative `..` в RO entries

**Код:**  
`packages/codex-core/src/codex_core/security.py:68-79,108-122,319-324`  
`packages/codex-core/src/codex_core/tools.py:55-68`

Backend argv normalization исправлена, но `PathGuard` хранит relative RO entries verbatim, а prefix matching не обрабатывает `.`/`..`.

**Независимое воспроизведение:**

```python
read_only_paths=["existing/../locked"]
guard.ensure_writable(workspace/"locked"/"new.txt")  # разрешено
```

Tool-level probe дополнительно вернул `is_error=False` и создал файл с `TAMPERED`.

**Исправление:** нормализовать relative protected entries на этапе `PathGuard` initialization и проверять их канонический путь относительно активного matched root. Добавить direct Read/Write/ApplyPatch regression, а не только OS-backend test.

### U4 / T1+T3. Wildcard RW + missing protected path получает неэффективный `--ro-bind-try`

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:1198-1202,1752-1777,2335-2340`

Wildcard `/` RW bind разрешён, но production placeholder loop явно пропускает `"*"`. Для missing protected target остаётся `--ro-bind-try`, который при absent source не создаёт RO mount.

**Подтверждённая материализация:**

```text
writable_roots=['*']
read_only_paths=['existing/../.codex']
placeholder_before=False
bind_flag_without_placeholder=--ro-bind-try
production_wildcard_placeholder_loop_skips_star=True
```

Child может затем создать защищаемый path внутри writable `/`.

**Исправление:** материализовать placeholder под применимым cwd/root либо fail-closed отклонять неподдерживаемую wildcard+missing-protected комбинацию. Нужен live Linux negative test.

---

## 5. Средний приоритет

### U5 / T2. Concurrent recovery одного journal даёт spurious failure и duplicate actions

**Код:**  
`native/codex-win-sandbox/src/main.rs:2537-2545,2578-2596,2683-2689`  
`packages/codex-core/src/codex_core/sandbox.py:2177-2184`

Journal читается до path locks; per-journal mutex/atomic claim отсутствует. Несколько recovery processes обрабатывают один stale snapshot. Финальный `remove_file` считает уже удалённый другим процессом journal ошибкой.

**Воспроизведение:** восемь concurrent `--recover-acl-journal` для одного valid dead-PID journal:

- один процесс вернул `recovered=1`;
- другой завершился `1` с journal removal error (`os error 5`);
- Python превращает это в `RuntimeError`, хотя cleanup уже выполнен.

**Исправление:** сериализовать recovery по canonical journal path и повторно прочитать/revalidate journal под lock. Уже удалённый journal считать успешно обработанным. Добавить concurrent recovery idempotency test.

### U6 / T4. Descendant RW regrade блокируется materialized ancestor RO

**Код:**  
`packages/codex-core/src/codex_core/permissions.py:161-193,481-491`  
`packages/codex-core/src/codex_core/security.py:262-276`  
`native/codex-win-sandbox/src/main.rs:4488-4508`

Сценарий:

```text
parent:     external RW
child:      external/nested RO
grandchild: external/nested/deep RW
```

Merge добавляет narrower RW, но сохраняет ancestor RO override. Absolute `read_only_paths` затем безусловно блокирует deep write; backend ordering также заканчивается ancestor RO поверх descendant RW.

Roots-only `PathGuard` enforcement разрешает regrade, а materialized absolute RO запрещает, показывая внутреннее противоречие.

**Исправление:** либо формально закрепить deny-wins и не утверждать поддержку RW regrade, либо учитывать наиболее специфичный RW root в PathGuard и порядке OS overlays. Добавить grandchild RW regression на всех трёх backends.

### U7 / T3. Остаются portability/fail-closed расхождения в path checks

**Код:** `packages/codex-core/src/codex_core/sandbox.py:222-255,337-360,431-469`

Два независимых случая:

1. **POSIX backslashes:** `norm` заменяет `\` на `/`, но actual candidate строится через `Path(cleaned)`. Symlink check и materialization рассматривают разные пути (`existing/../.codex` против literal `existing\..\.codex`).
2. **Real Windows junctions:** `Path.is_symlink()` не распознал проверенный NTFS junction. Для `escape/.codex` resolved candidate оказался outside, но function просто вернула `[]` без `SandboxUnavailableError`, несмотря на заявленный fail-closed contract. Небезопасной outside write в этом конкретном probe не наблюдалось.

**Исправление:** использовать одну нормализованную форму и для проверок, и для materialization; на Windows учитывать reparse points/junctions. Внешний resolved target безопасно игнорировать только если это явный H2 filtering contract, иначе отклонять fail-closed согласно документации.

---

## 6. Низкий приоритет

### U8 / T9. Bounded stderr truncation по-прежнему скрывает реальный timeout

**Код:**  
`native/codex-win-sandbox/src/main.rs:2279-2300`  
`packages/codex-core/src/codex_core/process.py:81-99`  
`packages/codex-core/src/codex_core/sandbox.py:2189-2230,2467-2480`

Fallback status записывается после child output, а `_drain_stream` сохраняет только prefix до `max_output_bytes`; поздний `CODEX_SANDBOX_STATUS` отбрасывается.

**Независимое воспроизведение:** реальный native timeout + unwritable status path + `max_output_bytes=64`:

```text
exit_code=124
stderr_truncated=True
fallback_present=False
timed_out=False
```

Независимый native reviewer получил тот же результат при 32 bytes и корректный `timed_out=True` при 65536.

**Исправление:** передавать status через dedicated inherited pipe/другой неисекаемый channel либо распознавать и сохранять helper status frames во время streaming до bounded-output discard. Добавить noisy-child + tiny-limit + unwritable-status regression.

### U9. Roadmap содержит устаревшее число Windows integration tests

**Код:** `docs/roadmap.md:122`

Указано **16/16**, хотя текущий файл собирает и проходит **21/21**, включая T1/T2/T3/T5/T9. B1 в строке 123 корректно остаётся `[ ]`.

**Исправление:** обновить число и перечень актуальных проверок при следующем документарном изменении.

---

## 7. Подтверждённые полные исправления

### T5

`--lock-timeout-ms` отделён от child `--timeout-ms`; outer budget учитывает queue + execution + cleanup. Direct и end-to-end contention tests проходят, оба concurrent commands получают выполнение.

### T6

Raw RPC и SDK отклоняют обе explicit conflict directions с `-32602`, не изменяя live config. Implicit `sandbox_mode` не становится explicit при read/update/persist/reload; compatible explicit mode сохраняется.

### T7 / BaseSubprocessTransport

Repeated/concurrent close используют общий shielded cleanup task. Даже при cancellation всех callers реальный child был reaped, references очищены после cleanup, ResourceWarnings и surviving children отсутствуют.

### T8

`AclGuard::finish()` возвращает DACL/placeholder/profile/journal errors явно; helper сообщает cleanup failure. `Drop` остаётся fallback и не перекрывает explicit cleanup result.

## 8. Приёмка

Сначала следует закрыть **U1–U4** как data-integrity/security проблемы, затем U5–U7 и U8. После исправлений нужен новый коммит/push и проверка всех jobs:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого общий план и B1 не закрывать, несмотря на полностью зелёные штатные локальные проверки.
