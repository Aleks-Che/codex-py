# Пятое ревью исправлений `U1–U9`

**Дата:** 2026-12-18  
**Проверенная база:** `2a0bf8e9c090e38ca5da88b5e69ce6c099a2b102` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-fourth.md`

## 1. Вердикт

**Утверждение «все U1–U9 исправлены» не подтверждается.** Независимые native/POSIX reviews и дополнительные fault-injection probes выявили открытые проблемы в **U1, U2 и U7**. Полностью подтверждены исправления **U3, U5, U8 и U9**. **U4** выглядит исправленным по коду и argv-тестам, но требует живой Linux-проверки. **U6** подтверждён на Windows и статически согласован для POSIX; живые Linux/macOS проверки остаются частью B1.

**B1 остаётся открытым:** текущие U-изменения не опубликованы отдельным коммитом и не имеют нового GitHub Actions run.

Все основные и дополнительные проверки использовали свежие временные workspace/HOME/state dirs. Реальное пользовательское хранилище в этом проходе не использовалось.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **679 passed, 4 skipped, 0 failed**; покрытие **82.26%** |
| Strict live Windows integration с release-helper | **26 passed, 0 failed** за 24.68s |
| Полный pytest с release-helper и изолированным `--basetemp` | Exit code 0, **2 skipped**, без transport warning |
| `cargo test`, `cargo test --release` | По **41 passed, 0 failed** |
| Два дополнительных release stability-прогона | Каждый **41/41** |
| Targeted native U1/U5/U6/U8 tests и live regressions | По **4/4 passed** |
| Дополнительный real crash/recovery U6 probe | `recovered=1`, `errors=[]`; все четыре DACL byte-identical |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Direct `PathGuard` для `existing/../locked` | Запись отклонена `PathSecurityError` |
| Дополнительные replacement/cross-base/junction probes | Воспроизвели открытые дефекты U2 и U7 ниже |

Linux/macOS живые команды на локальной Windows-машине не выполнялись. Соответствующие POSIX-выводы являются static/argv reasoning либо прямыми проверками общего Python lifecycle-кода, а не подтверждением реального `bwrap`/`sandbox-exec` enforcement.

Отдельный нештатный native-прогон reviewer с агрессивной изоляцией `LOCALAPPDATA` получил одну существующую read-only/`%TEMP%` ошибку из-за перенаправления AppContainer temp в isolated package location. Targeted U-tests и обычные debug/release-прогоны это не затронули; данный нештатный результат не использовался для закрытия или открытия U-пунктов.

## 3. Статус пунктов

| ID | Статус | Итог |
|---|---|---|
| **U1** | **Частично / открыто** | Pre-replacement и legacy journals безопасны, но identity check неатомарен с delete/DACL restore; остаётся create-before-journal crash window |
| **U2** | **Частично / открыто** | Canonical keys и stable state root исправлены, но replacement TOCTOU и cross-base managed-parent leak воспроизведены |
| **U3** | **Исправлено** | Direct PathGuard/tools нормализуют `..`/`.`, учитывают reparse targets; read разрешён, write/apply_patch блокируются |
| **U4** | **Статически исправлено; Linux live pending** | Wildcard missing paths материализуются; production `--ro-bind-try` устранён; реальный `bwrap` ещё не проверен |
| **U5** | **Исправлено** | Per-journal serialization, reread под lock, lock ordering и idempotent deletion подтверждены |
| **U6** | **Исправлено на Windows; POSIX static** | Deepest-path semantics согласованы в PathGuard и backends; normal/crash recovery восстанавливают DACL |
| **U7** | **Частично / открыто** | Relative junction cases исправлены, но absolute lexical in-root path через junction молчаливо отбрасывается |
| **U8** | **Исправлено** | Status framing и bounded O(1) capture сохраняют marker после output truncation |
| **U9** | **Исправлено** | `docs/roadmap.md:122` содержит **26/26**; B1 в строке 123 остаётся `[ ]` |

## 4. Высокий приоритет

### U1a. Native identity check и path mutation имеют replacement TOCTOU race

**Код:**

- `native/codex-win-sandbox/src/main.rs:2086-2128` — `query_dir_identity()` открывает directory, получает identity и закрывает handle на return;
- `main.rs:2653-2661` — отдельные `inspect_placeholder_state()` и path-based `fs::remove_dir`;
- `main.rs:2947-2969` — аналогичная последовательность перед recovery DACL restoration;
- `main.rs:3558-3575`, `:3593-3597` — normal cleanup;
- `main.rs:4230-4249` — `restore_saved_dacl()` использует path-based `SetNamedSecurityInfoW`.

Между проверкой identity и удалением/изменением DACL другой процесс может удалить исходный directory и создать replacement по тому же path. Тогда cleanup способен удалить пустой replacement или перезаписать его DACL. `CrossProcessAclLock` координирует только cooperating helpers и не исключает такой non-cooperating interleaving.

Текущий native regression заменяет directory **до** recovery (`main.rs:8732-8741`), поэтому проходит без проверки данного interleaving. Исходная data-integrity проблема сужена, но не устранена.

**Исправление:** не reopen по path после verification. Нужно удерживать проверенный directory handle, исключать delete/rename sharing на период mutation, выполнять ACL operations через тот же handle (`GetSecurityInfo`/`SetSecurityInfo`) и удалять через handle-based file-disposition semantics. Добавить deterministic interposition между verification и mutation.

### U2a. Python placeholder cleanup удаляет replacement между identity check и `rmdir`

**Код:** `packages/codex-core/src/codex_core/sandbox.py:925-946`, особенно `:932-938`.  
**Callers:** `sandbox.py:987-992`, `:1077-1080`.

`_try_remove_managed_placeholder()` последовательно выполняет `_query_dir_identity(path)`, сравнение identity и отдельный `path.rmdir()`. Между проверкой и удалением нет atomic ownership claim.

**Независимо воспроизведённый fault injection:** hook получил identity исходного каталога, затем до `rmdir()` удалил его и создал новый пустой replacement:

```text
replacement_created_after_check=True
replacement_identity_differs=True
replacement_survived=False
```

Regression `tests/unit/test_review_sandbox_process.py:1412-1429` лишь изменяет сохранённый identity перед cleanup. Он покрывает replacement, завершённый **до** проверки, но не check/use race.

Нужно устранить pathname check-then-act: атомарно получать ownership/claim с последующей проверкой identity и безопасным rollback либо использовать платформенный handle-based механизм. При mismatch replacement должен сохраняться.

## 5. Средний приоритет

### U1b. Создание native placeholder предшествует записи его identity в журнал

**Код:** `native/codex-win-sandbox/src/main.rs:3356-3381`.

Порядок сейчас такой:

1. `create_dir` на строке `:3356`;
2. query identity на `:3358-3367`;
3. добавление placeholder в in-memory journal на `:3372-3374`;
4. persist на `:3375`.

Hard kill после создания, но до успешного persist оставляет directory без journal record. Recovery не знает его identity, а следующий run рассматривает путь как pre-existing/unmanaged на `main.rs:3239-3263`. Возникает постоянный placeholder leak.

Legacy no-identity behavior само по себе безопасно: `main.rs:2148-2151` помечает запись unverified, `:2658-2660` сохраняет directory, а regression `:8860-8880` проходит. Это не закрывает описанное creation window.

**Исправление:** staged creation — создать unique sibling staging directory, сохранить verified identity и intended target, затем атомарно rename без replacement. Recovery должно уметь очистить verified staging/final directory. Альтернативно такое консервативное окно leak необходимо явно документировать как принятое ограничение, а не считать U1 полностью закрытым.

### U2b. Cross-base release теряет ownership managed parent и оставляет его навсегда

**Код:** `packages/codex-core/src/codex_core/sandbox.py:937-946`, `:1069-1082`.

Сценарий:

1. A защищает `new-parent/.codex` от base `workspace`; coordinator создаёт managed `new-parent` и `.codex`.
2. B использует `workspace/new-parent` как writable base и берёт lease на `.codex`.
3. A освобождается, пока B активен. Lease `.codex` сохраняется для B. `rmdir(new-parent)` получает `ENOTEMPTY`/Windows error 145, но helper только логирует ошибку.
4. A безусловно удаляет state родителя. B затем удаляет `.codex` и свой state. Пустой `new-parent` остаётся без state для последующей deepest-first очистки.

**Независимое воспроизведение:**

```text
both_active True True 2
after_a_release True True 1
parent_leaked=True leaf_exists=False state_files=0
```

Существующий test `tests/unit/test_review_sandbox_process.py:1814-1887` заранее создаёт `nested` на `:1817-1820`, поэтому не покрывает managed intermediate parent.

`_try_remove_managed_placeholder()` должен возвращать результат удаления. При `ENOTEMPTY`/эквиваленте нельзя безусловно удалять state: ownership должен сохраняться до последующего deepest-first sweep после освобождения descendants.

### U7. Absolute lexical in-root path через junction не отклоняется fail-closed

**Код:** `sandbox.py:389-397`, `:411-433`; аналогичный placeholder path — `:505-526`.

Relative entries проходят `_walk_and_validate_relative_path()`, а absolute entries сразу направляются в `Path.resolve()`. Если lexical path находится внутри granted root, но компонент является junction наружу, resolved target оказывается вне root и строки `:419-427` просто отбрасывают его. `_check_resolved_chain_symlink_escapes()` уже не может обнаружить исходный lexical junction, потому что получает только resolved target.

**Независимый живой Windows probe с настоящим NTFS junction** `workspace/escape -> outside` для absolute `workspace/escape/.codex`:

```text
canonical_target=<temp>/outside/.codex
resolver_returned=[]
placeholder_targets=[]
fail_closed_errors=[]
```

`SandboxUnavailableError` не выброшен; backend не получает `--read-only-path` для заявленной защиты. Прямая небезопасная запись в outside в этом probe не demonstrated, но нарушен контракт `sandbox.py:347-357`: молчаливо фильтровать разрешено только explicit non-traversing external paths, а symlink/junction escapes должны отклоняться fail-closed.

Текущие regressions покрывают relative entries (`tests/integration/test_os_sandbox_negative.py:2080-2097`, `tests/unit/test_review_sandbox_process.py:2195-2217`), но не absolute lexical in-root entries. Нужно валидировать существующие компоненты исходного absolute lexical path до resolve и добавить regression для resolver и placeholder materialization.

Дополнительно `_is_symlink_or_reparse_point()` в `sandbox.py:230-246` превращает inspection `OSError` в `False`, тогда как аналог в `security.py:81-105` fail-closed возвращает `True` (кроме отсутствующего пути). Ошибки проверки reparse status не должны трактоваться как доказательство безопасного обычного каталога.

## 6. Подтверждённые исправления

### U3

Direct `PathGuard`, `ReadFileTool`, `WriteFileTool` и `ApplyPatchTool` согласованно обрабатывают relative `..`/`.` и Windows junctions. Независимый direct probe `existing/../locked` отклонил запись `PathSecurityError`.

### U4

Wildcard больше не пропускает materialization; production использует `--ro-bind` и fail-closed для обязательного отсутствующего target (`sandbox.py:443-551`, `:1010-1229`, `:2066-2111`). Это подтверждено unit/argv и code inspection; живой Linux mount test остаётся необходим.

### U5

Journal mutex захватывается до чтения (`main.rs:2790-2821`), target path locks следуют после него (`:2836-2863`), уже удалённый журнал является успешным no-op (`:3021-3028`). Concurrent recovery идемпотентен в проверенных сценариях.

### U6

Parent RW → child RO → grandchild RW → sealed RO согласован в `permissions.py`, `security.py`, Linux/macOS ordering и Windows ACL ordering. Application выполняется depth-ascending (`main.rs:4899-4980`), normal cleanup — в точном reverse order (`:3524-3583`), recovery — deepest-first (`:2891-2912`). Дополнительный real crash/recovery probe вернул `recovered=1`, `errors=[]` и byte-identical DACL на всех четырёх paths. POSIX live enforcement остаётся проверить на CI/нативных ОС.

### U8

Native fallback начинается с новой строки (`main.rs:2516-2521`). Streaming capture ограничен одним 16-KiB line buffer и последними 16 matching lines (`process.py:20-21`, `:90-154`). Preserved status предпочитается truncated stderr (`sandbox.py:2632-2635`) и подключён к Windows execution (`:2859-2881`). Tiny-output/truncation regressions проходят.

### U9

`docs/roadmap.md:122` актуализирован до **26/26**, B1 в строке 123 корректно остаётся `[ ]`.

## 7. Приёмка и B1

Сначала необходимо закрыть **U1a, U1b, U2a, U2b и U7** и добавить regressions именно для check/use races, create-before-journal crash, managed-intermediate cross-base release и absolute junction escape. После этого нужны commit/push и успешный новый GitHub Actions run:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого ни полное закрытие U1–U9, ни B1 не подтверждены.
