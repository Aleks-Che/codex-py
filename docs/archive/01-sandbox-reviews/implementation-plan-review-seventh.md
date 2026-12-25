# Седьмое ревью исправлений `V1–V6`

**Дата:** 2026-12-18  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-sixth.md`

## 1. Вердикт

**Утверждение «все V1–V6 исправлены» не подтверждается.** Исходные probes действительно исправлены, а **V5** и public-resolver часть **V6** подтверждены полностью. Однако дополнительные deterministic crash/interposition tests выявили **восемь остаточных групп проблем**:

- native **V7–V10**: identity-less exclusive-open rollback, source substitution после drop handle, pre-Stage 2 untracked staging, cancellable shared-delete fallback;
- Python **N1–N4**: terminal quarantine без recovery, state-deleting post-claim `not_found`, cross-filesystem `EXDEV`, ownership loss при transient identity-inspection error.

**B1 остаётся открытым:** текущие изменения uncommitted и не имеют собственного GitHub Actions run.

Все проверки использовали свежие временные workspace/HOME/state/journal/quarantine dirs. Реальное пользовательское хранилище не использовалось. Фактический исходный код не изменялся; дополнительные native interpositions выполнялись только в изолированной временной копии source.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **686 passed, 4 skipped, 0 failed**; покрытие **81.85%** |
| Полный pytest с release-helper | Exit code 0, **2 skipped**, без transport warning |
| Strict live Windows integration | **26 passed, 0 failed** |
| `cargo test`, `cargo test --release` | По **47 passed, 0 failed** |
| Два targeted release-прогона новых native V-tests | Каждый **4/4 passed** |
| Пять повторов четырёх новых Python V-tests | Каждый **4/4 passed** |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Прежний Stage 1 replacement production recovery | Replacement identity/DACL сохранены, `recovered=1`, `errors=[]` |
| Прежний V5 external-handle probe | `status='error'`; delete-pending не установлен, directory/state сохранены |
| Прежний V6 public-resolver probe | Оба resolver’а выбрасывают `SandboxUnavailableError` |
| Новые native/Python fault-injection probes | Воспроизвели V7–V10 и N1–N4 ниже |

Linux/macOS живые команды на этой Windows-машине не выполнялись. POSIX `renameat2`/`dir_fd`/mount conclusions являются static reasoning; Windows forced-fallback probes подтверждают общее ordering/state behavior, но не заменяют native Linux/macOS acceptance.

## 3. Статус пунктов

| ID | Статус | Итог |
|---|---|---|
| **V1** | **Частично / открыто** | Identity-less recovery и Stage 2 persist failure исправлены; pre-Stage 2 creation/open/arm и pre-move substitution остаются небезопасными |
| **V2** | **Исходный deletion probe исправлен; lifecycle открыт** | Post-claim replacement сохраняется, но quarantine terminal, crash/disappearance теряют tracking, `EXDEV` не поддержан |
| **V3** | **Исходные collision/OSError probes исправлены; recovery открыт** | No-replace и `rollback_failed` работают, но N1/N2 оставляют объекты без восстанавливаемого state |
| **V4** | **Частично / открыто** | Blocked `ALREADY_EXISTS` и Stage 3 rollback исправлены; другие early rollback/fallback outcomes всё ещё теряют ownership |
| **V5** | **Исправлено для Python Windows cleanup** | Sharing violation возвращает retryable `error`, state сохраняется; отдельный native V10 остаётся |
| **V6** | **Исправлено для public resolvers/backends** | Inspection errors отклоняются; N4 — отдельный cleanup/state-lifecycle дефект Boolean wrapper |

## 4. Высокий приоритет — native

### V7. Exclusive-open failure удаляет identity-less replacement

**Код:** `native/codex-win-sandbox/src/main.rs:3831-3838`, `:3846-3874`; Stage 2 записывается только на `:3933-3941`.

После `create_dir` ошибка exclusive open обрабатывается через `symlink_metadata(staging)` и path-based `fs::remove_dir(staging)` без expected identity. Если original переименован, а на его месте создан replacement, rollback удаляет replacement.

**Независимый native probe с forced sharing violation:**

```text
replacement_survived=false
hidden_original_survived=true
placeholders=0
```

**Исправление:** устранить create-then-reopen. Создавать/открывать staging атомарно через `CreateFileW(CREATE_NEW)` с delete-on-close и удерживать handle с момента создания. Identity-less path-based rollback deletion недопустим.

### V8. Drop exclusive handle перед `MoveFileExW` разрешает source substitution и потерю ownership

**Код:**

- disarm/drop: `main.rs:3974-4018`;
- interposition/move: `:4020-4028`;
- `Replaced`/`NotFound` считаются definitive rollback success: `:4043-4048`, `:4143-4148`;
- Stage 3: `:4129-4181`.

После drop handle другой процесс может переименовать verified staging и создать другой directory по staging path. `MoveFileExW` перемещает replacement в target, тогда как journal сохраняет identity скрытого original. Post-move identity verification отсутствует.

**Независимые native probes:**

```text
pre_move_replacement: adopted_replacement=true
                      hidden_original_survived=true
                      journal_exists=false

rollback_replaced:    returned_ok=true
                      hidden_original_survived=true
                      placeholders=0
                      journal_exists=false
```

Rollback при `Replaced` удаляет journal record, хотя original продолжает существовать под другим именем. При последующем `deny_write_delete` на adopted target (`main.rs:5863-5865`) cleanup может пропустить DACL restoration из-за identity mismatch, оставив изменённый ACL.

**Исправление:** выполнять no-replace rename через всё ещё удерживаемый exclusive handle и проверять identity после move до Stage 3/ACL application. После освобождения handle `NotFound`/`Replaced` не доказывает уничтожение original; такой rollback не должен удалять ownership.

## 5. Средний приоритет — native

### V9. Pre-Stage 2 crash и initial-arm rollback failures оставляют untracked staging

**Код:** `main.rs:3831-3846`, `:3878-3900`, `:3903-3927`; ownership появляется только на `:3933-3941`.

Существуют интервалы:

- после `create_dir`, но до exclusive open/delete-on-close;
- при identity-query failure, если попытка arm также fails;
- при initial arm failure с последующим failed rollback.

В этих случаях verified durable recovery record ещё отсутствует.

**Независимый hard-crash probe** завершил child сразу после `create_dir` до open:

```text
staging_survived=true
placeholders=0
recovery: recovered=1 errors=0 journal_exists=false
```

Отдельный initial-arm/rollback failure probe:

```text
survivor_exists=true
placeholders=0
finish_ok=true
journal_exists=false
```

**Исправление:** atomic create с delete-on-close закрывает create/open/arm windows. Любая early cleanup failure после identity acquisition должна сохранять durable verified recovery record.

### V10. Native shared-delete fallback позволяет отменить deletion после финализации journal

**Код:** `main.rs:2186-2229`, `:2881-2893`, `:2926-2928`; recovery finalization `:3410-3461`; rollback pops `:4041-4059`, `:4142-4159`.

Внешний DELETE handle с `FILE_SHARE_DELETE` заставляет fallback. Helper устанавливает delete-pending, возвращает `Deleted` и удаляет journal, после чего external handle очищает disposition.

**Независимый production-recovery probe основной проверки:**

```text
returncode=0
stdout={"recovered": 1, "skipped_alive": 0, "errors": []}
journal_exists=False
delete_pending_cancelled=True
directory_survived=True
identity_preserved=True
```

**Исправление:** как и в Python V5, при sharing violation возвращать retryable cleanup error и сохранять journal вместо cancellable shared-delete fallback. Добавить external-cancel-after-return regressions для recovery, normal finish и обоих rollback sites.

## 6. Средний приоритет — Python quarantine/state lifecycle

### N1. Quarantine terminal; crash recovery и reaping отсутствуют

**Код:**

- manifest/return: `packages/codex-core/src/codex_core/sandbox.py:1829-1852`;
- state deletion после `quarantined`: `:2128-2136`;
- sweep только `state_root/*.json`: `:1964-2039`;
- claim rename до manifest: `:1724-1730`, `:1790-1791`.

Normal successful POSIX cleanup перемещает directory в quarantine, удаляет lease state и оставляет directory+manifest навсегда. Repository consumer для quarantine manifests отсутствует; дополнительные sweeps ничего не очищают.

При process crash после claim, но до manifest объект вообще не получает durable record. Независимый probe основной проверки:

```text
error='simulated crash after claim before manifest'
target_exists=False
quarantined_dirs=1
manifest_count=0
```

Reviewer дополнительно подтвердил реальным child `os._exit()`: restart sweep удалил исходный state, но quarantine directory остался без manifest. При normal coordinated cleanup directory+manifest остались неизменными после дополнительных sweeps. Это создаёт unbounded directory/inode accumulation; crash orphans невозможно связать с original placeholder/identity.

**Исправление:** write-ahead claim intent до rename, durable staged manifest updates и recovery scanner для pending/claimed/completed records. Terminal disposal не должен возвращать check-then-`rmdir` race. Нужны process-crash tests pre-claim, post-claim/pre-manifest и post-manifest. Если permanent retention намеренно accepted, это требует явной документации и внешнего maintenance mechanism.

### N2. Post-claim disappearance возвращает state-deleting `not_found`

**Код:** `sandbox.py:1744-1746`, `:1807-1811`; callers удаляют state на `:2011-2019`, `:2138-2146`.

После successful claim `FileNotFoundError` при open/scandir возвращает `not_found` без `_record_rollback_failure()`. Для caller это означает безопасное удаление state, хотя claimed original мог быть перемещён наружу.

**Независимый live forced-fallback probe основной проверки:**

```text
status='not_found'
original_survived_hidden=True
target_exists=False
manifests=0
```

На POSIX эквивалентный `dir_fd` window существует на `:1744-1746`; живой Linux probe не выполнялся.

**Исправление:** после successful claim disappearance/uncertain inspection должны давать `rollback_failed`/`error` с durable tracking, но не state-deleting `not_found`. Write-ahead record из N1 должен покрывать этот интервал.

### N3. Default quarantine не работает между filesystems

**Код:** default quarantine `sandbox.py:1651-1656`; POSIX state root под `/tmp` на `:934-959`; no-replace wrapper `:1110-1193`; claim errors `:1733-1739`, `:1794-1800`.

Если `/tmp` является tmpfs, а workspace находится на другом mount, `renameat2` возвращает `EXDEV`. Cleanup сохраняет state, но каждый retry повторяет тот же failure, а placeholder остаётся в workspace.

**Независимый injected-`EXDEV` probe основной проверки:**

```text
status='error'
target_survived=True
identity_unchanged=True
quarantine_entries=[]
```

Реальный Linux two-mount probe локально не выполнялся; результат следует из POSIX rename semantics и подтверждённого error path.

**Исправление:** выбирать verified private quarantine на том же filesystem или явно обрабатывать `EXDEV` другим identity-safe design. Добавить реальный Linux test с двумя mounts.

### N4. Transient identity-inspection error превращается в `replaced` и ownership loss

**Код:** Boolean wrapper `sandbox.py:277-287`; POSIX `_query_dir_identity()` `:1279-1291`; precheck `:1616-1626`; state deletion `:2138-2146`, `:2235-2237`.

Unexpected inspection error становится `True`, identity query возвращает `None`, а precheck классифицирует это как `replaced`. Directory остаётся, но managed state удаляется.

**Независимый probe основной проверки с POSIX-like identity helper:**

```text
status='replaced'
inspection_calls=2
directory_preserved=True
identity_unchanged=True
```

Это не исходный public-resolver V6 bug — он исправлен. Дефект относится к cleanup/state lifecycle и сохранённому Boolean wrapper.

**Исправление:** identity querying должен различать mismatch и inspection error. Unexpected error должен давать removal status `error` с сохранением state; `replaced` допустим только после успешно установленного identity/type mismatch.

## 7. Подтверждённые исправления

- Identity-less native entries консервативно сохраняются (`main.rs:2944-2945`); прежний Stage 1 replacement и custom DACL прошли production recovery.
- Stage 2 persist выполняется с armed delete-on-close; injected persist failure не оставил staging.
- Disposition-clear failure handling сохраняет/восстанавливает Stage 2 ownership.
- Прежние failed non-empty `ALREADY_EXISTS` и Stage 3 rollbacks возвращают error, сохраняют journal и восстанавливаются после unblock.
- Python post-claim replacement больше не удаляется; hidden original и replacement сохранены, manifest записан.
- Python no-replace collision и injected rollback `PermissionError` возвращают `rollback_failed`; target/claimed directory и durable graveyard state сохранены.
- Python V5 external-handle case полностью исправлен; после закрытия handle sweep удаляет directory/state.
- V6 public resolvers и все три backend builders отклоняют injected inspection `OSError` через `SandboxUnavailableError`.
- Прежний cross-base parent reaping и absolute NTFS junction regressions продолжают проходить.

## 8. Приёмка и B1

Для завершения необходимо закрыть **V7–V10 и N1–N4** с deterministic interpositions на указанных интервалах и реальными POSIX mount/crash tests. После этого требуются commit/push и успешный новый GitHub Actions run:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого ни полное закрытие V1–V6, ни B1 не подтверждены.
