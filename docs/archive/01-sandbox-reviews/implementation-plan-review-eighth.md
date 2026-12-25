# Восьмое ревью исправлений `V7–V10` и `N1–N4`

**Дата:** 2026-12-18  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-seventh.md`

## 1. Вердикт

**Утверждение «все V7–V10 и N1–N4 исправлены» не подтверждается.**

- **V7 и V10 исправлены** в повторённых production/fault-injection probes.
- **V8 и V9 частично исправлены:** исходные staging/substitution и empty-pre-journal crash windows устранены, но найдены два новых native ownership/crash сценария.
- **N4 исправлено** для исходного identity-inspection дефекта.
- **N1–N3 не закрыты:** настоящие Linux probes и независимые Windows crash/interposition probes воспроизвели потерю tracking, unsafe replacement adoption, undiscoverable EXDEV quarantine, out-of-root recovery и maintenance TOCTOU.
- Дополнительно новый N1 test имеет POSIX mode regression и должен падать на Linux/macOS.

**B1 остаётся открытым:** изменения uncommitted, собственного GitHub Actions run нет; более того, текущий новый N1 test несовместим с POSIX `0700` pruning policy.

Исходный код основной проверки не изменялся. Native interpositions выполнялись независимым reviewer только во временной изолированной копии source. Все workspace/HOME/state/journal/quarantine/temp dirs были временными; реальное пользовательское хранилище не использовалось.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` без helper env | **690 passed, 4 skipped, 0 failed**; покрытие **81.57%** |
| Полный pytest с release-helper | Exit 0, **4 skipped** |
| Live Windows integration | **26 passed, 1 Linux-only skipped** |
| `cargo test`, `cargo test --release` | По **50 passed, 0 failed** |
| Три повторных прогона каждого нового native V7/V8/V9/V10 test | Все успешны |
| Три повторных прогона четырёх новых Python N1–N4 tests | Каждый **4/4 passed** |
| Python review test file | **45 passed, 1 skipped** |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --all-targets -- -D warnings` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| Настоящие Ubuntu/WSL Linux probes | Воспроизвели P8-1/P8-2/P8-3/P8-5 и POSIX test-mode failure |
| Дополнительные isolated native Windows probes | Воспроизвели R8-1/R8-2; подтвердили V7/V10 |

Linux probes использовали реальный `sandbox.py`, импортированный read-only со stub-модулями только для unrelated imports и с отключённым bytecode writing. `renameat2`, `dir_fd`, inode checks и ext4→tmpfs `EXDEV` выполнялись настоящим Linux kernel. Полный Linux pytest и live macOS не выполнялись; выводы по macOS остаются static до CI.

## 3. Статус исходных пунктов

| ID | Статус | Итог |
|---|---|---|
| **V7** | **Исправлено** | Atomic `NtCreateFile(FILE_CREATE)` устраняет create/reopen и identity-less rollback; collision сохраняет external directories/files/junctions |
| **V8** | **Частично / открыто** | Staging и pre-`MoveFileExW` substitution удалены; failed-persist post-drop `NotFound` всё ещё теряет ownership (R8-1) |
| **V9** | **Частично / открыто** | Empty placeholders auto-delete при hard kill; non-empty pre-journal placeholders остаются без recovery record (R8-2) |
| **V10** | **Исправлено** | Exclusive deletion удерживает journal при external DELETE handle; retry после close успешно завершает cleanup |
| **N1** | **Частично / открыто** | Intact crash recovery и covered pruning работают; disappearance, registration failure, containment, transient reads и durability не закрыты |
| **N2** | **Открыто** | Direct disappearance возвращает `rollback_failed`, но restart disappearance удаляет tracking; mismatch rollback перемещает foreign replacement в workspace |
| **N3** | **Частично / открыто** | Настоящий EXDEV fallback работает; registration failure скрывает quarantine, а ancestor может оказаться внутри writable workspace |
| **N4** | **Исходный дефект исправлен** | Transient `is_symlink`/`lstat` errors дают `error`, directory и managed state сохраняются; manifest-read loss является отдельным lifecycle дефектом |

## 4. Высокий приоритет — native

### R8-1 / V8. Failed-persist rollback принимает unsafe `NotFound` и финализирует journal

**Код:** `native/codex-win-sandbox/src/main.rs:4060-4078`; финализация `:4475-4485`, `:3222-3229`.

После `persist_journal()` failure:

1. `disp_ok` фиксирует результат установки delete disposition.
2. Exclusive handle освобождается на `:4063-4064`.
3. `NotFound` безусловно удаляет placeholder record на `:4070-4072`, **в том числе при `disp_ok == false`**.
4. Если directory была non-empty и delete arming failed, external rename после drop может переместить surviving original. Path lookup возвращает `NotFound`, хотя original не удалён.
5. `finish()` удаляет journal, поскольку placeholder ownership уже popped.

**Live isolated interposition:**

```text
error="review8 forced persist failure"
target_exists=false
moved_original_survived=true

after finish:
journal_exists=false
moved_original_survived=true
```

External marker и original directory сохранились под другим именем, а recovery record исчез.

**Исправление:** принимать `NotFound` как definitive deletion только при успешном delete arming. При `disp_ok == false` сохранять placeholder и возвращать uncertain-cleanup error для `NotFound`, как уже сделано для `Replaced`. Добавить post-drop rename regressions для обоих outcomes.

### R8-2 / V9. Non-empty pre-journal placeholder переживает hard kill без durable ownership

**Код:** creation до persistence `main.rs:4037-4060`; identity-error drop `:4040-4048`; failed-persist rollback `:4060-4101`.

`FILE_DELETE_ON_CLOSE` устраняет crash leak только для **empty** directory. NT не может auto-delete non-empty directory. External content может быть добавлен после atomic create, но до первой успешной placeholder journal update.

**Два live child hard-kill probes:**

```text
pre_journal_nonempty:
survived=true
journal_entries=0

production ensure_placeholder_dir, failed persist, hard-kill before Drop:
survived=true
disk_placeholders=0
```

Во втором случае in-memory error утверждает retained ownership, но on-disk journal всё ещё содержит zero placeholders. В multilevel chain persisted parent не содержит identity отсутствующего leaf.

**Исправление:** записывать durable pending/path intent **до creation**, затем обновлять его verified identity после creation. Одного held handle/`Drop` недостаточно при `TerminateProcess`. Добавить non-empty hard-kill tests сразу после `NtCreateFile` и после failed persistence до `AclGuard::Drop`.

## 5. Высокий приоритет — Python recovery/state lifecycle

### P8-1 / N2. Restart recovery снова теряет claimed-then-disappeared original

**Код:** `packages/codex-core/src/codex_core/sandbox.py:2414-2420`; последующее удаление state `:2867-2887`.

Для dead-PID `pending_claim` отсутствие `quarantine_path` считается доказательством pre-claim crash. Recovery удаляет manifest, не проверяя `original_path`. Затем lease sweep видит missing target, удаляет `pending_claim` и state.

**Настоящий Linux probe:**

```text
original_exists=False
hidden_original_survived=True
cleaned_stale_pending=1
manifest_survived=False
```

Независимый real-child `os._exit(99)` probe с перемещением claimed entry до recovery дополнительно подтвердил:

```text
hidden_identity_matches=true
state_exists_after=false
manifest_exists_after=false
hidden_survives=true
```

**Исправление:** если quarantine entry missing, проверить `original_path`. Удалять pending manifest как pre-claim только когда original всё ещё имеет expected identity. При missing/replaced original сохранять manifest/state как `disappeared_after_claim`/`rollback_failed`.

### P8-2 / N2. Identity-mismatched replacement перемещается обратно в workspace

**Код:** direct rollback `sandbox.py:2069-2109`, post-claim mismatch `:2277-2283`; restart recovery `:2425-2458`; state deletion `:2879-2887`.

При mismatch до post-claim verification `_rollback_claimed()` переименовывает текущий foreign entry в `original_path`, удаляет manifest и возвращает `replaced`, после чего caller может удалить state. Та же операция выполняется dead-PID recovery.

**Настоящий Linux pending-recovery probe:**

```text
replacement_identity_differs=True
replacement_moved_to_original=True
hidden_original_survived=True
claimed_path_exists=False
manifest_survived=False
rolled_back=1
```

Live Windows forced-fallback probe подтвердил и direct scenario: `status='replaced'`, foreign replacement оказался в workspace, hidden original сохранился, manifest/state удалены.

**Исправление:** rollback разрешён только после успешно подтверждённого matching identity. Для mismatch, reparse/type change, disappearance и uncertain inspection текущий quarantine entry не перемещать; сохранить manifest и lease tracking. Non-empty rollback допустим только для verified original.

### P8-3 / N3+N1. Best-effort root registration создаёт undiscoverable quarantine

**Код:** `sandbox.py:1779-1782`, registry `:1663-1696`, discovery `:1699-1720`, state cleanup `:2999-3007`.

`_try_candidate()` подавляет любой registration `OSError` и всё равно выбирает fallback root. После successful claim coordinated release удаляет lease state, а recovery сканирует только default root и roots из `quarantine_roots.json`.

**Настоящий Linux ext4→tmpfs EXDEV + injected registry failure:**

```text
status='quarantined'
target_exists=False
state_devices_differ=True
registry_exists=False
registered_roots=[default_only]
fallback_manifests=[one manifest under isolated ext4 ancestor]
recovery.scanned=0
pending_state=None
```

Независимый coordinated probe также подтвердил `state_exists=false`, orphan manifest/entry и `recovery.scanned=0`.

**Исправление:** успешно и durable регистрировать non-default root **до write-ahead claim и rename**. Registration failure должен возвращать `error`, сохраняя target и lease state; нельзя продолжать claim в незарегистрированный root.

## 6. Средний приоритет — Python safety/durability

### P8-4 / N1. Recovery не проверяет containment и privacy root

**Код:** `sandbox.py:2383-2412`, `:2445-2458`, `:2486-2495`. Containment существует только в pruning `:2599-2608`.

Recovery доверяет `quarantine_path` и `original_path` из parseable manifest. Не проверяется, что `quarantine_path.parent` равен текущему scanned root; POSIX recovery проверяет UID, но не обязательный `0700` mode.

**Live Windows probe независимого reviewer:** valid-looking `verified_quarantined` manifest указал на external empty directory:

```text
recovery.disposed=1
outside_exists_after=false
manifest_exists_after=false
```

На POSIX pending manifest аналогично может вызвать out-of-root rename в `original_path`. Предусловие — corrupted/malicious manifest или write access к scanned root, поэтому это прежде всего data-safety/defense-in-depth; в сочетании с P8-6 root может оказаться доступен sandboxed workspace writer.

**Исправление:** для каждой фазы требовать validated absolute paths, direct containment в owning root и ожидаемое manifest/entry relation. Применять root-private validation как в pruning; operations должны быть relative to securely opened root где доступно.

### P8-5 / N1. POSIX maintenance pruning повторно вводит check-then-`rmdir` race

**Код:** `sandbox.py:2654-2679`; документация `docs/security.md:57-62`.

Pruning открывает entry, проверяет identity/emptiness, **закрывает `entry_fd`**, затем вызывает `os.rmdir(name, dir_fd=qdir_fd)` по mutable name. Между close и `rmdir` verified original можно переименовать и подменить другим empty directory.

**Настоящий Linux interposition непосредственно перед `rmdir`:**

```text
interposed=True
replacement_identity_differs=True
replacement_survived=False
hidden_original_survived=True
manifest_survived=False
pruned=1
```

То есть replacement удалён, verified original перемещён, а manifest удалён. `0700` не исключает same-UID external process; `min_age_seconds` также не устраняет race.

**Исправление:** не заявлять concurrency-safe POSIX pruning через fstat-then-rmdir. Без kernel `frmdir` следует сохранять POSIX quarantine либо ограничить удаление явно документированной доверенной maintenance паузой без каких-либо same-UID writers; безопасный default — `allow_posix_rmdir=False`. Не использовать этот API как автоматический race-safe reaper.

### P8-6 / N3. Same-filesystem ancestor может находиться внутри writable workspace

**Код:** `sandbox.py:1723-1740`, `:1835-1859`; документация `docs/security.md:26`.

Selector получает только target path и начинает с `target_path.parent.parent`, не зная фактический writable workspace root. Для nested target `workspace/a/b/.codex` выбран `workspace/a/.codex-py-quarantine-...`, который всё ещё внутри workspace.

**Probe:**

```text
selected=workspace/a/.codex-py-quarantine-local
selected_inside_workspace=true
```

Это противоречит документации и делает manifests/quarantine доступными другому sandboxed process с workspace write access. Приватный root вне writable roots является load-bearing для pruning/recovery safety.

**Исправление:** передавать resolved writable workspace bases и выбирать quarantine только строго вне всех writable roots. Если same-filesystem trusted location отсутствует, возвращать `error` и сохранять state.

### P8-7 / N1. Transient manifest read error превращается в потерю pending state

**Код:** `sandbox.py:1875-1882`, `:1919-1934`.

`_load_quarantine_manifest()` возвращает `None` и для missing/invalid manifest, и для transient `OSError`. `_sync_failed_pending_claim()` в обоих случаях удаляет `pending_claim`. После real post-claim crash injected `PermissionError` на manifest read привёл к:

```text
state_exists_after_transient_read=false
manifest_still_exists=true
quarantine_entry_still_exists=true
```

**Исправление:** использовать structured load result (`ok/missing/invalid/error`). При transient read/validation uncertainty сохранять state; удалять marker только после подтверждённого terminal state.

### P8-8 / N1+N3. Write-ahead не durable при OS/power failure; temp files не reconciled

**Код:** state `sandbox.py:1453-1457`; registry `:1692-1696`; manifests `:1865-1872`; scans `:2392`, `:2570`.

`write_text()` + `os.replace()` обеспечивает atomic visibility и покрывает process crash, но не гарантирует write-ahead durability при OS/power failure: нет `fsync`/`fdatasync` temporary file и `fsync` containing directory (или Windows equivalent). Host crash может сохранить rename, но потерять/откатить pending manifest или registry.

Crash после temporary-file creation до `os.replace()` оставляет `*.tmp`; recovery/pruning читают только `*.json` и не выполняют stale-temp reconciliation.

**Исправление:** flush/fsync temporary file до replace и containing directory после replace; pending intent и root registration должны быть durable до rename. Добавить safe stale-temp policy. Если требуется literal durability, нужны отдельные power-loss/fault-filesystem acceptance tests.

## 7. POSIX regression в новом тесте

`tests/unit/test_review_sandbox_process.py:3674-3675` создаёт `qdir_rb` через обычный `mkdir(parents=True)`. При обычном umask на Linux/macOS это `0755`. Затем `:3722-3725` ожидает `skipped_mismatch=1` от `prune_quarantined_placeholders()`.

Production pruning обязательно отклоняет non-`0700` root на `sandbox.py:2560-2568`. Настоящий Linux equivalent probe:

```text
qdir_mode='0o755'
report.scanned=0
report.skipped_mismatch=0
report.errors=1
test_expected_skipped_mismatch=1
```

Следовательно, новый `test_n1_write_ahead_claim_recovery_real_subprocess_crashes_and_maintenance_pruning` должен падать на POSIX, несмотря на Windows success.

**Исправление теста:** подготовить `qdir_rb` через `_prepare_quarantine_dir()` или явно установить `0700` до pruning section. После исправления запустить полный unit suite на Linux и macOS.

## 8. Подтверждённые исправления

### Native

- Atomic collision больше не удаляет external directory, content, regular file или junction; identity-less path-based rollback отсутствует.
- Original staging/`MoveFileExW` source-substitution window удалён; held exclusive handle блокирует external rename, `rmdir` и DELETE opens.
- Empty single-level hard-kill cleanup и multilevel recovery работают; reverse-order handle drop реализован.
- Spawned grandchild не наследует delete-on-close handle: после смерти creator placeholder удалился.
- FFI layouts/signatures/constants `UNICODE_STRING`, `OBJECT_ATTRIBUTES`, `IO_STATUS_BLOCK`, `NtCreateFile` соответствуют используемому ABI; relative names length-delimited, опасные separators/NUL/`.`/`..` отклоняются.
- V10 recovery/normal finish/fallback finish сохраняют journal при external shared-delete handle; явная попытка cancellation не отменяет deletion, retry после close завершает cleanup.

### Python

- Direct N2 disappearance возвращает `rollback_failed`, записывает `disappeared_after_claim` и сохраняет state.
- Ordinary intact post-claim/pre-manifest child crash recovery работает; concurrent live-PID manifests пропускаются и обрабатываются после exit.
- Ordinary registered EXDEV fallback и последующий pruning проходят; настоящий Linux ext4/tmpfs probe подтвердил сам cross-device rename path.
- N4 transient `Path.is_symlink`/`os.lstat` errors возвращают `error` и сохраняют directory/state как в direct, так и в coordinated release.
- Covered verified quarantine entry может быть удалён explicit maintenance; failed-phase records не prune’ятся.

Эти подтверждения не закрывают residuals выше.

## 9. Приёмка и B1

Для следующей итерации необходимо:

1. Исправить **R8-1/R8-2** и добавить указанные post-drop/non-empty hard-kill regressions.
2. Исправить **P8-1…P8-8**, включая verified-only rollback, restart disappearance, mandatory durable root registration, containment и manifest error mapping.
3. Исправить POSIX test mode и прогнать полный suite на Linux/macOS; сохранить настоящий two-mount test и добавить новые Linux interposition/crash cases.
4. После успешной независимой приёмки выполнить commit/push и дождаться зелёных:
   - `Verify` на Ubuntu/macOS/Windows;
   - `Rust Windows Sandbox Helper`;
   - `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого ни полное закрытие V7–V10/N1–N4, ни B1 не подтверждены.
