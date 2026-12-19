# Десятое ревью исправлений девятого ревью

**Дата:** 2026-12-18  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-ninth.md`

## 1. Вердикт

**Полное закрытие замечаний и готовность к зелёному CI не подтверждены.**

Подтверждены существенные исправления: **R9-2, R9-3, V7–V10, TEMP/LOCALAPPDATA isolation, P9-1 и P9-3**, а также большая часть прежних Python lifecycle cases. Однако остаются:

- **R10-1 (high):** `OpenFileById(ERROR_INVALID_PARAMETER)` принимается за доказательство уничтожения identity;
- **R10-2 (high):** moved survivor сохраняется в journal, но associated DACL snapshots удаляются;
- **Release instability:** независимо воспроизведён R8-2 failure на втором full release run; причина связана с PID-only liveness/recovery expectations и требует исправления/инструментирования;
- **P10-1:** Windows `ERROR_ACCESS_DENIED` при directory flush считается успехом;
- **P10-2:** malformed `forbidden_roots` молча отбрасываются при original-path authorization;
- **P10-3:** повреждённый quarantine root registry перезаписывается, теряя ранее зарегистрированные roots;
- **Hygiene:** `git diff --check` падает на blank line at EOF.

**B1 остаётся открытым:** изменения uncommitted, собственного GitHub Actions run нет.

Исходный код основной проверки не изменялся. Все probes использовали изолированные временные workspace/HOME/state/journal/quarantine dirs. Реальное пользовательское хранилище не затрагивалось. Reviewer interpositions выполнялись только во временной source copy.

## 2. Проверки и воспроизводимость

| Проверка | Результат |
|---|---|
| Unit/E2E без helper env | **702 passed, 4 skipped**, покрытие **81.46%** |
| Полный pytest с release-helper | Exit 0, **4 skipped** |
| Rust debug, обычный и TEMP/HOME/LOCALAPPDATA-isolated | По **56 passed, 0 failed** |
| Main full release stability | Первый run **56/56**; второй **55 passed, 1 failed** (`R8-2`, `main.rs:13630`) |
| Native reviewer full suites | **13/13 suites**, **728/728 cases**, без failures |
| Native reviewer targeted R9-2/R8-2/R9-1 stress | **240/240 passed** (release/debug × normal/isolated) |
| Live Windows integration | **26 passed, 1 Linux-only skipped** |
| Main focused Python P8/P9/N1 | **13/13 passed** |
| Python reviewer focused/full review file | Без failures, один platform skip |
| Настоящие Ubuntu/WSL Linux probes | Подтвердили P9 fixes, real EXDEV, coordinated ancestors и P10-3 |
| Реальный Windows NTFS directory flush | `FlushFileBuffers result=1`, `last_error=0` |
| `ruff`, `mypy` (73 файла), `clippy` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |
| `git diff --check` | **Failed:** `tests/unit/test_review_sandbox_process.py:5414: new blank line at EOF` |

Linux probes использовали реальный `sandbox.py`, read-only import со stubs только для unrelated imports, настоящие `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync` и ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Live macOS не выполнялся. Полный Linux pytest не выполнялся основной проверкой; targeted production functions исполнялись настоящим Linux kernel.

## 3. Статус заявленных исправлений

| Область | Статус | Итог |
|---|---|---|
| **R9-1** | **Частично / открыто** | NTFS FileId обнаруживает moved original и pending требует explicit reconcile; R10-1/R10-2 остаются |
| **R9-2** | **Исправлено** | `disp_ok=false` + `Matched` всегда сохраняет `unconfirmed_post_drop`; post-probe rename не финализирует journal |
| **R9-3** | **Исправлено** | Wrong-typed flags, incomplete identity и contradictory states отклоняются |
| **V7–V10** | **Исправлено в проверенном NTFS scope** | Atomic collision, exclusive handles, durable pending intent и shared-delete blocking проходят |
| **TEMP isolation** | **Исправлено** | Package AppContainer folder и согласованные LOCALAPPDATA/TEMP/TMP; isolated debug **56/56** |
| **P9-1** | **Исправлено** | Automatic rollback rename отсутствует; nonempty/mismatch/disappearance/error сохраняют manifest/state |
| **P9-2** | **Частично / открыто** | Arbitrary destination больше не создаётся; malformed roots bypass остаётся (P10-2) |
| **P9-3** | **Исправлено** | Legacy/missing/wildcard roots fail closed до EXDEV fallback |
| **P9-4** | **Частично / открыто** | POSIX EIO/EROFS propagates и real NTFS flush работает; ACCESS_DENIED gap остаётся (P10-1) |
| **P8-3 registry** | **Частично / открыто** | Mandatory non-default registration работает; corrupt registry overwrite остаётся (P10-3) |
| **POSIX 0700 test** | **Исправлено** | Prepared root и direct real-Linux lifecycle проходят |

## 4. Высокий приоритет — native recovery

### R10-1. `ERROR_INVALID_PARAMETER` не является доказательством destruction

**Код:** `native/codex-win-sandbox/src/main.rs:3538-3555`; используется `:3657-3669`; finalization `:4206-4220`.

`OpenFileById` errors `ERROR_INVALID_PARAMETER`, `ERROR_FILE_NOT_FOUND` и `ERROR_PATH_NOT_FOUND` объединены в success. Только отсутствие ID может считаться консервативным proof в поддерживаемой модели. `ERROR_INVALID_PARAMETER` также может означать invalid/unsupported ID type или filesystem semantics.

Код всегда передаёт 64-bit `FileId`; ReFS использует 128-bit extended IDs. Даже если текущие live tests выполняются на NTFS, unsupported/ambiguous error нельзя превращать в deletion proof.

**Isolated fault-injection probe native reviewer:** forced `ERROR_INVALID_PARAMETER` при существующем renamed non-empty original:

```text
report={"recovered":1,"skipped_alive":0,"errors":[]}
journal_exists=false
moved_marker_exists=true
```

**Исправление:** убрать `ERROR_INVALID_PARAMETER` из success arm и сохранять journal на любой неопределённости. Явно проверять поддерживаемые NTFS semantics либо реализовать extended-ID support. Добавить fault-injection tests для всех non-definitive errors.

### R10-2. Moved survivor сохраняет placeholder, но теряет DACL restoration metadata

**Код:** path-based DACL skip `main.rs:4050-4052`, `:4120-4122`; `dacl_ok` остаётся true; `:4225-4239` очищает `granted_roots`/`protected_paths`, сохраняя placeholder.

Recovery сначала пытается restore DACL по recorded pathname. Если original переименован, path open возвращает `NotFound`/`Replaced`, операция просто `continue`. Затем `OpenFileById` правильно обнаруживает moved original и сохраняет placeholder, но journal rewrite удаляет сведения, необходимые для восстановления DACL.

**Production recovery probe основной проверки:** valid known-identity journal с `protected_paths`, original переименован до recovery:

```text
returncode=1
errors contains "verified by NTFS FileId"
journal_exists=True
hidden_original_survived=True
protected_paths_retained=0
placeholder_records_retained=1
```

Независимый real-NTFS probe с фактически sandbox-modified ACL дополнительно подтвердил:

```text
protected=0
granted=0
placeholders=1
moved_acl_has_sid=true
```

То есть object ownership сохранён, но recovery snapshot потерян. Возврат original на recorded path позже уже не восстановит исходный DACL.

**Исправление:** либо restore DACL через verified `OpenFileById` handle, либо сохранять associated snapshots, пока original ID не доказан уничтоженным либо не возвращён и восстановлен. Добавить moved-survivor + replacement-path ACL regressions.

## 5. Release-нестабильность воспроизведена

### Наблюдение

Main stability loop остановился на втором full release run:

```text
tests::win32_r8_2_nonempty_pre_journal_and_pre_drop_hard_kill_retain_durable_journal
main.rs:13630: assertion failed: !jf_c.exists()
55 passed, 1 failed
```

Это subcase C2: `--recover-acl-journal --reconcile-pending` вернул status 0, но `jf_c` остался.

Сохранённый journal содержал корректный `pending_create` leaf. После завершения процессов основная проверка повторила production recovery на том же журнале:

```text
{"recovered": 1, "skipped_alive": 0, "errors": []}
journal_exists=False
```

### Механизм

- Liveness проверяется только по PID: `main.rs:3215-3233`, fast path `:3880-3886`, entry check `:3930-3932`.
- `wait_ready_and_kill` принимает `Child` by value и роняет process handle (`:13311-13326`, `:13754-13769`), разрешая PID reuse сразу после kill/wait.
- R9-2 retry для recycled PID есть только во второй recovery phase (`:14261-14284`); первая phase `:14239-14255` не защищена. R8-2/R9-1 assertions не имеют общего retry.
- Exit 0 + unchanged valid journal соответствует `skipped_alive`, а не успешному reconcile. Повторный запуск после выхода процессов сразу завершил recovery.

Это консервативная availability/test проблема, а не доказанное unsafe deletion. Однако она делает CI нестабильным. Native reviewer дополнительно выполнил **240/240 targeted** и **728/728 full-suite cases** без свежего failure, что подтверждает intermittency, но не отменяет пойманный failure. В C2 не был выведен recovery JSON, поэтому конкретный reused PID в момент failure не записан; это нужно исправить инструментированием.

**Исправление:** удерживать child process handles до завершения recovery assertions либо использовать process-creation-time identity. Для production полезен process-start identity; для tests — bounded retry с проверкой `recovered`/`skipped_alive`. Печатать stdout/stderr для всех A/B/C phases, не только A3.

## 6. Средний приоритет — Python

### P10-1 / P9-4. Windows `ERROR_ACCESS_DENIED` принимается за успешный durable flush

**Код:** `packages/codex-core/src/codex_core/sandbox.py:1420-1425`, `:1430-1435`; документация `docs/security.md:24`.

`CreateFileW` и `FlushFileBuffers` игнорируют `ERROR_ACCESS_DENIED`, хотя это не unsupported-filesystem signal.

Настоящий NTFS flush успешен, но independent injected probe:

```text
FlushFileBuffers -> 0, last_error=ERROR_ACCESS_DENIED
_atomic_write_json_durable: returned_success=True
target_exists=True
```

Directory metadata не подтверждена durable, а caller продолжает как при успехе.

**Исправление:** удалить ACCESS_DENIED из allowlist и возвращать `PermissionError(errno.EACCES)` через `_raise_win32_dir_flush_error()`. Добавить отдельные CreateFileW/FlushFileBuffers tests. Оставить только действительно unsupported errors.

### P10-2 / P9-2. Malformed `forbidden_roots` отбрасываются при authorization

**Код:** loader `sandbox.py:1625-1631`; authorization `:3017-3023`.

`"forbidden_roots": "not-a-list"` превращается загрузчиком в отсутствие roots. Authorization с matching lease/identity затем возвращает true, поскольку root containment проверяется только при nonempty roots.

Probe с внешним `original_path` дал `authorized=True`, `errors=0` и перевод manifest в `rollback_failed`. Благодаря P9-1 внешний destination не создаётся, поэтому unsafe rename отсутствует; однако требуемая destination authorization не выполняется.

**Исправление:** present wrong-typed/invalid `forbidden_roots` должен делать lease state invalid. Для recovery без подтверждённых concrete roots (включая wildcard/legacy) сохранять запись для operator reconciliation. Добавить malformed-field test, а не только missing/corrupt JSON.

### P10-3 / P8-3. Corrupt root registry перезаписывается с потерей прежних roots

**Код:** `sandbox.py:1923-1937`, `:1953-1960`.

`JSONDecodeError`/read errors подавляются, `existing` становится пустым, и следующая registration записывает только новый root. `_list_quarantine_roots()` также молча скрывает corrupt/transient reads.

**Настоящий Linux probe:**

```text
before: roots=[q1]
registry.write_text("{corrupt")
after registering q2: roots=[q2]
q1_retained=False
q2_registered=True
```

Старые manifests/entries исчезают из recovery/pruning.

**Исправление:** structured registry load с `missing/invalid/error`; invalid/transient registry нельзя перезаписывать. Registration и recovery должны fail closed с ошибкой. Добавить regression, доказывающий сохранение q1 и обнаружимость corruption.

## 7. Подтверждённые исправления и probes

### Native / Windows NTFS

- `disp_ok=false` + `Matched` сохраняет `unconfirmed_post_drop=true`; post-probe rename больше не финализирует journal.
- Malformed safety flags и partial/contradictory identity отклоняются.
- `OpenFileById` обнаруживает moved known-identity original в covered NTFS scenarios; pending absent требует explicit `--reconcile-pending`.
- Confirmed destroyed placeholders удаляются из journal как partial progress при последующих DACL errors.
- V7 collision, V8 exclusive handle, V9 hard kill и V10 external DELETE retry проходят.
- TEMP/TMP/HOME/LOCALAPPDATA-isolated debug suite прошёл **56/56**; package child получает согласованный реальный AppContainer folder.
- CLI `--reconcile-pending` разрешён только с recovery; automatic recovery всегда передаёт false.

### Python / настоящий Linux

- **P9-1:** non-empty post-claim original дал `status='rollback_failed'`, только один claim rename, `foreign_adopted=False`, original+marker+manifest сохранены.
- **P9-2:** unlinked arbitrary external destination не создан, claimed entry+manifest сохранены, `errors=1`.
- **P9-3:** legacy/no-root selector вернул `None`; workspace-local quarantine не создан.
- **P9-4:** injected directory `fsync(EIO)` дал `returned_success=False`, `errno=EIO`.
- Mandatory non-default registration failure после реального `EXDEV` сохраняет target/identity/state и не создаёт fallback manifests.
- Обычный real EXDEV возвращает `quarantined`, регистрирует same-fs root и пишет `verified_quarantined`.
- Default POSIX pruning сохраняет entry (`skipped_policy=1`); explicit offline opt-in удаляет его.
- Transient manifest read, disappearance tracking, source containment, forbidden roots и dead/live temp reconciliation работают.
- Exact direct portion нового Linux integration test с pre-existing `a/b` прошёл: после context `workspace=['a']`, `a=['b']`, `b=[]`. Предположение reviewer о неправильном managed-ancestor expectation не подтвердилось: `a/b` создаются до context на `test_os_sandbox_negative.py:2211-2212`.

## 8. Приёмка и B1

Для следующей итерации необходимо:

1. Исправить **R10-1/R10-2**, добавив ambiguous-error и moved-DACL recovery tests.
2. Устранить release flake синхронизацией/process identity и расширенным diagnostics; повторять full release suite, а не только targeted tests.
3. Исправить **P10-1…P10-3** и добавить malformed/ACCESS_DENIED/registry-corruption regressions.
4. Удалить blank line at EOF и получить чистый `git diff --check`.
5. Выполнить полный Linux и macOS suite, затем commit/push и дождаться зелёных:
   - `Verify` на Ubuntu/macOS/Windows;
   - `Rust Windows Sandbox Helper`;
   - `os-sandbox-negative` на Ubuntu/macOS/Windows.

До этого B1 и полное закрытие девятого ревью не подтверждены.
