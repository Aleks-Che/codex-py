# Одиннадцатое ревью исправлений десятого ревью

**Дата:** 2026-12-19  
**Проверенная база:** `f56551fdccaed8d52aba9244a21a7ad2813fb1bf` + текущие изменения в working tree  
**Предыдущее ревью:** `docs/implementation-plan-review-tenth.md`

## 1. Вердикт

**Заявленные R10/P10 исправления подтверждены, но полная приёмка не завершена из-за двух новых Python lifecycle/schema findings:**

- **P11-1:** strict validation остаётся неполной: malformed leases/phase/PID молча нормализуются в unleased/verified/dead state;
- **P11-2:** manifest unlink failures подавляются, recovery/pruning сообщают success и могут очистить state при сохранившемся manifest.

Новых native defects не обнаружено ни в основной проверке, ни в независимом review. Release flake после process-creation-time изменений не воспроизвёлся: 10 дополнительных full runs основной проверки и 16 full runs reviewer, всего **26/26 suites** зелёные.

**B1 остаётся открытым:** изменения uncommitted, собственного GitHub Actions run нет.

Исходный код не изменялся. Все probes использовали свежие временные workspace/HOME/state/journal/quarantine dirs; реальное пользовательское хранилище не затрагивалось. Reviewer interpositions были изолированы от рабочего source tree.

## 2. Выполненные проверки

| Проверка | Независимый результат |
|---|---|
| `uv run pytest tests/unit tests/e2e -q --cov` | **705 passed, 4 skipped**, покрытие **81.47%** |
| Полный pytest с release-helper | Exit 0, **4 skipped** |
| Rust debug | **59 passed, 0 failed** |
| Десять дополнительных полных release runs | **59/59 каждый**, 0 падений |
| Пять targeted release runs R10-1/R10-2 | Каждый **2/2 passed** |
| Независимый native reviewer | **16 full suites, 944 passed, 0 failed**; normal/isolated debug/release |
| Native concurrent recovery U5 | **48 rounds / 384 workers**, успешно |
| Полный Python reviewer с release-helper | Два normal/isolated прогона: по **733 passed, 3 skipped** |
| Live Windows integration | **26 passed, 1 Linux-only skipped** |
| Python P8/P9/P10/N1 focused | **16/16 passed** |
| Python reviewer focused selection | **15/15 passed**; full review file без failures |
| Настоящие Ubuntu/WSL Linux probes | Подтвердили P10 fixes и воспроизвели P11-1/P11-2 |
| `ruff`, `mypy` (73 файла), `clippy` | Успешно |
| `git diff --check` | Успешно |
| `uv pip check`, `uv build --all-packages` | Успешно |

Linux probes использовали реальный `sandbox.py`, read-only import со stubs только для unrelated imports и настоящие `renameat2`, `dir_fd`, inode/mode checks, file/directory `fsync`, ext4 `/var/tmp` ↔ tmpfs `/dev/shm` `EXDEV`. Live macOS и live ReFS не выполнялись; соответствующие выводы остаются static до отдельной среды/CI.

## 3. Статус пунктов десятого ревью

| ID | Статус | Подтверждение |
|---|---|---|
| **R10-1** | **Исправлено в проверенном NTFS scope** | FS/capability/ID validation, self-probe и error policy; NTFS INVALID_PARAMETER разрешён только после self-probe; ReFS/ambiguous errors fail closed |
| **R10-2** | **Исправлено** | Moved original DACL restore/revoke через FileId; replacement ACL не изменяется; unresolved snapshots сохраняются |
| **Release instability** | **Не воспроизводится после исправления** | `pid_creation_time`, no filename fast-path, retry/diagnostics; 10/10 дополнительных full release runs зелёные |
| **P10-1** | **Исправлено** | CreateFileW/FlushFileBuffers ACCESS_DENIED → `PermissionError(EACCES)`, `winerror=5`; real NTFS flush успешен |
| **P10-2** | **Исправлено для reported bypass** | Malformed/legacy/wildcard roots отклоняются; authorization требует concrete roots и strict containment |
| **P10-3** | **Исправлено** | Corrupt/unreadable/symlink registry не перезаписывается; recovery/pruning сообщают errors |
| **P8/P9 lifecycle** | **Прежние scenarios проходят** | No automatic rollback, source containment, legacy fail-closed, fsync EIO, registration-before-claim, safe pruning default |
| **EOF hygiene** | **Исправлено** | `git diff --check` exit 0 |

## 4. P11-1 — strict schema validation остаётся неполной

**Код:** `packages/codex-core/src/codex_core/sandbox.py:1593-1602`, `:2311-2325`; общая fail-closed documentation `docs/security.md:44`.

### Lease entries

Malformed entries молча отбрасываются вместо отклонения всего state. Это может превратить частично повреждённый leased state в `leases=[]`, после чего sweep считает placeholder unleased.

### Manifest fields

- Present non-string `phase` заменяется на `verified_quarantined`.
- Wrong-typed `pid` просто omitted; recovery затем может считать владельца dead.
- Wrong-typed timestamps также omitted.

**Настоящий Linux probe:**

```text
leases_after=[]
manifest_status='ok'
normalized_phase='verified_quarantined'
pid_present=False
```

Исходные значения были `leases=[["not-a-pid", "bad"], [1], None]`, `phase=123`, `pid="not-an-integer"`.

Identity/emptiness checks всё ещё ограничивают произвольное deletion, но corrupt metadata может быть принято за verified/dead/unowned, что нарушает fail-closed contract и может привести к преждевременному cleanup.

**Исправление:** отклонять весь lease state при любом malformed lease entry. Отклонять manifest при present wrong-typed `phase`, `pid`, timestamps; absent fields могут остаться backward-compatible. Добавить regressions на каждый present-wrong-type случай и доказательство, что sweep/recovery не выполняет mutation.

## 5. P11-2 — manifest unlink failures сообщаются как success

**Код:** `sandbox.py:3322-3325`, `:3432-3436`, `:3449-3453`, `:3590-3594`, `:3630-3634`, `:3677-3680`; subsequent state clearing `:3473-3474`, `:3698-3699`.

`manifest_path.unlink()` ошибки подавляются, но success counters увеличиваются. В recovery `disposed_claims` может впоследствии удалить pending marker, хотя manifest остался.

### Настоящий Linux pruning probe

Injected `PermissionError` только на manifest unlink:

```text
report.pruned=1
report.errors=0
entry_exists=False
manifest_exists=True
```

Это partial progress «entry deleted, manifest retained», а не clean success.

Independent recovery probe:

```text
cleaned_stale_pending=1
errors=0
manifest remains
pending_claim removed from lease state
```

**Исправление:** `FileNotFoundError` считать уже удалённым; другие unlink errors должны увеличивать `errors`. Очищать `pending_claim` только после подтверждённого manifest removal. Entry-deleted/manifest-retained представлять как partial progress с error, чтобы следующий run мог безопасно rediscover stale record.

## 6. Подтверждённые исправления

### Native / Windows

- Strict NTFS/ReFS volume validation и mandatory self-probe реализованы; unsupported FS и ambiguous errors сохраняют journal.
- Reparse transition не теряет identity: raw directory identity/creation time/extended ID сравниваются перед destruction verdict.
- Moved original DACL restore выполняется на verified FileId handle; replacement ACL сохраняется.
- Journal rewrite удаляет snapshots только после restore/revoke или доказанного destruction; pending/no-identity snapshots сохраняются.
- `pid_creation_time` отличает recycled PID; backward compatibility и wrong-type rejection реализованы.
- Filename-PID pre-lock fast path удалён; concurrent journal read retry и diagnostics добавлены.
- V7–V10, R9-2/R9-3, TEMP isolation и reconcile CLI gating продолжают проходить.

### Python / настоящий Linux

- ACCESS_DENIED больше не считается durable success.
- Malformed `forbidden_roots` делает state invalid и `authorized=False`.
- Corrupt registry: registration `OSError(EIO)`, bytes не изменены, q2 не добавлен, recovery/pruning `errors=1`.
- Symlink registry: target bytes не изменены, symlink сохранён, registration fail closed.
- Ordinary real EXDEV создаёт registered same-fs quarantine; registration failure сохраняет target/state.
- Automatic rollback rename отсутствует; foreign/non-empty objects остаются в quarantine с manifest/state.
- Default POSIX pruning сохраняет entries; unsafe explicit mode документирован как offline-only.
- Pre-existing `a/b` в Linux integration lifecycle сохраняются, удаляются только placeholders.

## 7. Приёмка и B1

Для завершения необходимо исправить **P11-1/P11-2**, добавить strict-schema и unlink-failure regressions и повторить прежние probes. Затем выполнить commit/push и дождаться зелёных:

- `Verify` на Ubuntu/macOS/Windows;
- `Rust Windows Sandbox Helper`;
- `os-sandbox-negative` на Ubuntu/macOS/Windows.

Live ReFS и macOS остаются отдельными platform acceptance gaps. До этого B1 не закрывается.
