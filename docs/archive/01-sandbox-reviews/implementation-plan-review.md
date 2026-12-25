# Ревью выполнения `implementation_plan.md`

**Дата:** 2026-12-18  
**Проверенный коммит:** `798b84f236fe6bb78f170c19846bea2fb732e2ca`  
**Область:** треки 1A, 1B, 2, 3, 4 и 5; Python/Rust-код, CLI/TUI/RPC/SDK/Desktop, тесты, CI и документация.

## 1. Вердикт

**Работу нельзя принимать как полностью реализованную, живо протестированную и `integration-tested`.** Локальные статические проверки и тесты действительно проходят на Windows, однако ревью выявило блокирующий красный CI, критический обход доверия к sandbox helper, несколько нарушений файловой изоляции и существенные дефекты retention/Desktop.

Всего зафиксировано **20 замечаний**: 1 блокирующее, 1 критическое, 12 высоких, 4 средних и 2 низких.

Приоритет: сначала устранить выполнение непроверенного helper и обходы файловых прав, затем восстановление DACL и гонки удаления данных, после этого — proxy, retention/UI и CI. До зелёного повторного CI статусы в `docs/roadmap.md:102-122,144-149` следует считать завышенными.

## 2. Что проверено

| Проверка | Фактический результат |
|---|---|
| `QT_QPA_PLATFORM=offscreen CODEX_REQUIRE_OS_SANDBOX=1 uv run pytest -q --cov` | **638 passed, 2 skipped, 0 failed**; покрытие **82.50%** |
| `uv run pytest tests/integration/test_os_sandbox_negative.py -vv --no-cov` | **8/8 passed** на локальном Windows |
| То же с release-helper через `CODEX_WIN_SANDBOX_BIN` | **8/8 passed** |
| `uv run ruff check .` | Успешно |
| `uv run mypy packages` | Успешно, **73 файла** |
| `cargo clippy --manifest-path native/codex-win-sandbox/Cargo.toml --all-targets -- -D warnings` | Успешно |
| `cargo test` и `cargo test --release` | По **21 passed, 0 failed** |
| `uv pip check` | Конфликтов зависимостей нет |
| `uv build --all-packages` | Все 6 sdist/wheel собраны |
| `uv run codex-py doctor` | Успешный handshake, protocol 2.0.0 |
| CLI `grant-path` / `list-paths` / `revoke-path`, `threads prune --dry-run` | Базовый smoke успешен; дополнительный RW→RO smoke выявил H7 |
| GitHub Actions для проверенного коммита | **Run №6 failed**: зелёная только Rust-джоба |

Удалённый run: <https://github.com/Aleks-Che/codex-py/actions/runs/50264621140>.

Linux/macOS живые тесты локально на Windows не выполнялись. Их удалённые CI-джобы на проверенном коммите завершились ошибкой, поэтому кроссплатформенная изоляция не подтверждена.

---

## 3. Блокирующее замечание

### B1. Опубликованный коммит имеет красный CI на всех Python и live-sandbox джобах

**Код:** `.github/workflows/ci.yml:50-53,198-223`  
**Документация:** `docs/roadmap.md:102-122`

Для `798b84f` GitHub Actions сообщает:

- `Verify (ubuntu-latest)`, `Verify (macos-latest)`, `Verify (windows-latest)` — **failure** на шаге `Unit & smoke tests with coverage (pytest)`;
- `Live OS Sandbox Negative Tests (ubuntu-latest)` — **failure** на шаге установки bwrap/запуска тестов;
- `Live OS Sandbox Negative Tests (macos-latest)` — **failure** на живых тестах;
- `Live OS Sandbox Negative Tests (windows-latest)` — **failure** на живых тестах;
- только `Rust Windows Sandbox Helper (clippy & test)` — **success**.

Таким образом, утверждение о полном живом тестировании и отметки `integration-tested` не соответствуют состоянию опубликованного pipeline. Локальный Windows-успех не отменяет удалённые ошибки. Предшествующий коммит также имел красные Verify-джобы, поэтому часть Verify-сбоев могла быть унаследована, но для приёмки текущего результата это не меняет статус.

**Исправление:** разобрать логи каждого failed step, устранить ошибки и получить новый полностью зелёный run для исправленного коммита. До этого не отмечать DoD/CI как выполненные.

## 4. Критическое замечание

### C1. Недоверенный workspace или `PATH` может подменить sandbox helper и выполнить код на хосте

**Код:** `packages/codex-core/src/codex_core/sandbox.py:377-416,435-466`

`WindowsRustSandboxBackend.resolve_binary()` ищет `codex-win-sandbox.exe` не только в bundle, но и:

- в `native/codex-win-sandbox/target/{release,debug}` от текущего `Path.cwd()` и всех его родителей;
- через ambient `PATH`.

Найденный файл запускается с `--probe` обычным `subprocess.run()` **на хосте, до создания AppContainer**. Поддельный executable получает выполнение с правами пользователя независимо от того, вернёт ли он корректный probe JSON.

**Сценарий:** на source/dev-установке без уже собранного доверенного helper пользователь открывает вредоносный проект с ожидаемым путём к fake `codex-win-sandbox.exe`. Запуск sandboxed-команды приводит к несandboxed-выполнению fake helper.

**Исправление:** исключить workspace и ambient `PATH` из поиска security helper. Использовать только подписанный/доверенный bundled/install path либо явную пользовательскую настройку. Поиск в development tree допустим только при отдельном осознанном opt-in. Добавить тест, что fake helper из проекта никогда не выбирается и не запускается.

---

## 5. Высокий приоритет

### H1. Trusted project config может сам выдать себе внешние RO/RW-права в обход пользовательского grant

**Код:**  
`packages/codex-protocol/src/codex_protocol/config.py:24-37`  
`packages/codex-core/src/codex_core/config_loader.py:873-886`  
`packages/codex-core/src/codex_core/permissions.py:264-307`

`PROTECTED_PROJECT_CONFIG_KEYS` закрывает `sandbox_extra_*`, но не `permissions`, `default_permissions`, `sandbox_mode` и `execution_trust_mode`. Проектный custom profile с внешними `readable_roots`/`writable_roots` полностью сохраняется и применяется.

**Воспроизведение:** trusted проект объявил `default_permissions = "project"` и внешний каталог в `[permissions.project]`. После `load_config()` глобальные защищённые списки остались пустыми, но resolved profile содержал внешний каталог одновременно в RO и RW roots. Отдельное ревью подтвердило чтение и изменение внешнего файла через `ReadFileTool`/`WriteFileTool` без пользовательского `grant-path`.

**Последствие:** защита пользовательских `sandbox_extra_*` не обеспечивает заявленную границу; trusted-проект не должен автоматически означать согласие на доступ ко всему диску или отказ от OS sandbox.

**Исправление:** запретить project-слою управление trust/sandbox escalation. Либо защитить перечисленные ключи, либо строго санитизировать project profiles: без внешних roots, wildcard, повышения сети/trust и ослабления родительского профиля. Нужен regression-тест именно с project custom profile, а не только с `sandbox_extra_*`.

### H2. Абсолютный `read_only_path` вне разрешённых roots открывает чтение внешнего секрета

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:665-683`  
`native/codex-win-sandbox/src/main.rs:1360-1368,1652-1707`

Python принимает абсолютный `read_only_paths` без проверки вхождения в `cwd`/`readable_roots`/`writable_roots`. Rust `deny_write_delete()` затем вызывает `protect_and_restrict_path(..., READ_EXEC_ALLOW_MASK)` и **добавляет AppContainer allow ACE на read/execute**.

**Воспроизведение:** sibling-каталог не входил ни в один granted root, но был передан как `read_only_paths`. Команда внутри sandbox завершилась с `exit_code=0` и вывела `RO_PATH_SECRET_LEAK`.

**Последствие:** механизм защиты подпути превращается в скрытый механизм выдачи read-доступа и обходит grant controls.

**Исправление:** отклонять protected path вне уже доступных roots либо изменять существующие ACE без добавления нового allow. Добавить негативный тест: внешний `read_only_path` остаётся нечитаемым.

### H3. Bounded-материализация `denied_globs` молча возвращает неполный deny-list

**Код:** `packages/codex-core/src/codex_core/sandbox.py:213-345,1300-1314`

При превышении `max_entries=50_000` обход останавливается, но функция просто возвращает ранее собранный `tuple(matched)`. Признак truncation отсутствует, выполнение продолжается без OS-запретов для оставшихся совпадений на Windows, Linux и macOS.

**Воспроизведение:** при существующем `a/.env` вызов с `max_entries=1` вернул `()`. При штатном лимите аналогичный пропуск возможен после 50 тысяч предшествующих entries.

**Последствие:** `.env` и другие denied secrets могут остаться доступными именно в большом репозитории.

**Исправление:** любое исчерпание лимита до полного обхода всех scan roots должно приводить к `SandboxUnavailableError` и отсутствию spawn. Добавить тест с малым лимитом, который доказывает fail-closed, а не частичный результат.

### H4. Несуществующие `read_only_paths` можно создать и заполнить на Windows и Linux

**Код:** `packages/codex-core/src/codex_core/sandbox.py:665-683,921-939`

- Windows пропускает `resolved_candidate`, если он не существует.
- Linux использует `--ro-bind-try`, который не создаёт защиту для отсутствующего source.

**Воспроизведение на Windows:** в workspace-write без предсуществующего `.codex` команда `mkdir .codex && echo injected>.codex\config.toml` вернула `exit_code=0`; файл `.codex/config.toml` реально создан.

**Последствие:** защищаются только уже существующие `.git`/`.codex`/`.agents` и другие пути, но не их последующее создание.

**Исправление:** обеспечить правило для будущего пути либо fail-closed, если backend не может это представить. Возможен аккуратно управляемый placeholder/overlay с восстановлением исходного состояния. Нужны живые тесты создания отсутствующих `.codex`, `.agents` и `.git`.

### H5. Timeout убивает helper до восстановления DACL и оставляет постоянные ACE/изменённое наследование

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:638-648,1374-1384`  
`native/codex-win-sandbox/src/main.rs:1387-1401`

Внутреннему helper и внешнему `run_command_bounded()` передаётся одинаковый deadline. Внешний runner может принудительно убить helper до Rust `Drop`, где выполняется восстановление ACL.

**Воспроизведение:** длительная команда с `timeout_seconds=1.0`, workspace-write, `.git` и `.env` завершилась с `timed_out=True`. После неё `icacls` показал:

- на workspace остался AppContainer `S-1-15-2-*:(OI)(CI)(M)`;
- на `.git` остался AppContainer `S-1-15-2-*:(OI)(CI)(RX)`;
- DACL `.env` остался изменённым/protected;
- ACL всех трёх путей отличались от исходных.

Это опровергает заявление о lossless cleanup при timeout/cancellation.

**Исправление:** внутренний deadline должен наступать раньше внешнего с гарантированным cleanup grace period; cancellation должна запрашивать orderly shutdown. Для неизбежного hard kill нужен recovery journal/повторное восстановление. Добавить живой timeout-тест со сравнением DACL до/после.

### H6. Windows `network.enabled=True` не работает для обычных HTTP proxy clients

**Код:**  
`packages/codex-core/src/codex_core/sandbox.py:1322-1360`  
`packages/codex-core/src/codex_core/network_proxy.py:1780-1831`  
`tests/integration/test_os_sandbox_negative.py:477-570`

Named Pipe bridge поднимается, но `HTTP_PROXY`/`HTTPS_PROXY` заполняются URL host loopback `http://127.0.0.1:<port>`. AppContainer с нулевыми network capabilities не может обратиться к этому TCP endpoint. In-sandbox pipe-to-loopback shim не запускается.

**Воспроизведение:** sandboxed `curl.exe` к явно разрешённому loopback origin при `block_private_ips=False` завершился с **exit code 28** и timeout. Smoke с положительным сетевым доступом не проходит.

Integration-тест маскирует дефект: вместо использования `HTTP_PROXY` на Windows он вручную открывает `CODEX_SANDBOX_PROXY_PIPE` и пишет raw HTTP. Кроме того, в списке есть только запросы, ожидающие `403`; **ни на одной ОС не проверяется успешный запрос к allowed domain**. Реализация, отклоняющая все запросы, может пройти этот тест.

**Исправление:** запустить запланированный in-sandbox shim и направить стандартные proxy variables на доступный endpoint либо fail-closed запретить network-enabled execution. Добавить E2E с немодифицированным `curl`/HTTP client и детерминированный positive allowed-upstream тест на всех ОС.

### H7. Повторный grant RW→RO оставляет путь записываемым

**Код:** `packages/codex-core/src/codex_core/config_loader.py:643-650,687-691`

Grant добавляет путь в список запрошенного режима, но не удаляет его из противоположного списка. Это относится и к глобальным, и к named-profile grants.

**Воспроизведение через CLI:**

1. `grant-path <PATH> --mode rw` — путь только в `writable_roots`.
2. `grant-path <PATH> --mode ro` — ответ сообщает `access=ro`, но путь одновременно присутствует в `readable_roots` и `writable_roots`.
3. `list-paths` подтверждает сохранившийся RW.

**Последствие:** пользователь полагается на понижение до RO, а sandbox продолжает разрешать запись. Desktop при этом обрабатывает duplicate-path иначе, что создаёт расхождение интерфейсов.

**Исправление:** при каждом grant канонически удалять путь из противоположного списка перед добавлением нового режима. Добавить RW→RO и RO→RW тесты через helpers и RPC.

### H8. Path grant/revoke перезаписывает per-thread security config и может снять read-only

**Код:**  
`packages/codex-server/src/codex_server/server.py:938-955`  
`packages/codex-core/src/codex_core/engine.py:888-918`

`_sync_live_permission_config()` копирует весь текущий engine config, а `engine.update_config()` заменяет им **каждый** cached per-thread config и устанавливает `_explicit_config`. После этого per-CWD config loading для будущих threads также отключается.

**Подтверждённый сценарий:** thread из trusted project имел `sandbox_mode=read-only`; unrelated global RO `permissions/grantPath` заменил его cached mode на `workspace-write`, разрешив запись в workspace.

Заодно могут быть перезаписаны `default_permissions`, storage settings и другие ограничения проекта.

**Исправление:** ввести узкую операцию обновления permission roots, которая сохраняет mode и остальные поля каждого thread config. Path-only RPC не должен устанавливать глобальный explicit override для всего engine. Нужен тест с двумя проектами/разными thread modes.

### H9. Автоочистка retention не запускается при обычном Server/Desktop startup

**Код:**  
`packages/codex-server/src/codex_server/server.py:572-603,665-677,959-977`  
`packages/codex-server/src/codex_server/__main__.py:21-36,99-105`  
`packages/codex-desktop/src/codex_desktop/controller.py:472-480`  
`packages/codex-core/src/codex_core/engine.py:1827-1834`

При default construction `_config is None`, поэтому `_apply_startup_retention_once()` выходит до загрузки пользовательского config и создания engine. При этом `_retention_applied` уже установлен в `True`, и повторной попытки не будет. Desktop использует именно `CodexAppServer(engine=self._engine)` с обычным `None`; server entry point также возвращает `None`, если нет специальных environment overrides.

**Воспроизведение:** пользовательский config содержал `session_retention_days=1`, на диске лежал backdated rollout. После успешного `initialize`:

- engine так и не был создан;
- expired rollout остался на диске;
- `_retention_applied=True`.

Простого удаления early return недостаточно: `apply_retention_policy_if_configured()` читает `_config`, тогда как disk-loading находится в `engine.config`; storage root также должен быть выбран из фактического пользовательского config.

**Исправление:** загрузить effective user config до retention check, создать/обновить lazy engine с этим config и корректным storage root, затем применить policy. Нужен regression-тест с `CodexAppServer()` и `CODEX_PY_HOME`, а не только с injected engine/config.

### H10. Project-controlled storage redirect может направить retention на удаление чужого хранилища

**Код:**  
`packages/codex-protocol/src/codex_protocol/config.py:24-37`  
`packages/codex-core/src/codex_core/config_loader.py:873-886`  
`packages/codex-core/src/codex_core/engine.py:718-735,1790-1834`

Retention-ключи защищены, но `chat_storage_dir` и `chat_storage_in_app_dir` project-слой изменять может. Engine создаёт rollout store и SQLite index по выбранному проектом storage root.

**Подтверждённый сценарий:** user config включал `session_retention_days=1`, trusted project задавал `chat_storage_dir=<victim>`. `initialize` удалил `<victim>/sessions/victim_old.jsonl` и соответствующее SQLite-состояние.

**Последствие:** защита retention keys сама по себе не предотвращает project-directed deletion.

**Исправление:** защитить storage-selection keys от project config либо вычислять retention target только из user/profile/CLI слоёв. Добавить тест malicious storage redirect при включённой пользовательской retention.

### H11. Prune может удалить thread, у которого turn уже начинается

**Код:**  
`packages/codex-core/src/codex_core/engine.py:1790-1824,2164-2213,2249-2311`

`prune_threads()` один раз получает snapshot active IDs перед асинхронной очисткой. `start_turn_task()` выполняет несколько `await` до регистрации `_active_turns[key]`: чтение thread, возможные сохранения и подготовка turn. Общей синхронизации startup/prune нет.

**Подтверждённый сценарий:** startup поставлен на pause в `store.get_thread()`, затем выполнен `prune_threads(max_sessions=1)`. Старый rollout и SQLite row удалены; после продолжения turn стал активным и пересоздал JSONL с `TurnStartedEvent`, потеряв исходный `ThreadStartedEvent` и предыдущую историю.

**Исправление:** отмечать thread pending/active до первого `await`, использовать общий per-thread lock для startup и pruning и повторно проверять active/pending непосредственно перед unlink под этим lock.

### H12. Advisory-lock probe имеет TOCTOU и fail-open обработку `OSError`

**Код:** `packages/codex-core/src/codex_core/rollout.py:251-292,623-642,737-772`

`_is_session_locked_sync()` открывает файл, проверяет lock, снимает собственный probe lock и закрывает handle. Удаление происходит позже отдельной операцией. Другой процесс может захватить rollout/sidecar lock между probe и unlink.

**Подтверждённый сценарий:** поддерживаемый sidecar lock захвачен сразу после результата probe `False`; pruning всё равно сообщил thread как pruned и удалил rollout при удерживаемом конкурентном lock.

Дополнительно внешний `except OSError` в `_is_file_locked_sync()` возвращает `False` (`rollout.py:284-285`), то есть неизвестная ошибка проверки трактуется как «не заблокировано».

**Исправление:** использовать общий со всеми writers stable sidecar lock, удерживать exclusive lock через финальную проверку active/metadata и удаление. Все ошибки probe обрабатывать fail-closed. Добавить deterministic interleaving-тест.

---

## 6. Средний приоритет

### M1. Валидный `default_permissions=":read-only"` становится конфликтующим после load/save

**Код:**  
`packages/codex-core/src/codex_core/config_loader.py:388-429,837-900`  
`packages/codex-core/src/codex_core/permissions.py:116-147`

`load_config()` начинает merge с полного `CodexConfig().model_dump()`, поэтому `sandbox_mode` всегда выглядит явно заданным. `save_user_config()` также всегда сериализует `sandbox_mode`, рядом с которым теперь сохраняется `default_permissions`.

**Воспроизведение:** hand-written user config только с `default_permissions=":read-only"` успешно загрузился, но `resolve_permission_profile()` выбросил:

```text
ValueError: Conflicting permission configuration: explicit legacy
sandbox_mode='workspace-write' ... incompatible with default_permissions=':read-only'.
```

Аналогично страдают custom profiles, наследующие `:read-only`.

**Исправление:** сохранять provenance явно заданных полей между config layers; не считать injected default пользовательским значением. Не записывать implicit `sandbox_mode` вместе с несовместимым `default_permissions`. Добавить save/reload и hand-written config тесты.

### M2. Desktop-кнопка ручной очистки не подключена к production handler

**Код:**  
`packages/codex-desktop/src/codex_desktop/widgets/settings_dialog.py:2841-2851`  
`packages/codex-desktop/src/codex_desktop/window.py:1596-1633`  
`packages/codex-desktop/src/codex_desktop/controller.py:1011-1038`

Кнопка только испускает `prune_requested`. `CodexMainWindow.open_settings_dialog()` не подключает этот signal; других production consumers в `codex_desktop` нет. Поэтому preview, confirmation и pruning не выполняются. Controller-метод существует, но из диалога не вызывается.

**Исправление:** подключить signal до `dialog.exec()`: сначала `dry_run=True`, показать число/размер кандидатов, после явного подтверждения выполнить `dry_run=False`, сообщить результат/ошибку и обновить UI. Добавить main-window integration test, доказывающий отсутствие удаления до подтверждения.

### M3. Linux live-security CI может завершиться успехом со всеми пропущенными тестами

**Код:**  
`.github/workflows/ci.yml:212-224`  
`tests/integration/test_os_sandbox_negative.py:43-54`

При любом failed `probe_live()` workflow снимает `CODEX_REQUIRE_OS_SANDBOX=1` и повторно запускает suite в graceful-skip режиме. Все восемь тестов могут сделать `skip`, а pytest вернёт успех. Ветка срабатывает не только на известный AppArmor, но и на реальную регрессию изоляции.

**Исправление:** для обязательной live-джобы всегда сохранять strict mode и fail on probe failure. Известное host-ограничение распознавать отдельно и не выдавать пропуски за live integration coverage.

### M4. Automation integration test проверяет только gate, а не E2E-выполнение задачи

**Код:** `tests/integration/test_os_sandbox_negative.py:655-681`

Успешная ветка вызывает только `scheduler.assert_unattended_allowed()`; failing ветка monkeypatch-проверяет тот же метод. Автоматическая задача не создаётся и не запускается, sandboxed result и отсутствие side effects не проверяются.

**Последствие:** тест не доказывает заявленный E2E `AutomationScheduler` из approved plan и `docs/roadmap.md:146`.

**Исправление:** выполнить реальную scheduled task, проверить результат в OS sandbox; при failed probe доказать, что команда не запускалась и side effect не произошёл.

---

## 7. Низкий приоритет

### L1. Revoke для несуществующего profile возвращает успешный пустой результат

**Код:**  
`packages/codex-server/src/codex_server/server.py:1029-1055`  
`packages/codex-core/src/codex_core/config_loader.py:742-776`

`list_permission_paths()` после revoke выбрасывает `ValueError` для unknown profile, но RPC перехватывает его и возвращает пустые roots. Опечатка неотличима от валидного «path was not granted», в отличие от grant/list с `-32602`.

**Исправление:** валидировать profile и пробрасывать `_InvalidParamsError`; `removed=False` возвращать только для существующего profile.

### L2. Каждый network-enabled run оставляет постоянный AppContainer profile

**Код:**  
`native/codex-win-sandbox/src/main.rs:1195-1208,1229-1258`  
`packages/codex-core/src/codex_core/sandbox.py:1325-1327,713-721`

Python генерирует новый explicit profile name для каждого network run. Rust помечает любой explicit name как `ephemeral=false`, даже если профиль только что создан этим invocation, и `Drop` его не удаляет.

**Подтверждение:** повторный `CreateAppContainerProfile` после successful run вернул `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)` (`0x800700B7`).

**Исправление:** отдельно отслеживать, создан ли профиль текущим invocation; удалять созданные per-run profiles после завершения pipe/process, сохраняя genuinely preexisting profiles.

---

## 8. Состояние треков

| Трек | Статус после ревью | Основные причины |
|---|---|---|
| 1A — `readable_roots`, grant/revoke | **Не принят** | H1, H7, H8, M1, L1 |
| 1B — AppContainer + Scoped DACLs | **Не принят** | C1, H2, H4, H5, L2 |
| 2 — Proxy + `denied_globs` | **Не принят** | H3, H6 |
| 3 — Live negative tests + CI + Automations | **Не принят** | B1, M3, M4 |
| 4 — Opt-in Retention | **Не принят** | H9–H12, M2 |
| 5 — Документация | **Требует коррекции статусов** | `integration-tested` и выполненные DoD не подтверждены текущими тестами/CI |

## 9. Положительный результат

Несмотря на замечания, работа содержит значительный полезный объём: типизированные RPC/SDK/CLI-контракты, базовые path operations, Windows AppContainer tests, native build без внешних crates, SQLite cleanup API и UI-элементы присутствуют; статический анализ чистый. Проблема не в отсутствии реализации вообще, а в том, что **заявленные security и lifecycle-инварианты пока не выполняются на граничных и конкурентных сценариях**, а зелёный локальный набор даёт ложное ощущение полноты.
