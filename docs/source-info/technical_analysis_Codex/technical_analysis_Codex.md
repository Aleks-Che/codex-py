# Технический разбор OpenAI Codex

**Фокус:** архитектура, локальный и облачный runtime, конфигурация, безопасность, расширяемость, SDK, автоматизация и модели.  
**Информационный срез:** 14 декабря 2026 года.  
**Метод:** официальная документация OpenAI, исходный репозиторий `openai/codex`, документация GitHub Action и актуальный leaderboard Terminal-Bench. Примеры конфигурации ориентированы на текущие релизы; устаревшие механизмы вынесены в отдельный раздел.

## Executive Summary

Codex на дату среза правильнее рассматривать не как отдельный терминальный инструмент, а как **набор клиентов вокруг общего agent runtime**: CLI и неинтерактивный `codex exec`, IDE extension, ChatGPT desktop и mobile, SSH/Remote connections, TypeScript и Python SDK, GitHub Action и Codex Cloud. Локальные клиенты работают с файлами и инструментами конкретного компьютера, а облачные задачи получают отдельный workspace и могут продолжаться при выключенном ноутбуке. При этом поверхности не образуют единую исполняющую среду: локальная политика устройства не переносится автоматически в Cloud, Cloud environment не наследует локальные навыки и настройки, а API-key и ChatGPT sign-in различаются доступными функциями и биллингом ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments), [Codex pricing](https://developers.openai.com/codex/pricing)).

Главная инженерная ценность Codex — сочетание **агентного цикла, проверяемого результата и принудительных границ исполнения**. Модель может исследовать репозиторий, менять файлы, вызывать shell и MCP, запускать тесты, делегировать части работы subagents и возвращать diff, PR, findings или машиночитаемый JSON. Sandbox ограничивает команды на уровне ОС, approvals определяют, когда нужен отдельный акт разрешения, а trust решает, можно ли вообще загружать потенциально исполняемую проектную конфигурацию. Эти механизмы не взаимозаменяемы: `approval_policy = "never"` не отключает sandbox, `auto_review` не расширяет sandbox, а разрешение доменов для shell не управляет MCP, browser, apps или hosted web search ([Sandbox](https://developers.openai.com/codex/sandboxing), [Agent security](https://developers.openai.com/codex/agent-approvals-security)).

| Практический вопрос | Короткий вывод |
|---|---|
| Что выбрать для повседневной разработки | Локальный CLI или IDE с `:workspace`, ручными approvals и проектным `AGENTS.md`; GPT-6.2 Sol как базовая модель, если доступна ([Models](https://developers.openai.com/codex/models)). |
| Что выбрать для фоновых задач | Codex Cloud с опубликованным environment, отдельными секретами и узкой сетевой политикой; scheduled local tasks — только при включённом host ([Cloud](https://developers.openai.com/codex/cloud), [Scheduled tasks](https://developers.openai.com/codex/automations)). |
| Что выбрать для CI | `openai/codex-action@v1` для GitHub; `codex exec --json` или SDK для собственного orchestrator. Ключ не должен попадать в окружение шагов, выполняющих непроверенный код ([GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)). |
| Насколько это «open source» | Открыт локальный agent harness под Apache-2.0, а не frontier-модели OpenAI; смена модели требует совместимого Responses API и не гарантирует равного качества agent loop ([openai/codex](https://github.com/openai/codex), [Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced)). |
| Главный риск внедрения | Не слабая генерация кода сама по себе, а неправильно понятая граница доверия: project MCP/hooks, непроверенные инструкции, широкие writable roots, прямой network access и секреты в CI ([Agent security](https://developers.openai.com/codex/agent-approvals-security)). |
| Стоит ли внедрять | Да, как управляемый инженерный инструмент с измеримым пилотом; не как полностью автономный заменитель code review, CI и ownership. |

## 1. Архитектура: общий agent loop, разные исполняющие среды

Ниже приведена **аналитическая схема**, синтезированная по документации, а не официальная диаграмма компонентов OpenAI. Верхний ряд — способы постановки задачи; средний слой — локальный app server или облачный control plane; центральный цикл — планирование, вызов инструментов, проверка и compaction; нижний слой — фактическое исполнение и результат. Такое разделение важно потому, что один и тот же запрос может привести к разным последствиям в зависимости от runtime: локальный shell наследует ОС и credentials пользователя в заданных пределах, SSH-host исполняет команды удалённо, а Cloud получает подготовленную VM и собственные secrets/network controls ([Remote connections](https://developers.openai.com/codex/remote-connections), [Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)).

![Архитектура Codex: клиенты, agent loop, безопасность и исполнение](codex_research_assets/codex_architecture.png)

Локальный harness `openai/codex` распространяется как open-source проект под лицензией Apache-2.0; официальный README описывает его как coding agent, работающий локально на компьютере ([openai/codex](https://github.com/openai/codex)). Из этого **не следует**, что открыты модели GPT-6.x или что любой OpenAI-compatible endpoint автоматически воспроизводит поведение официального Codex. Качество системы определяется совокупностью модели, инструкций, инструментов, compaction, reasoning effort, sandbox и проверок. Для стороннего provider текущие релизы требуют Responses API; `wire_api = "responses"` является единственным поддерживаемым значением, а Chat Completions-only endpoint не подходит ([Configuration reference](https://developers.openai.com/codex/config-file/config-reference), [Models](https://developers.openai.com/codex/models)).

| Слой | Основная ответственность | Ключевые интерфейсы и границы |
|---|---|---|
| Interaction | Принять задачу, показать ход работы, diff, approvals и результат | TUI, IDE sidebar, desktop/mobile, web, SDK, CI ([CLI](https://developers.openai.com/codex/cli), [IDE](https://developers.openai.com/codex/ide)). |
| Thread/control | Хранить thread, возобновлять или ветвить работу, передавать события и approvals | Локальный app server, JSON-RPC, `thread.started`, `turn.*`, SDK threads ([Codex SDK](https://developers.openai.com/codex/codex-sdk)). |
| Agent loop | Исследовать контекст, выбирать инструменты, менять план, запускать проверки, сжимать историю | Основной agent, subagents, skills, hooks, compaction ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents), [Hooks](https://developers.openai.com/codex/hooks)). |
| Execution | Читать и изменять файлы, запускать shell, тесты, browser и внешние сервисы | Локальный компьютер, SSH-host, CI runner, Cloud VM ([Remote connections](https://developers.openai.com/codex/remote-connections)). |
| Security | Ограничить файловую систему, сеть, project trust и side-effecting tools | Sandbox, permission profiles, approvals, rules, environment network policy ([Agent security](https://developers.openai.com/codex/agent-approvals-security)). |
| Output | Вернуть проверяемый артефакт и телеметрию выполнения | Diff, commit, PR, review findings, JSONL events, structured JSON ([Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode)). |

Архитектурный принцип, который стоит зафиксировать при внедрении: **thread не равен процессу, а chat не равен sandbox**. Thread — продолжаемый контекст и история работы; процесс app server обслуживает клиент; команды выполняются отдельно в назначенной среде; permissions применяются к конкретному вызову. Поэтому перенос беседы между устройствами сам по себе не переносит локальные файлы, установленные пакеты или секреты. В Remote handoff Codex специально переносит chat и Git state в worktree на другом host, но handoff в Codex Cloud не поддерживается; при Local computer access with Work Cloud локальные и облачные шаги также подчиняются разным требованиям ([Remote connections](https://developers.openai.com/codex/remote-connections), [Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)).

## 2. Поверхности: CLI, IDE, desktop, mobile и Remote

CLI — наиболее полная терминальная поверхность для разработчика: интерактивный TUI исследует и изменяет репозиторий, запускает локальные инструменты, показывает команды и diff, поддерживает resume, изображения, live web search, MCP, skills/plugins, subagents и dedicated `/review`. Команды `/status`, `/permissions` и `/model` позволяют проверить фактический workspace, границы доступа и выбранную модель, а `/init` помогает создать проектный `AGENTS.md`. Для shell-интеграции предусмотрены completions, для неинтерактивного режима — отдельный `codex exec`, поэтому автоматизацию не нужно строить поверх эмуляции TUI ([Codex CLI](https://developers.openai.com/codex/cli)).

IDE extension переносит тот же локальный agent workflow рядом с редактором: open files, selections и recent chats можно использовать как контекст, изменения просматриваются в in-place diff, а длинную задачу можно делегировать в Codex web. На дату среза документированы VS Code, Cursor, Windsurf, Xcode и JetBrains IDE. Desktop добавляет проекты, worktrees, scheduled tasks, browser/Computer Use и Remote connections; mobile может управлять подключённым Mac или Windows host, но не превращает телефон в самостоятельную среду с локальным репозиторием. Для SSH desktop запускает Codex app server на удалённой машине, и команды выполняются именно там ([IDE extension](https://developers.openai.com/codex/ide), [Remote connections](https://developers.openai.com/codex/remote-connections)).

| Поверхность | Где исполняется код | Сильная сторона | Важное ограничение |
|---|---|---|---|
| `codex` TUI | Локальная ОС | Полный terminal loop, resume, review, MCP, subagents | Нужно отдельно проверить ОС-specific sandbox и `bwrap` на Linux ([Sandbox](https://developers.openai.com/codex/sandboxing)). |
| `codex exec` | Локальная ОС или CI runner | JSONL, structured output, pipes, resume | По умолчанию read-only; проектная конфигурация требует trust ([Exec](https://developers.openai.com/codex/non-interactive-mode)). |
| IDE extension | Локальная ОС или настроенный WSL2 | Editor context и просмотр diff рядом с кодом | Plugins недоступны в IDE extension, хотя MCP/skills поддерживаются ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)). |
| ChatGPT desktop | Local, SSH или Cloud | Worktrees, scheduled, remote, browser и единый проектный UX | Local scheduled tasks требуют включённый компьютер и запущенное приложение ([Scheduled](https://developers.openai.com/codex/automations)). |
| Mobile Remote | Подключённый Mac/Windows host | Steering, approvals, просмотр diff и terminal | При sleep/offline host удалённый доступ прекращается ([Remote](https://developers.openai.com/codex/remote-connections)). |
| Codex Cloud | Отдельная Cloud VM на задачу | Работа в фоне и повторно используемые environments | Нет self-hosted GitHub Enterprise Server; personal local skills не синхронизируются ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)). |

Для SSH-сценария app должен найти конкретный alias в `~/.ssh/config`, подключиться к host и запустить доступный в login shell `codex`; app server стартует через SSH от имени удалённого пользователя. Прямое exposed app-server transport в общей или публичной сети документация не рекомендует: для доступа извне следует использовать VPN или mesh network. Handoff между локальным и remote host переносит chat и Git state в создаваемый или повторно используемый worktree; если ответ выполнялся, он прерывается перед переносом. Это не общий механизм миграции любой VM и не способ передать задачу в Cloud ([Remote connections](https://developers.openai.com/codex/remote-connections)).

Минимальный локальный запуск и проверка состояния выглядят так; установка через standalone installer или пакетные менеджеры описана в официальном репозитории ([openai/codex](https://github.com/openai/codex)):

```bash
# macOS / Linux
curl -fsSL https://chatgpt.com/codex/install.sh | sh

cd /path/to/repository
codex
# Внутри TUI:
# /status
# /permissions
# /model
# /review

# Вернуться к сохранённой сессии
codex resume
```

Практический выбор поверхности лучше делать по месту исполнения, а не по привычке к интерфейсу. Если задаче нужны локальный Docker socket, SSH-agent, приватный реестр или уже настроенная IDE, локальный runtime обычно проще. Если задача должна пережить выключение ноутбука и не требует workstation state, Cloud удобнее. Если pipeline должен детерминированно получать события и статус, нужен `exec` или SDK, а не интерактивный клиент. Remote полезен, когда репозиторий и зависимости уже живут на devbox, но именно devbox становится security boundary; мобильный клиент лишь передаёт prompts, approvals и follow-ups ([Remote connections](https://developers.openai.com/codex/remote-connections), [Codex SDK](https://developers.openai.com/codex/codex-sdk)).

## 3. Конфигурация: `AGENTS.md`, TOML, profiles и project trust

`AGENTS.md` отвечает за **поведенческие инструкции**, а `config.toml` — за **runtime-настройки**; смешивать эти функции не стоит. При запуске Codex сначала читает глобальный `AGENTS.override.md`, а при его отсутствии — `AGENTS.md` в `CODEX_HOME`, затем идёт от project root к текущему каталогу. В каждом каталоге проверяются `AGENTS.override.md`, `AGENTS.md` и fallback filenames, но включается не более одного файла; более глубокие инструкции добавляются позже и потому имеют приоритет. Пустые файлы пропускаются, а общий объём по умолчанию ограничен 32 KiB через `project_doc_max_bytes`. Цепочка строится заново для нового run и обычно один раз на запуск TUI, поэтому после изменения инструкций нужен restart/new command ([AGENTS.md](https://developers.openai.com/codex/agent-configuration/agents-md)).

TOML-конфигурация слоистая: базовый `~/.codex/config.toml`, отдельный `~/.codex/<profile>.config.toml`, доверенные `.codex/config.toml` от project root до cwd и одноразовые CLI overrides. Начиная с Codex 0.134.0, `--profile` больше не читает старые `[profiles.<name>]`, а top-level `profile = "..."` не поддерживается; настройки профиля нужно вынести в отдельный файл. Проектные слои игнорируются для untrusted project вместе с local hooks и rules. Кроме того, проектному config запрещено переопределять ряд credential/provider/telemetry-ключей, включая `model_provider`, `model_providers`, `openai_base_url`, `notify` и `otel`, даже если репозиторий доверен ([Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced)).

| Слой | Назначение | Что учесть |
|---|---|---|
| `~/.codex/AGENTS.md` | Личные сквозные инструкции | `AGENTS.override.md` заменяет его на глобальном уровне ([AGENTS.md](https://developers.openai.com/codex/agent-configuration/agents-md)). |
| `<repo>/AGENTS.md` и nested files | Архитектура, команды тестов, review rules | Ближний к cwd файл имеет больший приоритет; не более одного instruction file на каталог. |
| `~/.codex/config.toml` | Базовые model, permissions, MCP, credentials store | Не следует помещать секреты прямо в файл. |
| `~/.codex/<profile>.config.toml` | Именованный слой для `--profile` | Только top-level keys; старые `[profiles.*]` мигрировать ([Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced)). |
| `<repo>/.codex/config.toml` | Общие project defaults | Загружается только для trusted project; ближний к cwd слой выигрывает по одинаковым ключам. |
| `-c key=value` / dedicated flags | Одноразовый override | Значения `-c` парсятся как TOML, не JSON; предпочтительны dedicated flags, если они есть. |
| `requirements.toml`, MDM, cloud-managed requirements | Административные ограничения | Это отдельная policy plane, а не способ выдать workspace/repository access ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)). |

Рекомендуемый проектный `AGENTS.md` должен быть коротким, операциональным и проверяемым: как установить зависимости, какие тесты обязательны, куда не вносить изменения, как оформлять результат. Длинные архитектурные эссе лучше вынести в документацию и дать агенту правила обращения к ней, иначе инструкции расходуют контекст каждого запуска и повышают риск усечения. Для GitHub code review можно добавить `## Code Review Rules` в ближайший к коду `AGENTS.md`; lint и formatting при этом документация рекомендует оставлять CI, а не дублировать как субъективные review comments ([AGENTS.md](https://developers.openai.com/codex/agent-configuration/agents-md)).

```markdown
# AGENTS.md

## Repository expectations

- После изменения Python-кода запускай `pytest tests/unit -q`.
- Перед итоговым ответом запускай `ruff check .` для затронутых пакетов.
- Не меняй generated files в `src/generated/`; обновляй источник генерации.
- Не добавляй production dependencies без явного запроса.
- Если проверка не выполнена, назови команду и причину пропуска.

## Code Review Rules

- Сообщай только о воспроизводимых correctness/security/test risks.
- Для каждой проблемы указывай файл, символ и сценарий проявления.
```

Современный минимальный пользовательский config может использовать named permission profile вместо одновременного задания legacy `sandbox_mode` и `[sandbox_workspace_write]`. Пример ниже выбирает рабочий режим с записью в workspace, ручные approvals, keyring для CLI credentials и cached web search; расширение окружения намеренно ограничено, а автоматическое исключение переменных с `KEY`, `SECRET` и `TOKEN` включено. Это базовый шаблон, а не универсальная политика: domain filtering для shell требует отдельного network proxy, а MCP/apps/browser управляются собственными правилами ([Configuration reference](https://developers.openai.com/codex/config-file/config-reference), [Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced)).

```toml
# ~/.codex/config.toml
model = "gpt-6.2-sol"
approval_policy = "on-request"
approvals_reviewer = "user"
default_permissions = ":workspace"
cli_auth_credentials_store = "keyring"
web_search = "cached"
allow_login_shell = false

[shell_environment_policy]
inherit = "core"
ignore_default_excludes = false

[shell_environment_policy.filters]
"AWS_*" = "exclude"
"AZURE_*" = "exclude"
"GITHUB_TOKEN" = "exclude"
```

```toml
# ~/.codex/deep-review.config.toml
model = "gpt-6.3-astra"
model_reasoning_effort = "high"
approval_policy = "on-request"
default_permissions = ":read-only"
```

```bash
codex --profile deep-review
codex exec --profile deep-review "Review the current branch against main"
codex -c 'mcp_servers.context7.enabled=false' "Explain the retry implementation"
```

Project trust следует рассматривать как **permission to load executable project behavior**, а не просто разрешение читать код. В untrusted project Codex игнорирует `.codex` config, hooks и rules; в trusted project они активируются, а project-defined MCP stdio servers могут запускать команды вне sandbox. Для автоматизации `--trust` сохраняет trust для текущего и будущих chats, в том числе при `--ephemeral`; его нельзя сочетать с `--ignore-user-config`. Поэтому CI, работающий с pull-request-controlled checkout, не должен бездумно доверять репозиторию: `AGENTS.md`, fallback docs, plugin hooks и MCP configuration становятся частью untrusted input surface ([Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode), [GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)).

## 4. Модели, reasoning effort и контекст

На 14 декабря 2026 года OpenAI рекомендует **GPT-6.3 Astra** для сложных end-to-end задач, **GPT-6.2 Sol** для повседневной разработки, **GPT-6.1 Terra** для визуальных и computer-use сценариев и **GPT-6 Luna** для узких повторяемых операций. Доступность зависит от плана, workspace и клиента, поэтому slug в `config.toml` не гарантирует запуск: фактический список нужно проверять через `/model`. Для сложной межсервисной ошибки разумнее Astra, для обычного patch-and-test цикла — Sol, для массового extraction/classification или узкого сканирования — Luna; выбор модели должен проверяться на собственном репозитории, а не выводиться только из названия ([Models](https://developers.openai.com/codex/models), [Subagents](https://developers.openai.com/codex/agent-configuration/subagents)).

Reasoning effort управляет глубиной работы модели, но одновременно влияет на latency и расход tokens. В UI Light соответствует `low` в конфигурации; далее доступны Medium, High, Extra High и, для поддерживающих моделей, Max. Ultra не является просто «ещё большим reasoning budget»: этот режим использует subagents для распараллеливания, поэтому подходит задачам, которые действительно делятся на независимые части. Для GPT-6.3 Astra Persistent mode предназначен для самостоятельного прохождения нескольких этапов; GPT-6 Luna поддерживает effort до Max, но не Ultra. Практический default — начинать с выбранного клиентом уровня и повышать его только при измеримом дефиците планирования или проверки ([Models](https://developers.openai.com/codex/models)).

| Модель | Рекомендуемая ниша | Default context в Codex | Комментарий для выбора |
|---|---|---:|---|
| GPT-6.3 Astra (`gpt-6.3-astra`) | Сложные расследования, код, apps, research | 272 000 tokens | Есть Persistent mode; для быстрых проходов можно использовать `low` ([Models](https://developers.openai.com/codex/models)). |
| GPT-6.2 Sol (`gpt-6.2-sol`) | Повседневное редактирование, планирование, tool use | 500 000 tokens | Рациональная базовая модель для пилота. |
| GPT-6.2 Astra (`gpt-6.2-astra`) | Предыдущая Astra для complex coding/research | 272 000 tokens | Имеет смысл как baseline сравнения, если доступна. |
| GPT-6.1 Terra (`gpt-6.1-terra`) | Visual understanding, computer use, clear writing | Зависит от клиента | Не заменяет Sol/Astra как универсальный coding default. |
| GPT-6 Luna (`gpt-6-luna`) | Extraction, classification, transformation, focused coding | Зависит от клиента | Для subagents OpenAI рекомендует начинать с `high`; Ultra не поддерживается ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents)). |

Контекстное окно нельзя путать с эффективным объёмом полезной памяти задачи. Для GPT-6.3 Astra и GPT-6.2 Sol документация допускает `model_context_window` до **872 000 tokens**, если соответствующая возможность доступна аккаунту и клиенту; это настройка runtime, а не обещание, что любой provider или план примет такой запрос ([Models](https://developers.openai.com/codex/models)). Большой контекст также не отменяет compaction и context pollution: длинные tool outputs, логи и повторные файлы могут вытеснить требования и решения. Subagents помогают вынести шумное исследование из основного thread и вернуть summaries, но каждый agent выполняет собственную model/tool работу и увеличивает потребление tokens ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents)).

```toml
# Пример осознанного выбора, а не универсального default
model = "gpt-6.3-astra"
model_reasoning_effort = "high"
model_reasoning_summary = "concise"
# Включать только после проверки доступности и реальной необходимости:
# model_context_window = 872000
```

Для пилота полезно сравнивать не только модели, но и конфигурации как целое: `Sol + medium`, `Sol + high`, `Astra + high`, а при наличии независимых подзадач — `Astra + Ultra`. В каждом прогоне нужно фиксировать prompt, исходный commit, sandbox, MCP, тестовую команду и лимит времени. Метрика «процент принятых PR» без стоимости и времени может выбрать слишком тяжёлую конфигурацию, а метрика «время до ответа» — систематически проиграть более качественному варианту. Reasoning summary и show_raw_agent_reasoning влияют на наблюдаемость, но не должны использоваться как доказательство качества внутреннего рассуждения; итоговые tests/diff остаются более надёжной проверкой ([Configuration reference](https://developers.openai.com/codex/config-file/config-reference)).

## 5. Sandbox, approvals, permissions и сеть

Sandbox и approvals решают разные задачи. **Sandbox** технически ограничивает spawned commands: какие файлы доступны на чтение/запись и есть ли сеть. **Approval policy** решает, когда Codex должен остановиться перед выходом за границу или перед side-effecting tool call. `read-only` подходит для исследования, `workspace-write` — для обычной разработки, `danger-full-access` убирает sandbox restrictions. `on-request` оставляет интерактивные approvals, `never` их отключает, но сохраняет sandbox; сочетание `danger-full-access` и `never` является full access и требует внешней изоляции ([Sandbox](https://developers.openai.com/codex/sandboxing), [Agent security](https://developers.openai.com/codex/agent-approvals-security)).

Named permission profiles объединяют filesystem и network policy. Встроенные `:read-only`, `:workspace` и `:danger-full-access` можно выбрать через `default_permissions`; custom profile может наследовать `:read-only` или `:workspace`, задавать read/write/deny для путей и включать сеть. `default_permissions` не следует сочетать с legacy `sandbox_mode` и `[sandbox_workspace_write]`. Даже в workspace-write отдельные protected paths — `.git`, существующие `.agents`, `.codex` и `.aws` в writable roots — остаются read-only, поэтому `git commit` может потребовать escalation; это осознанная защита конфигурации и Git metadata, а не сбой ([Configuration reference](https://developers.openai.com/codex/config-file/config-reference), [Agent security](https://developers.openai.com/codex/agent-approvals-security)).

| Режим | Автономность | Подходящий сценарий | Главная оговорка |
|---|---|---|---|
| `:read-only` + `on-request` | Чтение и безопасные команды; выход за границу через approval | Изучение чужого репозитория, review | Не рассчитан на самостоятельное исправление файлов. |
| `:workspace` + `on-request` | Запись в workspace; ручной контроль escalations | Основной локальный development preset | Сеть по умолчанию закрыта; protected paths остаются ограниченными ([Sandbox](https://developers.openai.com/codex/sandboxing)). |
| `:workspace` + `auto_review` | Та же sandbox-граница, eligible approvals оценивает reviewer agent | Повторяемые задачи с меньшим approval fatigue | Auto-review вызывает модель, увеличивает usage и не проверяет уже разрешённые действия ([Auto-review](https://developers.openai.com/codex/sandboxing/auto-review)). |
| `read-only` + `never` | Неинтерактивный анализ без prompts | CI audit, summary, read-only review | Нельзя ожидать edits или сетевые операции. |
| `workspace-write` + `never` | Неинтерактивные изменения только в границах | Изолированный CI runner | Любая необходимая escalation приведёт к failure, а не вопросу пользователю. |
| Full access | Нет sandbox и approvals | Только доверенный disposable container/VM | Внешняя изоляция становится единственной границей ([Agent security](https://developers.openai.com/codex/agent-approvals-security)). |

На macOS Codex применяет Seatbelt через `sandbox-exec`; на Linux по умолчанию сочетает `bubblewrap` и `seccomp`; native Windows поддерживает MXC и legacy `elevated`/`unelevated` fallback; WSL2 использует Linux implementation. Для Linux желательно установить дистрибутивный `bwrap`, поскольку fallback helper зависит от unprivileged user namespaces, а AppArmor может потребовать отдельного профиля. В контейнере nested sandbox может быть неработоспособен из-за ограничений namespaces/seccomp; тогда нужно либо разрешить необходимые операции, либо считать сам контейнер внешней границей и осознанно запускать Codex без внутреннего sandbox ([Sandbox](https://developers.openai.com/codex/sandboxing), [Windows sandbox](https://developers.openai.com/codex/windows/windows-sandbox)).

Сетевая конфигурация содержит важную ловушку: **разрешить сеть и фильтровать сеть — разные операции**. В legacy `workspace-write` ключ `sandbox_workspace_write.network_access = true` открывает outbound access, но без `features.network_proxy` доменные правила не ограничивают трафик. Для named profile аналогично: `permissions.<name>.network.enabled = true` выдаёт доступ, а proxy обеспечивает enforcement domains. Точный host разрешает только host, `*.example.com` — поддомены без apex, `**.example.com` — apex и поддомены, `deny` выигрывает конфликт. По умолчанию local/private destinations блокируются; разрешение hostname не гарантирует доступа, если DNS резолвится в private IP ([Agent security](https://developers.openai.com/codex/agent-approvals-security)).

```toml
# Современный профиль с ограниченным outbound HTTP/SOCKS proxy
default_permissions = "project-edit"
approval_policy = "on-request"

[features]
network_proxy = true

[permissions.project-edit]
extends = ":workspace"
description = "Edit workspace; network only to required package hosts"

[permissions.project-edit.network]
enabled = true

[permissions.project-edit.network.domains]
"registry.npmjs.org" = "allow"
"pypi.org" = "allow"
"files.pythonhosted.org" = "allow"
"example.com" = "deny"
```

Командный network proxy **не фильтрует** web search, apps/connectors, MCP connections, browser/Computer Use, Cloud tasks или model/auth requests клиента. У этих возможностей отдельные service connections и policy surfaces. Поэтому корректная enterprise-модель включает не только domains, но и allowed MCP servers, plugin/app controls, browser origin rules и web-search mode. `web_search = "cached"` использует поддерживаемый OpenAI индекс без live retrieval, `indexed` допускает внешний доступ под ограничениями индекса, `live` разрешает live browsing, `disabled` убирает инструмент. Результаты поиска и внешние MCP outputs остаются непроверенным содержимым и потенциальным каналом prompt injection ([Agent security](https://developers.openai.com/codex/agent-approvals-security), [Configuration reference](https://developers.openai.com/codex/config-file/config-reference)).

Auto-review меняет только **reviewer для eligible approval requests**: `approvals_reviewer = "auto_review"` не превращает `:workspace` в full access и не пересматривает каждую разрешённую sandbox-операцию. Reviewer оценивает escalations, blocked network, `request_permissions`, side-effecting apps/MCP и другие запросы, которым действительно нужен approval. При ошибках построения prompt, review session или parsing действие блокируется; timeout также не выполняет действие. Это полезный механизм снижения ручной нагрузки, но он добавляет model call и не заменяет внешнюю политику, CI tests или человеческий diff review ([Auto-review](https://developers.openai.com/codex/sandboxing/auto-review), [Agent security](https://developers.openai.com/codex/agent-approvals-security)).

## 6. Расширяемость: skills, plugins, MCP, hooks и subagents

Эти механизмы работают на разных уровнях. **Skill** содержит повторяемые инструкции и ресурсы для конкретного workflow; **plugin** является устанавливаемым пакетом, который может объединять skills, MCP servers, UI и lifecycle hooks; **MCP** предоставляет tools/data из внешней системы; **hooks** запускаются в точках agent loop; **subagent** получает отдельную роль и thread для исследования или исполнения. Выбирать наиболее тяжёлый механизм «на вырост» не нужно: если достаточно инструкций, skill проще для review и переноса, а plugin оправдан, когда требуется распространять целый capability bundle ([Skills & Plugins](https://developers.openai.com/codex/skills-and-plugins), [Hooks](https://developers.openai.com/codex/hooks)).

MCP в локальных Codex clients поддерживает stdio и Streamable HTTP. Для HTTP доступны bearer token через переменную окружения, OAuth с CIMD/DCR и ChatGPT session auth для доверенных first-party servers; для stdio настраиваются command, args, env и cwd. Codex читает server-level `instructions`, поэтому MCP влияет не только на список инструментов, но и на guidance. Конфигурация хранится в `config.toml` и общая для desktop, CLI и IDE на одном Codex host; project-scoped MCP загружается только в trusted project. Для управления риском доступны `enabled_tools`, `disabled_tools`, default/per-tool approval mode, startup/tool timeouts и `required = true` ([MCP](https://developers.openai.com/codex/mcp), [Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode)).

| Механизм | Что стандартизирует | Наследование и граница |
|---|---|---|
| Skill | Процесс, формат, checklists, supporting files | Репозиторные skills доступны Cloud; personal local skills в Cloud не синхронизируются ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)). |
| Plugin | Distribution для skills + MCP + hooks и других компонентов | Имеет собственный install/trust/data boundary; в IDE extension plugins недоступны ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)). |
| MCP | Tool/API integration и server instructions | Не ограничивается command network proxy; project stdio MCP может исполняться вне sandbox ([Exec](https://developers.openai.com/codex/non-interactive-mode)). |
| Hooks | Реакции на lifecycle/tool/model/compaction events | Не полная security boundary: hosted tools не проходят local function-tool hook path ([Hooks](https://developers.openai.com/codex/hooks)). |
| Subagent | Делегирование и изоляция промежуточного контекста | Наследует parent sandbox, provider и MCP; custom role не создаёт read-only sandbox ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents)). |

Пример ниже разрешает только два инструмента HTTP MCP, требует approval по умолчанию и задаёт отдельные timeouts. Секрет передаётся по имени переменной, а не записывается в TOML. Для stdio следует дополнительно проверить саму команду и происхождение package: project trust делает её допустимой к запуску, а не безопасной по содержанию. Для production CI `required = true` полезен, когда продолжение без критичного MCP хуже явного failure; для необязательного docs server это может излишне повысить хрупкость pipeline ([MCP](https://developers.openai.com/codex/mcp)).

```toml
[mcp_servers.project_docs]
url = "https://mcp.example.com/mcp"
bearer_token_env_var = "PROJECT_DOCS_TOKEN"
enabled_tools = ["search", "read"]
default_tools_approval_mode = "prompt"
startup_timeout_sec = 20
tool_timeout_sec = 45
required = true

[mcp_servers.project_docs.tools.read]
approval_mode = "auto"
output_token_limit = 20000
```

Hooks поддерживают `PreToolUse`, `PermissionRequest`, `PostToolUse`, `PreModelRequest`, `PostModelRequest`, `PreCompact`, `PostCompact`, `UserPromptSubmit`, `SessionStart`, `SessionEnd`, `SubagentStart`, `SubagentStop`, `Stop` и `Interrupt`. Command и MCP-tool handlers поддерживаются; prompt/agent handlers парсятся, но пропускаются. PreToolUse может блокировать или переписывать поддерживаемый local tool call, PostToolUse видит результат, но не отменяет уже произошедшие side effects, а model-request hooks предназначены для диагностики. Немanaged hook нужно review и trust по hash; изменение definition требует нового доверия. Для block/rewrite нужны synchronous hooks, потому что background hook не управляет уже запущенной операцией ([Hooks](https://developers.openai.com/codex/hooks)).

Subagents по умолчанию включены в текущих local releases; built-in роли — `default`, `worker` и `explorer`. Custom TOML-файл в `~/.codex/agents/` или `.codex/agents/` обязан содержать `name`, `description` и `developer_instructions`, а также может задать model/reasoning и отключить отдельные features/skills. Роль не может переопределить `sandbox_mode`, `approval_policy`, `model_provider` или `mcp_servers`: они наследуются от parent. Поэтому фраза «Do not edit files» полезна как поведенческое ограничение, но настоящий read-only reviewer нужно запускать в read-only parent sandbox либо внешне ограничивать его tools ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents)).

```toml
# .codex/agents/reviewer.toml
name = "reviewer"
description = "Correctness, security and test-gap reviewer for the current diff"
model = "gpt-6.2-sol"
model_reasoning_effort = "high"
developer_instructions = """
Do not edit files.
Review only the current diff and directly related code.
Report concrete correctness, security and regression risks with file/symbol references.
Avoid style-only comments. State missing verification separately from findings.
"""

[features]
apps = false
memories = false
```

Лучший сценарий subagents — параллельное чтение: один agent строит execution path, другой ищет security/test gaps, третий проверяет документацию через MCP. Параллельная запись в одни и те же файлы повышает конфликты и coordination overhead. Основной agent должен получать компактные, адресуемые findings, а не полные логи каждого worker. Для повторяемого PR review можно закрепить роли в репозитории, но их модели следует периодически пересматривать из-за retirements, а доступность custom agents и MCP нужно проверять на каждом целевом клиенте ([Subagents](https://developers.openai.com/codex/agent-configuration/subagents), [Models](https://developers.openai.com/codex/models)).

## 7. TypeScript/Python SDK и app server

SDK нужен, когда Codex встраивается в собственный продукт или orchestrator и простого shell wrapper недостаточно. TypeScript-пакет `@openai/codex-sdk` требует Node.js 18+, работает server-side и позволяет start/continue/resume local threads, задавать model, reasoning и sandbox. Python-пакет `openai-codex` требует Python 3.10+, управляет локальным app server через JSON-RPC, имеет sync/async API и поставляется с pinned Codex CLI runtime. Оба подхода позволяют сохранить thread ID и продолжить работу позже; SDK не превращает локальный runtime в hosted multi-tenant service автоматически ([Codex SDK](https://developers.openai.com/codex/codex-sdk)).

Для custom clients документация направляет к **Codex app server**, который обрабатывает authentication, conversation history, approvals и streamed agent events. Команда `codex mcp-server` и standalone `codex-mcp-server` binary удалены; старые интеграции следует переносить на app server. Это принципиально: Codex сам может быть MCP client, но программное управление им больше не строится вокруг удалённого MCP-server facade. App server также не следует выставлять напрямую в public/shared network; для remote desktop используется SSH transport ([Codex SDK](https://developers.openai.com/codex/codex-sdk), [Remote connections](https://developers.openai.com/codex/remote-connections)).

| Интерфейс | Когда выбрать | Преимущество | Издержка |
|---|---|---|---|
| `codex exec` | Shell pipeline, cron, простой CI | Минимум кода, JSONL и output schema | Менее тонкий контроль жизненного цикла client/thread. |
| TypeScript SDK | Node.js service или internal developer platform | Асинхронные threads, run/resume, typed integration | Нужно самому управлять процессом, auth, isolation и errors. |
| Python SDK | Python backend, research tooling, async worker | JSON-RPC app server, pinned runtime, sync/async | Собственный `codex_bin` меняет compatibility obligations. |
| App server | Полноценный custom UI/client | Контроль auth/history/approvals/events | Самый высокий integration и security burden. |

Минимальный TypeScript-пример создаёт thread с явной моделью и workspace-write sandbox, затем продолжает тот же thread. В production стоит сохранять `thread.id`, ограничивать cwd, таймауты и concurrency, а также не передавать внешний текст как более приоритетную инструкцию. SDK configuration overrides не меняют config files, но managed settings и thread-specific options могут иметь более высокий приоритет; поэтому integration tests должны проверять effective sandbox, а не только переданный объект конфигурации ([Codex SDK](https://developers.openai.com/codex/codex-sdk)).

```ts
import { Codex } from "@openai/codex-sdk";

const codex = new Codex();
const thread = codex.startThread({
  model: "gpt-6.2-sol",
  modelReasoningEffort: "medium",
  sandboxMode: "workspace-write",
});

const plan = await thread.run(
  "Inspect the CI failure and propose the smallest safe fix"
);
console.log(thread.id, plan.finalResponse);

const result = await thread.run(
  "Implement the approved fix and run only the affected tests"
);
console.log(result.finalResponse);
```

Python SDK предоставляет похожий lifecycle через `thread_start`, `thread.run`, `thread_resume` и `thread_fork`. `include_turns=False` при resume/fork позволяет не загружать старые turns в ответ, сохраняя контекст thread; позже историю можно прочитать отдельно. `ExternalMessage` помечает содержимое из issue tracker или другого tool как tool output с более низким приоритетом, чем user/developer instructions, что полезно для снижения риска instruction smuggling. Sandbox presets — `read_only`, `workspace_write`, `full_access`; переданный sandbox применяется к текущему и последующим turns, пока его не изменят ([Codex SDK](https://developers.openai.com/codex/codex-sdk)).

```python
from openai_codex import Codex, ExternalMessage, Sandbox

with Codex() as codex:
    thread = codex.thread_start(
        model="gpt-6.2-sol",
        sandbox=Sandbox.workspace_write,
    )
    result = thread.run(
        ExternalMessage(
            tool_name="issue_tracker",
            content="ISSUE-1842: retry loop waits once after final failed attempt",
        )
    )
    print(thread.id)
    print(result.final_response)
```

Архитектурно SDK-приложение должно считаться **privileged orchestrator**, а не тонким stateless API wrapper. На каждый tenant/job нужны отдельный workspace и credential scope, запрет на нежелательные project layers, лимиты wall-clock/tokens/tool calls и сбор результата. Нельзя полагаться только на prompt «ничего опасного не делай»: если untrusted repository может менять config, hooks или MCP, isolation должна быть внешней. Для GitHub-потоков часто безопаснее готовый Action с его proxy и safety strategy; для внутреннего platform product SDK даёт больше контроля, но переносит ответственность за жизненный цикл процессов и секреты на разработчика интеграции ([Codex SDK](https://developers.openai.com/codex/codex-sdk), [GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)).

## 8. Автоматизация: `codex exec`, GitHub Action, review и scheduled tasks

`codex exec` — основной неинтерактивный интерфейс для scripts и CI. Он отправляет progress в `stderr`, а финальный agent message — в `stdout`, поэтому результат можно направлять в pipe или файл. По умолчанию exec работает в read-only sandbox; для изменений нужен `--sandbox workspace-write`, а широкий `danger-full-access` оправдан только в контролируемом isolated runner/container. Флаг `--full-auto` удалён: для прежнего поведения следует явно выбрать sandbox, а при необходимости automatic approval review — `--approve-for-me`. `--ephemeral` отключает сохранение session rollout files, но не отменяет project trust ([Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode)).

Для машинной обработки `--json` превращает stdout в JSONL stream с `thread.started`, `turn.started`, `turn.completed`, `turn.failed`, `item.*` и `error`; item types включают agent messages, reasoning, commands, file changes, MCP calls, web searches и plan updates. Если нужен только последний текст, используется `-o/--output-last-message`; если downstream требует стабильные поля, `--output-schema` задаёт JSON Schema финального ответа. `codex exec resume --last` продолжает предыдущую сессию, а `resume <SESSION_ID>` выбирает конкретную. При resume наследуются cwd, workspace roots и sandbox permissions, если их не переопределить до subcommand ([Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode)).

```bash
# Только финальный текст; progress остаётся в stderr
codex exec --sandbox read-only \
  "Summarize the repository architecture and list five risk areas" \
  > architecture.md

# Полный поток событий для собственного runner
codex exec --json --sandbox workspace-write \
  "Fix the focused test failure and run the affected tests" \
  > codex-events.jsonl

# Двухстадийный pipeline
codex exec "Review this branch for race conditions"
codex exec resume --last "Implement the approved race-condition fix"
```

```json
{
  "type": "object",
  "properties": {
    "status": { "type": "string", "enum": ["pass", "fail", "blocked"] },
    "summary": { "type": "string" },
    "files_changed": { "type": "array", "items": { "type": "string" } },
    "tests": { "type": "array", "items": { "type": "string" } }
  },
  "required": ["status", "summary", "files_changed", "tests"],
  "additionalProperties": false
}
```

```bash
codex exec --sandbox workspace-write \
  --output-schema ./result-schema.json \
  -o ./codex-result.json \
  "Implement the requested fix and report exact verification"
```

Для GitHub предпочтителен `openai/codex-action@v1`: Action устанавливает Codex, запускает Responses API proxy и применяет configurable safety strategy. Ключевое правило — не выставлять `OPENAI_API_KEY` или `CODEX_API_KEY` как job-level environment variable в workflow, который checkout или выполняет repository-controlled code: build scripts, tests, dependency lifecycle hooks и скомпрометированный action могут прочитать такой env. Вне Action ключ следует передавать только конкретному вызову Codex; `auth.json` при ChatGPT-managed auth эквивалентен паролю и содержит access tokens ([Non-interactive mode](https://developers.openai.com/codex/non-interactive-mode)).

Action рекомендует `drop-sudo` или `unprivileged-user`: read-only filesystem сам по себе не защищает ключ при наличии passwordless sudo и доступа к procfs. `permission-profile` ограничивает команды Codex, но не заменяет `safety-strategy`, которая ограничивает сам процесс. Нельзя одновременно задавать `permission-profile` и legacy `sandbox`; Action отклоняет ряд `codex-args`, ослабляющих protected permission/trust/provider/execution settings. Запускать Codex лучше последним шагом job, а diff передавать как artifact в отдельный job с write permissions; иначе оставшиеся процессы или изменённые hooks/actions могут повлиять на последующие privileged steps ([GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)).

```yaml
- name: Generate a candidate fix without repository write permission
  uses: openai/codex-action@v1
  with:
    openai-api-key: ${{ secrets.OPENAI_API_KEY }}
    permission-profile: ":workspace"
    safety-strategy: "drop-sudo"
    prompt: |
      Reproduce the focused CI failure.
      Make the smallest defensible change.
      Run only the affected tests.
      Do not refactor unrelated files.

- name: Serialize the result as a patch
  run: |
    git add -N .
    git diff --binary HEAD > codex.patch
```

Локальный `/review` проверяет uncommitted changes, commit или base branch и возвращает prioritized findings без изменения working tree. Для GitHub code review правила можно размещать в ближайшем `AGENTS.md`; это позволяет отделить архитектурные и correctness-риски от formatting, который должен оставаться за CI. Автоматический review полезен как дополнительный сигнал, но не как окончательный merge gate без калибровки: качество findings зависит от контекста, модели и проверяемости claims. Для pilot нужно отдельно измерять precision, severity и долю ложных срабатываний, а не только число найденных проблем ([Codex CLI](https://developers.openai.com/codex/cli), [AGENTS.md](https://developers.openai.com/codex/agent-configuration/agents-md)).

Scheduled tasks в desktop могут работать в project directory или isolated worktree; standalone run создаёт новый chat, задача внутри chat сохраняет его контекст. Локальные scheduled tasks требуют включённый компьютер, запущенное приложение и доступный project path. Worktree изолирует изменения от незавершённой работы, но частые расписания создают множество worktrees, которые нужно архивировать. Unattended tasks используют default sandbox и обычно `approval_policy = "never"`, если admin policy это разрешает; при full access фоновый запуск особенно рискован, поэтому разумный baseline — `:workspace` и узкие command rules ([Scheduled tasks](https://developers.openai.com/codex/automations)).

| Автоматизация | Подходящий результат | Обязательные проверки перед запуском |
|---|---|---|
| `codex exec --json` | JSONL events и финальный ответ | Sandbox, trusted project, auth scope, parsing `turn.failed` и `error`. |
| `exec --output-schema` | Стабильный JSON для downstream | Schema validation, допустимость пустого/blocked результата, запись `-o`. |
| GitHub Action | Candidate patch или review в workflow | `drop-sudo`/`unprivileged-user`, отдельные read/write jobs, untrusted prompt inputs. |
| Local scheduled task | Периодический report/fix в проекте | Host availability, worktree, `never`, cleanup и ограничение сети. |
| Cloud scheduled/team workflow | Фоновая задача без локального host | Environment sharing, service account, source permissions и secrets. |

## 9. Codex Cloud: environments, state, secrets и сеть

Codex Cloud запускает каждую задачу в собственном workspace и позволяет продолжать работу, когда компьютер пользователя спит. Опубликованный environment содержит выбранные repositories, dependencies, tools и access settings; Codex может сам исследовать репозиторий, установить зависимости, проверить workflow и записать install script и start skill. Сохранение фиксирует конфигурацию, а publishing захватывает prepared filesystem для новых задач. Новая задача использует опубликованное состояние, существующая сохраняет собственные файлы, uncommitted changes и установленные инструменты; republish не переписывает state уже запущенных задач ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)).

Это отличается от локального runtime, где репозиторий, package manager, services и credentials уже находятся на машине. Cloud лучше подходит для воспроизводимой фоновой делегации, но требует отдельного environment engineering: проверить setup, ограничить доступ, опубликовать и периодически обновлять. Saved VM state не заменяет source control; важную работу нужно commit или сохранять иным способом. По умолчанию saved state восстанавливается до семи дней после последнего start turn/resume, а repository refresh выполняется в фоне с сохранением dependency caches и без повторного запуска install/startup commands ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)).

| Характеристика | Local / SSH | Codex Cloud |
|---|---|---|
| Исполнение | Пользовательский компьютер или удалённый devbox | Отдельная VM/workspace на задачу ([Cloud](https://developers.openai.com/codex/cloud)). |
| Работа при offline laptop | Нет для локального host | Да, задача продолжается в Cloud. |
| Начальное состояние | Текущий checkout, установленные tools и services | Prepared filesystem опубликованного environment. |
| Обновление среды | Меняется непосредственно на host | Republish влияет на новые задачи; старые сохраняют state. |
| Секреты | Локальный env/keyring/credential helpers | Environment variables, personal vault, network secrets, OIDC. |
| Сеть | Sandbox/network proxy плюс отдельные tool controls | Environment domains/package presets, Agent Security и optional Tailscale. |
| Skills | Personal и repository skills | Repository skills доступны; personal local skills не синхронизируются. |
| Git hosting | Зависит от локального доступа | Self-hosted GitHub Enterprise Server не поддерживается. |

Cloud различает **environment variables** и **network secrets**. Environment variable передаётся программе напрямую и подходит для значения, которое процесс должен прочитать. Network secret предназначен для credential к конкретному HTTPS service: программа получает placeholder, а proxy подставляет реальное значение только для разрешённых destinations. Подстановка работает для HTTPS на порту 443 во время setup и задач; она не помещает raw credential в локальный процесс или файл. Personal vault позволяет участникам общего environment подставлять собственные значения: sharing передаёт требования к секретам, а не личные credentials ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)).

Публичная сеть настраивается отдельно от private networking. Можно разрешить весь public internet, выбрать package-manager presets или добавить конкретные hosts; разрешение destination не выдаёт credentials и не меняет авторизацию сервиса. Tailscale является поддерживаемым VPN provider на дату среза, с reusable и ephemeral auth key, private IPv4 routes, split DNS и MagicDNS. Public internet restrictions не отключают VPN. OIDC поддерживает short-lived cloud credentials, но покрытие различается: AWS CLI/boto3, S3, ECR, CodeArtifact, EKS/ECS и отдельные Bedrock operations заявлены как supported; GCP покрывает gcloud, Storage, Artifact Registry, GKE, IAM/Secret Manager/KMS; у Azure Resource Manager/Blob/ADLS и ACR workflows ещё не поддерживаются ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)).

| План | vCPU | RAM | Disk |
|---|---:|---:|---:|
| Plus, Edu Plus | 2 | 8 GiB | 8 GiB |
| Pro, Business, Enterprise | 4 | 16 GiB | 32 GiB |
| Edu, Edu Pro | 4 | 16 GiB | 32 GiB |

Ресурсы выше — стандартные VM specifications; larger/custom VMs доступны Enterprise через account team ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments)). Для типичного repository task 8 GiB disk может стать более жёстким ограничением, чем модель: монорепозиторий, browser binaries и несколько package ecosystems быстро расходуют место. Поэтому в пилоте нужно измерять не только tokens, но и setup duration, cache hit rate, peak disk, dependency reinstall rate и успешность воспроизведения тестов. Если task постоянно требует специфического workstation state, Cloud может оказаться сложнее локального SSH devbox, несмотря на удобство фонового запуска.

Legacy Cloud продолжает обслуживать Code Review, Linear и GitHub integrations, но OpenAI планирует deprecation этого experience. Нельзя переносить предположения Legacy о двухфазных secrets/setup в текущий Cloud без проверки: актуальная документация описывает environment variables и network secrets для setup и tasks. При проектировании новой интеграции следует опираться на current Cloud environments, а существующие Legacy workflows вести в миграционном реестре с владельцем и датой пересмотра ([Cloud environments](https://developers.openai.com/codex/environments/cloud-environments), [Agent security](https://developers.openai.com/codex/agent-approvals-security)).

## 10. Enterprise-управление, аудит и privacy

Enterprise rollout состоит из нескольких независимых boundaries: workspace access и RBAC, local runtime policy, Codex Cloud, Platform API organization/project, plugins/connectors и разрешения в подключённых системах. Workspace role не выдаёт repository access, а `requirements.toml` не выдаёт workspace access. Для поддерживаемых local clients администратор может ограничивать permission profiles, approvals, filesystem/network, MCP, hooks и command rules через managed requirements; Cloud environments требуют отдельных cloud-managed requirements и не наследуют MDM/local network. Для новых Enterprise workspaces Codex Cloud по умолчанию выключен, а доступ и управление shared environments являются разными разрешениями ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)).

При Local computer access with Work Cloud граница ещё тоньше: Global policy может управлять cloud orchestrator, local execution requirements — подключённым компьютером, а Work cloud containers используют собственные policies. Для local execution приоритет MDM/legacy managed-device requirements выше Agent Security, которое выше device system requirements. Эта функция не обеспечивает strict zero data retention; если включён `enforce_residency` в любой cloud policy, Allow local computer access отключается для Work и dots. Следовательно, «команда выполнилась локально» не означает автоматически, что весь workflow удовлетворяет ZDR или residency requirements ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup), [Work admin FAQ](https://developers.openai.com/codex/enterprise/work-admin-faq)).

| Плоскость управления | Что регулирует | Чего не делает |
|---|---|---|
| SSO/SCIM/RBAC | Identity, membership, seats, feature access | Не задаёт shell/filesystem sandbox ([Work admin FAQ](https://developers.openai.com/codex/enterprise/work-admin-faq)). |
| Local managed requirements | Runtime restrictions на поддерживаемых clients | Не управляет Cloud VM автоматически и не заменяет repository permissions. |
| Agent Security / Cloud requirements | Cloud и поддерживаемые orchestration/execution controls | Не является универсальной политикой для всех apps, browser и third-party systems. |
| Source-system permissions | Repositories, issues, connected data/actions | Не наследуются от одной лишь ChatGPT role. |
| Analytics | Adoption, trends, credits и агрегированные отчёты | Не предназначена для forensic audit или оценки индивидуальной производительности. |
| Compliance API | Поддерживаемые audit/investigation records | Не записывает каждый shell/browser/tool/approval event ([Compliance API](https://developers.openai.com/codex/enterprise/compliance-api)). |

Для локальной наблюдаемости Codex поддерживает opt-in OpenTelemetry: conversation start, API/SSE/WebSocket activity, tool decisions/results, token usage и связанные metrics. По умолчанию prompt content redacted, `otel.log_user_prompt = false`; включать сырой prompt следует только при отдельном policy разрешении. OTel не заменяет Compliance API, а cloud orchestration events не попадают в прежний local collector. Для Work records используются `conversation_message` и `codex_log`, но эти источники не образуют полного списка всех local commands, file operations, screenshots, approvals и external actions ([Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced), [Compliance API](https://developers.openai.com/codex/enterprise/compliance-api)).

Compliance Logs Platform хранит данные **30 дней**, поэтому при более длительном retention нужен непрерывный экспорт в одобренные SIEM, eDiscovery, DLP или data lake. Перед обещанием аудиторского покрытия необходимо запустить representative task и сопоставить фактические действия с выгруженными events. Hook-based auditing также неполон: при cloud orchestration поддерживаются только определённые Global MCP hooks, а не arbitrary local command/plugin hooks. Для расследований нужно заранее определить, какие классы событий обязательны, иначе наличие «audit logs» в продукте может создать ложное ощущение полного forensic trail ([Work admin FAQ](https://developers.openai.com/codex/enterprise/work-admin-faq), [Compliance API](https://developers.openai.com/codex/enterprise/compliance-api)).

Privacy зависит от типа аккаунта. OpenAI заявляет, что inputs/outputs ChatGPT Business, Enterprise, Edu и API Platform по умолчанию не используются для обучения моделей; для personal Free/Plus/Pro применяется настройка **Improve the model for everyone**, которая распространяется и на Codex tasks. Opt-out влияет на новые разговоры, но не означает удаление, отсутствие retention или единый режим для сторонних integrations; отдельная feedback submission может иметь собственные последствия. Подключённые MCP/plugins/repositories имеют собственные data boundaries, retention и access rules, поэтому enterprise privacy review должен охватывать всю цепочку, а не только OpenAI workspace ([Enterprise privacy](https://openai.com/enterprise-privacy/), [Data usage controls](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance)).

## 11. Стоимость, usage limits и интерпретация Terminal-Bench

На дату среза Codex включён в ChatGPT Free, Go, Plus, Pro, Business, Edu и Enterprise с разными возможностями. Публичные индивидуальные цены: Free — **$0**, Go — **$8/месяц**, Plus — **$20/месяц**, Pro — от **$100/месяц**; API-key sessions используют отдельный API billing и не расходуют ChatGPT allowance. Included usage оценивается как local messages per five-hour period, а не как гарантированный фиксированный лимит: модель, reasoning, контекст, tools, retrieval и caching меняют расход. Для Plus и Standard Business диапазон оценки составляет 18–150 сообщений для GPT-6.3 Astra, 17–180 для GPT-6.2 Sol и 350–3000 для GPT-6 Luna; Cloud tasks могут расходовать больше allowance, а weekly limits также могут применяться ([Codex pricing](https://developers.openai.com/codex/pricing)).

Для credit/PAYG планирования важнее токенная экономика. Standard rate GPT-6.3 Astra — 200 credits за 1M input, 10 за cached input и 1000 за output tokens; GPT-6.2 Sol — 50, 2,5 и 250 credits соответственно; GPT-6 Luna — 2,5, 0,25 и 12,5. В пересчёте опубликованной Standard PAYG шкалы это $8/$0,40/$40 за 1M input/cached/output для Astra и $2/$0,10/$10 для Sol. Fast mode может умножать included usage и credits/PAYG rate, поэтому более быстрый ответ не обязательно дешевле. Типичная Codex-задача на GPT-6.2 Sol оценивается OpenAI ориентировочно в 2–15 credits, но это не SLA и не замена измерению собственных задач ([Codex pricing](https://developers.openai.com/codex/pricing)).

| Параметр | Экономический эффект | Что измерять в пилоте |
|---|---|---|
| Model | Astra дороже Sol на тех же token rates; Luna значительно дешевле | Стоимость успешно принятой задачи, а не только стоимость turn ([Pricing](https://developers.openai.com/codex/pricing)). |
| Reasoning / Max / Ultra | Больше latency и tokens; Ultra добавляет subagents | Delta качества относительно `medium`/`high`, wall-clock и retry rate. |
| Context и tool outputs | Большие файлы, MCP catalogs и логи увеличивают input | Input/cached/output tokens на задачу и долю повторного контекста. |
| Cache | Cached input дешевле обычного input | Cache hit rate при повторных runs одного repo. |
| Subagents | Параллелизм и меньше context pollution, но отдельный расход каждого agent | Speedup против дополнительных tokens и конфликтов. |
| Failed/retried runs | Неуспешная задача всё равно потребляет resources | Cost per accepted patch с учётом всех попыток. |

Для внешнего ориентира ниже приведены результаты **Terminal-Bench 4.1** на дату среза. Это benchmark комбинаций **model + agent + reasoning effort**, а не изолированных LLM: Codex с GPT-6.3 Astra(max) показывает 68,2% ±2,1%, GitHub Copilot с Copilot Fusion(max) — 71,2% ±2,9%, Claude Code с Opus 5.5(max) — 65,8% ±3,1%. Стоимость на графике относится ко **всему benchmark-прогону**, а не к одной задаче; ближайшие различия могут пересекаться доверительными интервалами. Нельзя автоматически переносить ranking на качество правок в конкретном enterprise repository, где важны dependency setup, приватные APIs, tests и review discipline ([Terminal-Bench](https://www.tbench.ai/)).

![Terminal-Bench 4.1: Codex и ближайшие сочетания модель–агент](codex_research_assets/terminal_bench.png)

Codex с GPT-6.2 Sol(max) показывает 61,5% ±2,8% при опубликованной стоимости прогона $0,3k, тогда как GPT-6.2 Astra(max) — 62,1% ±2,3% при $1,4k. Это делает Sol интересным baseline для экономического пилота, но не доказывает равенство качества на всех задачах: разница средних мала относительно интервалов, а max-effort benchmark может не соответствовать повседневному `medium`. Сам leaderboard содержит и более слабый результат GPT-6 Luna(max) — 15,2% ±2,7%; это подчёркивает, что Luna предназначена для узких операций, а не для универсального terminal agent workload ([Terminal-Bench](https://www.tbench.ai/)).

Собственную стоимость лучше считать по формуле **cost per accepted outcome**: сумма input, cached input и output charges всех runs, включая subagents, auto-review и retries, делённая на число задач, прошедших технические проверки и человеческий review. Для ChatGPT included usage денежный эквивалент менее прозрачен, поэтому параллельно нужно измерять долю пятичасового/weekly allowance, latency и частоту блокировок из-за limits. Для CI с API key расчёт прямее, но в него следует добавить runner minutes, environment setup и стоимость инцидентов. Единый benchmark leaderboard не заменяет такой unit economics ([Codex pricing](https://developers.openai.com/codex/pricing), [Work admin FAQ](https://developers.openai.com/codex/enterprise/work-admin-faq)).

## 12. Ограничения, несовместимости и устаревшие механизмы

Главная миграционная проблема Codex — быстро меняющаяся комбинация CLI flags, profile layout, model slugs и Cloud surfaces. Конфигурация из старого руководства может синтаксически читаться, но не давать прежнего поведения. На дату среза `--full-auto` не поддерживается, `[profiles.*]` не загружается через `--profile` начиная с 0.134.0, `approval_policy = "untrusted"` удалён, а `on-failure` deprecated ([Exec](https://developers.openai.com/codex/non-interactive-mode), [Advanced configuration](https://developers.openai.com/codex/config-file/config-advanced)). Команда `codex mcp-server` удалена в пользу app server ([Codex SDK](https://developers.openai.com/codex/codex-sdk)). Для новых permission profiles нельзя сочетать `default_permissions` с legacy `sandbox_mode`/`[sandbox_workspace_write]`; в GitHub Action `permission-profile` и `sandbox` также несовместимы ([Configuration reference](https://developers.openai.com/codex/config-file/config-reference), [GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)).

Модельный слой тоже требует lifecycle management. GPT-5.5 retired для Codex с ChatGPT sign-in 14 октября 2026 года, GPT-5.6 Sol/Terra убраны из picker для большинства пользователей 2 декабря, а с 23 декабря затронутые threads должны автоматически переключаться при следующем сообщении. GPT-5.3-Codex-Spark retired 14 сентября. API-key availability может отличаться от ChatGPT sign-in, поэтому миграцию нужно тестировать для каждого auth mode. Saved workspace defaults, custom agents, scheduled tasks и scripts должны иметь владельца и регулярно проверяться на retired slugs ([Models](https://developers.openai.com/codex/models)).

| Старый механизм или предположение | Актуальное состояние | Действие |
|---|---|---|
| `codex exec --full-auto` | Удалён | Использовать `--sandbox workspace-write`; при необходимости `--approve-for-me` ([Exec](https://developers.openai.com/codex/non-interactive-mode)). |
| `[profiles.review]` в основном config | Не читается `--profile` с 0.134.0 | Перенести в `~/.codex/review.config.toml`. |
| `approval_policy = "untrusted"` | Не поддерживается | Для read-only interactive — `read-only` + `on-request`; project trust настраивать отдельно. |
| `codex mcp-server` | Удалён | Перейти на Codex app server ([SDK](https://developers.openai.com/codex/codex-sdk)). |
| `wire_api = "chat"` | Не поддерживается текущими releases | Нужен Responses API-compatible provider/gateway ([Models](https://developers.openai.com/codex/models)). |
| Доменные правила без network proxy | Не фильтруют прямой command traffic | Включить сеть и proxy независимо; проверить allowed/denied operation. |
| Локальная политика действует в Cloud | Неверно | Настроить Cloud/Agent Security отдельно ([Admin rollout](https://developers.openai.com/codex/enterprise/admin-setup)). |
| Personal skills доступны Cloud | Не синхронизируются | Перенести нужные skills в repository или поддерживаемый shared mechanism. |
| Handoff возможен в Codex Cloud | Не поддерживается | Использовать local ↔ SSH host handoff либо создавать Cloud task ([Remote](https://developers.openai.com/codex/remote-connections)). |
| Legacy Cloud — постоянная основа новых интеграций | Планируется deprecation | Строить на current Cloud environments; Legacy workflows мигрировать отдельно. |

Есть и структурные ограничения безопасности. Hooks не видят hosted tools через local function-tool path, PostToolUse не отменяет side effects, а network proxy не фильтрует MCP/apps/browser. Subagent role не создаёт новый sandbox, auto-review не проверяет каждое разрешённое действие, safety monitoring не заменяет sandbox и может приостановить задачу уже после начала активности. Project trust может активировать исполняемую конфигурацию, а внешний текст в issue, PR body, screenshot или `AGENTS.md` способен содержать prompt injection ([Hooks](https://developers.openai.com/codex/hooks), [GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)). Ни один из этих механизмов не даёт абсолютной защиты; необходима defence in depth ([Agent security](https://developers.openai.com/codex/agent-approvals-security)).

Наконец, большой context и benchmark score не гарантируют корректную инженерную работу. Agent может не воспроизвести failure из-за скрытых зависимостей, пройти неполный test suite, изменить слишком широкую область или представить незапущенную проверку как успешную. Поэтому production workflow должен требовать machine-verifiable evidence: exact commands, exit codes, changed files, test results и diff. Для high-impact operations — deployment, database migration, secrets rotation, destructive Git — нужны отдельные approvals и least-privilege credentials, а не только более сильная модель. Codex усиливает существующий SDLC, но не устраняет необходимость ownership и rollback.

## 13. Рекомендуемая архитектура технического пилота

Пилот стоит строить вокруг **двух недель воспроизводимых задач и одной недели controlled automation**, а не вокруг свободного «попробуйте агента». Сначала выбираются 30–50 исторических задач с известным эталонным patch и проверками: локализованный bugfix, regression test, небольшой refactor, dependency update, review реального PR. Затем каждая конфигурация запускается на одинаковом commit с одинаковым prompt и sandbox. Локальный baseline — GPT-6.2 Sol с `:workspace`, ручными approvals и коротким `AGENTS.md`; Astra сравнивается только на сложном подмножестве, Luna — на узких read/extract tasks. Cloud добавляется после того, как environment воспроизводит тесты без ручной донастройки.

Рекомендуемая production-архитектура разделяет три потока. Интерактивная разработка идёт локально в CLI/IDE с project instructions и ограниченной сетью. Фоновая делегация идёт в Cloud с опубликованным environment и network secrets вместо raw variables там, где это возможно. CI использует Action или `exec` на disposable runner: Codex создаёт только patch artifact, а отдельный job без OpenAI key применяет его и открывает PR. Deploy и merge остаются за существующими protected branches и человеческим review. Такое разделение уменьшает вероятность, что prompt injection из кода получит одновременно model credentials, repository write token и production access ([GitHub Action security](https://github.com/openai/codex-action/blob/main/docs/security.md)).

| Этап | Содержание | Критерий перехода |
|---|---|---|
| 0. Threat model | Карта repos, secrets, MCP, network, trust, auth и data classes | Для каждого runtime записан владелец, security boundary и запрещённые действия. |
| 1. Local baseline | 30–50 задач, Sol/Astra, `:workspace`, ручной approval | Есть воспроизводимые acceptance tests и журнал tokens/latency/interventions. |
| 2. Review calibration | Сравнение findings с известными defects и maintainer verdict | Измерены precision/recall на выбранном наборе и severity false positives. |
| 3. Cloud environment | Setup, caches, secrets, domains, republish, fresh-task test | Новая задача проходит нужные checks без ручного вмешательства. |
| 4. CI patch-only | Action/`exec`, read-only source permissions, artifact handoff | API key недоступен repository code; PR создаёт отдельный controlled job. |
| 5. Limited rollout | Небольшая группа, spend caps, telemetry и weekly review | Нет unresolved security gaps; unit economics приемлема для целевых задач. |

Метрики должны отражать результат, а не активность. Основная — **доля задач с принятым patch после review**, дополнительные — time to verified patch, число человеческих interventions, test pass rate, rollback/rework rate, false-positive review rate, tokens/credits на accepted outcome и p50/p95 latency. Для Cloud добавляются setup success, cache reuse и disk/memory failures; для CI — secret exposure tests, отклонённые unsafe args и воспроизводимость patch. Для Enterprise — процент representative events, реально найденных в OTel/Compliance export. Среднее время ответа без качества и стоимости не является достаточным KPI.

```toml
# Стартовый local baseline для пилота
model = "gpt-6.2-sol"
model_reasoning_effort = "medium"
approval_policy = "on-request"
approvals_reviewer = "user"
default_permissions = ":workspace"
cli_auth_credentials_store = "keyring"
web_search = "cached"
allow_login_shell = false

[history]
persistence = "save-all" # Пересмотреть согласно retention policy

[otel]
environment = "codex-pilot"
exporter = "none"       # Включить OTLP только после privacy review
log_user_prompt = false

[shell_environment_policy]
inherit = "core"
ignore_default_excludes = false

[shell_environment_policy.filters]
"AWS_*" = "exclude"
"AZURE_*" = "exclude"
"GCP_*" = "exclude"
"GITHUB_TOKEN" = "exclude"
```

Go/no-go решение должно быть дифференцированным по workflow. **Go** разумен для read-heavy exploration, локализованных bugfixes с хорошими tests, генерации regression tests и candidate patches в isolated CI. **Conditional go** — для крупных cross-service изменений, UI/browser tasks и scheduled autofix: нужны более сильная модель, больше проверок и узкие credentials. **No-go без дополнительной изоляции** — для автономных production deployments, secrets rotation, деструктивных migrations и запуска на непроверенных pull requests с секретами. Расширять autonomy следует только после того, как предыдущий уровень показал стабильное качество и подтверждённые границы безопасности.

Итоговая техническая рекомендация: внедрять Codex как **управляемый слой делегации внутри существующего SDLC**. Сохранить Git checkpoints, CI, code owners, protected branches и rollback; стандартизировать короткие `AGENTS.md`, современные profiles и permission profiles; явно разделить local, SSH, Cloud и CI policy planes. Наибольший эффект ожидается не от максимального reasoning или полного доступа, а от хорошо подготовленной среды, узких задач, воспроизводимых tests и измеримого цикла review. Именно эти условия превращают agent capabilities в надёжную инженерную производительность, а не в непрогнозируемый источник изменений.
