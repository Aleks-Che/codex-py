# codex-py

Кроссплатформенный (Windows, macOS, Linux) Python-клон OpenAI Codex с архитектурой **Core-first / SDK-first**: единое асинхронное ядро и JSON-RPC 2.0 App Server обслуживают Python SDK, CLI/TUI и нативное Desktop-приложение.

## Архитектура

Монорепозиторий `uv` состоит из 6 Python-пакетов и нативного Rust-хелпера песочницы для Windows:

| Компонент | Описание |
| --- | --- |
| [`packages/codex-protocol`](packages/codex-protocol) | Общие Pydantic v2 схемы протокола: JSON-RPC 2.0, `Thread`, `Turn`, `ThreadItem`, `ProtocolEvent`, политики approvals/sandbox, конфигурация. |
| [`packages/codex-core`](packages/codex-core) | Асинхронное ядро агента: LLM-провайдеры (OpenAI, Ollama, LM Studio, Fake), инструменты (`shell`, `apply_patch`, файлы, git, MCP, web-поиск), OS-песочница и правила `.rules`, персистентность (SQLite + JSONL rollouts), compaction, git worktrees, skills/plugins, automations и sub-agents. |
| [`packages/codex-server`](packages/codex-server) | Headless JSON-RPC 2.0 App Server daemon с поддержкой `stdio` и аутентифицированного `WebSocket`. |
| [`packages/codex-sdk`](packages/codex-sdk) | Асинхронный (`AsyncCodex`) и синхронный (`Codex`) Python SDK поверх транспортов `InProcessTransport`, `StdioTransport` и `WebSocketTransport`. |
| [`packages/codex-cli`](packages/codex-cli) | Автономный CLI (`Typer` + `Rich`) и интерактивный терминальный UI (`Textual`) — точка входа `codex-py`. |
| [`packages/codex-desktop`](packages/codex-desktop) | Кроссплатформенный нативный Desktop GUI на `PySide6` (`QtWidgets`) + `qasync` без тяжёлого `QtWebEngine` — точка входа `codex-py-desktop`. |
| [`native/codex-win-sandbox`](native/codex-win-sandbox) | Нативный Windows sandbox-хелпер на Rust без внешних зависимостей (Win32 Job Objects + Restricted Tokens + диагностика AppContainer через `--probe`). |

## Документация и CI

- [Архитектура системы](docs/architecture.md)
- [План разработки (Core-First Roadmap)](docs/roadmap.md)
- [Исследование OS-песочницы и `codex-win-sandbox`](docs/sandbox-spike.md)
- [Исследование упаковки Desktop-приложения (PySide6 + PyInstaller)](docs/packaging-spike.md)
- CI/CD workflows: [CI](.github/workflows/ci.yml), [Desktop Packaging](.github/workflows/desktop-packaging.yml), [Release](.github/workflows/release.yml)

## Установка (разработка)

Требуется **Python 3.11+** (рекомендуемый релизный таргет — **Python 3.12**) и [`uv`](https://docs.astral.sh/uv/).

```bash
# Ядро, App Server, Python SDK и CLI (без зависимостей Qt)
uv sync

# Полная установка вместе с Desktop GUI (PySide6 + qasync)
uv sync --extra desktop
```

## CLI (`codex-py`)

```bash
# Проверка окружения и handshake SDK <-> App Server
uv run codex-py doctor

# Неинтерактивное выполнение задачи (поддерживает --json, --provider, --model, --approval-policy, -o, -c)
uv run codex-py exec "Опиши структуру репозитория" --provider ollama
uv run codex-py exec "Проверь статус" --provider fake --json

# Интерактивный терминальный чат (Textual TUI)
uv run codex-py chat --cwd . --provider ollama
# Подключение TUI к удалённому WebSocket App Server
uv run codex-py chat --remote ws://127.0.0.1:8765 --token <BEARER_TOKEN>

# Read-only код-ревью текущих изменений или diff относительно ветки
uv run codex-py review --base main --provider ollama

# Управление сохранёнными тредами
uv run codex-py threads
uv run codex-py threads --all --query "refactor"
uv run codex-py resume <thread_id>
uv run codex-py resume <thread_id> "Добавь unit-тесты для последнего изменения"
uv run codex-py fork <thread_id> --up-to-seq 10 --title "Экспериментальная ветка"

# Headless JSON-RPC 2.0 App Server (stdio или WebSocket)
uv run codex-py app-server --stdio
uv run codex-py app-server --ws 127.0.0.1:8765
```

## Python SDK (`AsyncCodex` и `Codex`)

SDK поддерживает встраиваемый `InProcessTransport`, дочерний процесс `StdioTransport` и удалённый `WebSocketTransport`.

### Асинхронный клиент (`AsyncCodex`)

```python
import asyncio
from codex_sdk import AsyncCodex, InProcessTransport
from codex_server import CodexAppServer


async def main() -> None:
    transport = InProcessTransport(CodexAppServer())
    async with AsyncCodex(transport) as client:
        thread = await client.thread_start(cwd=".", provider="fake")
        handle = await client.turn_start(thread.id, "Привет, codex-py!")
        result = await handle.wait()
        print(result.final_response)


asyncio.run(main())
```

### Синхронный клиент (`Codex`)

```python
from codex_sdk import Codex, InProcessTransport
from codex_server import CodexAppServer

with Codex(InProcessTransport(CodexAppServer())) as client:
    thread = client.thread_start(cwd=".", provider="fake")
    handle = client.turn_start(thread.id, "Сделай краткий обзор проекта")
    for event in handle.stream():
        print(event.type)
```

## Desktop-приложение (`codex-py-desktop`)

Нативный трёхпанельный GUI (список тредов/worktrees, чат со стримингом и approvals, diff-вьюер с hunk-навигацией, светлая и тёмная темы):

```bash
# Установка зависимостей GUI и запуск
uv sync --extra desktop
uv run codex-py-desktop --cwd . --provider ollama --theme dark

# Headless smoke-проверка инициализации виджетов
QT_QPA_PLATFORM=offscreen uv run codex-py-desktop --smoke-exit

# Сборка автономного бандла (PyInstaller) со smoke-тестом и отчётом по размеру
uv pip install pyinstaller
uv run python packaging/build_desktop.py --smoke-test --size-report dist/bundle-size-summary.md
```

Конфигурация сборки находится в [`packaging/codex-desktop.spec`](packaging/codex-desktop.spec) и [`packaging/build_desktop.py`](packaging/build_desktop.py).

## Нативный Windows Sandbox-хелпер (`native/codex-win-sandbox`)

Хелпер собирается стандартным `cargo` без доступа к сети (нулевые внешние зависимости) и обеспечивает изоляцию процессов через Win32 Job Objects и Restricted Tokens:

```bash
# Сборка release-бинарника
cargo build --release --manifest-path native/codex-win-sandbox/Cargo.toml

# Запуск unit- и Win32-интеграционных тестов
cargo test --manifest-path native/codex-win-sandbox/Cargo.toml

# Проверка доступных механизмов изоляции на текущей машине Windows (JSON-отчёт)
./native/codex-win-sandbox/target/release/codex-win-sandbox.exe --probe
```

## Полная верификация проекта

```bash
# Линтер (ruff)
uv run ruff check .

# Строгая проверка типов (mypy --strict)
uv run mypy --strict packages/codex-protocol packages/codex-core packages/codex-server packages/codex-sdk packages/codex-cli

# Unit-, integration- и smoke-тесты (pytest)
uv run pytest

# Проверка Rust-хелпера песочницы (на Windows запускает живые Win32-тесты)
cargo test --manifest-path native/codex-win-sandbox/Cargo.toml
```
