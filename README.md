# codex-py

Кроссплатформенный (Windows, macOS, Linux) Python-клон OpenAI Codex с архитектурой **Core-first / SDK-first**: единое асинхронное ядро и JSON-RPC 2.0 App Server обслуживают Python SDK, CLI/TUI и нативное Desktop-приложение.

## Быстрый старт (установка и запуск)

Требуется **Python 3.11+** (рекомендуется **Python 3.12**).

### Вариант 1: Обычный Python + `pip` (без `uv`)

#### Ubuntu / Linux

1. Установите системные зависимости (один раз; для Ubuntu 22.04 замените `libasound2t64` на `libasound2`):

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip \
  libxcb-cursor0 libegl1 libgl1 libxkbcommon0 libdbus-1-3 \
  libfontconfig1 libfreetype6 libnss3 libasound2t64
```

2. Создайте и активируйте виртуальное окружение в корне репозитория:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

3. Обновите `pip` и установите зависимости из `requirements.txt` (включая все пакеты `codex-py` и Desktop GUI):

```bash
pip install --upgrade pip
pip install -r requirements.txt
```

4. Запустите приложение:

```bash
# Через готовый скрипт (сам создаст .venv и установит зависимости при первом запуске)
chmod +x run-desktop.sh
./run-desktop.sh

# Или вручную из активированного .venv:
codex-py-desktop
# (альтернативно: python -m codex_desktop.main)

# CLI
codex-py --help
```

> **Примечание для Wayland (Ubuntu):** если Qt сообщит об ошибке платформы, запускайте через XWayland:
> ```bash
> QT_QPA_PLATFORM=xcb codex-py-desktop
> ```

#### Windows (PowerShell)

1. Создайте и активируйте виртуальное окружение:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
```

*(В классическом `cmd.exe` активация выполняется командой `.venv\Scripts\activate.bat`.)*

2. Установите зависимости:

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

3. Запустите приложение:

```powershell
# Desktop GUI
codex-py-desktop
# (альтернативно: python -m codex_desktop.main)

# CLI
codex-py --help
```

#### macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt

# Запуск Desktop GUI
codex-py-desktop
```

---

### Вариант 2: Через `uv` (быстрая установка для разработки)

Если установлен [`uv`](https://docs.astral.sh/uv/):

```bash
# Только ядро, App Server, SDK и CLI (без зависимостей Qt)
uv sync

# Полная установка вместе с Desktop GUI (PySide6 + qasync)
uv sync --extra desktop

# Запуск Desktop GUI
uv run --extra desktop codex-py-desktop

# Запуск CLI
uv run codex-py --help
```

На Windows также доступен скрипт быстрого запуска [`run-desktop.bat`](run-desktop.bat).

---

## Хранение настроек и чатов

- **Настройки (`config.toml`)**: `~/.codex-py` (на Linux — `$XDG_CONFIG_HOME/codex-py`, если задана переменная `XDG_CONFIG_HOME`; можно переопределить через `CODEX_PY_HOME`).
- **Чаты (`sessions/`, `state.sqlite`, `workflows/`)**: по умолчанию хранятся в домашнем каталоге; в **Настройки → Общие настройки → Хранилище чатов** можно выбрать произвольную папку или включить хранение прямо в каталоге с приложением (`<app_dir>/.codex-py`).
- **API-ключи**: сохраняются в системном хранилище ключей (`keyring`) либо читаются из переменных окружения провайдера.

## Архитектура

Монорепозиторий состоит из 6 Python-пакетов и нативного Rust-хелпера песочницы для Windows:

| Компонент | Описание |
| --- | --- |
| [`packages/codex-protocol`](packages/codex-protocol) | Общие Pydantic v2 схемы протокола: JSON-RPC 2.0, `Thread`, `Turn`, `ThreadItem`, `ProtocolEvent`, политики approvals/sandbox, конфигурация. |
| [`packages/codex-core`](packages/codex-core) | Асинхронное ядро агента: LLM-провайдеры (OpenAI Responses/Chat Completions, Ollama, LM Studio, OpenAI-compatible, Failover), инструменты (`shell`, `apply_patch`, файлы, git, MCP, `web_search`), OS-песочница и правила `.rules`, персистентность (SQLite + JSONL rollouts), compaction, git worktrees, skills/plugins, Long-Horizon workflow и sub-agents. |
| [`packages/codex-server`](packages/codex-server) | Headless JSON-RPC 2.0 App Server daemon с поддержкой `stdio` и аутентифицированного `WebSocket`. |
| [`packages/codex-sdk`](packages/codex-sdk) | Асинхронный (`AsyncCodex`) и синхронный (`Codex`) Python SDK поверх транспортов `InProcessTransport`, `StdioTransport` и `WebSocketTransport`. |
| [`packages/codex-cli`](packages/codex-cli) | Автономный CLI (`Typer` + `Rich`) и интерактивный терминальный UI (`Textual`) — точка входа `codex-py`. |
| [`packages/codex-desktop`](packages/codex-desktop) | Кроссплатформенный нативный Desktop GUI на `PySide6` (`QtWidgets`) + `qasync` (проекты/чаты, diff-вьюер + AI-коммит, инспектор миссии, вкладка субагентов, светлая/тёмная темы, RU/EN локализация) — точка входа `codex-py-desktop`. |
| [`native/codex-win-sandbox`](native/codex-win-sandbox) | Нативный Windows sandbox-хелпер на Rust без внешних зависимостей (Win32 Job Objects + Restricted Tokens + диагностика AppContainer через `--probe`). |

## Документация и CI

- [Архитектура системы](docs/architecture.md)
- [План разработки (Core-First Roadmap)](docs/roadmap.md)
- [План Long-Horizon Agent Workflow](docs/long_horizon_workflow_plan.md)
- [Исследование OS-песочницы и `codex-win-sandbox`](docs/sandbox-spike.md)
- [Исследование упаковки Desktop-приложения (PySide6 + PyInstaller)](docs/packaging-spike.md)
- CI/CD workflows: [CI](.github/workflows/ci.yml), [Desktop Packaging](.github/workflows/desktop-packaging.yml), [Release](.github/workflows/release.yml)

## CLI (`codex-py`)

```bash
# Проверка окружения и handshake SDK <-> App Server
codex-py doctor

# Неинтерактивное выполнение задачи (поддерживает --json, --provider, --model, --approval-policy, -o, -c)
codex-py exec "Опиши структуру репозитория" --provider ollama
codex-py exec "Проверь статус" --provider fake --json

# Интерактивный терминальный чат (Textual TUI)
codex-py chat --cwd . --provider ollama
# Подключение TUI к удалённому WebSocket App Server
codex-py chat --remote ws://127.0.0.1:8765 --token <BEARER_TOKEN>

# Read-only код-ревью текущих изменений или diff относительно ветки
codex-py review --base main --provider ollama

# Управление сохранёнными тредами
codex-py threads
codex-py threads --all --query "refactor"
codex-py resume <thread_id>
codex-py resume <thread_id> "Добавь unit-тесты для последнего изменения"
codex-py fork <thread_id> --up-to-seq 10 --title "Экспериментальная ветка"

# Headless JSON-RPC 2.0 App Server (stdio или WebSocket)
codex-py app-server --stdio
codex-py app-server --ws 127.0.0.1:8765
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

```bash
# Запуск с указанием каталога, провайдера и темы
codex-py-desktop --cwd . --provider ollama --theme dark

# Headless smoke-проверка инициализации виджетов
QT_QPA_PLATFORM=offscreen codex-py-desktop --smoke-exit

# Сборка автономного бандла (PyInstaller) со smoke-тестом и отчётом по размеру
pip install pyinstaller
python packaging/build_desktop.py --smoke-test --size-report dist/bundle-size-summary.md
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
uv run ruff check packages tests

# Строгая проверка типов (mypy --strict)
uv run mypy packages/codex-protocol/src packages/codex-core/src packages/codex-server/src packages/codex-sdk/src packages/codex-desktop/src

# Unit-, integration- и smoke-тесты (pytest)
QT_QPA_PLATFORM=offscreen uv run pytest tests/unit -q

# Проверка Rust-хелпера песочницы (на Windows запускает живые Win32-тесты)
cargo test --manifest-path native/codex-win-sandbox/Cargo.toml
```
