# codex-py

Кроссплатформенный (Windows, macOS, Linux) Python-клон OpenAI Codex с архитектурой **Core-first / SDK-first**:

- `packages/codex-protocol` — общие Pydantic v2 схемы (JSON-RPC 2.0, `Thread`, `Turn`, `ThreadItem`, события, конфиг)
- `packages/codex-core` — асинхронное ядро агента (LLM провайдеры, инструменты, безопасность, персистентность)
- `packages/codex-server` — headless JSON-RPC 2.0 app-server daemon
- `packages/codex-sdk` — синхронный и асинхронный Python SDK (`InProcess` / `Stdio` / `WebSocket`)
- `packages/codex-cli` — отдельный CLI/TUI (`codex-py`)
- `packages/codex-desktop` — 100% Python Desktop App (`PySide6` + `qasync` + `QWebEngineView`)

## Документация

- [Архитектура](docs/architecture.md)
- [План разработки (Core-First Roadmap)](docs/roadmap.md)

## Быстрый старт (разработка)

```bash
# Установка зависимостей ядра, сервера, SDK и CLI (без тяжёлого Qt)
uv sync

# Установка вместе с Desktop GUI (PySide6 + QWebEngineView + qasync)
uv sync --extra desktop

# Проверка окружения и handshake SDK <-> App Server
uv run codex-py doctor

# Тесты, линтер и проверка типов
uv run pytest
uv run ruff check .
uv run mypy packages/codex-protocol packages/codex-core packages/codex-server packages/codex-sdk packages/codex-cli
```
