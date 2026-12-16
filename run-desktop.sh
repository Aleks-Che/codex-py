#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_DIR="$SCRIPT_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
VENV_PIP="$VENV_DIR/bin/pip"

if ! command -v python3 >/dev/null 2>&1; then
    echo "[codex-py] Error: python3 not found in PATH. Install Python 3.11+ first." >&2
    exit 1
fi

if [ ! -x "$VENV_PYTHON" ]; then
    echo "[codex-py] Virtual environment not found. Creating .venv with python3..."
    python3 -m venv "$VENV_DIR"
    "$VENV_PIP" install --upgrade pip || true
    echo "[codex-py] Installing dependencies from requirements.txt..."
    "$VENV_PIP" install -r "$SCRIPT_DIR/requirements.txt"
fi

if ! "$VENV_PYTHON" -c "import PySide6, qasync, codex_desktop" >/dev/null 2>&1; then
    echo "[codex-py] Installing missing desktop dependencies from requirements.txt..."
    "$VENV_PIP" install -r "$SCRIPT_DIR/requirements.txt"
fi

if [ "${1:-}" = "--smoke-exit" ]; then
    exec "$VENV_PYTHON" -m codex_desktop.main "$@"
fi

exec "$VENV_PYTHON" -m codex_desktop.main "$@"
