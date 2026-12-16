#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

VENV_PYTHON="$SCRIPT_DIR/.venv/bin/python"

if [ ! -x "$VENV_PYTHON" ]; then
    echo "[codex-py] Error: .venv not found at '$VENV_PYTHON'." >&2
    echo "[codex-py] Create the virtual environment and install dependencies manually:" >&2
    echo "  python3 -m venv .venv" >&2
    echo "  source .venv/bin/activate" >&2
    echo "  pip install -r requirements.txt" >&2
    exit 1
fi

if ! "$VENV_PYTHON" -c "import PySide6, qasync, codex_desktop" >/dev/null 2>&1; then
    echo "[codex-py] Error: required desktop dependencies (PySide6, qasync, codex_desktop) are missing in .venv." >&2
    echo "[codex-py] Install them manually from your package index / Nexus using requirements.txt." >&2
    exit 1
fi

exec "$VENV_PYTHON" -m codex_desktop.main "$@"
