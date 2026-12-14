"""PySide6 + qasync + QWebEngineView desktop application entry point (Phase 3)."""

from __future__ import annotations

import sys


def main() -> int:
    try:
        import PySide6  # noqa: F401
        import qasync  # noqa: F401
    except ImportError:
        print(
            "Desktop dependencies are not installed. Run: uv sync --extra desktop",
            file=sys.stderr,
        )
        return 1

    print("codex-desktop shell ready (GUI implementation starts in Phase 3).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
