"""codex-desktop: Native PySide6 desktop client for codex-py."""

from __future__ import annotations

from codex_desktop.controller import DesktopBackendController
from codex_desktop.main import main
from codex_desktop.window import CodexMainWindow

__all__ = [
    "CodexMainWindow",
    "DesktopBackendController",
    "main",
]
