"""codex-desktop: Native PySide6 desktop client for codex-py."""

from __future__ import annotations

from codex_desktop.controller import DesktopBackendController
from codex_desktop.i18n import (
    SUPPORTED_LANGUAGES,
    Language,
    get_language,
    set_language,
    tr,
)
from codex_desktop.main import main
from codex_desktop.window import CodexMainWindow

__all__ = [
    "SUPPORTED_LANGUAGES",
    "CodexMainWindow",
    "DesktopBackendController",
    "Language",
    "get_language",
    "main",
    "set_language",
    "tr",
]
