"""Cross-platform path helpers for codex-py state and configuration."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from codex_protocol import CodexConfig


def get_codex_home() -> Path:
    """Resolve CODEX_PY_HOME across Windows, macOS, and Linux."""
    env_override = os.environ.get("CODEX_PY_HOME")
    if env_override:
        return Path(env_override).expanduser().resolve()

    if sys.platform.startswith("linux"):
        xdg_data = os.environ.get("XDG_CONFIG_HOME")
        if xdg_data:
            return (Path(xdg_data) / "codex-py").expanduser().resolve()

    return (Path.home() / ".codex-py").resolve()


def get_app_dir() -> Path:
    """Resolve the codex-py application directory (packaged exe dir or workspace root)."""
    env_override = os.environ.get("CODEX_PY_APP_DIR")
    if env_override:
        return Path(env_override).expanduser().resolve()

    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent

    here = Path(__file__).resolve()
    for candidate in here.parents:
        if (candidate / "packages").is_dir() and (candidate / "pyproject.toml").is_file():
            return candidate
        if (candidate / "codex-desktop.bat").is_file():
            return candidate

    return Path.cwd().resolve()


def get_app_data_dir(app_dir: Path | None = None) -> Path:
    """Return the dedicated ``.codex-py`` data directory inside the application folder."""
    base = app_dir.expanduser().resolve() if app_dir is not None else get_app_dir()
    return (base / ".codex-py").resolve()


def resolve_chat_storage_root(
    config: CodexConfig | None = None,
    *,
    home: Path | None = None,
    app_dir: Path | None = None,
) -> Path:
    """Resolve the active chat storage root directory from ``config``.

    Precedence:
      1. ``config.chat_storage_in_app_dir == True`` -> ``<app_dir>/.codex-py``
      2. Non-empty ``config.chat_storage_dir`` -> ``Path(chat_storage_dir).expanduser().resolve()``
      3. Default -> ``home`` or ``get_codex_home()`` (``~/.codex-py``)
    """
    if config is not None:
        if config.chat_storage_in_app_dir:
            return get_app_data_dir(app_dir=app_dir)
        custom = (config.chat_storage_dir or "").strip()
        if custom:
            return Path(custom).expanduser().resolve()
    return (home.expanduser().resolve() if home is not None else get_codex_home())


def get_sessions_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "sessions"


def get_worktrees_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "worktrees"


def get_workflows_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "workflows"


def get_state_db_path(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "state.sqlite"
