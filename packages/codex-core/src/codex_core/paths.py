"""Cross-platform path helpers for codex-py state and configuration."""

from __future__ import annotations

import os
import sys
from pathlib import Path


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


def get_sessions_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "sessions"


def get_worktrees_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "worktrees"


def get_workflows_dir(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "workflows"


def get_state_db_path(home: Path | None = None) -> Path:
    return (home or get_codex_home()) / "state.sqlite"
