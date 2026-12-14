"""Entrypoint for running `python -m codex_server` over JSONL stdio."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
from typing import Any

from codex_core.config_loader import load_config
from codex_protocol import CodexConfig
from codex_server.server import CodexAppServer
from codex_server.stdio import run_stdio_server


def _load_server_config() -> CodexConfig | None:
    overrides_raw = os.environ.get("CODEX_PY_CONFIG_OVERRIDES")
    cwd_raw = os.environ.get("CODEX_PY_CWD")
    if not overrides_raw and not cwd_raw:
        return None

    cli_overrides: dict[str, Any] | None = None
    if overrides_raw:
        parsed = json.loads(overrides_raw)
        if not isinstance(parsed, dict):
            raise ValueError("CODEX_PY_CONFIG_OVERRIDES must be a JSON object")
        cli_overrides = parsed

    cwd = Path(cwd_raw) if cwd_raw else None
    loaded = load_config(cwd=cwd, cli_overrides=cli_overrides)
    return loaded.config


def main() -> None:
    codex_home = os.environ.get("CODEX_PY_HOME")
    if codex_home:
        os.environ["CODEX_PY_HOME"] = codex_home
    config = _load_server_config()
    server = CodexAppServer(config=config)
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_stdio_server(server))


if __name__ == "__main__":
    main()
