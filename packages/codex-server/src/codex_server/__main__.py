"""Entrypoint for running `python -m codex_server` over JSONL stdio."""

from __future__ import annotations

import asyncio
import contextlib
import os

from codex_server.server import CodexAppServer
from codex_server.stdio import run_stdio_server


def main() -> None:
    codex_home = os.environ.get("CODEX_PY_HOME")
    if codex_home:
        os.environ["CODEX_PY_HOME"] = codex_home
    server = CodexAppServer()
    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_stdio_server(server))


if __name__ == "__main__":
    main()
