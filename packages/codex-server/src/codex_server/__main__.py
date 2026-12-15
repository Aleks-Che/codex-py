"""Entrypoint for running `python -m codex_server` over stdio or WebSocket."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import os
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from codex_core.config_loader import load_config
from codex_protocol import CodexConfig
from codex_server.server import CodexAppServer
from codex_server.stdio import run_stdio_server
from codex_server.websocket import WebSocketAppServer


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


def _parse_ws_address(raw: str) -> tuple[str, int]:
    """Parse `<host>:<port>` (supporting IPv6 `[host]:port` and `:port`)."""
    value = raw.strip()
    if value.startswith("["):
        closing = value.find("]")
        if closing == -1 or closing + 1 >= len(value) or value[closing + 1] != ":":
            raise ValueError(f"Invalid --ws address (expected [host]:port): {raw}")
        host = value[1:closing]
        port_str = value[closing + 2 :]
    else:
        host, sep, port_str = value.rpartition(":")
        if not sep:
            raise ValueError(f"Invalid --ws address (expected host:port): {raw}")
        host = host or "127.0.0.1"

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid --ws port: {port_str}") from exc
    if not (0 <= port <= 65535):
        raise ValueError(f"Invalid --ws port out of range: {port}")
    return host, port


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codex-server",
        description="Headless JSON-RPC 2.0 app-server for codex-py (stdio or WebSocket).",
    )
    parser.add_argument(
        "--ws",
        metavar="HOST:PORT",
        default=None,
        help="Serve over WebSocket at HOST:PORT instead of stdio (e.g. 127.0.0.1:8765).",
    )
    parser.add_argument(
        "--ws-token",
        metavar="TOKEN",
        default=None,
        help="Capability bearer token for WebSocket auth (random token generated if omitted).",
    )
    return parser


async def _run_websocket_server(
    server: CodexAppServer,
    *,
    host: str,
    port: int,
    token: str | None,
) -> None:
    ws_server = WebSocketAppServer(server, host=host, port=port, token=token)
    async with ws_server:
        print(
            json.dumps({"url": ws_server.url, "token": ws_server.token}),
            flush=True,
        )
        await ws_server.serve_forever()


def main(argv: Sequence[str] | None = None) -> None:
    args = _build_parser().parse_args(argv)
    codex_home = os.environ.get("CODEX_PY_HOME")
    if codex_home:
        os.environ["CODEX_PY_HOME"] = codex_home
    config = _load_server_config()
    server = CodexAppServer(config=config)

    if args.ws is not None:
        host, port = _parse_ws_address(args.ws)
        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(_run_websocket_server(server, host=host, port=port, token=args.ws_token))
        return

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(run_stdio_server(server))


if __name__ == "__main__":
    main()
