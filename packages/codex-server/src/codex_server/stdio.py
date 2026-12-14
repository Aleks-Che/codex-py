"""Cross-platform JSONL stdio transport loop for codex-server."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import sys
from typing import TextIO

from pydantic import ValidationError

from codex_protocol import RpcError, RpcNotification, RpcRequest, RpcResponse
from codex_server.server import CodexAppServer


def _configure_stream(stream: TextIO) -> None:
    if isinstance(stream, io.TextIOWrapper):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(encoding="utf-8", newline="\n")


def _write_sync(stream: TextIO, line: str) -> None:
    stream.write(line)
    stream.flush()


async def run_stdio_server(
    server: CodexAppServer,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> None:
    """Serve JSON-RPC 2.0 JSONL over stdin/stdout across Windows, macOS, and Linux."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    if stdin is None:
        _configure_stream(in_stream)
    if stdout is None:
        _configure_stream(out_stream)

    write_lock = asyncio.Lock()
    request_tasks: set[asyncio.Task[None]] = set()
    closing = False

    async def write_line(payload: str) -> None:
        if closing:
            return
        line = payload.replace("\r", "").replace("\n", "") + "\n"
        async with write_lock:
            if closing:
                return
            with contextlib.suppress(BrokenPipeError, OSError, ValueError):
                await asyncio.to_thread(_write_sync, out_stream, line)

    async def send_notification(notification: RpcNotification) -> None:
        await write_line(notification.model_dump_json())

    async def dispatch_request(request: RpcRequest) -> None:
        response = await server.handle_request(request)
        await write_line(response.model_dump_json(exclude_none=True))

    def on_request_done(task: asyncio.Task[None]) -> None:
        request_tasks.discard(task)
        if not task.cancelled():
            _ = task.exception()

    server.set_notification_sink(send_notification)

    try:
        while True:
            try:
                raw_line = await asyncio.to_thread(in_stream.readline)
            except (OSError, ValueError):
                break

            if raw_line == "":
                # Client closed stdin (EOF) -> fail-closed shutdown.
                break

            stripped = raw_line.strip()
            if not stripped:
                continue

            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                continue

            if not isinstance(payload, dict):
                continue

            has_id = "id" in payload and payload["id"] is not None
            has_method = "method" in payload

            if has_id and has_method:
                try:
                    request = RpcRequest.model_validate(payload)
                except ValidationError as exc:
                    raw_id = payload["id"]
                    if isinstance(raw_id, (int, str)):
                        err_resp = RpcResponse(
                            id=raw_id,
                            error=RpcError(code=-32600, message=f"Invalid Request: {exc}"),
                        )
                        await write_line(err_resp.model_dump_json(exclude_none=True))
                    continue

                task = asyncio.create_task(dispatch_request(request))
                request_tasks.add(task)
                task.add_done_callback(on_request_done)
            elif has_method and not has_id:
                try:
                    notification = RpcNotification.model_validate(payload)
                except ValidationError:
                    continue
                await server.handle_notification(notification)
    finally:
        closing = True
        server.set_notification_sink(None)
        pending = list(request_tasks)
        for task in pending:
            if not task.done():
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        request_tasks.clear()
        await server.shutdown()
