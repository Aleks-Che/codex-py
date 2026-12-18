"""Cross-platform JSONL stdio transport loop for codex-server."""

from __future__ import annotations

import asyncio
import contextlib
import io
import sys
from typing import TextIO

from codex_protocol import (
    RequestId,
    RpcEnvelopeError,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    parse_rpc_envelope,
)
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
    pending_client_responses: dict[RequestId, asyncio.Future[RpcResponse]] = {}
    closing = False

    async def write_line(payload: str) -> bool:
        if closing:
            return False
        line = payload.replace("\r", "").replace("\n", "") + "\n"
        async with write_lock:
            if closing:
                return False
            try:
                await asyncio.to_thread(_write_sync, out_stream, line)
            except (BrokenPipeError, OSError, ValueError):
                return False
            return True

    def fail_pending_client_responses(message: str) -> None:
        for req_id, fut in list(pending_client_responses.items()):
            pending_client_responses.pop(req_id, None)
            if not fut.done():
                fut.set_result(
                    RpcResponse(
                        id=req_id,
                        error=RpcError(code=-32000, message=message),
                    )
                )

    async def send_notification(notification: RpcNotification) -> None:
        await write_line(notification.model_dump_json())

    async def send_server_request(request: RpcRequest) -> RpcResponse:
        if closing:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32000, message="Client disconnected"),
            )
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[RpcResponse] = loop.create_future()
        pending_client_responses[request.id] = fut
        try:
            written = await write_line(request.model_dump_json())
            if not written:
                pending_client_responses.pop(request.id, None)
                return RpcResponse(
                    id=request.id,
                    error=RpcError(code=-32000, message="Client disconnected"),
                )
            if closing and not fut.done():
                pending_client_responses.pop(request.id, None)
                return RpcResponse(
                    id=request.id,
                    error=RpcError(code=-32000, message="Client disconnected"),
                )
            return await fut
        finally:
            pending_client_responses.pop(request.id, None)

    async def dispatch_request(request: RpcRequest) -> None:
        response = await server.handle_request(request)
        await write_line(response.model_dump_rpc_json())

    def on_request_done(task: asyncio.Task[None]) -> None:
        request_tasks.discard(task)
        if not task.cancelled():
            _ = task.exception()

    server.set_notification_sink(send_notification)
    server.set_request_sink(send_server_request)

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
                envelope = parse_rpc_envelope(stripped)
            except RpcEnvelopeError as exc:
                await write_line(exc.to_error_json())
                continue

            if isinstance(envelope, RpcRequest):
                task = asyncio.create_task(dispatch_request(envelope))
                request_tasks.add(task)
                task.add_done_callback(on_request_done)
            elif isinstance(envelope, RpcResponse):
                fut = pending_client_responses.pop(envelope.id, None)
                if fut is not None and not fut.done():
                    fut.set_result(envelope)
            elif isinstance(envelope, RpcNotification):
                await server.handle_notification(envelope)
    finally:
        closing = True
        fail_pending_client_responses("Client disconnected")
        server.set_request_sink(None)
        server.set_notification_sink(None)
        await server.shutdown()
        pending = list(request_tasks)
        for task in pending:
            if not task.done():
                task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        request_tasks.clear()
