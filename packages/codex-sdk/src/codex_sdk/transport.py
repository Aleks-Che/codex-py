"""Transport abstractions for codex-sdk (InProcess, Stdio, WebSocket)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from pydantic import ValidationError
from websockets.asyncio.client import ClientConnection
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

from codex_protocol import RequestId, RpcError, RpcNotification, RpcRequest, RpcResponse

NotificationHandler = Callable[[RpcNotification], Awaitable[None]]
RequestHandler = Callable[[RpcRequest], Awaitable[RpcResponse]]

_STDIO_STREAM_LIMIT = 16 * 1024 * 1024  # 16 MiB per JSONL line


class Transport(Protocol):
    """Low-level bidirectional JSON-RPC transport."""

    def set_notification_handler(self, handler: NotificationHandler | None) -> None: ...

    def set_request_handler(self, handler: RequestHandler | None) -> None: ...

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def send_request(self, request: RpcRequest) -> RpcResponse: ...

    async def send_notification(self, notification: RpcNotification) -> None: ...


class InProcessTransport:
    """Zero-overhead in-process transport directly driving CodexAppServer."""

    def __init__(self, server: Any) -> None:
        self._server = server
        self._connected = False
        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    async def _on_server_notification(self, notification: RpcNotification) -> None:
        handler = self._notification_handler
        if self._connected and handler is not None:
            await handler(notification)

    async def _dispatch_server_request(self, request: RpcRequest) -> RpcResponse:
        handler = self._request_handler
        if not self._connected or handler is None:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32000, message="No client request handler registered"),
            )
        try:
            return await handler(request)
        except Exception as exc:
            return RpcResponse(
                id=request.id,
                error=RpcError(code=-32603, message=str(exc)),
            )

    async def connect(self) -> None:
        self._connected = True
        if hasattr(self._server, "set_notification_sink"):
            self._server.set_notification_sink(self._on_server_notification)
        if hasattr(self._server, "set_request_sink"):
            self._server.set_request_sink(self._dispatch_server_request)

    async def close(self) -> None:
        self._connected = False
        if hasattr(self._server, "set_request_sink"):
            self._server.set_request_sink(None)
        if hasattr(self._server, "set_notification_sink"):
            self._server.set_notification_sink(None)
        if hasattr(self._server, "shutdown"):
            await self._server.shutdown()

    async def send_request(self, request: RpcRequest) -> RpcResponse:
        if not self._connected:
            raise RuntimeError("Transport is not connected")
        response: RpcResponse = await self._server.handle_request(request)
        return response

    async def send_notification(self, notification: RpcNotification) -> None:
        if not self._connected:
            raise RuntimeError("Transport is not connected")
        await self._server.handle_notification(notification)


class StdioTransport:
    """Cross-platform JSONL stdio transport spawning `python -m codex_server`."""

    def __init__(
        self,
        command: list[str] | None = None,
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        *,
        request_timeout: float | None = 30.0,
    ) -> None:
        self._command: list[str] = (
            list(command) if command is not None else [sys.executable, "-m", "codex_server"]
        )
        self._env = dict(env) if env is not None else None
        self._cwd = cwd
        self._request_timeout = request_timeout

        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._server_request_tasks: set[asyncio.Task[None]] = set()
        self._stderr_tail: deque[str] = deque(maxlen=50)
        self._pending: dict[RequestId, asyncio.Future[RpcResponse]] = {}
        self._write_lock = asyncio.Lock()
        self._closed = False

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    async def connect(self) -> None:
        if self._proc is not None and self._proc.returncode is None:
            return

        self._closed = False
        self._stderr_tail.clear()

        proc_env = dict(os.environ)
        proc_env.setdefault("PYTHONUTF8", "1")
        if self._env is not None:
            proc_env.update(self._env)

        extra_kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            extra_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        self._proc = await asyncio.create_subprocess_exec(
            *self._command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=proc_env,
            cwd=self._cwd,
            limit=_STDIO_STREAM_LIMIT,
            **extra_kwargs,
        )
        self._reader_task = asyncio.create_task(self._read_loop())
        self._stderr_task = asyncio.create_task(self._drain_stderr())

    async def close(self) -> None:
        self._closed = True
        proc = self._proc
        reader_task = self._reader_task
        stderr_task = self._stderr_task
        self._proc = None
        self._reader_task = None
        self._stderr_task = None

        if proc is not None:
            if proc.stdin is not None:
                with contextlib.suppress(Exception):
                    proc.stdin.close()
                with contextlib.suppress(Exception):
                    await proc.stdin.wait_closed()

            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError):
                        proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except TimeoutError:
                        with contextlib.suppress(ProcessLookupError):
                            proc.kill()
                        with contextlib.suppress(Exception):
                            await proc.wait()

        for task in (reader_task, stderr_task, *list(self._server_request_tasks)):
            if task is not None:
                if not task.done():
                    task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        self._server_request_tasks.clear()

        self._fail_pending(ConnectionError("StdioTransport closed"))

    async def send_request(
        self,
        request: RpcRequest,
        *,
        timeout: float | None = None,
    ) -> RpcResponse:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None:
            raise RuntimeError("StdioTransport is not connected")

        loop = asyncio.get_running_loop()
        future: asyncio.Future[RpcResponse] = loop.create_future()
        self._pending[request.id] = future

        try:
            await self._write_line(request.model_dump_json())
        except BaseException:
            self._pending.pop(request.id, None)
            raise

        effective_timeout = self._request_timeout if timeout is None else timeout
        try:
            if effective_timeout is not None:
                return await asyncio.wait_for(future, timeout=effective_timeout)
            return await future
        except BaseException:
            self._pending.pop(request.id, None)
            raise

    async def send_notification(self, notification: RpcNotification) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None:
            raise RuntimeError("StdioTransport is not connected")
        await self._write_line(notification.model_dump_json())

    async def _write_line(self, payload: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None:
            raise RuntimeError("StdioTransport is not connected")
        data = (payload.replace("\r", "").replace("\n", "") + "\n").encode("utf-8")
        async with self._write_lock:
            proc.stdin.write(data)
            await proc.stdin.drain()

    async def _drain_stderr(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            while True:
                raw = await proc.stderr.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").rstrip()
                if text:
                    self._stderr_tail.append(text)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    def _on_server_request_done(self, task: asyncio.Task[None]) -> None:
        self._server_request_tasks.discard(task)
        if not task.cancelled():
            _ = task.exception()

    async def _handle_server_request(self, request: RpcRequest) -> None:
        handler = self._request_handler
        if handler is None:
            response = RpcResponse(
                id=request.id,
                error=RpcError(
                    code=-32601,
                    message=f"No handler for server request: {request.method}",
                ),
            )
        else:
            try:
                response = await handler(request)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                response = RpcResponse(
                    id=request.id,
                    error=RpcError(code=-32603, message=str(exc)),
                )

        if self._closed:
            return
        with contextlib.suppress(RuntimeError, BrokenPipeError, ConnectionResetError, OSError):
            await self._write_line(response.model_dump_json(exclude_none=True))

    async def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                raw = await proc.stdout.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    payload = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue

                has_id = "id" in payload and payload["id"] is not None
                has_method = "method" in payload and payload["method"] is not None

                if has_id and has_method:
                    try:
                        server_request = RpcRequest.model_validate(payload)
                    except ValidationError:
                        continue
                    task = asyncio.create_task(self._handle_server_request(server_request))
                    self._server_request_tasks.add(task)
                    task.add_done_callback(self._on_server_request_done)
                elif has_id and not has_method:
                    try:
                        response = RpcResponse.model_validate(payload)
                    except ValidationError:
                        continue
                    future = self._pending.pop(response.id, None)
                    if future is not None and not future.done():
                        future.set_result(response)
                elif has_method and not has_id:
                    try:
                        notification = RpcNotification.model_validate(payload)
                    except ValidationError:
                        continue
                    handler = self._notification_handler
                    if handler is not None:
                        with contextlib.suppress(Exception):
                            await handler(notification)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail_pending(ConnectionError(f"StdioTransport read loop failed: {exc}"))
        finally:
            if not self._closed:
                stderr_hint = "\n".join(self._stderr_tail)
                msg = "StdioTransport server process exited unexpectedly"
                if stderr_hint:
                    msg = f"{msg}:\n{stderr_hint}"
                self._fail_pending(ConnectionError(msg))

    def _fail_pending(self, exc: BaseException) -> None:
        pending = list(self._pending.values())
        self._pending.clear()
        for future in pending:
            if not future.done():
                future.set_exception(exc)


class WebSocketTransport:
    """Bidirectional JSON-RPC 2.0 transport over an authenticated WebSocket."""

    def __init__(
        self,
        url: str,
        *,
        token: str = "",
        request_timeout: float | None = 30.0,
    ) -> None:
        self._url = url
        self._token = token
        self._request_timeout = request_timeout

        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._ws: ClientConnection | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._server_request_tasks: set[asyncio.Task[None]] = set()
        self._pending: dict[RequestId, asyncio.Future[RpcResponse]] = {}
        self._write_lock: asyncio.Lock | None = None
        self._closed = False

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    async def connect(self) -> None:
        if self._ws is not None and not self._closed:
            return
        self._closed = False
        self._write_lock = asyncio.Lock()
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else None
        self._ws = await ws_connect(
            self._url,
            additional_headers=headers,
            max_size=_STDIO_STREAM_LIMIT,
        )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
        self._closed = True
        ws = self._ws
        reader_task = self._reader_task
        self._ws = None
        self._reader_task = None

        if ws is not None:
            with contextlib.suppress(Exception):
                await ws.close()

        for task in (reader_task, *list(self._server_request_tasks)):
            if task is not None:
                if not task.done():
                    task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        self._server_request_tasks.clear()
        self._fail_pending(ConnectionError("WebSocketTransport closed"))

    async def send_request(
        self,
        request: RpcRequest,
        *,
        timeout: float | None = None,
    ) -> RpcResponse:
        if self._ws is None or self._closed:
            raise RuntimeError("WebSocketTransport is not connected")

        loop = asyncio.get_running_loop()
        future: asyncio.Future[RpcResponse] = loop.create_future()
        self._pending[request.id] = future

        try:
            await self._write_text(request.model_dump_json())
        except BaseException:
            self._pending.pop(request.id, None)
            raise

        effective_timeout = self._request_timeout if timeout is None else timeout
        try:
            if effective_timeout is not None:
                return await asyncio.wait_for(future, timeout=effective_timeout)
            return await future
        except BaseException:
            self._pending.pop(request.id, None)
            raise

    async def send_notification(self, notification: RpcNotification) -> None:
        if self._ws is None or self._closed:
            raise RuntimeError("WebSocketTransport is not connected")
        await self._write_text(notification.model_dump_json())

    async def _write_text(self, payload: str) -> None:
        ws = self._ws
        if ws is None or self._closed:
            raise RuntimeError("WebSocketTransport is not connected")
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        async with self._write_lock:
            await ws.send(payload)

    def _on_server_request_done(self, task: asyncio.Task[None]) -> None:
        self._server_request_tasks.discard(task)
        if not task.cancelled():
            _ = task.exception()

    async def _handle_server_request(self, request: RpcRequest) -> None:
        handler = self._request_handler
        if handler is None:
            response = RpcResponse(
                id=request.id,
                error=RpcError(
                    code=-32601,
                    message=f"No handler for server request: {request.method}",
                ),
            )
        else:
            try:
                response = await handler(request)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                response = RpcResponse(
                    id=request.id,
                    error=RpcError(code=-32603, message=str(exc)),
                )

        if self._closed:
            return
        with contextlib.suppress(RuntimeError, ConnectionClosed, OSError):
            await self._write_text(response.model_dump_json(exclude_none=True))

    async def _read_loop(self) -> None:
        ws = self._ws
        if ws is None:
            return
        try:
            async for raw in ws:
                text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
                stripped = text.strip()
                if not stripped:
                    continue
                try:
                    payload = json.loads(stripped)
                except json.JSONDecodeError:
                    continue
                if not isinstance(payload, dict):
                    continue

                has_id = "id" in payload and payload["id"] is not None
                has_method = "method" in payload and payload["method"] is not None

                if has_id and has_method:
                    try:
                        server_request = RpcRequest.model_validate(payload)
                    except ValidationError:
                        continue
                    task = asyncio.create_task(self._handle_server_request(server_request))
                    self._server_request_tasks.add(task)
                    task.add_done_callback(self._on_server_request_done)
                elif has_id and not has_method:
                    try:
                        response = RpcResponse.model_validate(payload)
                    except ValidationError:
                        continue
                    future = self._pending.pop(response.id, None)
                    if future is not None and not future.done():
                        future.set_result(response)
                elif has_method and not has_id:
                    try:
                        notification = RpcNotification.model_validate(payload)
                    except ValidationError:
                        continue
                    handler = self._notification_handler
                    if handler is not None:
                        with contextlib.suppress(Exception):
                            await handler(notification)
        except asyncio.CancelledError:
            raise
        except ConnectionClosed as exc:
            if not self._closed:
                self._fail_pending(ConnectionError(f"WebSocket connection closed: {exc}"))
        except Exception as exc:
            if not self._closed:
                self._fail_pending(ConnectionError(f"WebSocketTransport read loop failed: {exc}"))
        finally:
            if not self._closed:
                self._fail_pending(ConnectionError("WebSocket connection closed unexpectedly"))

    def _fail_pending(self, exc: BaseException) -> None:
        pending = list(self._pending.values())
        self._pending.clear()
        for future in pending:
            if not future.done():
                future.set_exception(exc)
