"""Transport abstractions for codex-sdk (InProcess, Stdio, WebSocket)."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import subprocess
import sys
from collections import deque
from collections.abc import Awaitable, Callable
from typing import Any, Protocol

from websockets.asyncio.client import ClientConnection
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import ConnectionClosed

from codex_protocol import (
    RequestId,
    RpcEnvelopeError,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    parse_rpc_envelope,
)

logger = logging.getLogger(__name__)

NotificationHandler = Callable[[RpcNotification], Awaitable[None]]
RequestHandler = Callable[[RpcRequest], Awaitable[RpcResponse]]
DisconnectHandler = Callable[[BaseException | None], Any]

_STDIO_STREAM_LIMIT = 16 * 1024 * 1024  # 16 MiB per JSONL line


class Transport(Protocol):
    """Low-level bidirectional JSON-RPC transport."""

    def set_notification_handler(self, handler: NotificationHandler | None) -> None: ...

    def set_request_handler(self, handler: RequestHandler | None) -> None: ...

    def set_disconnect_handler(self, handler: DisconnectHandler | None) -> None: ...

    async def connect(self) -> None: ...

    async def close(self) -> None: ...

    async def send_request(self, request: RpcRequest) -> RpcResponse: ...

    async def send_notification(self, notification: RpcNotification) -> None: ...


async def _await_disconnect_callback(coro: Awaitable[Any]) -> None:
    try:
        await coro
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Async transport disconnect handler failed")


def _invoke_disconnect_handler(
    handler: DisconnectHandler | None,
    exc: BaseException | None,
    tasks: set[asyncio.Task[None]],
) -> None:
    if handler is None:
        return
    try:
        result = handler(exc)
        if inspect.isawaitable(result):
            task = asyncio.create_task(_await_disconnect_callback(result))
            tasks.add(task)

            def _cleanup(done: asyncio.Task[None]) -> None:
                tasks.discard(done)
                if not done.cancelled():
                    _ = done.exception()

            task.add_done_callback(_cleanup)
    except Exception:
        logger.exception("Transport disconnect handler failed")


class InProcessTransport:
    """Zero-overhead in-process transport directly driving CodexAppServer."""

    def __init__(
        self,
        server: Any,
        *,
        on_disconnect: DisconnectHandler | None = None,
    ) -> None:
        self._server = server
        self._connected = False
        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._disconnect_handler: DisconnectHandler | None = on_disconnect
        self._disconnect_notified = False
        self._disconnect_tasks: set[asyncio.Task[None]] = set()

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    def set_disconnect_handler(self, handler: DisconnectHandler | None) -> None:
        self._disconnect_handler = handler

    def _notify_disconnect(self, exc: BaseException | None) -> None:
        if self._disconnect_notified:
            return
        self._disconnect_notified = True
        _invoke_disconnect_handler(self._disconnect_handler, exc, self._disconnect_tasks)

    async def _on_server_notification(self, notification: RpcNotification) -> None:
        handler = self._notification_handler
        if self._connected and handler is not None:
            try:
                await handler(notification)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("InProcessTransport notification handler failed")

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
        self._disconnect_notified = False
        if hasattr(self._server, "set_notification_sink"):
            self._server.set_notification_sink(self._on_server_notification)
        if hasattr(self._server, "set_request_sink"):
            self._server.set_request_sink(self._dispatch_server_request)

    async def close(self) -> None:
        was_connected = self._connected
        self._connected = False
        if was_connected:
            self._notify_disconnect(ConnectionError("InProcessTransport closed"))
        if hasattr(self._server, "set_request_sink"):
            self._server.set_request_sink(None)
        if hasattr(self._server, "set_notification_sink"):
            self._server.set_notification_sink(None)
        if hasattr(self._server, "shutdown"):
            await self._server.shutdown()
        for task in list(self._disconnect_tasks):
            if not task.done():
                task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._disconnect_tasks.clear()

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
        on_disconnect: DisconnectHandler | None = None,
    ) -> None:
        self._command: list[str] = (
            list(command) if command is not None else [sys.executable, "-m", "codex_server"]
        )
        self._env = dict(env) if env is not None else None
        self._cwd = cwd
        self._request_timeout = request_timeout

        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._disconnect_handler: DisconnectHandler | None = on_disconnect
        self._disconnect_notified = False
        self._disconnect_tasks: set[asyncio.Task[None]] = set()
        self._proc: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._server_request_tasks: set[asyncio.Task[None]] = set()
        self._stderr_tail: deque[str] = deque(maxlen=50)
        self._pending: dict[RequestId, asyncio.Future[RpcResponse]] = {}
        self._write_lock = asyncio.Lock()
        self._close_task: asyncio.Task[None] | None = None
        self._closed = False

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    def set_disconnect_handler(self, handler: DisconnectHandler | None) -> None:
        self._disconnect_handler = handler

    def _notify_disconnect(self, exc: BaseException | None) -> None:
        if self._disconnect_notified:
            return
        self._disconnect_notified = True
        _invoke_disconnect_handler(self._disconnect_handler, exc, self._disconnect_tasks)

    async def connect(self) -> None:
        if self._close_task is not None and not self._close_task.done():
            await asyncio.shield(self._close_task)
        if self._proc is not None and self._proc.returncode is None:
            return

        self._closed = False
        self._disconnect_notified = False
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

    def _emergency_close_sync(self) -> None:
        """Best-effort synchronous cleanup when shutdown cannot be awaited."""
        proc = self._proc
        if proc is not None:
            if proc.stdin is not None:
                with contextlib.suppress(Exception):
                    proc.stdin.close()
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.terminate()
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.kill()
            transport = getattr(proc, "_transport", None)
            if transport is not None:
                with contextlib.suppress(Exception):
                    transport.close()
        for task in (
            self._reader_task,
            self._stderr_task,
            *list(self._server_request_tasks),
            *list(self._disconnect_tasks),
        ):
            if task is not None and not task.done():
                task.cancel()
        self._server_request_tasks.clear()
        self._disconnect_tasks.clear()
        self._fail_pending(ConnectionError("StdioTransport closed"))
        self._proc = None
        self._reader_task = None
        self._stderr_task = None

    async def _close_impl(self, *, was_open: bool) -> None:
        proc = self._proc
        reader_task = self._reader_task
        stderr_task = self._stderr_task
        try:
            if proc is not None:
                if proc.stdin is not None:
                    with contextlib.suppress(Exception):
                        proc.stdin.close()
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(proc.stdin.wait_closed(), timeout=1.0)

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=3.0)
                    except TimeoutError:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.terminate()
                        try:
                            await asyncio.wait_for(proc.wait(), timeout=2.0)
                        except TimeoutError:
                            with contextlib.suppress(ProcessLookupError, OSError):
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

            if proc is not None:
                transport = getattr(proc, "_transport", None)
                if transport is not None:
                    with contextlib.suppress(Exception):
                        transport.close()
                    await asyncio.sleep(0)

            close_err = ConnectionError("StdioTransport closed")
            self._fail_pending(close_err)
            if was_open:
                self._notify_disconnect(close_err)
            for task in list(self._disconnect_tasks):
                if not task.done():
                    task.cancel()
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            self._disconnect_tasks.clear()
        except asyncio.CancelledError:
            self._emergency_close_sync()
            raise
        finally:
            if self._proc is proc:
                if proc is not None:
                    if proc.returncode is None:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.kill()
                    transport = getattr(proc, "_transport", None)
                    if transport is not None:
                        with contextlib.suppress(Exception):
                            transport.close()
                self._proc = None
            if self._reader_task is reader_task:
                self._reader_task = None
            if self._stderr_task is stderr_task:
                self._stderr_task = None

    async def close(self) -> None:
        if self._close_task is not None:
            if not self._close_task.done():
                await asyncio.shield(self._close_task)
            return

        if (
            self._proc is None
            and self._reader_task is None
            and self._stderr_task is None
            and not self._server_request_tasks
            and not self._pending
            and not self._disconnect_tasks
        ):
            self._closed = True
            return

        was_open = not self._closed and self._proc is not None
        self._closed = True

        try:
            task = asyncio.create_task(self._close_impl(was_open=was_open))
        except RuntimeError:
            self._emergency_close_sync()
            return

        self._close_task = task

        def _clear_close_task(done: asyncio.Task[None]) -> None:
            if self._close_task is done:
                self._close_task = None
            if not done.cancelled():
                with contextlib.suppress(Exception):
                    _ = done.exception()

        task.add_done_callback(_clear_close_task)
        await asyncio.shield(task)

    async def send_request(
        self,
        request: RpcRequest,
        *,
        timeout: float | None = None,
    ) -> RpcResponse:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None or self._closed:
            raise RuntimeError("StdioTransport is not connected")

        effective_timeout = self._request_timeout if timeout is None else timeout
        if effective_timeout is not None and effective_timeout <= 0:
            raise TimeoutError("StdioTransport request timed out")

        loop = asyncio.get_running_loop()
        deadline = loop.time() + effective_timeout if effective_timeout is not None else None
        future: asyncio.Future[RpcResponse] = loop.create_future()
        self._pending[request.id] = future

        try:
            async with asyncio.timeout_at(deadline):
                await self._write_line(request.model_dump_json())
                return await future
        except BaseException:
            self._pending.pop(request.id, None)
            raise

    async def send_notification(self, notification: RpcNotification) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None or self._closed:
            raise RuntimeError("StdioTransport is not connected")
        await self._write_line(notification.model_dump_json())

    async def _write_line(self, payload: str) -> None:
        data = (payload.replace("\r", "").replace("\n", "") + "\n").encode("utf-8")
        async with self._write_lock:
            proc = self._proc
            if proc is None or proc.stdin is None or self._closed:
                raise RuntimeError("StdioTransport is not connected")
            try:
                proc.stdin.write(data)
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                if not self._closed:
                    err = ConnectionError(f"StdioTransport write failed: {exc}")
                    self._fail_pending(err)
                    self._notify_disconnect(err)
                raise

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
            await self._write_line(response.model_dump_rpc_json())

    async def _read_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        disconnect_error: BaseException | None = None
        try:
            while True:
                raw = await proc.stdout.readline()
                if not raw:
                    break
                text = raw.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    envelope = parse_rpc_envelope(text)
                except RpcEnvelopeError as exc:
                    logger.warning("Ignoring invalid JSON-RPC frame on stdio: %s", exc)
                    continue

                if isinstance(envelope, RpcRequest):
                    task = asyncio.create_task(self._handle_server_request(envelope))
                    self._server_request_tasks.add(task)
                    task.add_done_callback(self._on_server_request_done)
                elif isinstance(envelope, RpcResponse):
                    future = self._pending.pop(envelope.id, None)
                    if future is not None and not future.done():
                        future.set_result(envelope)
                elif isinstance(envelope, RpcNotification):
                    handler = self._notification_handler
                    if handler is not None:
                        try:
                            await handler(envelope)
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            logger.exception("StdioTransport notification handler failed")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            disconnect_error = ConnectionError(f"StdioTransport read loop failed: {exc}")
        finally:
            if not self._closed:
                if disconnect_error is None:
                    stderr_hint = "\n".join(self._stderr_tail)
                    msg = "StdioTransport server process exited unexpectedly"
                    if stderr_hint:
                        msg = f"{msg}:\n{stderr_hint}"
                    disconnect_error = ConnectionError(msg)
                self._fail_pending(disconnect_error)
                self._notify_disconnect(disconnect_error)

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
        on_disconnect: DisconnectHandler | None = None,
    ) -> None:
        self._url = url
        self._token = token
        self._request_timeout = request_timeout

        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._disconnect_handler: DisconnectHandler | None = on_disconnect
        self._disconnect_notified = False
        self._disconnect_tasks: set[asyncio.Task[None]] = set()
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

    def set_disconnect_handler(self, handler: DisconnectHandler | None) -> None:
        self._disconnect_handler = handler

    def _notify_disconnect(self, exc: BaseException | None) -> None:
        if self._disconnect_notified:
            return
        self._disconnect_notified = True
        _invoke_disconnect_handler(self._disconnect_handler, exc, self._disconnect_tasks)

    async def connect(self) -> None:
        if self._ws is not None and not self._closed:
            return
        self._closed = False
        self._disconnect_notified = False
        self._write_lock = asyncio.Lock()
        headers = {"Authorization": f"Bearer {self._token}"} if self._token else None
        self._ws = await ws_connect(
            self._url,
            additional_headers=headers,
            max_size=_STDIO_STREAM_LIMIT,
        )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def close(self) -> None:
        was_open = not self._closed and self._ws is not None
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
        close_err = ConnectionError("WebSocketTransport closed")
        self._fail_pending(close_err)
        if was_open:
            self._notify_disconnect(close_err)
        for task in list(self._disconnect_tasks):
            if not task.done():
                task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        self._disconnect_tasks.clear()

    async def send_request(
        self,
        request: RpcRequest,
        *,
        timeout: float | None = None,
    ) -> RpcResponse:
        if self._ws is None or self._closed:
            raise RuntimeError("WebSocketTransport is not connected")

        effective_timeout = self._request_timeout if timeout is None else timeout
        if effective_timeout is not None and effective_timeout <= 0:
            raise TimeoutError("WebSocketTransport request timed out")

        loop = asyncio.get_running_loop()
        deadline = loop.time() + effective_timeout if effective_timeout is not None else None
        future: asyncio.Future[RpcResponse] = loop.create_future()
        self._pending[request.id] = future

        try:
            async with asyncio.timeout_at(deadline):
                await self._write_text(request.model_dump_json())
                return await future
        except BaseException:
            self._pending.pop(request.id, None)
            raise

    async def send_notification(self, notification: RpcNotification) -> None:
        if self._ws is None or self._closed:
            raise RuntimeError("WebSocketTransport is not connected")
        await self._write_text(notification.model_dump_json())

    async def _write_text(self, payload: str) -> None:
        if self._write_lock is None:
            self._write_lock = asyncio.Lock()
        async with self._write_lock:
            ws = self._ws
            if ws is None or self._closed:
                raise RuntimeError("WebSocketTransport is not connected")
            try:
                await ws.send(payload)
            except (ConnectionClosed, OSError) as exc:
                if not self._closed:
                    err = ConnectionError(f"WebSocketTransport write failed: {exc}")
                    self._fail_pending(err)
                    self._notify_disconnect(err)
                raise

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
            await self._write_text(response.model_dump_rpc_json())

    async def _read_loop(self) -> None:
        ws = self._ws
        if ws is None:
            return
        disconnect_error: BaseException | None = None
        try:
            async for raw in ws:
                text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else raw
                stripped = text.strip()
                if not stripped:
                    continue
                try:
                    envelope = parse_rpc_envelope(stripped)
                except RpcEnvelopeError as exc:
                    logger.warning("Ignoring invalid JSON-RPC frame on WebSocket: %s", exc)
                    continue

                if isinstance(envelope, RpcRequest):
                    task = asyncio.create_task(self._handle_server_request(envelope))
                    self._server_request_tasks.add(task)
                    task.add_done_callback(self._on_server_request_done)
                elif isinstance(envelope, RpcResponse):
                    future = self._pending.pop(envelope.id, None)
                    if future is not None and not future.done():
                        future.set_result(envelope)
                elif isinstance(envelope, RpcNotification):
                    handler = self._notification_handler
                    if handler is not None:
                        try:
                            await handler(envelope)
                        except asyncio.CancelledError:
                            raise
                        except Exception:
                            logger.exception("WebSocketTransport notification handler failed")
        except asyncio.CancelledError:
            raise
        except ConnectionClosed as exc:
            disconnect_error = ConnectionError(f"WebSocket connection closed: {exc}")
        except Exception as exc:
            disconnect_error = ConnectionError(f"WebSocketTransport read loop failed: {exc}")
        finally:
            if not self._closed:
                if disconnect_error is None:
                    disconnect_error = ConnectionError("WebSocket connection closed unexpectedly")
                self._fail_pending(disconnect_error)
                self._notify_disconnect(disconnect_error)

    def _fail_pending(self, exc: BaseException) -> None:
        pending = list(self._pending.values())
        self._pending.clear()
        for future in pending:
            if not future.done():
                future.set_exception(exc)
