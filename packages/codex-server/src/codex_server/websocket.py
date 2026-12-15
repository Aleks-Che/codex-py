"""Authenticated WebSocket JSON-RPC 2.0 server with bounded backpressure."""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
from http import HTTPStatus
from types import TracebackType
from urllib.parse import parse_qs, urlsplit

from pydantic import ValidationError
from websockets.asyncio.server import Server, ServerConnection, serve
from websockets.exceptions import ConnectionClosed
from websockets.http11 import Request, Response

from codex_protocol import RequestId, RpcError, RpcNotification, RpcRequest, RpcResponse
from codex_server.server import BoundedEventQueue, CodexAppServer

_WS_MAX_MESSAGE_SIZE = 16 * 1024 * 1024  # 16 MiB per frame


class WebSocketAppServer:
    """WebSocket transport server wrapping CodexAppServer with bearer capability token auth."""

    def __init__(
        self,
        server: CodexAppServer,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        token: str | None = None,
        max_queue_size: int = 1024,
    ) -> None:
        self._server = server
        self._host = host
        self._port = port
        self._bound_port = port
        self._token = token if token is not None else secrets.token_urlsafe(24)
        self._max_queue_size = max_queue_size
        self._ws_server: Server | None = None
        self._conn_counter = 0
        self._active_conn_id = 0

    @property
    def server(self) -> CodexAppServer:
        return self._server

    @property
    def host(self) -> str:
        return self._host

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def token(self) -> str:
        return self._token

    @property
    def url(self) -> str:
        host_fmt = f"[{self._host}]" if ":" in self._host else self._host
        return f"ws://{host_fmt}:{self._bound_port}"

    @property
    def http_url(self) -> str:
        host_fmt = f"[{self._host}]" if ":" in self._host else self._host
        return f"http://{host_fmt}:{self._bound_port}"

    def _is_authorized(self, request: Request) -> bool:
        auth_header = request.headers.get("Authorization")
        if isinstance(auth_header, str):
            scheme, _, credentials = auth_header.partition(" ")
            if (
                scheme.lower() == "bearer"
                and credentials
                and secrets.compare_digest(credentials.strip(), self._token)
            ):
                return True

        parsed = urlsplit(request.path)
        query_tokens = parse_qs(parsed.query).get("token", [])
        return bool(query_tokens and secrets.compare_digest(query_tokens[0], self._token))

    def _process_request(
        self,
        connection: ServerConnection,
        request: Request,
    ) -> Response | None:
        parsed = urlsplit(request.path)
        if parsed.path == "/healthz":
            return connection.respond(HTTPStatus.OK, "OK\n")
        if not self._is_authorized(request):
            return connection.respond(HTTPStatus.UNAUTHORIZED, "Unauthorized\n")
        return None

    async def start(self) -> WebSocketAppServer:
        """Bind and start serving WebSocket connections."""
        if self._ws_server is not None:
            return self
        ws_server = await serve(
            self._handle_connection,
            self._host,
            self._port,
            process_request=self._process_request,
            max_size=_WS_MAX_MESSAGE_SIZE,
        )
        self._ws_server = ws_server
        sockets = ws_server.sockets
        if sockets:
            self._bound_port = int(sockets[0].getsockname()[1])
        return self

    async def serve_forever(self) -> None:
        """Start if needed and serve until cancelled or closed."""
        if self._ws_server is None:
            await self.start()
        assert self._ws_server is not None
        await self._ws_server.serve_forever()

    async def close(self) -> None:
        """Stop accepting connections, close active sockets, and shut down the server."""
        ws_server = self._ws_server
        self._ws_server = None
        if ws_server is not None:
            ws_server.close()
            await ws_server.wait_closed()
        await self._server.shutdown()

    async def __aenter__(self) -> WebSocketAppServer:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def _handle_connection(self, ws: ServerConnection) -> None:
        self._conn_counter += 1
        conn_id = self._conn_counter
        self._active_conn_id = conn_id

        send_queue = BoundedEventQueue(max_size=self._max_queue_size)
        request_tasks: set[asyncio.Task[None]] = set()
        pending_client_responses: dict[RequestId, asyncio.Future[RpcResponse]] = {}
        closing = False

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

        async def writer_loop() -> None:
            try:
                while True:
                    item = await send_queue.get()
                    if item is None:
                        break
                    if isinstance(item, RpcResponse):
                        payload = item.model_dump_json(exclude_none=True)
                    else:
                        payload = item.model_dump_json()
                    await ws.send(payload)
            except (ConnectionClosed, OSError, asyncio.CancelledError):
                return

        async def send_notification(notification: RpcNotification) -> None:
            if closing:
                return
            await send_queue.put(notification)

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
                enqueued = await send_queue.put(request)
                if not enqueued or closing:
                    pending_client_responses.pop(request.id, None)
                    return RpcResponse(
                        id=request.id,
                        error=RpcError(code=-32000, message="Client disconnected"),
                    )
                return await fut
            finally:
                pending_client_responses.pop(request.id, None)

        async def dispatch_request(request: RpcRequest) -> None:
            response = await self._server.handle_request(request)
            if not closing:
                await send_queue.put(response)

        def on_request_done(task: asyncio.Task[None]) -> None:
            request_tasks.discard(task)
            if not task.cancelled():
                _ = task.exception()

        self._server.set_notification_sink(send_notification)
        self._server.set_request_sink(send_server_request)
        writer_task = asyncio.create_task(writer_loop())

        try:
            async for raw_message in ws:
                if isinstance(raw_message, bytes):
                    text = raw_message.decode("utf-8", errors="replace")
                else:
                    text = raw_message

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
                        request = RpcRequest.model_validate(payload)
                    except ValidationError as exc:
                        raw_id = payload["id"]
                        if isinstance(raw_id, (int, str)):
                            err_resp = RpcResponse(
                                id=raw_id,
                                error=RpcError(code=-32600, message=f"Invalid Request: {exc}"),
                            )
                            await send_queue.put(err_resp)
                        continue

                    task = asyncio.create_task(dispatch_request(request))
                    request_tasks.add(task)
                    task.add_done_callback(on_request_done)
                elif has_id and not has_method:
                    try:
                        response = RpcResponse.model_validate(payload)
                    except ValidationError:
                        continue
                    fut = pending_client_responses.pop(response.id, None)
                    if fut is not None and not fut.done():
                        fut.set_result(response)
                elif has_method and not has_id:
                    try:
                        notification = RpcNotification.model_validate(payload)
                    except ValidationError:
                        continue
                    await self._server.handle_notification(notification)
        except ConnectionClosed:
            pass
        finally:
            closing = True
            fail_pending_client_responses("Client disconnected")
            if self._active_conn_id == conn_id:
                self._server.cancel_pending_approvals()
                self._server.set_request_sink(None)
                self._server.set_notification_sink(None)

            await send_queue.close()
            if not writer_task.done():
                writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await writer_task

            pending = list(request_tasks)
            for task in pending:
                if not task.done():
                    task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
            request_tasks.clear()
