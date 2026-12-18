"""Unit and integration tests for SDK reliability fixes (R4, R6, R7, F1, Med)."""

from __future__ import annotations

import asyncio
import json
import sys
import threading
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from websockets.asyncio.server import ServerConnection, serve

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    CodexConfig,
    InitializeResult,
    ItemDeltaEvent,
    ProtocolEvent,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    Turn,
    TurnCompletedEvent,
    TurnStartedEvent,
    TurnStatus,
    parse_rpc_envelope,
)
from codex_sdk import (
    AsyncCodex,
    Codex,
    InProcessTransport,
    RpcCallError,
    StdioTransport,
    WebSocketTransport,
)
from codex_sdk.transport import DisconnectHandler, NotificationHandler, RequestHandler
from codex_server import CodexAppServer, WebSocketAppServer


class _ScriptedProvider:
    """Deterministic async ModelProvider for SDK tests."""

    name = "scripted"

    def __init__(self, responses: list[list[ModelChunk]]) -> None:
        self._responses = list(responses)
        self._idx = 0

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort, output_schema
        chunks = self._responses[min(self._idx, len(self._responses) - 1)]
        self._idx += 1
        for chunk in chunks:
            yield chunk
            await asyncio.sleep(0)


def _make_app_server(tmp_path: Path, chunks: list[list[ModelChunk]]) -> CodexAppServer:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "rollouts")
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=_ScriptedProvider(chunks),
        store=store,
        config=cfg,
    )
    return CodexAppServer(engine=engine, config=cfg)


class _MockTransport:
    """Controllable mock transport implementing the Transport protocol."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self._notification_handler: NotificationHandler | None = None
        self._request_handler: RequestHandler | None = None
        self._disconnect_handler: DisconnectHandler | None = None
        self.connected = False
        self.close_calls = 0
        self.recorded_requests: list[RpcRequest] = []

    def set_notification_handler(self, handler: NotificationHandler | None) -> None:
        self._notification_handler = handler

    def set_request_handler(self, handler: RequestHandler | None) -> None:
        self._request_handler = handler

    def set_disconnect_handler(self, handler: DisconnectHandler | None) -> None:
        self._disconnect_handler = handler

    async def connect(self) -> None:
        self.connected = True

    async def close(self) -> None:
        self.connected = False
        self.close_calls += 1

    async def send_request(self, request: RpcRequest) -> RpcResponse:
        self.recorded_requests.append(request)
        result = self._handler(request, self)
        if asyncio.iscoroutine(result):
            result = await result
        assert isinstance(result, RpcResponse)
        return result

    async def send_notification(self, notification: RpcNotification) -> None:
        del notification

    async def emit_event(self, event: ProtocolEvent) -> None:
        if self._notification_handler is not None:
            await self._notification_handler(
                RpcNotification(method="event", params=event.model_dump(mode="json"))
            )

    def trigger_disconnect(self, exc: BaseException | None = None) -> None:
        if self._disconnect_handler is not None:
            self._disconnect_handler(exc)


# ---------------------------------------------------------------------------
# R4: Idempotency on SDK (already-terminal turn & concurrent subscribers)
# ---------------------------------------------------------------------------


async def test_r4_already_terminal_completed_turn_returns_immediately() -> None:
    """An idempotent turn/start returning an already-COMPLETED Turn must not hang."""
    completed_turn = Turn(
        id="turn_done_1",
        thread_id="thr_1",
        idempotency_key="idem-1",
        status=TurnStatus.COMPLETED,
        items=[AgentMessageItem(text="Cached final answer", phase="final_answer")],
    )

    def _handle(req: RpcRequest, _tr: _MockTransport) -> RpcResponse:
        if req.method == "initialize":
            return RpcResponse(id=req.id, result=InitializeResult().model_dump(mode="json"))
        if req.method == "turn/start":
            return RpcResponse(id=req.id, result={"turn": completed_turn.model_dump(mode="json")})
        return RpcResponse(id=req.id, error=RpcError(code=-32601, message="unknown"))

    transport = _MockTransport(_handle)
    async with AsyncCodex(transport) as client:
        handle = await asyncio.wait_for(
            client.turn_start("thr_1", "retry", idempotency_key="idem-1"),
            timeout=5.0,
        )
        result = await asyncio.wait_for(handle.wait(), timeout=5.0)
        assert isinstance(result, TurnCompletedEvent)
        assert result.turn_id == "turn_done_1"
        assert result.status == TurnStatus.COMPLETED
        assert result.final_response == "Cached final answer"

        # Stream on a fresh handle for the same terminal turn also finishes immediately.
        handle2 = await asyncio.wait_for(
            client.turn_start("thr_1", "retry", idempotency_key="idem-1"),
            timeout=5.0,
        )
        streamed = await asyncio.wait_for(
            _collect_stream(handle2),
            timeout=5.0,
        )
        assert len(streamed) == 1
        assert isinstance(streamed[0], TurnCompletedEvent)
        assert streamed[0].final_response == "Cached final answer"


async def test_r4_already_terminal_failed_turn_raises_immediately() -> None:
    """An idempotent turn/start returning an already-FAILED Turn must raise immediately."""
    failed_turn = Turn(
        id="turn_fail_1",
        thread_id="thr_1",
        idempotency_key="idem-fail",
        status=TurnStatus.FAILED,
        error="provider blew up",
    )

    def _handle(req: RpcRequest, _tr: _MockTransport) -> RpcResponse:
        if req.method == "initialize":
            return RpcResponse(id=req.id, result=InitializeResult().model_dump(mode="json"))
        if req.method == "turn/start":
            return RpcResponse(id=req.id, result={"turn": failed_turn.model_dump(mode="json")})
        return RpcResponse(id=req.id, error=RpcError(code=-32601, message="unknown"))

    transport = _MockTransport(_handle)
    async with AsyncCodex(transport) as client:
        handle = await asyncio.wait_for(
            client.turn_start("thr_1", "retry", idempotency_key="idem-fail"),
            timeout=5.0,
        )
        with pytest.raises(RuntimeError, match="provider blew up"):
            await asyncio.wait_for(handle.wait(), timeout=5.0)


async def test_r4_concurrent_idempotent_handles_both_receive_events_and_complete() -> None:
    """Two concurrent turn_start calls sharing a turn_id BOTH receive all events and complete."""
    running_turn = Turn(
        id="turn_shared_1",
        thread_id="thr_shared",
        idempotency_key="idem-concurrent",
        status=TurnStatus.RUNNING,
    )
    second_call_started = asyncio.Event()
    release_second_call = asyncio.Event()
    turn_start_count = 0

    async def _handle(req: RpcRequest, tr: _MockTransport) -> RpcResponse:
        nonlocal turn_start_count
        if req.method == "initialize":
            return RpcResponse(id=req.id, result=InitializeResult().model_dump(mode="json"))
        if req.method == "turn/start":
            turn_start_count += 1
            if turn_start_count == 1:
                # Wait until call 2 is also in flight so both requests overlap concurrently.
                await second_call_started.wait()
                await tr.emit_event(
                    TurnStartedEvent(seq=1, thread_id="thr_shared", turn_id="turn_shared_1")
                )
                return RpcResponse(id=req.id, result={"turn": running_turn.model_dump(mode="json")})
            second_call_started.set()
            await release_second_call.wait()
            return RpcResponse(id=req.id, result={"turn": running_turn.model_dump(mode="json")})
        return RpcResponse(id=req.id, error=RpcError(code=-32601, message="unknown"))

    transport = _MockTransport(_handle)
    async with AsyncCodex(transport) as client:
        t1 = asyncio.create_task(
            client.turn_start("thr_shared", "go", idempotency_key="idem-concurrent")
        )
        t2 = asyncio.create_task(
            client.turn_start("thr_shared", "go", idempotency_key="idem-concurrent")
        )

        await asyncio.wait_for(second_call_started.wait(), timeout=5.0)
        h1 = await asyncio.wait_for(t1, timeout=5.0)

        # Emit an event AFTER handle 1 registered, while handle 2 is still awaiting turn/start.
        await transport.emit_event(
            ItemDeltaEvent(
                seq=2,
                thread_id="thr_shared",
                turn_id="turn_shared_1",
                item_id="item_1",
                delta="hello ",
            )
        )
        release_second_call.set()
        h2 = await asyncio.wait_for(t2, timeout=5.0)

        # Emit live events AFTER both handles are registered.
        await transport.emit_event(
            ItemDeltaEvent(
                seq=3,
                thread_id="thr_shared",
                turn_id="turn_shared_1",
                item_id="item_1",
                delta="world",
            )
        )
        await transport.emit_event(
            TurnCompletedEvent(
                seq=4,
                thread_id="thr_shared",
                turn_id="turn_shared_1",
                status=TurnStatus.COMPLETED,
                final_response="hello world",
            )
        )

        events1, events2 = await asyncio.wait_for(
            asyncio.gather(_collect_stream(h1), _collect_stream(h2)),
            timeout=5.0,
        )
        assert [ev.seq for ev in events1] == [1, 2, 3, 4]
        assert [ev.seq for ev in events2] == [1, 2, 3, 4]

        done1, done2 = await asyncio.wait_for(
            asyncio.gather(h1.wait(), h2.wait()),
            timeout=5.0,
        )
        assert done1.final_response == "hello world"
        assert done2.final_response == "hello world"


# ---------------------------------------------------------------------------
# R6: Transport disconnect fails active TurnHandles with ConnectionError
# ---------------------------------------------------------------------------


_CRASHING_STDIO_SERVER = """
import json, sys, time

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    req_id = msg.get("id")
    if method == "initialize":
        resp = {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocol_version": "2.0.0",
                "rollout_schema_version": 1,
                "server_info": {"name": "crash-test", "version": "0.1.0"},
                "capabilities": {},
            },
        }
        sys.stdout.write(json.dumps(resp) + "\\n")
        sys.stdout.flush()
    elif method == "turn/start":
        turn = {
            "id": "turn_crash_1",
            "thread_id": msg["params"]["thread_id"],
            "status": "running",
        }
        resp = {"jsonrpc": "2.0", "id": req_id, "result": {"turn": turn}}
        sys.stdout.write(json.dumps(resp) + "\\n")
        notif = {
            "jsonrpc": "2.0",
            "method": "event",
            "params": {
                "type": "turn.started",
                "seq": 1,
                "thread_id": msg["params"]["thread_id"],
                "turn_id": "turn_crash_1",
            },
        }
        sys.stdout.write(json.dumps(notif) + "\\n")
        sys.stdout.flush()
        time.sleep(0.05)
        sys.stderr.write("simulated crash\\n")
        sys.stderr.flush()
        sys.exit(1)
"""


async def test_r6_stdio_crash_fails_active_handle_wait_and_stream() -> None:
    """When stdio server exits mid-turn, handle.wait() and handle.stream() raise ConnectionError."""
    # Test handle.wait()
    transport1 = StdioTransport(
        command=[sys.executable, "-u", "-c", _CRASHING_STDIO_SERVER],
        request_timeout=5.0,
    )
    async with AsyncCodex(transport1) as client1:
        handle1 = await asyncio.wait_for(client1.turn_start("thr_1", "crash me"), timeout=5.0)
        with pytest.raises(ConnectionError, match="StdioTransport"):
            await asyncio.wait_for(handle1.wait(), timeout=5.0)

    # Test handle.stream()
    transport2 = StdioTransport(
        command=[sys.executable, "-u", "-c", _CRASHING_STDIO_SERVER],
        request_timeout=5.0,
    )
    async with AsyncCodex(transport2) as client2:
        handle2 = await asyncio.wait_for(client2.turn_start("thr_2", "crash stream"), timeout=5.0)
        with pytest.raises(ConnectionError, match="StdioTransport"):
            await asyncio.wait_for(_collect_stream(handle2), timeout=5.0)


async def test_r6_websocket_drop_fails_active_handle_wait_and_stream() -> None:
    """When WebSocket drops mid-turn, handle.wait() and handle.stream() raise ConnectionError."""

    async def _ws_handler(ws: ServerConnection) -> None:
        async for raw in ws:
            text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
            msg = json.loads(text)
            method = msg.get("method")
            req_id = msg.get("id")
            if method == "initialize":
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": InitializeResult().model_dump(mode="json"),
                        }
                    )
                )
            elif method == "turn/start":
                thread_id = msg["params"]["thread_id"]
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "turn": Turn(
                                    id="turn_ws_drop",
                                    thread_id=thread_id,
                                    status=TurnStatus.RUNNING,
                                ).model_dump(mode="json")
                            },
                        }
                    )
                )
                await ws.send(
                    json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "event",
                            "params": TurnStartedEvent(
                                seq=1,
                                thread_id=thread_id,
                                turn_id="turn_ws_drop",
                            ).model_dump(mode="json"),
                        }
                    )
                )
                await asyncio.sleep(0.05)
                # Abruptly terminate the server side of the WebSocket!
                await ws.close(code=1011, reason="server dropped")
                return

    async with serve(_ws_handler, "127.0.0.1", 0) as ws_srv:
        sock = next(iter(ws_srv.sockets))
        port = int(sock.getsockname()[1])
        url = f"ws://127.0.0.1:{port}"

        # 1. Verify handle.wait() raises ConnectionError promptly
        async with AsyncCodex(WebSocketTransport(url, request_timeout=5.0)) as client1:
            handle1 = await asyncio.wait_for(client1.turn_start("thr_ws1", "drop"), timeout=5.0)
            with pytest.raises(ConnectionError, match="WebSocket"):
                await asyncio.wait_for(handle1.wait(), timeout=5.0)

        # 2. Verify handle.stream() raises ConnectionError promptly
        async with AsyncCodex(WebSocketTransport(url, request_timeout=5.0)) as client2:
            handle2 = await asyncio.wait_for(client2.turn_start("thr_ws2", "drop"), timeout=5.0)
            with pytest.raises(ConnectionError, match="WebSocket"):
                await asyncio.wait_for(_collect_stream(handle2), timeout=5.0)


# ---------------------------------------------------------------------------
# R7: Internal routing first + isolated ordered user callback dispatcher
# ---------------------------------------------------------------------------


async def test_r7_on_event_exception_does_not_hang_turn_handle(tmp_path: Path) -> None:
    """A user on_event callback raising on turn.completed must not block or hang TurnHandle."""
    workspace = tmp_path / "ws_r7_exc"
    workspace.mkdir()
    server = _make_app_server(
        tmp_path,
        [[ModelChunk(text_delta="done!", finish_reason="stop")]],
    )
    callback_calls = 0

    async def _exploding_on_event(event: ProtocolEvent) -> None:
        nonlocal callback_calls
        callback_calls += 1
        raise RuntimeError(f"boom on {event.type}")

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        transport = WebSocketTransport(ws_server.url, token=ws_server.token, request_timeout=5.0)
        async with AsyncCodex(transport, on_event=_exploding_on_event) as client:
            thread = await asyncio.wait_for(
                client.thread_start(cwd=str(workspace)),
                timeout=5.0,
            )
            handle = await asyncio.wait_for(client.turn_start(thread.id, "hi"), timeout=5.0)
            completed = await asyncio.wait_for(handle.wait(), timeout=5.0)
            assert completed.status == TurnStatus.COMPLETED
            assert completed.final_response == "done!"

    assert callback_calls >= 1


async def test_r7_on_event_reentrant_rpc_over_websocket_no_deadlock(tmp_path: Path) -> None:
    """An async on_event callback making a reentrant RPC call must NOT deadlock the reader."""
    workspace = tmp_path / "ws_r7_reentrant"
    workspace.mkdir()
    server = _make_app_server(
        tmp_path,
        [
            [
                ModelChunk(text_delta="chunk-1 "),
                ModelChunk(text_delta="chunk-2", finish_reason="stop"),
            ]
        ],
    )

    reentrant_done = asyncio.Event()
    listed_ids: list[str] = []
    seen_deltas: list[str] = []
    client_holder: list[AsyncCodex] = []

    async def _reentrant_on_event(event: ProtocolEvent) -> None:
        if isinstance(event, ItemDeltaEvent):
            seen_deltas.append(event.delta)
            if not reentrant_done.is_set():
                # Make a live RPC call from inside on_event!
                threads = await client_holder[0].thread_list()
                listed_ids.extend(t.id for t in threads)
                reentrant_done.set()

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        transport = WebSocketTransport(ws_server.url, token=ws_server.token, request_timeout=5.0)
        async with AsyncCodex(transport, on_event=_reentrant_on_event) as client:
            client_holder.append(client)
            thread = await asyncio.wait_for(
                client.thread_start(cwd=str(workspace), title="Reentrant Thread"),
                timeout=5.0,
            )
            completed = await asyncio.wait_for(
                client.run_turn(thread.id, "trigger reentrant rpc"),
                timeout=5.0,
            )
            assert completed.final_response == "chunk-1 chunk-2"
            await asyncio.wait_for(reentrant_done.wait(), timeout=5.0)

    assert thread.id in listed_ids
    assert seen_deltas == ["chunk-1 ", "chunk-2"]


# ---------------------------------------------------------------------------
# F1: approval_policy parameter forwarded on AsyncCodex and Codex
# ---------------------------------------------------------------------------


async def test_f1_approval_policy_forwarded_in_turn_start() -> None:
    """AsyncCodex.turn_start forwards approval_policy into TurnStartParams."""
    done_turn = Turn(
        id="turn_f1",
        thread_id="thr_f1",
        status=TurnStatus.COMPLETED,
        items=[AgentMessageItem(text="ok", phase="final_answer")],
    )

    def _handle(req: RpcRequest, _tr: _MockTransport) -> RpcResponse:
        if req.method == "initialize":
            return RpcResponse(id=req.id, result=InitializeResult().model_dump(mode="json"))
        if req.method == "turn/start":
            return RpcResponse(id=req.id, result={"turn": done_turn.model_dump(mode="json")})
        return RpcResponse(id=req.id, error=RpcError(code=-32601, message="unknown"))

    transport = _MockTransport(_handle)
    async with AsyncCodex(transport) as client:
        handle = await asyncio.wait_for(
            client.turn_start("thr_f1", "check policy", approval_policy=ApprovalPolicy.ON_REQUEST),
            timeout=5.0,
        )
        await asyncio.wait_for(handle.wait(), timeout=5.0)

    turn_reqs = [r for r in transport.recorded_requests if r.method == "turn/start"]
    assert len(turn_reqs) == 1
    assert turn_reqs[0].params["approval_policy"] == ApprovalPolicy.ON_REQUEST.value


def test_f1_sync_client_forwards_approval_policy() -> None:
    """Sync Codex.turn_start and run_turn forward approval_policy into TurnStartParams."""
    done_turn = Turn(
        id="turn_f1_sync",
        thread_id="thr_f1_sync",
        status=TurnStatus.COMPLETED,
        items=[AgentMessageItem(text="ok-sync", phase="final_answer")],
    )

    def _handle(req: RpcRequest, _tr: _MockTransport) -> RpcResponse:
        if req.method == "initialize":
            return RpcResponse(id=req.id, result=InitializeResult().model_dump(mode="json"))
        if req.method == "turn/start":
            return RpcResponse(id=req.id, result={"turn": done_turn.model_dump(mode="json")})
        return RpcResponse(id=req.id, error=RpcError(code=-32601, message="unknown"))

    transport = _MockTransport(_handle)
    with Codex(transport) as codex:
        done = codex.run_turn(
            "thr_f1_sync",
            "sync policy",
            approval_policy=ApprovalPolicy.NEVER,
        )
        assert done.final_response == "ok-sync"

    turn_reqs = [r for r in transport.recorded_requests if r.method == "turn/start"]
    assert len(turn_reqs) == 1
    assert turn_reqs[0].params["approval_policy"] == ApprovalPolicy.NEVER.value


# ---------------------------------------------------------------------------
# Med: Handshake cleanup, unified write+response deadline, sync reentrant cb
# ---------------------------------------------------------------------------


async def test_med_failed_handshake_closes_transport() -> None:
    """If initialize handshake fails, AsyncCodex.connect() must close the transport."""

    def _failing_init(req: RpcRequest, _tr: _MockTransport) -> RpcResponse:
        if req.method == "initialize":
            return RpcResponse(id=req.id, error=RpcError(code=-32000, message="handshake refused"))
        return RpcResponse(id=req.id, result={})

    transport = _MockTransport(_failing_init)
    client = AsyncCodex(transport)
    with pytest.raises(RpcCallError, match="handshake refused"):
        await asyncio.wait_for(client.connect(), timeout=5.0)
    assert transport.close_calls == 1
    assert not transport.connected

    # Also verify with a real StdioTransport whose subprocess exits immediately without responding.
    stdio_transport = StdioTransport(
        command=[sys.executable, "-c", "import sys; sys.exit(2)"],
        request_timeout=2.0,
    )
    stdio_client = AsyncCodex(stdio_transport)
    with pytest.raises((ConnectionError, TimeoutError, OSError)):
        await asyncio.wait_for(stdio_client.connect(), timeout=5.0)
    assert stdio_transport._proc is None
    assert stdio_transport._closed is True


_DELAYED_STDIO_SERVER = """
import json, sys, time

for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    msg = json.loads(line)
    # Verify outbound frames carry jsonrpc 2.0
    assert msg.get("jsonrpc") == "2.0", f"missing jsonrpc 2.0: {msg}"
    req_id = msg.get("id")
    if req_id is None:
        continue
    delay = float(msg.get("params", {}).get("delay", 0.0))
    if delay > 0:
        time.sleep(delay)
    resp = {"jsonrpc": "2.0", "id": req_id, "result": {"ok": True}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
"""


async def test_med_stdio_request_timeout_enforces_single_deadline_with_write_lock() -> None:
    """StdioTransport enforces a single monotonic deadline across write lock and response wait."""
    transport = StdioTransport(
        command=[sys.executable, "-u", "-c", _DELAYED_STDIO_SERVER],
        request_timeout=5.0,
    )
    await asyncio.wait_for(transport.connect(), timeout=5.0)
    try:
        # Case A: write lock held longer than request timeout -> times out on lock acquisition!
        async with transport._write_lock:
            start = time.monotonic()
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(
                    transport.send_request(RpcRequest(id="c_1", method="ping"), timeout=0.15),
                    timeout=5.0,
                )
            elapsed = time.monotonic() - start
            assert elapsed < 1.5

        # Case B: write lock held for 0.15s + server response delay 0.18s > 0.22s single deadline.
        # Without a unified deadline, write (0.15s) + response (0.18s) would succeed under 0.22s!
        async def _hold_lock() -> None:
            async with transport._write_lock:
                await asyncio.sleep(0.15)

        lock_task = asyncio.create_task(_hold_lock())
        await asyncio.sleep(0.02)  # ensure lock is acquired before send_request starts
        start = time.monotonic()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(
                transport.send_request(
                    RpcRequest(id="c_2", method="slow", params={"delay": 0.18}),
                    timeout=0.22,
                ),
                timeout=5.0,
            )
        elapsed = time.monotonic() - start
        await asyncio.wait_for(lock_task, timeout=5.0)
        assert elapsed < 1.5
    finally:
        await asyncio.wait_for(transport.close(), timeout=5.0)


async def test_med_websocket_request_timeout_enforces_single_deadline_with_write_lock() -> None:
    """WebSocketTransport enforces a single deadline across write lock + response wait."""
    received_frames: list[dict[str, Any]] = []

    async def _ws_handler(ws: ServerConnection) -> None:
        async for raw in ws:
            text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
            # Also validate strict JSON-RPC 2.0 on client outbound frames
            env = parse_rpc_envelope(text)
            assert isinstance(env, RpcRequest)
            received_frames.append(json.loads(text))
            delay = float(env.params.get("delay", 0.0))
            if delay > 0:
                await asyncio.sleep(delay)
            # Send a malformed frame first to confirm reader ignores invalid envelopes cleanly
            await ws.send("not-valid-json")
            await ws.send(json.dumps({"id": env.id, "result": {"bad": True}}))  # missing jsonrpc
            await ws.send(RpcResponse(id=env.id, result={"ok": True}).model_dump_rpc_json())

    async with serve(_ws_handler, "127.0.0.1", 0) as ws_srv:
        sock = next(iter(ws_srv.sockets))
        port = int(sock.getsockname()[1])
        transport = WebSocketTransport(f"ws://127.0.0.1:{port}", request_timeout=5.0)
        await asyncio.wait_for(transport.connect(), timeout=5.0)
        try:
            assert transport._write_lock is not None

            # Case A: write lock held longer than timeout -> times out promptly
            async with transport._write_lock:
                with pytest.raises(TimeoutError):
                    await asyncio.wait_for(
                        transport.send_request(
                            RpcRequest(id="c_ws_1", method="ping"),
                            timeout=0.15,
                        ),
                        timeout=5.0,
                    )

            # Case B: write lock delay (0.15s) + server delay (0.18s) exceeds 0.22s unified budget
            async def _hold_lock() -> None:
                assert transport._write_lock is not None
                async with transport._write_lock:
                    await asyncio.sleep(0.15)

            lock_task = asyncio.create_task(_hold_lock())
            await asyncio.sleep(0.02)
            with pytest.raises(TimeoutError):
                await asyncio.wait_for(
                    transport.send_request(
                        RpcRequest(id="c_ws_2", method="slow", params={"delay": 0.18}),
                        timeout=0.22,
                    ),
                    timeout=5.0,
                )
            await asyncio.wait_for(lock_task, timeout=5.0)

            # Case C: normal request still succeeds and ignores malformed frames
            resp = await asyncio.wait_for(
                transport.send_request(RpcRequest(id="c_ws_3", method="ok"), timeout=2.0),
                timeout=5.0,
            )
            assert resp.result == {"ok": True}
            assert any(f.get("jsonrpc") == "2.0" for f in received_frames)
        finally:
            await asyncio.wait_for(transport.close(), timeout=5.0)


def test_med_sync_client_reentrant_callback_no_deadlock(tmp_path: Path) -> None:
    """Sync Codex on_event callback runs on a worker thread so reentrant RPCs never deadlock."""
    workspace = tmp_path / "sync_reentrant"
    workspace.mkdir()
    server = _make_app_server(
        tmp_path,
        [
            [
                ModelChunk(text_delta="alpha "),
                ModelChunk(text_delta="beta", finish_reason="stop"),
            ]
        ],
    )

    reentrant_results: list[list[str]] = []
    callback_thread_names: list[str] = []
    seen_deltas: list[str] = []
    callback_done = threading.Event()
    codex_holder: list[Codex] = []

    def _sync_on_event(event: ProtocolEvent) -> None:
        callback_thread_names.append(threading.current_thread().name)
        if isinstance(event, ItemDeltaEvent):
            seen_deltas.append(event.delta)
            if not reentrant_results:
                # Reentrant sync RPC call from inside on_event!
                threads = codex_holder[0].thread_list()
                reentrant_results.append([t.id for t in threads])
        if isinstance(event, TurnCompletedEvent):
            callback_done.set()

    # Run inside a watchdog thread so a deadlock fails fast instead of hanging pytest.
    outcome: dict[str, Any] = {}

    def _run_sync_flow() -> None:
        try:
            with Codex(InProcessTransport(server), on_event=_sync_on_event) as codex:
                codex_holder.append(codex)
                thread = codex.thread_start(cwd=str(workspace), title="Sync Reentrant")
                completed = codex.run_turn(thread.id, "say alpha beta")
                assert callback_done.wait(timeout=5.0), "on_event did not receive terminal event"
                outcome["thread_id"] = thread.id
                outcome["final_response"] = completed.final_response
            outcome["executor_closed"] = codex._callback_executor is None
        except BaseException as exc:
            outcome["error"] = exc

    runner = threading.Thread(target=_run_sync_flow, daemon=True)
    runner.start()
    runner.join(timeout=5.0)
    assert not runner.is_alive(), "Sync Codex reentrant callback deadlocked!"
    assert "error" not in outcome, f"Sync flow raised: {outcome.get('error')!r}"
    assert outcome["final_response"] == "alpha beta"
    assert outcome["executor_closed"] is True
    assert reentrant_results and outcome["thread_id"] in reentrant_results[0]
    assert seen_deltas == ["alpha ", "beta"]
    assert all(name != "codex-sdk-sync-loop" for name in callback_thread_names)


async def _collect_stream(handle: Any) -> list[ProtocolEvent]:
    events: list[ProtocolEvent] = []
    async for ev in handle.stream():
        events.append(ev)
    return events


# ---------------------------------------------------------------------------
# Third review regression test: T7 (Cancellation-safe StdioTransport.close())
# ---------------------------------------------------------------------------


async def test_t7_stdio_transport_close_cancellation_preserves_ownership_and_reaps_child() -> None:
    """T7: Cancelling StdioTransport.close() mid-shutdown must not leak or orphan the child."""
    import gc
    import warnings

    sleeping_script = "import time; time.sleep(60)"
    transport = StdioTransport(
        command=[sys.executable, "-u", "-c", sleeping_script],
        request_timeout=5.0,
    )
    await asyncio.wait_for(transport.connect(), timeout=5.0)
    proc = transport._proc
    assert proc is not None
    assert proc.returncode is None

    try:
        # Start close(); child ignores stdin EOF so close() awaits proc.wait() / terminate().
        close_task = asyncio.create_task(transport.close())
        await asyncio.sleep(0.15)

        # Ownership MUST still be held while shutdown is in progress.
        assert transport._proc is proc
        assert transport._close_task is not None
        assert not transport._close_task.done()

        # Cancel caller's close() mid-shutdown.
        close_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await close_task

        # Shielded background close task retains ownership and continues cleanup.
        assert transport._close_task is not None or proc.returncode is not None
        if proc.returncode is None:
            assert transport._proc is proc

        # Subsequent close() awaits the shielded shutdown task until child is fully reaped.
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            await asyncio.wait_for(transport.close(), timeout=8.0)
            assert proc.returncode is not None
            assert transport._proc is None
            assert transport._reader_task is None
            assert transport._stderr_task is None
            assert transport._close_task is None
            # Idempotent follow-up close() completes immediately with no error.
            await asyncio.wait_for(transport.close(), timeout=2.0)
            gc.collect()
            await asyncio.sleep(0)

        transport_warnings = [
            w
            for w in caught
            if "BaseSubprocessTransport" in str(w.message)
            or "unclosed" in str(w.message).lower()
        ]
        assert transport_warnings == []
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
