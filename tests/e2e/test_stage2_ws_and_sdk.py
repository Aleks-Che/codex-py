"""Stage 2 E2E tests: WebSocket app-server auth/reconnect/approvals and Sync+Async SDK."""

from __future__ import annotations

import asyncio
import itertools
import json
import urllib.request
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from websockets.asyncio.client import connect as ws_connect
from websockets.exceptions import InvalidStatus

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk
from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    ExternalMessage,
    ItemDeltaEvent,
    ProtocolEvent,
    RpcNotification,
    ServerRequestResolvedEvent,
    TextInput,
    TurnCompletedEvent,
    TurnStatus,
)
from codex_sdk import AsyncCodex, Codex, InProcessTransport, WebSocketTransport
from codex_server import BoundedEventQueue, CodexAppServer, WebSocketAppServer


class _ForwardingApprovalGate:
    """Routes CodexEngine approval checks to CodexAppServer's server approval gate."""

    def __init__(self) -> None:
        self.server: CodexAppServer | None = None

    async def request_approval(
        self,
        *,
        thread_id: str,
        turn_id: str,
        item_id: str,
        kind: str,
        summary: str,
        details: dict[str, Any],
    ) -> ApprovalDecision:
        assert self.server is not None
        return await self.server.approval_gate.request_approval(
            thread_id=thread_id,
            turn_id=turn_id,
            item_id=item_id,
            kind=kind,
            summary=summary,
            details=details,
        )


class _ScriptedProvider:
    """Deterministic async ModelProvider for testing streaming, tools, and reconnects."""

    name = "scripted"

    def __init__(
        self,
        responses: list[list[ModelChunk]],
        *,
        on_chunk_index: dict[int, asyncio.Event] | None = None,
        wait_before_chunk: dict[int, asyncio.Event] | None = None,
    ) -> None:
        self._responses = list(responses)
        self._call_index = 0
        self._on_chunk_index = on_chunk_index or {}
        self._wait_before_chunk = wait_before_chunk or {}
        self.recorded_messages: list[list[dict[str, Any]]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort, output_schema
        self.recorded_messages.append([dict(m) for m in messages])
        idx = min(self._call_index, len(self._responses) - 1)
        self._call_index += 1
        chunks = self._responses[idx]
        for chunk_idx, chunk in enumerate(chunks):
            gate = self._wait_before_chunk.get(chunk_idx)
            if gate is not None:
                await gate.wait()
            yield chunk
            signal = self._on_chunk_index.get(chunk_idx)
            if signal is not None:
                signal.set()
            await asyncio.sleep(0)


def _make_server(
    tmp_path: Path,
    provider: _ScriptedProvider,
    *,
    with_approval_gate: bool = True,
) -> tuple[CodexAppServer, CodexEngine]:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "rollouts")
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    gate = _ForwardingApprovalGate() if with_approval_gate else None
    engine = CodexEngine(
        provider=provider,
        store=store,
        config=cfg,
        approval_gate=gate,
    )
    server = CodexAppServer(engine=engine, config=cfg)
    if gate is not None:
        gate.server = server
    return server, engine


async def test_websocket_auth_and_healthz(tmp_path: Path) -> None:
    """Missing/wrong token returns HTTP 401; valid token connects; /healthz returns 200."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    provider = _ScriptedProvider([[ModelChunk(text_delta="ok", finish_reason="stop")]])
    server, _engine = _make_server(tmp_path, provider)

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        assert ws_server.port > 0
        assert len(ws_server.token) >= 20

        # 1. GET /healthz returns 200 OK without auth
        def _fetch_healthz() -> tuple[int, str]:
            with urllib.request.urlopen(f"{ws_server.http_url}/healthz", timeout=5) as resp:
                return int(resp.status), resp.read().decode("utf-8")

        status_code, body = await asyncio.to_thread(_fetch_healthz)
        assert status_code == 200
        assert "OK" in body

        # 2. Missing token rejected with HTTP 401
        with pytest.raises(InvalidStatus) as missing_exc:
            async with ws_connect(ws_server.url):
                pass
        assert missing_exc.value.response.status_code == 401

        # 3. Wrong token rejected with HTTP 401 (both header and query param)
        with pytest.raises(InvalidStatus) as wrong_header_exc:
            async with ws_connect(
                ws_server.url,
                additional_headers={"Authorization": "Bearer wrong-token"},
            ):
                pass
        assert wrong_header_exc.value.response.status_code == 401

        with pytest.raises(InvalidStatus) as wrong_query_exc:
            async with ws_connect(f"{ws_server.url}/?token=wrong-token"):
                pass
        assert wrong_query_exc.value.response.status_code == 401

        # 4. Valid query token succeeds
        async with ws_connect(f"{ws_server.url}/?token={ws_server.token}") as raw_ws:
            await raw_ws.ping()

        # 5. Valid Bearer header via WebSocketTransport + AsyncCodex succeeds
        transport = WebSocketTransport(ws_server.url, token=ws_server.token)
        async with AsyncCodex(transport) as client:
            assert client.server_info is not None
            thread = await client.thread_start(cwd=str(workspace), title="Auth check")
            completed = await client.run_turn(thread.id, "hello")
            assert completed.status == TurnStatus.COMPLETED
            assert completed.final_response == "ok"


async def test_websocket_reconnect_subscribe_zero_gaps_zero_duplicates(tmp_path: Path) -> None:
    """DoD: Disconnect mid-turn, reconnect, thread/subscribe(after_seq=k) -> contiguous seq."""
    workspace = tmp_path / "ws_reconnect"
    workspace.mkdir()

    # Synchronize streaming into 3 phases:
    # - Phase 1 (chunks 0..1): delivered live to client 1 before disconnect
    # - Phase 2 (chunks 2..3): emitted while disconnected (must be replayed via thread/subscribe)
    # - Phase 3 (chunks 4..5): emitted live AFTER reconnect + subscribe
    release_phase2 = asyncio.Event()
    phase2_done = asyncio.Event()
    release_phase3 = asyncio.Event()

    chunks = [
        ModelChunk(text_delta="part-0 "),
        ModelChunk(text_delta="part-1 "),
        ModelChunk(text_delta="part-2 "),
        ModelChunk(text_delta="part-3 "),
        ModelChunk(text_delta="part-4 "),
        ModelChunk(text_delta="part-5", finish_reason="stop"),
    ]
    provider = _ScriptedProvider(
        [chunks],
        on_chunk_index={3: phase2_done},
        wait_before_chunk={2: release_phase2, 4: release_phase3},
    )
    server, _engine = _make_server(tmp_path, provider)

    client1_events: list[ProtocolEvent] = []
    client1_seen_part1 = asyncio.Event()

    async def _on_client1_event(event: ProtocolEvent) -> None:
        client1_events.append(event)
        if isinstance(event, ItemDeltaEvent) and event.delta == "part-1 ":
            client1_seen_part1.set()

    client2_events: list[ProtocolEvent] = []
    client2_completed = asyncio.Event()

    async def _on_client2_event(event: ProtocolEvent) -> None:
        client2_events.append(event)
        if isinstance(event, TurnCompletedEvent):
            client2_completed.set()

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        # --- Connection 1 ---
        transport1 = WebSocketTransport(ws_server.url, token=ws_server.token)
        client1 = AsyncCodex(transport1, on_event=_on_client1_event)
        await client1.connect()
        thread = await client1.thread_start(cwd=str(workspace), title="Reconnect DoD")
        await client1.turn_start(thread.id, "Stream 6 chunks across reconnect")

        await asyncio.wait_for(client1_seen_part1.wait(), timeout=5.0)
        assert client1_events
        last_seen_seq = client1_events[-1].seq
        assert last_seen_seq >= 4

        # Disconnect client 1 mid-turn!
        await client1.close()

        # Let phase 2 emit while client is disconnected so those events are persisted only.
        release_phase2.set()
        await asyncio.wait_for(phase2_done.wait(), timeout=5.0)
        # Yield briefly so the rollout append for chunk 3 finishes persisting.
        await asyncio.sleep(0.05)

        # --- Connection 2 ---
        transport2 = WebSocketTransport(ws_server.url, token=ws_server.token)
        async with AsyncCodex(transport2, on_event=_on_client2_event) as client2:
            sub_result = await client2.thread_subscribe(thread.id, after_seq=last_seen_seq)
            assert sub_result["replayed"] >= 2
            assert sub_result["last_seq"] > last_seen_seq

            # Release phase 3 so live streaming completes after replay.
            release_phase3.set()
            await asyncio.wait_for(client2_completed.wait(), timeout=5.0)

    combined = client1_events + client2_events
    seqs = [ev.seq for ev in combined]
    assert seqs[0] == 1, f"Expected event stream to start at seq=1, got {seqs}"
    assert len(seqs) == len(set(seqs)), f"Duplicate seq detected: {seqs}"
    assert all(b == a + 1 for a, b in itertools.pairwise(seqs)), (
        f"Expected strictly contiguous seq with 0 gaps, got {seqs}"
    )

    deltas = "".join(ev.delta for ev in combined if isinstance(ev, ItemDeltaEvent))
    assert deltas == "part-0 part-1 part-2 part-3 part-4 part-5"
    terminal = [ev for ev in combined if isinstance(ev, TurnCompletedEvent)]
    assert len(terminal) == 1
    assert terminal[0].status == TurnStatus.COMPLETED


async def test_websocket_bidirectional_approval_accept_and_fail_closed(tmp_path: Path) -> None:
    """Bidirectional approvals over WebSocket: ACCEPT succeeds; disconnect fails closed."""
    # --- Part A: ACCEPT over WebSocket ---
    ws_accept = tmp_path / "ws_accept"
    ws_accept.mkdir()
    target_accept = ws_accept / "approved.txt"

    provider_a = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_ws_accept_1",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "approved.txt", "content": "approved via ws\n"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="File written.", finish_reason="stop")],
        ]
    )
    server_a, _engine_a = _make_server(tmp_path / "a", provider_a)

    approvals_seen: list[ApprovalRequestedEvent] = []

    async def _accept_handler(event: ApprovalRequestedEvent) -> ApprovalDecision:
        approvals_seen.append(event)
        return ApprovalDecision.ACCEPT

    async with WebSocketAppServer(server_a, host="127.0.0.1", port=0) as ws_server_a:
        transport_a = WebSocketTransport(ws_server_a.url, token=ws_server_a.token)
        async with AsyncCodex(transport_a, approval_handler=_accept_handler) as client_a:
            thread_a = await client_a.thread_start(
                cwd=str(ws_accept),
                approval_policy=ApprovalPolicy.ON_REQUEST,
            )
            completed_a = await client_a.run_turn(thread_a.id, "Write approved.txt")
            assert completed_a.status == TurnStatus.COMPLETED
            assert completed_a.final_response == "File written."
            events_a = await client_a.thread_read_events(thread_a.id)

    assert len(approvals_seen) == 1
    assert target_accept.read_text(encoding="utf-8") == "approved via ws\n"
    assert any(
        isinstance(ev, ServerRequestResolvedEvent) and ev.decision == ApprovalDecision.ACCEPT
        for ev in events_a
    )

    # --- Part B: Fail-closed on WebSocket disconnect while awaiting approval ---
    ws_disconnect = tmp_path / "ws_disconnect"
    ws_disconnect.mkdir()
    target_disconnect = ws_disconnect / "must_not_exist.txt"

    provider_b = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_ws_disc_1",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "must_not_exist.txt", "content": "should never write"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="unreachable", finish_reason="stop")],
        ]
    )
    server_b, engine_b = _make_server(tmp_path / "b", provider_b)

    approval_arrived = asyncio.Event()
    stall_forever = asyncio.Event()

    async def _stalling_handler(event: ApprovalRequestedEvent) -> ApprovalDecision:
        del event
        approval_arrived.set()
        await stall_forever.wait()
        return ApprovalDecision.ACCEPT

    async with WebSocketAppServer(server_b, host="127.0.0.1", port=0) as ws_server_b:
        transport_b = WebSocketTransport(ws_server_b.url, token=ws_server_b.token)
        client_b = AsyncCodex(transport_b, approval_handler=_stalling_handler)
        await client_b.connect()
        thread_b = await client_b.thread_start(
            cwd=str(ws_disconnect),
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        await client_b.turn_start(thread_b.id, "Write must_not_exist.txt")

        await asyncio.wait_for(approval_arrived.wait(), timeout=5.0)
        # Abruptly disconnect without answering the approval request!
        await client_b.close()

        # Poll rollout until fail-closed resolution and interrupted completion are persisted.
        resolved_events: list[ProtocolEvent] = []
        for _ in range(50):
            resolved_events = await engine_b.read_events(thread_b.id)
            if any(isinstance(ev, TurnCompletedEvent) for ev in resolved_events):
                break
            await asyncio.sleep(0.05)

    assert not target_disconnect.exists(), "File must never be written after disconnect"
    assert any(
        isinstance(ev, ServerRequestResolvedEvent) and ev.decision == ApprovalDecision.CANCEL
        for ev in resolved_events
    )
    assert any(
        isinstance(ev, TurnCompletedEvent) and ev.status == TurnStatus.INTERRUPTED
        for ev in resolved_events
    )


async def test_bounded_event_queue_coalesces_consecutive_deltas() -> None:
    """Under backpressure, consecutive ItemDeltaEvents with the same key are merged."""
    queue = BoundedEventQueue(max_size=4, coalesce_threshold=2)

    # First item fills slot 1 (below coalesce_threshold=2).
    ev0 = ItemDeltaEvent(
        seq=1,
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_1",
        field="text",
        delta="a",
    )
    assert await queue.put(RpcNotification(method="event", params=ev0.model_dump(mode="json")))
    assert queue.qsize == 1

    # Second item fills slot 2 (now at coalesce_threshold=2).
    ev1 = ItemDeltaEvent(
        seq=2,
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_1",
        field="text",
        delta="b",
    )
    assert await queue.put(RpcNotification(method="event", params=ev1.model_dump(mode="json")))
    assert queue.qsize == 2

    # Subsequent consecutive deltas with the same key coalesce into slot 2!
    for i in range(3, 15):
        ev = ItemDeltaEvent(
            seq=i,
            thread_id="thr_1",
            turn_id="turn_1",
            item_id="item_1",
            field="text",
            delta=f"-{i}",
        )
        assert await queue.put(RpcNotification(method="event", params=ev.model_dump(mode="json")))

    assert queue.qsize == 2
    assert queue.coalesced_count == 12

    first = await queue.get()
    second = await queue.get()
    assert isinstance(first, RpcNotification)
    assert isinstance(second, RpcNotification)
    assert first.params["delta"] == "a"
    assert second.params["delta"] == "b" + "".join(f"-{i}" for i in range(3, 15))
    assert second.params["seq"] == 14
    await queue.close()


def test_sync_codex_sdk_context_manager(tmp_path: Path) -> None:
    """Synchronous Codex SDK runs thread_start, turn_start, wait, list, fork, ExternalMessage."""
    workspace = tmp_path / "sync_ws"
    workspace.mkdir()

    provider = _ScriptedProvider(
        [
            [
                ModelChunk(text_delta="Hello "),
                ModelChunk(text_delta="sync world!", finish_reason="stop"),
            ],
            [ModelChunk(text_delta="External data processed.", finish_reason="stop")],
        ]
    )
    server, _engine = _make_server(tmp_path, provider, with_approval_gate=False)
    seen_events: list[ProtocolEvent] = []

    with Codex(InProcessTransport(server), on_event=seen_events.append) as codex:
        assert codex.server_info is not None

        thread = codex.thread_start(cwd=str(workspace), title="Sync Primary Thread")
        handle = codex.turn_start(thread.id, "Say hello")
        completed = handle.wait()
        assert completed.status == TurnStatus.COMPLETED
        assert completed.final_response == "Hello sync world!"

        # thread_list with query filter
        all_threads = codex.thread_list(query="Primary")
        assert any(t.id == thread.id for t in all_threads)

        # thread_fork
        forked = codex.thread_fork(thread.id, title="Sync Forked Thread")
        assert forked.id != thread.id
        assert forked.parent_thread_id == thread.id
        assert forked.title == "Sync Forked Thread"

        # Turn with ExternalMessage input
        ext_handle = codex.turn_start(
            forked.id,
            [
                TextInput(text="Inspect external payload"),
                ExternalMessage(tool_name="webhook", content="payload=42"),
            ],
        )
        streamed = list(ext_handle.stream())
        ext_completed = ext_handle.wait()
        assert ext_completed.status == TurnStatus.COMPLETED
        assert ext_completed.final_response == "External data processed."
        assert any(isinstance(ev, TurnCompletedEvent) for ev in streamed)

    assert len(provider.recorded_messages) == 2
    second_call_messages = provider.recorded_messages[1]
    assert any("payload=42" in str(m.get("content", "")) for m in second_call_messages)
    assert any(isinstance(ev, TurnCompletedEvent) for ev in seen_events)


async def test_stage2_rpc_lifecycle_methods_over_websocket(tmp_path: Path) -> None:
    """Exercise Stage 2 RPC routes over WebSocket: resume, revert, compact, archive, delete."""
    workspace = tmp_path / "ws_lifecycle"
    workspace.mkdir()

    provider = _ScriptedProvider(
        [
            [ModelChunk(text_delta='{"answer": 42}', finish_reason="stop")],
            [ModelChunk(text_delta="Second turn reply.", finish_reason="stop")],
            [ModelChunk(text_delta="Compacted summary.", finish_reason="stop")],
        ]
    )
    server, _engine = _make_server(tmp_path, provider, with_approval_gate=False)

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        transport = WebSocketTransport(ws_server.url, token=ws_server.token)
        async with AsyncCodex(transport) as client:
            thread = await client.thread_start(cwd=str(workspace), title="Lifecycle Thread")
            schema = {
                "type": "object",
                "properties": {"answer": {"type": "integer"}},
                "required": ["answer"],
            }
            first_done = await client.run_turn(thread.id, "Compute answer", output_schema=schema)
            assert first_done.status == TurnStatus.COMPLETED
            seq_after_first = first_done.seq

            second_done = await client.run_turn(thread.id, "Follow up")
            assert second_done.status == TurnStatus.COMPLETED
            assert second_done.seq > seq_after_first

            resumed = await client.thread_resume(thread.id, include_events=True)
            assert resumed.thread.id == thread.id
            assert len(resumed.events) > 0

            compacted = await client.thread_compact(thread.id)
            assert compacted.type == "contextCompaction"

            reverted = await client.thread_revert(thread.id, to_seq=seq_after_first)
            assert reverted.reverted_to_seq == seq_after_first

            archived = await client.thread_archive(thread.id, archived=True)
            assert archived.archived is True
            assert all(t.id != thread.id for t in await client.thread_list(include_archived=False))
            assert any(t.id == thread.id for t in await client.thread_list(include_archived=True))

            # Steering a non-active turn cleanly returns False
            assert await client.turn_steer(thread.id, "turn_nonexistent", "steer") is False

            deleted = await client.thread_delete(thread.id)
            assert deleted is True
            assert all(t.id != thread.id for t in await client.thread_list(include_archived=True))
