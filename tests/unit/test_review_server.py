"""Unit & integration tests for Wave 3B review fixes:
C1-automations, C2-server, F1-server, R5, R7-server, R8-server/pty,
Med-coalescing, Med-workflow-shutdown, Med-automations, Med-pty-env, Med-jsonrpc2.
"""

from __future__ import annotations

import asyncio
import json
import queue
import subprocess
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TextIO, cast

import pytest
from websockets.asyncio.client import connect as ws_connect

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, WorktreeManager
from codex_core.sandbox import SandboxUnavailableError
from codex_protocol import (
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    ExecutionTrustMode,
    ItemDeltaEvent,
    ProtocolEvent,
    RpcNotification,
    RpcRequest,
    ShellEnvironmentPolicy,
    TurnCompletedEvent,
    TurnStatus,
    WorkflowState,
)
from codex_sdk import AsyncCodex, InProcessTransport, WebSocketTransport
from codex_server import (
    AutomationScheduler,
    AutomationSecurityError,
    BoundedEventQueue,
    CodexAppServer,
    WebSocketAppServer,
    run_stdio_server,
)


class _ScriptedProvider:
    """Deterministic async ModelProvider with optional synchronization hooks."""

    name = "scripted"

    def __init__(
        self,
        responses: list[list[ModelChunk]],
        *,
        on_start: asyncio.Event | None = None,
        wait_before_start: asyncio.Event | None = None,
    ) -> None:
        self._responses = list(responses)
        self._idx = 0
        self.call_count = 0
        self._on_start = on_start
        self._wait_before_start = wait_before_start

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
        self.call_count += 1
        if self._on_start is not None:
            self._on_start.set()
        if self._wait_before_start is not None:
            await self._wait_before_start.wait()
        chunks = self._responses[min(self._idx, len(self._responses) - 1)]
        self._idx += 1
        for chunk in chunks:
            yield chunk
            await asyncio.sleep(0)


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _init_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Codex Test")
    _git(repo, "config", "user.email", "codex-test@example.com")
    (repo / "README.md").write_text("# Test Repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    return repo


# ---------------------------------------------------------------------------
# C2: External CodexEngine approval gate wiring & custom gate preservation
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c2_external_engine_without_gate_installs_server_gate_and_blocks_declined_write(
    tmp_path: Path,
) -> None:
    """CodexAppServer(engine=CodexEngine(...)) installs server gate and blocks declined writes."""
    workspace = tmp_path / "ws_c2_decline"
    workspace.mkdir()
    target = workspace / "should_not_exist.txt"

    provider = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_c2_write",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "should_not_exist.txt", "content": "forbidden"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Declined cleanly.", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_c2"),
        config=cfg,
        # approval_gate intentionally omitted (None)
    )
    assert engine.approval_gate is None

    server = CodexAppServer(engine=engine, config=cfg)
    assert engine.approval_gate is server.approval_gate

    approvals_seen: list[ApprovalRequestedEvent] = []

    async def _decline_handler(event: ApprovalRequestedEvent) -> ApprovalDecision:
        approvals_seen.append(event)
        return ApprovalDecision.DECLINE

    async with AsyncCodex(InProcessTransport(server), approval_handler=_decline_handler) as client:
        thread = await client.thread_start(
            cwd=str(workspace),
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        completed = await asyncio.wait_for(
            client.run_turn(thread.id, "Write should_not_exist.txt"),
            timeout=5.0,
        )
        assert completed.status == TurnStatus.COMPLETED

    assert len(approvals_seen) == 1
    assert not target.exists(), "Declined write_file must have zero side effect on disk"


@pytest.mark.asyncio
async def test_c2_external_engine_preserves_custom_approval_gate(tmp_path: Path) -> None:
    """If external CodexEngine already has a custom ApprovalGate, CodexAppServer preserves it."""
    workspace = tmp_path / "ws_c2_custom"
    workspace.mkdir()
    target = workspace / "custom_gate_blocked.txt"

    custom_calls: list[str] = []

    class _CustomGate:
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
            del thread_id, turn_id, item_id, summary, details
            custom_calls.append(kind)
            return ApprovalDecision.DECLINE

    custom_gate = _CustomGate()
    provider = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_custom_1",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "custom_gate_blocked.txt", "content": "nope"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Done.", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_custom"),
        config=cfg,
        approval_gate=custom_gate,
    )
    server = CodexAppServer(engine=engine, config=cfg)
    assert engine.approval_gate is custom_gate

    async with AsyncCodex(InProcessTransport(server)) as client:
        thread = await client.thread_start(
            cwd=str(workspace),
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        await asyncio.wait_for(
            client.run_turn(thread.id, "Write custom_gate_blocked.txt"),
            timeout=5.0,
        )

    assert len(custom_calls) == 1
    assert not target.exists()


# ---------------------------------------------------------------------------
# F1: turn/start forwards approval_policy into engine.start_turn_task
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_f1_turn_start_forwards_approval_policy_to_engine(tmp_path: Path) -> None:
    """turn/start with approval_policy=ON_REQUEST overrides thread NEVER policy."""
    workspace = tmp_path / "ws_f1"
    workspace.mkdir()
    target = workspace / "f1_blocked.txt"

    provider = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_f1_write",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "f1_blocked.txt", "content": "should not write"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Stopped.", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_f1"),
        config=cfg,
    )
    server = CodexAppServer(engine=engine, config=cfg)
    approvals_seen: list[ApprovalRequestedEvent] = []

    async def _decline(event: ApprovalRequestedEvent) -> ApprovalDecision:
        approvals_seen.append(event)
        return ApprovalDecision.DECLINE

    async with AsyncCodex(InProcessTransport(server), approval_handler=_decline) as client:
        # Start thread with NEVER, then override per-turn with ON_REQUEST.
        thread = await client.thread_start(
            cwd=str(workspace),
            approval_policy=ApprovalPolicy.NEVER,
        )
        handle = await client.turn_start(
            thread.id,
            "Write f1_blocked.txt",
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        completed = await asyncio.wait_for(handle.wait(), timeout=5.0)
        assert completed.status == TurnStatus.COMPLETED

    assert len(approvals_seen) == 1
    assert not target.exists()


# ---------------------------------------------------------------------------
# R5: Concurrent WebSocket client isolation (events, approvals, disconnects)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r5_concurrent_ws_clients_isolated_and_disconnect_does_not_clobber(
    tmp_path: Path,
) -> None:
    """Client B connecting/disconnecting must NOT hijack Client A's events/approvals or sinks."""
    ws_a = tmp_path / "ws_r5_a"
    ws_b = tmp_path / "ws_r5_b"
    ws_a.mkdir()
    ws_b.mkdir()
    target_a = ws_a / "client_a_file.txt"

    provider = _ScriptedProvider(
        [
            # Turn A call 1: mutating tool requiring approval
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_r5_a",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "client_a_file.txt", "content": "from client A\n"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            # Turn B call 1 (while A is waiting for approval): plain text
            [ModelChunk(text_delta="Hello Client B", finish_reason="stop")],
            # Turn A call 2 (after A approves): final text
            [ModelChunk(text_delta="Client A approved and done", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_r5"),
        config=cfg,
    )
    server = CodexAppServer(engine=engine, config=cfg)

    a_events: list[ProtocolEvent] = []
    b_events: list[ProtocolEvent] = []
    a_approval_arrived = asyncio.Event()
    release_a_approval = asyncio.Event()
    a_approvals: list[ApprovalRequestedEvent] = []
    b_approvals: list[ApprovalRequestedEvent] = []

    async def _on_a_event(ev: ProtocolEvent) -> None:
        a_events.append(ev)

    async def _on_b_event(ev: ProtocolEvent) -> None:
        b_events.append(ev)

    async def _a_approval_handler(ev: ApprovalRequestedEvent) -> ApprovalDecision:
        a_approvals.append(ev)
        a_approval_arrived.set()
        await release_a_approval.wait()
        return ApprovalDecision.ACCEPT

    async def _b_approval_handler(ev: ApprovalRequestedEvent) -> ApprovalDecision:
        b_approvals.append(ev)
        return ApprovalDecision.ACCEPT

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        client_a = AsyncCodex(
            WebSocketTransport(ws_server.url, token=ws_server.token),
            on_event=_on_a_event,
            approval_handler=_a_approval_handler,
        )
        await client_a.connect()
        try:
            thread_a = await client_a.thread_start(
                cwd=str(ws_a),
                approval_policy=ApprovalPolicy.ON_REQUEST,
            )
            handle_a = await client_a.turn_start(thread_a.id, "Write client_a_file.txt")
            await asyncio.wait_for(a_approval_arrived.wait(), timeout=5.0)

            # While Client A's approval is pending, Client B connects, runs its own turn,
            # and disconnects cleanly.
            client_b = AsyncCodex(
                WebSocketTransport(ws_server.url, token=ws_server.token),
                on_event=_on_b_event,
                approval_handler=_b_approval_handler,
            )
            await client_b.connect()
            thread_b = await client_b.thread_start(cwd=str(ws_b))
            completed_b = await asyncio.wait_for(
                client_b.run_turn(thread_b.id, "Say hello B"),
                timeout=5.0,
            )
            assert completed_b.status == TurnStatus.COMPLETED
            assert completed_b.final_response == "Hello Client B"
            await client_b.close()

            # Allow brief event-loop turn for disconnect cleanup on server side.
            await asyncio.sleep(0.05)

            # Now Client A approves and must still receive all events & complete normally!
            release_a_approval.set()
            completed_a = await asyncio.wait_for(handle_a.wait(), timeout=5.0)
            assert completed_a.status == TurnStatus.COMPLETED
            assert completed_a.final_response == "Client A approved and done"
        finally:
            await client_a.close()

    assert target_a.read_text(encoding="utf-8") == "from client A\n"
    assert len(a_approvals) == 1
    assert b_approvals == [], "Client B must NEVER receive Client A's approval requests"
    assert all(
        getattr(ev, "thread_id", getattr(getattr(ev, "thread", None), "id", None)) == thread_a.id
        for ev in a_events
    ), "Client A must only receive events for thread A"
    assert all(
        getattr(ev, "thread_id", getattr(getattr(ev, "thread", None), "id", None)) == thread_b.id
        for ev in b_events
    ), "Client B must only receive events for thread B"


@pytest.mark.asyncio
async def test_r5_owner_disconnect_fails_closed_even_when_other_ws_client_connected(
    tmp_path: Path,
) -> None:
    """Owning Client A disconnecting mid-approval fails closed; Client B cannot hijack."""
    ws_a = tmp_path / "ws_r5_fc"
    ws_a.mkdir()
    target = ws_a / "must_not_write.txt"

    provider = _ScriptedProvider(
        [
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_r5_fc",
                            "name": "write_file",
                            "arguments": json.dumps(
                                {"path": "must_not_write.txt", "content": "hijacked"}
                            ),
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="unreachable", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_r5_fc"),
        config=cfg,
    )
    server = CodexAppServer(engine=engine, config=cfg)

    a_approval_seen = asyncio.Event()
    stall = asyncio.Event()
    b_approvals: list[ApprovalRequestedEvent] = []

    async def _stalling_a(ev: ApprovalRequestedEvent) -> ApprovalDecision:
        del ev
        a_approval_seen.set()
        await stall.wait()
        return ApprovalDecision.ACCEPT

    async def _eager_b(ev: ApprovalRequestedEvent) -> ApprovalDecision:
        b_approvals.append(ev)
        return ApprovalDecision.ACCEPT

    async with WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server:
        client_b = AsyncCodex(
            WebSocketTransport(ws_server.url, token=ws_server.token),
            approval_handler=_eager_b,
        )
        await client_b.connect()
        client_a = AsyncCodex(
            WebSocketTransport(ws_server.url, token=ws_server.token),
            approval_handler=_stalling_a,
        )
        await client_a.connect()
        try:
            thread_a = await client_a.thread_start(
                cwd=str(ws_a),
                approval_policy=ApprovalPolicy.ON_REQUEST,
            )
            await client_a.turn_start(thread_a.id, "Write must_not_write.txt")
            await asyncio.wait_for(a_approval_seen.wait(), timeout=5.0)

            # Owner A disconnects while B remains connected.
            await client_a.close()

            async def _wait_for_interrupted() -> list[ProtocolEvent]:
                while True:
                    evs = await engine.read_events(thread_a.id)
                    if any(isinstance(ev, TurnCompletedEvent) for ev in evs):
                        return evs
                    await asyncio.sleep(0.03)

            final_events = await asyncio.wait_for(_wait_for_interrupted(), timeout=5.0)
            assert any(
                isinstance(ev, TurnCompletedEvent) and ev.status == TurnStatus.INTERRUPTED
                for ev in final_events
            )
        finally:
            await client_b.close()

    assert b_approvals == []
    assert not target.exists()


# ---------------------------------------------------------------------------
# R7: In-process reentrant thread/subscribe completes without deadlock
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r7_in_process_reentrant_subscribe_no_deadlock(tmp_path: Path) -> None:
    """In-process notification callback calling thread/subscribe reentrantly must not deadlock."""
    workspace = tmp_path / "ws_r7"
    workspace.mkdir()

    provider = _ScriptedProvider(
        [
            [
                ModelChunk(text_delta="chunk-1 "),
                ModelChunk(text_delta="chunk-2", finish_reason="stop"),
            ]
        ]
    )
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_r7"),
        config=cfg,
    )
    server = CodexAppServer(engine=engine, config=cfg)

    reentrant_called = False
    reentrant_result: dict[str, Any] | None = None
    seen_notifications: list[RpcNotification] = []

    async def _reentrant_sink(notification: RpcNotification) -> None:
        nonlocal reentrant_called, reentrant_result
        seen_notifications.append(notification)
        params = notification.params
        if (
            not reentrant_called
            and notification.method == "event"
            and params.get("type") == "item.delta"
        ):
            reentrant_called = True
            resp = await server.handle_request(
                RpcRequest(
                    id="reentrant_sub_1",
                    method="thread/subscribe",
                    params={
                        "thread_id": params["thread_id"],
                        "after_seq": int(params.get("seq", 0)),
                    },
                )
            )
            assert not resp.is_error
            reentrant_result = resp.result

    server.set_notification_sink(_reentrant_sink)
    try:
        start_resp = await server.handle_request(
            RpcRequest(id="c_1", method="thread/start", params={"cwd": str(workspace)})
        )
        assert not start_resp.is_error
        thread_id = start_resp.result["thread"]["id"]

        turn_resp = await server.handle_request(
            RpcRequest(
                id="c_2",
                method="turn/start",
                params={
                    "thread_id": thread_id,
                    "input": [{"type": "text", "text": "Emit deltas"}],
                },
            )
        )
        assert not turn_resp.is_error

        async def _wait_completed() -> None:
            while not any(
                n.method == "event" and n.params.get("type") == "turn.completed"
                for n in seen_notifications
            ):
                await asyncio.sleep(0.02)

        await asyncio.wait_for(_wait_completed(), timeout=5.0)
    finally:
        await server.shutdown()

    assert reentrant_called is True
    assert reentrant_result is not None
    assert "last_seq" in reentrant_result


# ---------------------------------------------------------------------------
# R8 & Med PTY: config/update propagates shell_environment_policy to PtyManager
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r8_pty_inherits_and_updates_environment_policy_on_config_update(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Initial config and config/update must update PtyManager's ShellEnvironmentPolicy."""
    monkeypatch.setenv("CUSTOM_APP_FLAG_ALPHA", "alpha-val")
    monkeypatch.setenv("CUSTOM_APP_FLAG_BETA", "beta-val")

    initial_cfg = CodexConfig(
        shell_environment_policy=ShellEnvironmentPolicy(
            exclude_globs=["CUSTOM_APP_FLAG_ALPHA"],
        )
    )
    server = CodexAppServer(config=initial_cfg)

    probe_script = (
        "import os; "
        "print('ALPHA=' + str('CUSTOM_APP_FLAG_ALPHA' in os.environ) + "
        "' BETA=' + str('CUSTOM_APP_FLAG_BETA' in os.environ) + ' DONE', flush=True)"
    )

    async def _run_pty_probe() -> str:
        start_resp = await server.handle_request(
            RpcRequest(
                id="pty_start",
                method="terminal/start",
                params={
                    "cwd": str(tmp_path),
                    "command": [sys.executable, "-u", "-c", probe_script],
                },
            )
        )
        assert not start_resp.is_error
        sid = start_resp.result["session_id"]

        async def _poll() -> str:
            while True:
                read_resp = await server.handle_request(
                    RpcRequest(id="pty_read", method="terminal/read", params={"session_id": sid})
                )
                assert not read_resp.is_error
                out = str(read_resp.result["output"])
                if "DONE" in out:
                    return out
                await asyncio.sleep(0.03)

        try:
            return await asyncio.wait_for(_poll(), timeout=5.0)
        finally:
            await server.handle_request(
                RpcRequest(id="pty_close", method="terminal/close", params={"session_id": sid})
            )

    try:
        # 1) Initial policy excludes ALPHA but allows BETA.
        out_before = await _run_pty_probe()
        assert "ALPHA=False" in out_before
        assert "BETA=True" in out_before

        # 2) config/update adds CUSTOM_APP_FLAG_* exclusion.
        updated_cfg = initial_cfg.model_copy(
            update={
                "shell_environment_policy": ShellEnvironmentPolicy(
                    exclude_globs=["CUSTOM_APP_FLAG_*"],
                )
            }
        )
        upd_resp = await server.handle_request(
            RpcRequest(
                id="cfg_upd",
                method="config/update",
                params={"config": updated_cfg.model_dump(mode="json")},
            )
        )
        assert not upd_resp.is_error

        # 3) Newly spawned PTY must immediately omit BOTH ALPHA and BETA!
        out_after = await _run_pty_probe()
        assert "ALPHA=False" in out_after
        assert "BETA=False" in out_after
    finally:
        await server.shutdown()


# ---------------------------------------------------------------------------
# Med Coalescing: byte-budget & max_coalesced_bytes cap preserve 100% text
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_med_coalescing_caps_per_frame_bytes_and_preserves_all_text() -> None:
    """Burst of deltas splits cleanly at max_coalesced_bytes with 100% text preserved."""
    max_frame_bytes = 512
    queue = BoundedEventQueue(
        max_size=64,
        coalesce_threshold=2,
        max_coalesced_bytes=max_frame_bytes,
        max_queued_bytes=64 * 1024,
    )

    chunks = [f"[{i:03d}:{'x' * 60}]" for i in range(40)]
    expected_text = "".join(chunks)

    for idx, chunk in enumerate(chunks, start=1):
        ev = ItemDeltaEvent(
            seq=idx,
            thread_id="thr_coal",
            turn_id="turn_coal",
            item_id="item_coal",
            field="text",
            delta=chunk,
        )
        ok = await asyncio.wait_for(
            queue.put(RpcNotification(method="event", params=ev.model_dump(mode="json"))),
            timeout=2.0,
        )
        assert ok is True

    await queue.close()

    emitted: list[RpcNotification] = []
    while True:
        item = await asyncio.wait_for(queue.get(), timeout=2.0)
        if item is None:
            break
        assert isinstance(item, RpcNotification)
        emitted.append(item)

    assert len(emitted) > 2, "Must split into multiple bounded chunks under max_coalesced_bytes"
    assert queue.coalesced_count > 0, "Some deltas must have coalesced"

    for msg in emitted:
        raw_bytes = len(msg.model_dump_json().encode("utf-8"))
        assert raw_bytes <= max_frame_bytes, (
            f"Coalesced frame exceeded max_coalesced_bytes ({raw_bytes} > {max_frame_bytes})"
        )

    combined = "".join(str(msg.params["delta"]) for msg in emitted)
    assert combined == expected_text
    assert queue.queued_bytes == 0


@pytest.mark.asyncio
async def test_med_coalescing_enforces_max_queued_bytes_backpressure() -> None:
    """Producer blocks when max_queued_bytes is full and resumes when consumer drains."""
    queue = BoundedEventQueue(
        max_size=100,
        coalesce_threshold=100,
        max_coalesced_bytes=400,
        max_queued_bytes=700,
    )

    msg1 = RpcNotification(method="custom/ping", params={"payload": "A" * 350})
    msg2 = RpcNotification(method="custom/ping", params={"payload": "B" * 350})
    assert await queue.put(msg1) is True

    # Second put exceeds max_queued_bytes=700 so it must block until msg1 is drained.
    put_task = asyncio.create_task(queue.put(msg2))
    await asyncio.sleep(0.05)
    assert not put_task.done(), "Producer must apply backpressure at max_queued_bytes"

    drained1 = await asyncio.wait_for(queue.get(), timeout=2.0)
    assert drained1 == msg1
    assert await asyncio.wait_for(put_task, timeout=2.0) is True

    drained2 = await asyncio.wait_for(queue.get(), timeout=2.0)
    assert drained2 == msg2
    await queue.close()


# ---------------------------------------------------------------------------
# Med Workflow shutdown: server.shutdown() cancels & awaits active workflow tasks
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_med_workflow_tasks_cancelled_and_awaited_on_server_shutdown(
    tmp_path: Path,
) -> None:
    """CodexAppServer.shutdown() must cancel and await active WorkflowRunner tasks."""
    cfg = CodexConfig(model_provider="scripted", model="scripted-model")
    engine = CodexEngine(
        provider=_ScriptedProvider([[ModelChunk(text_delta="ok", finish_reason="stop")]]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "rollouts_wf_sd"),
        config=cfg,
    )
    server = CodexAppServer(engine=engine, config=cfg)

    runner = engine.workflow_runner
    task_started = asyncio.Event()
    task_cancelled = asyncio.Event()

    async def _long_running_workflow() -> WorkflowState:
        task_started.set()
        try:
            await asyncio.sleep(60.0)
        except asyncio.CancelledError:
            task_cancelled.set()
            raise
        raise AssertionError("unreachable")

    wf_task: asyncio.Task[WorkflowState] = asyncio.create_task(_long_running_workflow())
    runner._tasks["thr_wf_shutdown"] = wf_task

    await asyncio.wait_for(task_started.wait(), timeout=2.0)
    assert runner.is_running("thr_wf_shutdown") is True

    await asyncio.wait_for(server.shutdown(), timeout=5.0)

    assert task_cancelled.is_set()
    assert wf_task.done()
    assert runner.is_running("thr_wf_shutdown") is False
    assert runner._tasks == {}


# ---------------------------------------------------------------------------
# C1 & Med Automations: fail-closed sandbox, per-task lock, orphan cleanup & backoff
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_c1_automations_fail_closed_on_unavailable_sandbox_and_engine_trust_mismatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Automations fail closed when OS sandbox is unavailable OR engine is TRUSTED_LOCAL_DEV."""
    workspace = tmp_path / "ws_auto_c1"
    workspace.mkdir()

    # 1) select_sandbox_backend raises SandboxUnavailableError -> AutomationSecurityError
    def _raise_unavailable(*_args: Any, **_kwargs: Any) -> Any:
        raise SandboxUnavailableError("AppContainer unavailable on this Windows host")

    monkeypatch.setattr("codex_server.automations.select_sandbox_backend", _raise_unavailable)

    os_engine = CodexEngine(
        provider=_ScriptedProvider([[ModelChunk(text_delta="ok", finish_reason="stop")]]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_c1_a"),
        config=CodexConfig(execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED),
    )
    scheduler_default = AutomationScheduler(
        os_engine,
        storage_dir=tmp_path / "auto_c1_a",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
    )
    task = scheduler_default.create_task(
        name="Blocked No Sandbox",
        prompt="Run check",
        cwd=str(workspace),
        schedule_rrule="FREQ=HOURLY;INTERVAL=1",
    )
    with pytest.raises(AutomationSecurityError, match="AppContainer unavailable"):
        await scheduler_default.run_task_now(task.id)
    assert await os_engine.list_threads() == []

    # 2) Scheduler set to OS_SANDBOXED + custom checker True, but engine is TRUSTED_LOCAL_DEV
    dev_engine = CodexEngine(
        provider=_ScriptedProvider([[ModelChunk(text_delta="ok", finish_reason="stop")]]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_c1_b"),
        config=CodexConfig(execution_trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV),
    )
    mismatched_scheduler = AutomationScheduler(
        dev_engine,
        storage_dir=tmp_path / "auto_c1_b",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_checker=lambda: True,
    )
    task2 = mismatched_scheduler.create_task(
        name="Blocked Engine Mismatch",
        prompt="Run check",
        cwd=str(workspace),
        schedule_rrule="FREQ=HOURLY;INTERVAL=1",
    )
    with pytest.raises(AutomationSecurityError, match="engine"):
        await mismatched_scheduler.run_task_now(task2.id)
    assert await dev_engine.list_threads() == []


@pytest.mark.asyncio
async def test_med_automations_per_task_lock_prevents_overlapping_runs(tmp_path: Path) -> None:
    """Overlapping tick() and concurrent run_task_now() must never launch duplicate runs."""
    workspace = tmp_path / "ws_auto_lock"
    workspace.mkdir()

    run_started = asyncio.Event()
    release_run = asyncio.Event()
    provider = _ScriptedProvider(
        [[ModelChunk(text_delta="Single run done", finish_reason="stop")]],
        on_start=run_started,
        wait_before_start=release_run,
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_lock"),
        config=CodexConfig(
            model_provider="scripted",
            model="scripted-model",
            execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        ),
    )
    scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "auto_lock",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_checker=lambda: True,
    )
    task = scheduler.create_task(
        name="Exclusive Task",
        prompt="Run exclusively",
        cwd=str(workspace),
        schedule_rrule="FREQ=MINUTELY;INTERVAL=1",
        use_worktree=False,
    )

    due_time = datetime.now(UTC) + timedelta(minutes=5)
    first_tick = asyncio.create_task(scheduler.tick(now=due_time))
    await asyncio.wait_for(run_started.wait(), timeout=5.0)
    assert scheduler.is_task_running(task.id) is True

    # Overlapping tick() skips the running task and returns [].
    second_tick_result = await asyncio.wait_for(scheduler.tick(now=due_time), timeout=2.0)
    assert second_tick_result == []

    # Concurrent direct run_task_now() raises RuntimeError instead of launching a duplicate.
    with pytest.raises(RuntimeError, match="already running"):
        await scheduler.run_task_now(task.id)

    # Release first run and verify exactly 1 provider execution happened.
    release_run.set()
    first_items = await asyncio.wait_for(first_tick, timeout=5.0)
    assert len(first_items) == 1
    assert first_items[0].status == "completed"
    assert provider.call_count == 1
    assert scheduler.is_task_running(task.id) is False


@pytest.mark.asyncio
async def test_med_automations_setup_failure_cleans_orphan_worktree_and_applies_backoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Setup failure after create_worktree cleans up orphan worktree and applies backoff."""
    repo = _init_git_repo(tmp_path / "repo_orphan")
    wt_manager = WorktreeManager(worktrees_dir=tmp_path / "wt_orphan")
    engine = CodexEngine(
        provider=_ScriptedProvider([[ModelChunk(text_delta="ok", finish_reason="stop")]]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_orphan"),
        config=CodexConfig(
            model_provider="scripted",
            model="scripted-model",
            execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        ),
    )

    async def _boom_start_thread(*_args: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("simulated start_thread setup failure")

    monkeypatch.setattr(engine, "start_thread", _boom_start_thread)

    scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "auto_orphan",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        worktree_manager=wt_manager,
        sandbox_checker=lambda: True,
    )
    scheduler.create_task(
        name="Setup Failure Task",
        prompt="Will fail during setup",
        cwd=str(repo),
        schedule_rrule="FREQ=MINUTELY;INTERVAL=1",
        use_worktree=True,
    )

    # First failure at t1
    t1 = datetime.now(UTC) + timedelta(minutes=5)
    items1 = await asyncio.wait_for(scheduler.tick(now=t1), timeout=5.0)
    assert len(items1) == 1
    assert items1[0].status == "failed"
    assert "simulated start_thread setup failure" in items1[0].summary
    assert items1[0].worktree_path is None

    # Orphan worktree must have been cleaned up!
    assert await wt_manager.list_worktrees(repo) == []

    tasks_after_1 = scheduler.list_tasks()
    assert tasks_after_1[0].consecutive_failures == 1
    assert tasks_after_1[0].last_error is not None
    next_1 = tasks_after_1[0].next_run_at
    assert next_1 is not None
    assert next_1 >= t1 + timedelta(seconds=60)

    # Immediate re-tick at t1 + 10s must NOT tight-loop retry!
    assert await scheduler.tick(now=t1 + timedelta(seconds=10)) == []

    # Second failure at next_1 applies exponential backoff (>= 120s > 60s normal interval).
    items2 = await asyncio.wait_for(scheduler.tick(now=next_1), timeout=5.0)
    assert len(items2) == 1
    assert items2[0].status == "failed"
    assert await wt_manager.list_worktrees(repo) == []

    tasks_after_2 = scheduler.list_tasks()
    assert tasks_after_2[0].consecutive_failures == 2
    next_2 = tasks_after_2[0].next_run_at
    assert next_2 is not None
    assert next_2 >= next_1 + timedelta(seconds=120)


# ---------------------------------------------------------------------------
# Med JSON-RPC 2.0: Strict envelope validation & error codes on stdio + WS
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_med_jsonrpc2_strict_stdio_parse_and_invalid_request_errors() -> None:
    """Stdio transport returns -32700 on malformed JSON and -32600 on missing jsonrpc:'2.0'."""
    server = CodexAppServer()

    in_q: queue.Queue[str] = queue.Queue()
    out_q: queue.Queue[str] = queue.Queue()

    class _QueueReader:
        def readline(self) -> str:
            return in_q.get()

    class _QueueWriter:
        def write(self, data: str) -> int:
            for line in data.splitlines():
                if line.strip():
                    out_q.put(line)
            return len(data)

        def flush(self) -> None:
            return None

    server_task = asyncio.create_task(
        run_stdio_server(
            server,
            stdin=cast(TextIO, _QueueReader()),
            stdout=cast(TextIO, _QueueWriter()),
        )
    )

    try:
        in_q.put("{not valid json\n")
        raw1 = await asyncio.wait_for(asyncio.to_thread(out_q.get), timeout=5.0)

        in_q.put(json.dumps({"id": "bad_1", "method": "initialize", "params": {}}) + "\n")
        raw2 = await asyncio.wait_for(asyncio.to_thread(out_q.get), timeout=5.0)

        in_q.put(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "ok_1",
                    "method": "initialize",
                    "params": {"client_info": {"name": "test-client", "version": "0.1.0"}},
                }
            )
            + "\n"
        )
        raw3 = await asyncio.wait_for(asyncio.to_thread(out_q.get), timeout=5.0)
    finally:
        in_q.put("")  # EOF to trigger clean server exit
        await asyncio.wait_for(server_task, timeout=5.0)

    parsed = [json.loads(raw1), json.loads(raw2), json.loads(raw3)]

    # 1) Malformed JSON -> -32700 Parse Error
    assert parsed[0]["jsonrpc"] == "2.0"
    assert parsed[0]["id"] is None
    assert parsed[0]["error"]["code"] == JSONRPC_PARSE_ERROR
    assert "result" not in parsed[0]

    # 2) Missing "jsonrpc": "2.0" -> -32600 Invalid Request
    assert parsed[1]["jsonrpc"] == "2.0"
    assert parsed[1]["id"] == "bad_1"
    assert parsed[1]["error"]["code"] == JSONRPC_INVALID_REQUEST
    assert "result" not in parsed[1]

    # 3) Valid request -> strict JSON-RPC 2.0 response with result only
    assert parsed[2]["jsonrpc"] == "2.0"
    assert parsed[2]["id"] == "ok_1"
    assert "result" in parsed[2]
    assert "error" not in parsed[2]


@pytest.mark.asyncio
async def test_med_jsonrpc2_strict_websocket_parse_and_invalid_request_errors() -> None:
    """WebSocket transport returns -32700 on malformed JSON and -32600 on missing jsonrpc:'2.0'."""
    server = CodexAppServer()

    async with (
        WebSocketAppServer(server, host="127.0.0.1", port=0) as ws_server,
        ws_connect(
            ws_server.url,
            additional_headers={"Authorization": f"Bearer {ws_server.token}"},
        ) as raw_ws,
    ):
        # 1) Malformed JSON -> -32700 Parse Error
        await raw_ws.send("{broken json")
        resp1 = json.loads(await asyncio.wait_for(raw_ws.recv(), timeout=5.0))
        assert resp1["jsonrpc"] == "2.0"
        assert resp1["id"] is None
        assert resp1["error"]["code"] == JSONRPC_PARSE_ERROR
        assert "result" not in resp1

        # 2) Missing "jsonrpc": "2.0" -> -32600 Invalid Request
        await raw_ws.send(json.dumps({"id": "ws_bad_1", "method": "initialize", "params": {}}))
        resp2 = json.loads(await asyncio.wait_for(raw_ws.recv(), timeout=5.0))
        assert resp2["jsonrpc"] == "2.0"
        assert resp2["id"] == "ws_bad_1"
        assert resp2["error"]["code"] == JSONRPC_INVALID_REQUEST
        assert "result" not in resp2

        # 3) Valid request -> strict JSON-RPC 2.0 response with result only
        await raw_ws.send(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": "ws_ok_1",
                    "method": "initialize",
                    "params": {"client_info": {"name": "test-ws", "version": "0.1.0"}},
                }
            )
        )
        resp3 = json.loads(await asyncio.wait_for(raw_ws.recv(), timeout=5.0))
        assert resp3["jsonrpc"] == "2.0"
        assert resp3["id"] == "ws_ok_1"
        assert "result" in resp3
        assert "error" not in resp3
