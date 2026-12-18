"""Stage 4 unit tests: Server RPCs & SDK integration for WorkMode.GOAL & WorkMode.WORKFLOW."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    ItemCompletedEvent,
    ProtocolEvent,
    TurnCompletedEvent,
    TurnStatus,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowPhase,
    WorkflowTerminalStatus,
    WorkflowUpdateItem,
    WorkMode,
)
from codex_protocol.events import WorkflowStateChangedEvent
from codex_sdk import AsyncCodex, Codex, InProcessTransport
from codex_server import CodexAppServer

_MINIMAL_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    b"\x00\x00\x00\x0cIDATx\x9cc```\x00\x00\x00\x04\x00\x01\xf6\x178U"
    b"\x00\x00\x00\x00IEND\xaeB`\x82"
)


class _ScriptedProvider:
    """Deterministic async ModelProvider with optional per-call synchronization gates."""

    def __init__(
        self,
        responses: list[list[ModelChunk]],
        *,
        gate_on_calls: dict[int, tuple[asyncio.Event, asyncio.Event]] | None = None,
        name: str = "scripted",
    ) -> None:
        self.name = name
        self._responses = [list(chunks) for chunks in responses]
        self._gate_on_calls = dict(gate_on_calls or {})
        self.call_count = 0
        self.messages_log: list[list[dict[str, Any]]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort
        call_idx = self.call_count
        self.call_count += 1
        self.messages_log.append([dict(msg) for msg in messages])

        gate = self._gate_on_calls.get(call_idx)
        if gate is not None:
            entered, release = gate
            entered.set()
            await release.wait()

        if self._responses:
            chunks = self._responses.pop(0)
        else:
            chunks = [ModelChunk(text_delta="done", finish_reason="stop")]

        for chunk in chunks:
            yield chunk


def _write_file_tool_call(call_id: str, path: str, content: str) -> dict[str, Any]:
    return {
        "id": call_id,
        "type": "function",
        "function": {
            "name": "write_file",
            "arguments": json.dumps({"path": path, "content": content}),
        },
    }


def _make_plan_json(milestone_title: str = "Implement feature") -> str:
    payload = {
        "spec_markdown": "# Specification\n\nDeliver the requested feature cleanly.",
        "acceptance_criteria": ["AC-001: Feature file exists with expected content"],
        "clarification_questions": [],
        "milestones": [
            {
                "id": "M1",
                "title": milestone_title,
                "description": "Write feature.txt with expected output.",
                "acceptance_criteria": ["AC-001"],
                "verify_commands": [],
            }
        ],
    }
    return f"```json\n{json.dumps(payload, indent=2)}\n```"


def _make_pass_verdict_json(score: float = 98.0) -> str:
    payload = {
        "verdict": "PASS",
        "score": score,
        "summary": "All acceptance criteria satisfied.",
        "issues": [],
        "evidence_checked": ["workspace files"],
    }
    return f"```json\n{json.dumps(payload, indent=2)}\n```"


def _build_engine_and_server(
    tmp_path: Path,
    provider: _ScriptedProvider,
) -> tuple[Path, CodexEngine, CodexAppServer]:
    workspace = tmp_path / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    cfg = CodexConfig(
        model_provider="fake",
        model="fake-codex",
        approval_policy=ApprovalPolicy.NEVER,
    )
    engine = CodexEngine(
        store=store,
        tools=ToolRegistry.default(),
        provider=provider,
        config=cfg,
        enable_subagents=False,
    )
    server = CodexAppServer(engine=engine, config=cfg)
    return workspace, engine, server


async def test_goal_mode_end_to_end_via_sdk_turn_start(tmp_path: Path) -> None:
    """WorkMode.GOAL with goal_verify_command + max_goal_rounds runs end-to-end via SDK."""
    provider = _ScriptedProvider(
        responses=[
            # Round 1: write wrong answer, finish round -> verify command fails
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_r1", "answer.txt", "wrong\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Wrote initial draft.", finish_reason="stop")],
            # Round 2: fix answer.txt -> verify command passes
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_r2", "answer.txt", "42\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Fixed answer.txt to 42.", finish_reason="stop")],
        ]
    )
    workspace, _engine, server = _build_engine_and_server(tmp_path, provider)

    verify_cmd = (
        f'"{sys.executable}" -c '
        '"from pathlib import Path; assert Path(\'answer.txt\').read_text().strip() == \'42\'"'
    )

    transport = InProcessTransport(server)
    async with AsyncCodex(transport, client_name="pytest-goal") as client:
        assert client.server_info is not None
        assert client.server_info.capabilities.supports_workflow is True

        thread = await client.thread_start(cwd=str(workspace), title="Goal Mode RPC Test")
        handle = await client.turn_start(
            thread.id,
            "Ensure answer.txt contains 42.",
            mode=WorkMode.GOAL,
            goal_verify_command=verify_cmd,
            max_goal_rounds=3,
        )
        completed = await handle.wait()

        assert isinstance(completed, TurnCompletedEvent)
        assert completed.status == TurnStatus.COMPLETED
        assert (workspace / "answer.txt").read_text(encoding="utf-8").strip() == "42"
        # Round 1 (2 LLM calls) + Round 2 (2 LLM calls)
        assert provider.call_count == 4


async def test_workflow_plan_approval_attach_reference_and_accept_via_sdk(
    tmp_path: Path,
) -> None:
    """WorkMode.WORKFLOW with plan approval, reference attachment, and live event streaming."""
    provider = _ScriptedProvider(
        responses=[
            # 1. Phase 0 Planner
            [ModelChunk(text_delta=_make_plan_json(), finish_reason="stop")],
            # 2. Worker tool call + completion
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_wf1", "feature.txt", "implemented\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Implemented M1.", finish_reason="stop")],
            # 3. Evaluator verdict -> PASS
            [ModelChunk(text_delta=_make_pass_verdict_json(98.0), finish_reason="stop")],
        ]
    )
    workspace, engine, server = _build_engine_and_server(tmp_path, provider)

    received_events: list[ProtocolEvent] = []
    accepted_event = asyncio.Event()

    async def _on_event(ev: ProtocolEvent) -> None:
        received_events.append(ev)
        if (
            isinstance(ev, WorkflowStateChangedEvent)
            and ev.state.terminal_status == WorkflowTerminalStatus.ACCEPTED
        ):
            accepted_event.set()

    ref_src = tmp_path / "design_ref.png"
    ref_src.write_bytes(_MINIMAL_PNG_BYTES)

    transport = InProcessTransport(server)
    async with AsyncCodex(transport, client_name="pytest-wf", on_event=_on_event) as client:
        thread = await client.thread_start(cwd=str(workspace), title="Workflow Approval Test")
        assert await client.workflow_status(thread.id) is None

        wf_cfg = WorkflowConfig(
            context_strategy=WorkflowContextStrategy.RALPH_LOOP,
            require_plan_approval=True,
            use_worktree=False,
            auto_checkpoint=True,
            max_iterations=4,
        )
        handle = await client.turn_start(
            thread.id,
            "Build feature.txt",
            mode=WorkMode.WORKFLOW,
            workflow_config=wf_cfg,
        )
        turn_events = [ev async for ev in handle.stream()]

        # Both turn stream and on_event callback receive AWAITING_APPROVAL state changes
        assert any(
            isinstance(ev, WorkflowStateChangedEvent)
            and ev.state.phase == WorkflowPhase.AWAITING_APPROVAL
            for ev in turn_events
        )
        assert any(
            isinstance(ev, WorkflowStateChangedEvent)
            and ev.state.phase == WorkflowPhase.AWAITING_APPROVAL
            for ev in received_events
        )

        # workflow/status returns AWAITING_APPROVAL state
        status_before = await client.workflow_status(thread.id)
        assert status_before is not None
        assert status_before.phase == WorkflowPhase.AWAITING_APPROVAL
        assert len(status_before.milestones) == 1
        assert status_before.milestones[0].id == "M1"

        # workflow/attach_reference attaches the temp PNG
        attached_path, ref_state = await client.workflow_attach_reference(
            thread.id,
            str(ref_src),
        )
        assert Path(attached_path).is_file()
        assert Path(attached_path).read_bytes() == _MINIMAL_PNG_BYTES
        assert ref_state is not None
        assert attached_path in ref_state.references

        # workflow/approve_plan launches background execution
        approved_state = await client.workflow_approve_plan(
            thread.id,
            approved=True,
            feedback="Looks good, proceed.",
        )
        assert approved_state is not None
        assert approved_state.phase in {WorkflowPhase.EXECUTING, WorkflowPhase.COMPLETED}

        # Wait for live WorkflowStateChangedEvent(ACCEPTED) and background completion
        await asyncio.wait_for(accepted_event.wait(), timeout=10.0)
        await engine.workflow_runner.wait_for_workflow(thread.id, timeout=10.0)

        final_state = await client.workflow_status(thread.id)
        assert final_state is not None
        assert final_state.phase == WorkflowPhase.COMPLETED
        assert final_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
        assert (workspace / "feature.txt").read_text(encoding="utf-8").strip() == "implemented"

        # Verify live WorkflowUpdateItem notifications streamed over the wire
        update_items = [
            ev.item
            for ev in received_events
            if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, WorkflowUpdateItem)
        ]
        assert len(update_items) >= 2


async def test_workflow_pause_resume_cancel_and_rollback_rpcs(tmp_path: Path) -> None:
    """workflow_pause, resume, cancel, and rollback RPCs round-trip cleanly."""
    # Part 1: Pause -> Resume -> Cancel on an active background workflow
    worker_started_1 = asyncio.Event()
    worker_release_1 = asyncio.Event()
    worker_started_2 = asyncio.Event()
    worker_release_2 = asyncio.Event()

    control_provider = _ScriptedProvider(
        responses=[
            # 0: Planner
            [ModelChunk(text_delta=_make_plan_json("Long task"), finish_reason="stop")],
            # 1: First worker call (blocked until paused/cancelled)
            [ModelChunk(text_delta="worker pass 1", finish_reason="stop")],
            # 2: Resumed worker call (blocked until cancelled)
            [ModelChunk(text_delta="worker pass 2", finish_reason="stop")],
        ],
        gate_on_calls={
            1: (worker_started_1, worker_release_1),
            2: (worker_started_2, worker_release_2),
        },
    )
    workspace1, _engine1, server1 = _build_engine_and_server(tmp_path / "ctrl", control_provider)
    ctrl_events: list[ProtocolEvent] = []

    async def _collect_ctrl(ev: ProtocolEvent) -> None:
        ctrl_events.append(ev)

    async with AsyncCodex(
        InProcessTransport(server1),
        client_name="pytest-ctrl",
        on_event=_collect_ctrl,
    ) as client:
        thread = await client.thread_start(cwd=str(workspace1), title="Workflow Control Test")
        handle = await client.turn_start(
            thread.id,
            "Run controllable workflow",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                context_strategy=WorkflowContextStrategy.RALPH_LOOP,
                require_plan_approval=True,
                use_worktree=False,
                auto_checkpoint=False,
                max_iterations=5,
            ),
        )
        await handle.wait()

        await client.workflow_approve_plan(thread.id, approved=True)
        await asyncio.wait_for(worker_started_1.wait(), timeout=5.0)

        paused = await client.workflow_pause(thread.id)
        assert paused is not None
        assert paused.phase == WorkflowPhase.PAUSED
        assert paused.terminal_status == WorkflowTerminalStatus.IN_PROGRESS

        resumed = await client.workflow_resume(thread.id)
        assert resumed is not None
        assert resumed.phase == WorkflowPhase.EXECUTING
        await asyncio.wait_for(worker_started_2.wait(), timeout=5.0)

        cancelled = await client.workflow_cancel(thread.id)
        assert cancelled is not None
        assert cancelled.phase == WorkflowPhase.FAILED
        assert cancelled.terminal_status == WorkflowTerminalStatus.CANCELLED

        status_after = await client.workflow_status(thread.id)
        assert status_after is not None
        assert status_after.terminal_status == WorkflowTerminalStatus.CANCELLED

        phases_seen = [
            ev.state.phase for ev in ctrl_events if isinstance(ev, WorkflowStateChangedEvent)
        ]
        assert WorkflowPhase.PAUSED in phases_seen
        assert WorkflowPhase.FAILED in phases_seen

    # Part 2: Rollback restores workspace files to pre-iteration checkpoint
    rollback_provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta=_make_plan_json("Modify app.txt"), finish_reason="stop")],
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_rb1", "app.txt", "v2\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Updated app.txt to v2.", finish_reason="stop")],
            [ModelChunk(text_delta=_make_pass_verdict_json(96.0), finish_reason="stop")],
        ]
    )
    workspace2, engine2, server2 = _build_engine_and_server(tmp_path / "rb", rollback_provider)
    (workspace2 / "app.txt").write_text("v1\n", encoding="utf-8")

    async with AsyncCodex(InProcessTransport(server2), client_name="pytest-rb") as client:
        thread = await client.thread_start(cwd=str(workspace2), title="Workflow Rollback Test")
        await client.run_turn(
            thread.id,
            "Update app.txt",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                context_strategy=WorkflowContextStrategy.RALPH_LOOP,
                require_plan_approval=False,
                use_worktree=False,
                auto_checkpoint=True,
                max_iterations=3,
            ),
        )
        await engine2.workflow_runner.wait_for_workflow(thread.id, timeout=10.0)

        assert (workspace2 / "app.txt").read_text(encoding="utf-8").strip() == "v2"
        state = await client.workflow_status(thread.id)
        assert state is not None
        assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
        assert len(state.checkpoints) >= 1

        pre_cp_id = state.checkpoints[0].checkpoint_id
        restored, rb_state = await client.workflow_rollback(thread.id, pre_cp_id)
        assert restored is True
        assert rb_state is not None
        assert (workspace2 / "app.txt").read_text(encoding="utf-8").strip() == "v1"


def test_sync_codex_workflow_and_goal_wrappers(tmp_path: Path) -> None:
    """Synchronous Codex facade exposes workflow_* and goal turn_start/run_turn wrappers."""
    provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta=_make_plan_json("Sync plan"), finish_reason="stop")],
        ]
    )
    workspace, _engine, server = _build_engine_and_server(tmp_path / "sync", provider)
    ref_file = tmp_path / "sync_ref.png"
    ref_file.write_bytes(_MINIMAL_PNG_BYTES)

    with Codex(InProcessTransport(server), client_name="pytest-sync") as client:
        thread = client.thread_start(cwd=str(workspace), title="Sync Workflow Test")
        assert client.workflow_status(thread.id) is None

        completed = client.run_turn(
            thread.id,
            "Plan sync task",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                require_plan_approval=True,
                use_worktree=False,
                auto_checkpoint=False,
            ),
        )
        assert completed.status == TurnStatus.COMPLETED

        state = client.workflow_status(thread.id)
        assert state is not None
        assert state.phase == WorkflowPhase.AWAITING_APPROVAL

        attached, ref_state = client.workflow_attach_reference(thread.id, str(ref_file))
        assert Path(attached).is_file()
        assert ref_state is not None
        assert attached in ref_state.references

        cancelled = client.workflow_cancel(thread.id)
        assert cancelled is not None
        assert cancelled.terminal_status == WorkflowTerminalStatus.CANCELLED
