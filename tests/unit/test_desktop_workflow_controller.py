"""Unit tests for Stage 5B-1: DesktopBackendController workflow & mid-turn steer integration."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_desktop.controller import DesktopBackendController, _describe_item_activity
from codex_desktop.state import ThreadRunState, ThreadUiModel
from codex_protocol import (
    CodexConfig,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowPhase,
    WorkflowState,
    WorkflowStateChangedEvent,
    WorkflowTerminalStatus,
    WorkflowUpdateItem,
    WorkMode,
)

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
        "acceptance_criteria": ["AC-001: feature.txt exists with expected output"],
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


def _make_pass_verdict_json(score: float = 97.5) -> str:
    payload = {
        "verdict": "PASS",
        "score": score,
        "summary": "All acceptance criteria satisfied.",
        "issues": [],
        "evidence_checked": ["workspace files"],
    }
    return f"```json\n{json.dumps(payload, indent=2)}\n```"


def _current_run_state(model: ThreadUiModel) -> ThreadRunState:
    return model.run_state


def _build_engine(
    base_dir: Path,
    provider: _ScriptedProvider,
) -> tuple[Path, CodexEngine]:
    workspace = base_dir / "workspace"
    workspace.mkdir(parents=True, exist_ok=True)
    store = JsonlRolloutStore(sessions_dir=base_dir / "sessions")
    cfg = CodexConfig(model_provider="fake", model="fake-codex")
    engine = CodexEngine(
        store=store,
        tools=ToolRegistry.default(),
        provider=provider,
        config=cfg,
        enable_subagents=False,
    )
    return workspace, engine


async def _wait_until(
    predicate: Any,
    *,
    timeout: float = 8.0,
    interval: float = 0.01,
) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise TimeoutError(f"Condition not met within {timeout:.1f}s")
        await asyncio.sleep(interval)


async def test_workflow_send_prompt_awaits_approval_and_runs_to_accepted(tmp_path: Path) -> None:
    """send_prompt in WORKFLOW mode awaits plan approval; attach + approve runs to ACCEPTED."""
    provider = _ScriptedProvider(
        responses=[
            # 1. Planner
            [ModelChunk(text_delta=_make_plan_json(), finish_reason="stop")],
            # 2. Worker tool call + completion
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_wf1", "feature.txt", "implemented\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Implemented M1.", finish_reason="stop")],
            # 3. Evaluator PASS verdict
            [ModelChunk(text_delta=_make_pass_verdict_json(98.5), finish_reason="stop")],
        ]
    )
    workspace, engine = _build_engine(tmp_path, provider)

    state_notifications: list[str] = []
    ref_src = tmp_path / "design_ref.png"
    ref_src.write_bytes(_MINIMAL_PNG_BYTES)

    async with DesktopBackendController(
        engine=engine,
        on_state_changed=state_notifications.append,
        persist_state=False,
    ) as controller:
        controller.set_auto_approve(True)
        ui_model = await controller.create_thread(cwd=str(workspace), title="Workflow Desktop Test")
        thread_id = ui_model.thread.id
        assert ui_model.workflow_state is None

        wf_cfg = WorkflowConfig(
            context_strategy=WorkflowContextStrategy.RALPH_LOOP,
            require_plan_approval=True,
            use_worktree=False,
            auto_checkpoint=True,
            max_iterations=4,
        )
        handle = await controller.send_prompt(
            thread_id,
            "Build feature.txt",
            mode=WorkMode.WORKFLOW,
            workflow_config=wf_cfg,
        )
        await asyncio.wait_for(handle.wait(), timeout=10.0)

        # 1. Plan approval pause state reflected in ThreadUiModel
        assert ui_model.workflow_state is not None
        assert ui_model.workflow_state.phase == WorkflowPhase.AWAITING_APPROVAL
        assert _current_run_state(ui_model) == "idle"
        assert ui_model.turn_started_at is None
        assert len(ui_model.workflow_state.milestones) == 1

        # 2. Attach reference and verify model.workflow_state sync
        attached_path, ref_state = await controller.attach_workflow_reference(
            thread_id,
            str(ref_src),
        )
        assert Path(attached_path).is_file()
        assert ref_state is not None
        assert ui_model.workflow_state is not None
        assert attached_path in ui_model.workflow_state.references

        # 3. Approve plan and watch live updates until ACCEPTED
        approved_state = await controller.approve_workflow_plan(
            thread_id,
            approved=True,
            feedback="Proceed with M1.",
        )
        assert approved_state is not None
        assert approved_state.phase in {WorkflowPhase.EXECUTING, WorkflowPhase.COMPLETED}

        await _wait_until(
            lambda: (
                ui_model.workflow_state is not None
                and ui_model.workflow_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
            ),
            timeout=10.0,
        )
        await engine.workflow_runner.wait_for_workflow(thread_id, timeout=10.0)

        assert ui_model.workflow_state is not None
        assert ui_model.workflow_state.phase == WorkflowPhase.COMPLETED
        assert ui_model.workflow_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
        assert _current_run_state(ui_model) == "idle"
        assert ui_model.turn_started_at is None
        assert (workspace / "feature.txt").read_text(encoding="utf-8").strip() == "implemented"
        assert thread_id in state_notifications


async def test_steer_active_turn_injects_steering_and_updates_activity(tmp_path: Path) -> None:
    """steer_active_turn sends mid-turn steering input and updates model.activity_text."""
    call_entered = asyncio.Event()
    call_release = asyncio.Event()

    provider = _ScriptedProvider(
        responses=[
            # Iteration 1: gated so we can steer while turn is active, then emit tool call
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_steer1", "note.txt", "draft\n")],
                    finish_reason="tool_calls",
                )
            ],
            # Iteration 2: receives the queued steering text in messages
            [ModelChunk(text_delta="Steered response complete.", finish_reason="stop")],
        ],
        gate_on_calls={0: (call_entered, call_release)},
    )
    workspace, engine = _build_engine(tmp_path, provider)

    notifications: list[str] = []
    async with DesktopBackendController(
        engine=engine,
        on_state_changed=notifications.append,
        persist_state=False,
    ) as controller:
        controller.set_auto_approve(True)
        ui_model = await controller.create_thread(cwd=str(workspace), title="Steer Test")
        thread_id = ui_model.thread.id

        # Steering when idle returns False
        assert await controller.steer_active_turn(thread_id, "No active turn") is False

        handle = await controller.send_prompt(thread_id, "Write a draft note.")
        await asyncio.wait_for(call_entered.wait(), timeout=5.0)
        assert _current_run_state(ui_model) == "running"

        steer_text = "Focus on keeping the note concise and include a summary"
        accepted = await controller.steer_active_turn(thread_id, steer_text)
        assert accepted is True
        assert ui_model.activity_text == f"Steering: {steer_text[:60]}"

        call_release.set()
        await asyncio.wait_for(handle.wait(), timeout=10.0)

        assert _current_run_state(ui_model) == "idle"
        assert provider.call_count == 2
        assert any(
            steer_text in str(msg.get("content", ""))
            for msg in provider.messages_log[1]
        )


async def test_load_thread_history_restores_workflow_state_after_restart(tmp_path: Path) -> None:
    """load_thread_history restores workflow_state across restarts (replay & fallback)."""
    provider1 = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta=_make_plan_json("Persisted milestone"), finish_reason="stop")],
        ]
    )
    workspace, engine1 = _build_engine(tmp_path, provider1)

    async with DesktopBackendController(engine=engine1, persist_state=False) as controller1:
        ui_model1 = await controller1.create_thread(cwd=str(workspace), title="Persist WF")
        thread_id = ui_model1.thread.id
        handle = await controller1.send_prompt(
            thread_id,
            "Plan a persisted workflow",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                require_plan_approval=True,
                use_worktree=False,
                auto_checkpoint=False,
            ),
        )
        await handle.wait()
        assert ui_model1.workflow_state is not None
        assert ui_model1.workflow_state.phase == WorkflowPhase.AWAITING_APPROVAL
        workflow_id = ui_model1.workflow_state.workflow_id

    # Restart with a brand-new CodexEngine + DesktopBackendController pointing at same dirs
    provider2 = _ScriptedProvider(responses=[])
    _workspace2, engine2 = _build_engine(tmp_path, provider2)
    async with DesktopBackendController(engine=engine2, persist_state=False) as controller2:
        await controller2.refresh_threads()
        restored = await controller2.load_thread_history(thread_id)
        assert restored is not None
        assert restored.workflow_state is not None
        assert restored.workflow_state.workflow_id == workflow_id
        assert restored.workflow_state.phase == WorkflowPhase.AWAITING_APPROVAL
        assert len(restored.workflow_state.milestones) == 1
        assert restored.workflow_state.milestones[0].title == "Persisted milestone"

        # Also verify fallback to client.workflow_status(thread_id) when rollout log has no
        # WorkflowStateChangedEvent entries (simulating STATE.json-only restoration).
        rollout_file = tmp_path / "sessions" / f"{thread_id}.jsonl"
        kept_lines = [
            line
            for line in rollout_file.read_text(encoding="utf-8").splitlines()
            if '"workflow.stateChanged"' not in line
        ]
        rollout_file.write_text("\n".join(kept_lines) + "\n", encoding="utf-8")

        restored_fallback = await controller2.load_thread_history(thread_id, force=True)
        assert restored_fallback is not None
        assert restored_fallback.workflow_state is not None
        assert restored_fallback.workflow_state.workflow_id == workflow_id
        assert restored_fallback.workflow_state.phase == WorkflowPhase.AWAITING_APPROVAL


async def test_workflow_pause_resume_cancel_rollback_and_activity_helpers(tmp_path: Path) -> None:
    """Pause, resume, cancel, refresh, rollback, and activity helpers sync ThreadUiModel."""
    worker_started_1 = asyncio.Event()
    worker_release_1 = asyncio.Event()
    worker_started_2 = asyncio.Event()
    worker_release_2 = asyncio.Event()

    control_provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta=_make_plan_json("Controllable task"), finish_reason="stop")],
            [ModelChunk(text_delta="worker pass 1", finish_reason="stop")],
            [ModelChunk(text_delta="worker pass 2", finish_reason="stop")],
        ],
        gate_on_calls={
            1: (worker_started_1, worker_release_1),
            2: (worker_started_2, worker_release_2),
        },
    )
    workspace1, engine1 = _build_engine(tmp_path / "ctrl", control_provider)

    async with DesktopBackendController(engine=engine1, persist_state=False) as controller:
        ui_model = await controller.create_thread(cwd=str(workspace1), title="Control WF")
        thread_id = ui_model.thread.id

        handle = await controller.send_prompt(
            thread_id,
            "Run controllable workflow",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                require_plan_approval=True,
                use_worktree=False,
                auto_checkpoint=False,
                max_iterations=5,
            ),
        )
        await asyncio.wait_for(handle.wait(), timeout=10.0)
        assert _current_run_state(ui_model) == "idle"

        await controller.approve_workflow_plan(thread_id, approved=True)
        await asyncio.wait_for(worker_started_1.wait(), timeout=5.0)
        assert _current_run_state(ui_model) == "running"
        assert ui_model.turn_started_at is not None

        paused = await controller.pause_workflow(thread_id)
        assert paused is not None
        assert paused.phase == WorkflowPhase.PAUSED
        assert _current_run_state(ui_model) == "idle"
        assert ui_model.turn_started_at is None
        assert ui_model.workflow_state is not None
        assert ui_model.workflow_state.phase == WorkflowPhase.PAUSED

        resumed = await controller.resume_workflow(thread_id)
        assert resumed is not None
        assert resumed.phase == WorkflowPhase.EXECUTING
        assert _current_run_state(ui_model) == "running"
        assert ui_model.turn_started_at is not None
        await asyncio.wait_for(worker_started_2.wait(), timeout=5.0)

        cancelled = await controller.cancel_workflow(thread_id)
        assert cancelled is not None
        assert cancelled.terminal_status == WorkflowTerminalStatus.CANCELLED
        assert _current_run_state(ui_model) == "idle"
        assert ui_model.turn_started_at is None

        refreshed = await controller.refresh_workflow_state(thread_id)
        assert refreshed is not None
        assert refreshed.terminal_status == WorkflowTerminalStatus.CANCELLED

        # Verify _handle_event on WorkflowStateChangedEvent with FAILED + failover notice
        failed_state = WorkflowState(
            thread_id=thread_id,
            phase=WorkflowPhase.FAILED,
            iteration=2,
            active_role="worker",
            active_provider="backup",
            active_model="model-b",
            failover_notices=["Switched to backup/model-b after 429"],
        )
        await controller._handle_event(
            WorkflowStateChangedEvent(thread_id=thread_id, state=failed_state)
        )
        assert _current_run_state(ui_model) == "error"
        assert "iter 2" in ui_model.activity_text
        assert "backup/model-b" in ui_model.activity_text
        assert "Switched to backup/model-b" in ui_model.activity_text

    # Verify rollback_workflow restores workspace file and syncs model
    rb_provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta=_make_plan_json("Modify app.txt"), finish_reason="stop")],
            [
                ModelChunk(
                    tool_calls=[_write_file_tool_call("call_rb1", "app.txt", "v2\n")],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Updated app.txt.", finish_reason="stop")],
            [ModelChunk(text_delta=_make_pass_verdict_json(96.0), finish_reason="stop")],
        ]
    )
    workspace2, engine2 = _build_engine(tmp_path / "rb", rb_provider)
    (workspace2 / "app.txt").write_text("v1\n", encoding="utf-8")

    async with DesktopBackendController(engine=engine2, persist_state=False) as controller2:
        controller2.set_auto_approve(True)
        ui_model2 = await controller2.create_thread(cwd=str(workspace2), title="Rollback WF")
        thread_id2 = ui_model2.thread.id
        handle2 = await controller2.send_prompt(
            thread_id2,
            "Update app.txt",
            mode=WorkMode.WORKFLOW,
            workflow_config=WorkflowConfig(
                require_plan_approval=False,
                use_worktree=False,
                auto_checkpoint=True,
                max_iterations=3,
            ),
        )
        await handle2.wait()
        await engine2.workflow_runner.wait_for_workflow(thread_id2, timeout=10.0)
        assert (workspace2 / "app.txt").read_text(encoding="utf-8").strip() == "v2"
        assert ui_model2.workflow_state is not None
        assert len(ui_model2.workflow_state.checkpoints) >= 1

        cp_id = ui_model2.workflow_state.checkpoints[0].checkpoint_id
        restored_ok, rb_state = await controller2.rollback_workflow(thread_id2, cp_id)
        assert restored_ok is True
        assert rb_state is not None
        assert (workspace2 / "app.txt").read_text(encoding="utf-8").strip() == "v1"

    # Verify _describe_item_activity handles WorkflowUpdateItem cleanly
    wf_item = WorkflowUpdateItem(
        workflow_id="wf_123",
        phase=WorkflowPhase.VERIFYING,
        summary="Running pytest suite",
    )
    assert _describe_item_activity(wf_item) == "[verifying] Running pytest suite"
