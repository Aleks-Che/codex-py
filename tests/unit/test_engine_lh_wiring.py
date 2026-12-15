"""Stage 2B-2 unit tests: Core Engine long-horizon wiring.

Covers:
1. Priority failover queue integration (HTTP 402 -> backup model + recoverable ErrorEvent).
2. WorkMode.REVIEW read-only enforcement (mutating tools filtered & hard-blocked).
3. WorkMode.GOAL anti-spin guard (0 tool calls on retry round) and auto-checkpointing.
4. Compaction-safe MOIM workflow context injection from WorkflowStore.
5. Engine create_checkpoint + restore_checkpoint round-trip and auto-registered workflow tools.
"""

from __future__ import annotations

import itertools
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import (
    CheckpointManager,
    CodexEngine,
    JsonlRolloutStore,
    ModelChunk,
    ProviderError,
    ToolRegistry,
)
from codex_core.visual_qa import VisualQARunner
from codex_core.workflow_store import WorkflowStore
from codex_protocol import (
    ApprovalDecision,
    CodexConfig,
    CommandExecutionItem,
    ErrorEvent,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemStatus,
    MilestoneStatus,
    ModelQueueEntry,
    ProtocolEvent,
    TextInput,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStatus,
    WorkflowConfig,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkMode,
)


def _assert_strictly_monotonic(events: list[ProtocolEvent]) -> None:
    assert events
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), f"Non-monotonic seqs: {seqs}"


class _FailingProvider:
    """Provider that always fails with a configured ProviderError."""

    def __init__(self, name: str, error: Exception) -> None:
        self.name = name
        self._error = error
        self.calls: list[str] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del messages, tools, reasoning_effort
        self.calls.append(model)
        raise self._error
        yield ModelChunk()  # pragma: no cover - keeps async generator typing


class _ScriptedCapturingProvider:
    """Deterministic provider capturing models, messages, and tool schemas."""

    def __init__(self, responses: list[list[ModelChunk]], *, name: str = "scripted") -> None:
        self.name = name
        self._responses = [list(r) for r in responses]
        self.model_calls: list[str] = []
        self.message_calls: list[list[dict[str, Any]]] = []
        self.tool_schema_calls: list[list[dict[str, Any]] | None] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del reasoning_effort
        self.model_calls.append(model)
        self.message_calls.append([dict(m) for m in messages])
        self.tool_schema_calls.append(list(tools) if tools is not None else None)
        if self._responses:
            for chunk in self._responses.pop(0):
                yield chunk
            return
        yield ModelChunk(text_delta="done", finish_reason="stop")


class _SpyAcceptApprovalGate:
    """Approval gate that records every approval request."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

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
        self.calls.append(
            {
                "thread_id": thread_id,
                "turn_id": turn_id,
                "item_id": item_id,
                "kind": kind,
                "summary": summary,
                "details": details,
            }
        )
        return ApprovalDecision.ACCEPT


async def test_engine_failover_queue_handles_402_and_emits_recoverable_error(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    primary_provider = _FailingProvider(
        "primary",
        ProviderError("Insufficient credits / billing exhausted", status_code=402),
    )
    backup_provider = _ScriptedCapturingProvider(
        responses=[[ModelChunk(text_delta="Recovered via backup model.", finish_reason="stop")]],
        name="backup",
    )

    def _factory(provider_name: str, _cfg: CodexConfig) -> Any:
        if provider_name == "primary":
            return primary_provider
        if provider_name == "backup":
            return backup_provider
        raise KeyError(f"Unexpected provider: {provider_name}")

    cfg = CodexConfig(
        model_provider="primary",
        model="primary-model",
        model_failover_queue=[
            ModelQueueEntry(provider="backup", model="backup-model"),
        ],
    )
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        store=store,
        tools=ToolRegistry.default(),
        config=cfg,
        provider_factory=_factory,
    )

    # Confirm default workflow/QA tools and properties are auto-wired.
    for expected_tool in (
        "update_plan",
        "update_progress",
        "record_evidence",
        "capture_visual_qa",
    ):
        assert engine.tools.get(expected_tool) is not None
    assert isinstance(engine.workflow_store, WorkflowStore)
    assert isinstance(engine.visual_qa, VisualQARunner)

    thread = await engine.start_thread(
        cwd=str(workspace),
        provider="primary",
        model="primary-model",
        title="Failover Test",
    )
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Hello failover")],
        workflow_id="wf_demo",
        phase="executing",
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    assert turn.workflow_id == "wf_demo"
    assert turn.phase == "executing"
    _assert_strictly_monotonic(emitted)

    assert primary_provider.calls == ["primary-model"]
    assert backup_provider.model_calls == ["backup-model"]

    failover_errors = [
        ev
        for ev in emitted
        if isinstance(ev, ErrorEvent) and "Failover:" in ev.message
    ]
    assert len(failover_errors) == 1
    assert failover_errors[0].recoverable is True
    assert "primary/primary-model" in failover_errors[0].message
    assert "backup/backup-model" in failover_errors[0].message

    completed_events = [ev for ev in emitted if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 1
    assert completed_events[0].final_response == "Recovered via backup model."


async def test_review_mode_blocks_mutating_tools_and_allows_reads(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "app.py").write_text("VALUE = 42\n", encoding="utf-8")

    provider = _ScriptedCapturingProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_review_write",
                            "name": "write_file",
                            "arguments": {
                                "path": "mutated.txt",
                                "content": "forbidden in review",
                            },
                        },
                        {
                            "id": "call_review_read",
                            "name": "read_file",
                            "arguments": {"path": "app.py"},
                        },
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Review complete: VALUE is 42.", finish_reason="stop")],
        ]
    )

    approval_gate = _SpyAcceptApprovalGate()
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        approval_gate=approval_gate,
    )

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="Review")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Review app.py")],
        mode=WorkMode.REVIEW,
    )

    assert turn.status == TurnStatus.COMPLETED

    # Tool schemas sent to provider omit mutating tools.
    sent_tool_names = {
        str(schema["name"]) for schema in (provider.tool_schema_calls[0] or [])
    }
    assert "read_file" in sent_tool_names
    assert "write_file" not in sent_tool_names
    assert "apply_patch" not in sent_tool_names
    assert "run_command" not in sent_tool_names

    # Review Mode system instruction injected.
    system_msgs = [
        str(m.get("content", ""))
        for m in provider.message_calls[0]
        if m.get("role") == "system"
    ]
    assert any("REVIEW MODE" in text for text in system_msgs)

    # write_file hard-blocked before approval gate or execution.
    assert approval_gate.calls == []
    assert not (workspace / "mutated.txt").exists()

    write_items = [
        item
        for item in turn.items
        if isinstance(item, FileChangeItem) and item.tool_call_id == "call_review_write"
    ]
    assert len(write_items) == 1
    assert write_items[0].status == ItemStatus.DECLINED
    assert write_items[0].execution_status == ToolExecutionStatus.DECLINED

    # read_file still succeeded.
    read_items = [
        item
        for item in turn.items
        if isinstance(item, FunctionCallOutputItem) and item.tool_call_id == "call_review_read"
    ]
    assert len(read_items) == 1
    assert read_items[0].status == ItemStatus.COMPLETED
    assert "VALUE = 42" in read_items[0].output


async def test_goal_mode_anti_spin_stops_on_zero_tool_retry_and_auto_checkpoints(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "state.txt").write_text("initial\n", encoding="utf-8")

    fail_script = "import sys; print('check failed'); sys.exit(1)"
    always_fail_cmd = f'"{sys.executable}" -c "{fail_script}"'

    provider = _ScriptedCapturingProvider(
        responses=[
            # Round 1: fails verification
            [ModelChunk(text_delta="Round 1 talk only.", finish_reason="stop")],
            # Round 2: retry round makes 0 tool calls and verification still fails -> anti-spin!
            [ModelChunk(text_delta="Round 2 still talking without tools.", finish_reason="stop")],
            # Should NEVER reach round 3 or 4 despite max_goal_rounds=4
            [ModelChunk(text_delta="Round 3 should not run.", finish_reason="stop")],
            [ModelChunk(text_delta="Round 4 should not run.", finish_reason="stop")],
        ]
    )

    cfg = CodexConfig(workflow=WorkflowConfig(auto_checkpoint=True))
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        config=cfg,
    )

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="Anti-Spin")
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Make check pass")],
        mode=WorkMode.GOAL,
        goal_verify_command=always_fail_cmd,
        max_goal_rounds=4,
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    _assert_strictly_monotonic(emitted)

    # Auto-checkpoint created and recorded on turn.checkpoint_ref.
    assert turn.checkpoint_ref is not None
    assert turn.checkpoint_ref.startswith("cp-")

    # Anti-spin stopped after round 2 (never ran rounds 3 or 4).
    assert len(provider.message_calls) == 2
    verify_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.command == always_fail_cmd
    ]
    assert len(verify_items) == 2
    assert all(item.exit_code == 1 for item in verify_items)

    anti_spin_errors = [
        ev
        for ev in emitted
        if isinstance(ev, ErrorEvent) and ev.code == "goal_anti_spin"
    ]
    assert len(anti_spin_errors) == 1
    assert anti_spin_errors[0].recoverable is True


async def test_moim_workflow_context_injected_into_model_request_messages(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    wf_store = WorkflowStore(tmp_path / "workflows")
    provider = _ScriptedCapturingProvider(
        responses=[[ModelChunk(text_delta="Acknowledged workflow context.", finish_reason="stop")]]
    )
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        workflow_store=wf_store,
    )

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="MOIM Test")
    wf_state = WorkflowState(
        thread_id=thread.id,
        goal="Ship resilient checkout service",
        phase=WorkflowPhase.EXECUTING,
        iteration=2,
        current_milestone_id="M1",
        milestones=[
            WorkflowMilestone(
                id="M1",
                title="Implement idempotent payment API",
                status=MilestoneStatus.IN_PROGRESS,
            )
        ],
    )
    wf_store.save_state(wf_state)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Continue working on M1")],
    )

    assert turn.status == TurnStatus.COMPLETED
    assert len(provider.message_calls) == 1

    system_contents = [
        str(m.get("content", ""))
        for m in provider.message_calls[0]
        if m.get("role") == "system"
    ]
    moim_blocks = [text for text in system_contents if "<workflow-context>" in text]
    assert len(moim_blocks) == 1
    assert "Ship resilient checkout service" in moim_blocks[0]
    assert "Implement idempotent payment API" in moim_blocks[0]
    assert "[CURRENT]" in moim_blocks[0]


async def test_engine_create_and_restore_checkpoint_roundtrip(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    alpha = workspace / "alpha.py"
    alpha.write_text("VERSION = 1\n", encoding="utf-8")

    cp_mgr = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=_ScriptedCapturingProvider(responses=[]),
        store=store,
        tools=ToolRegistry.default(),
        checkpoint_manager=cp_mgr,
    )
    assert engine.checkpoint_manager is cp_mgr

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="CP Test")
    cp_id = await engine.create_checkpoint(thread.id, label="baseline")
    assert cp_id is not None

    # Mutate workspace: edit alpha.py and create extra.txt
    alpha.write_text("VERSION = 2\n", encoding="utf-8")
    extra = workspace / "extra.txt"
    extra.write_text("temporary artifact\n", encoding="utf-8")

    # Restore via engine (force=True since edits were made outside a turn)
    result = await engine.restore_checkpoint(thread.id, cp_id, force=True)
    assert result.checkpoint_id == cp_id
    assert result.restored_files == ["alpha.py"]
    assert result.deleted_files == ["extra.txt"]
    assert alpha.read_text(encoding="utf-8") == "VERSION = 1\n"
    assert not extra.exists()

    # Non-existent cwd returns None safely instead of crashing
    missing_thread = await engine.start_thread(
        cwd=str(tmp_path / "does_not_exist"),
        provider="scripted",
        title="Missing CWD",
    )
    assert await engine.create_checkpoint(missing_thread.id, label="missing") is None
