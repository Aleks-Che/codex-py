"""Stage 4 Block C unit tests: Plan Mode, Goal Mode verification loop, and ExecPolicy in engine."""

from __future__ import annotations

import itertools
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import (
    CodexEngine,
    ExecPolicyEngine,
    JsonlRolloutStore,
    ModelChunk,
    ToolRegistry,
)
from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    CodexConfig,
    CommandExecutionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemCompletedEvent,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    PlanItem,
    ProtocolEvent,
    TextInput,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStatus,
    WorkMode,
)


def _assert_strictly_monotonic(events: list[ProtocolEvent]) -> None:
    assert events
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), f"Non-monotonic seqs: {seqs}"


class _ScriptedCapturingProvider:
    """Deterministic provider capturing both messages and tool schemas sent to each call."""

    name: str = "scripted"

    def __init__(self, responses: list[list[ModelChunk]]) -> None:
        self._responses = [list(r) for r in responses]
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
        del model, reasoning_effort
        self.message_calls.append([dict(m) for m in messages])
        self.tool_schema_calls.append(list(tools) if tools is not None else None)
        if self._responses:
            for chunk in self._responses.pop(0):
                yield chunk
            return
        yield ModelChunk(text_delta="done", finish_reason="stop")


class _SpyAcceptApprovalGate:
    """Approval gate that records every call and returns ACCEPT."""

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


async def test_plan_mode_blocks_mutating_tools_allows_read_and_emits_plan_item(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    notes_file = workspace / "notes.txt"
    notes_file.write_text("architecture baseline v1\n", encoding="utf-8")

    plan_markdown = "# Migration Plan\n\n1. Inspect `notes.txt`.\n2. Refactor module safely."
    provider = _ScriptedCapturingProvider(
        responses=[
            # Attempt mutating write_file, mutating run_command, and read-only read_file.
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_write_blocked",
                            "name": "write_file",
                            "arguments": {
                                "path": "should_not_exist.txt",
                                "content": "unauthorized write",
                            },
                        },
                        {
                            "id": "call_cmd_blocked",
                            "name": "run_command",
                            "arguments": {"command": "echo should_not_run"},
                        },
                        {
                            "id": "call_read_ok",
                            "name": "read_file",
                            "arguments": {"path": "notes.txt"},
                        },
                    ],
                    finish_reason="tool_calls",
                )
            ],
            # Final structured markdown plan.
            [ModelChunk(text_delta=plan_markdown, finish_reason="stop")],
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

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="Plan Mode")
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Draft a migration plan")],
        mode=WorkMode.PLAN,
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    _assert_strictly_monotonic(emitted)

    # 1. Provider only received read-only tool schemas and Plan Mode system instruction.
    assert len(provider.tool_schema_calls) == 2
    sent_tool_names = {
        str(schema["name"]) for schema in (provider.tool_schema_calls[0] or [])
    }
    assert "read_file" in sent_tool_names
    assert "list_dir" in sent_tool_names
    assert "grep_search" in sent_tool_names
    assert "write_file" not in sent_tool_names
    assert "apply_patch" not in sent_tool_names
    assert "run_command" not in sent_tool_names

    first_system_contents = [
        str(m.get("content", ""))
        for m in provider.message_calls[0]
        if m.get("role") == "system"
    ]
    assert any("strict read-only PLAN MODE" in text for text in first_system_contents)

    # 2. Mutating tools were hard-blocked before approval_gate or execution.
    assert approval_gate.calls == []
    assert not (workspace / "should_not_exist.txt").exists()

    write_items = [
        item
        for item in turn.items
        if isinstance(item, FileChangeItem) and item.tool_call_id == "call_write_blocked"
    ]
    assert len(write_items) == 1
    assert write_items[0].status == ItemStatus.DECLINED
    assert write_items[0].execution_status == ToolExecutionStatus.DECLINED

    cmd_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.tool_call_id == "call_cmd_blocked"
    ]
    assert len(cmd_items) == 1
    assert cmd_items[0].status == ItemStatus.DECLINED
    assert cmd_items[0].execution_status == ToolExecutionStatus.DECLINED

    # 3. Read-only tool succeeded.
    read_items = [
        item
        for item in turn.items
        if isinstance(item, FunctionCallOutputItem) and item.tool_call_id == "call_read_ok"
    ]
    assert len(read_items) == 1
    assert read_items[0].status == ItemStatus.COMPLETED
    assert "architecture baseline v1" in read_items[0].output

    # 4. Exact refusal messages were fed back to the provider on iteration 2.
    second_call_tool_msgs = {
        str(m.get("tool_call_id")): str(m.get("content", ""))
        for m in provider.message_calls[1]
        if m.get("role") == "tool"
    }
    assert (
        second_call_tool_msgs["call_write_blocked"]
        == "Mutating tool 'write_file' is forbidden in Plan Mode (read-only)."
    )
    assert (
        second_call_tool_msgs["call_cmd_blocked"]
        == "Mutating tool 'run_command' is forbidden in Plan Mode (read-only)."
    )
    assert "architecture baseline v1" in second_call_tool_msgs["call_read_ok"]

    # 5. PlanItem was emitted (started + completed) with the final markdown.
    plan_started = [
        ev
        for ev in emitted
        if isinstance(ev, ItemStartedEvent) and isinstance(ev.item, PlanItem)
    ]
    plan_completed = [
        ev
        for ev in emitted
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, PlanItem)
    ]
    assert len(plan_started) == 1
    assert len(plan_completed) == 1
    completed_plan = plan_completed[0].item
    assert isinstance(completed_plan, PlanItem)
    assert completed_plan.status == ItemStatus.COMPLETED
    assert completed_plan.markdown == plan_markdown
    assert any(isinstance(item, PlanItem) and item.markdown == plan_markdown for item in turn.items)


async def test_goal_mode_retries_after_verification_failure_and_passes_on_round_two(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    target = workspace / "status.txt"
    target.write_text("broken\n", encoding="utf-8")

    verify_script = (
        "import pathlib, sys; "
        "val = pathlib.Path('status.txt').read_text(encoding='utf-8').strip(); "
        "print(f'status={val}'); "
        "sys.exit(0 if val == 'fixed' else 1)"
    )
    verify_cmd = f'"{sys.executable}" -c "{verify_script}"'

    provider = _ScriptedCapturingProvider(
        responses=[
            # Round 1: model claims done without fixing status.txt -> verification fails (exit 1).
            [ModelChunk(text_delta="Attempt 1 complete.", finish_reason="stop")],
            # Round 2: model fixes status.txt via write_file.
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_fix_status",
                            "name": "write_file",
                            "arguments": {"path": "status.txt", "content": "fixed\n"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            # Round 2 final answer -> verification runs again and exits 0.
            [ModelChunk(text_delta="Fixed status.txt and verified.", finish_reason="stop")],
        ]
    )

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="Goal Mode")
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Ensure status.txt says fixed")],
        mode=WorkMode.GOAL,
        goal_verify_command=verify_cmd,
        max_goal_rounds=3,
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    _assert_strictly_monotonic(emitted)
    assert target.read_text(encoding="utf-8").strip() == "fixed"

    # Verification ran twice: round 1 failed (exit 1), round 2 passed (exit 0).
    verify_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.command == verify_cmd
    ]
    assert len(verify_items) == 2
    assert verify_items[0].exit_code == 1
    assert verify_items[0].status == ItemStatus.FAILED
    assert verify_items[0].execution_status == ToolExecutionStatus.FAILED
    assert "status=broken" in verify_items[0].stdout

    assert verify_items[1].exit_code == 0
    assert verify_items[1].status == ItemStatus.COMPLETED
    assert verify_items[1].execution_status == ToolExecutionStatus.COMPLETED
    assert "status=fixed" in verify_items[1].stdout

    # Round 2 received the round-1 verification failure feedback in messages.
    assert len(provider.message_calls) == 3
    round2_feedback = [
        str(m.get("content", ""))
        for m in provider.message_calls[1]
        if m.get("role") == "user" and "GOAL VERIFICATION FAILED" in str(m.get("content", ""))
    ]
    assert len(round2_feedback) == 1
    assert "status=broken" in round2_feedback[0]

    completed_events = [ev for ev in emitted if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 1
    assert completed_events[0].final_response == "Fixed status.txt and verified."


async def test_goal_mode_stops_cleanly_at_max_goal_rounds(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    fail_script = "import sys; print('still failing', file=sys.stderr); sys.exit(1)"
    always_fail_cmd = f'"{sys.executable}" -c "{fail_script}"'

    provider = _ScriptedCapturingProvider(
        responses=[
            [ModelChunk(text_delta="Round 1 response", finish_reason="stop")],
            [ModelChunk(text_delta="Round 2 response", finish_reason="stop")],
            [ModelChunk(text_delta="Should never reach round 3", finish_reason="stop")],
        ]
    )

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
    )

    thread = await engine.start_thread(cwd=str(workspace), provider="scripted", title="Goal Cap")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Try until max rounds")],
        mode=WorkMode.GOAL,
        goal_verify_command=always_fail_cmd,
        max_goal_rounds=2,
    )

    assert turn.status == TurnStatus.COMPLETED
    assert len(provider.message_calls) == 2

    verify_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.command == always_fail_cmd
    ]
    assert len(verify_items) == 2
    assert all(item.exit_code == 1 for item in verify_items)
    assert all(item.status == ItemStatus.FAILED for item in verify_items)


async def test_execpolicy_blocks_forbidden_command_before_approval_or_execution(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    important = workspace / "important.txt"
    important.write_text("do not delete\n", encoding="utf-8")

    policy = ExecPolicyEngine.from_rules_text(
        """
prefix_rule(
    pattern=["rm", "-rf"],
    decision="forbidden",
    justification="Recursive force removal is prohibited",
)
prefix_rule(
    pattern=["echo"],
    decision="allow",
)
"""
    )

    allowed_cmd = f'"{sys.executable}" -c "print(\'allowed-command-ran\')"'
    provider = _ScriptedCapturingProvider(
        responses=[
            # First call: chained command containing a FORBIDDEN segment.
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_forbidden_cmd",
                            "name": "run_command",
                            "arguments": {"command": "echo hi && rm -rf important.txt"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            # Second call: safe non-forbidden command proceeds through approval and runs.
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_allowed_cmd",
                            "name": "run_command",
                            "arguments": {"command": allowed_cmd},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Handled execpolicy safely.", finish_reason="stop")],
        ]
    )

    approval_gate = _SpyAcceptApprovalGate()
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(),
        approval_gate=approval_gate,
        execpolicy=policy,
    )

    thread = await engine.start_thread(
        cwd=str(workspace),
        provider="scripted",
        title="ExecPolicy Engine Test",
    )
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Run commands under execpolicy")],
        on_event=_collect,
    )

    assert turn.status == TurnStatus.COMPLETED
    _assert_strictly_monotonic(emitted)
    assert important.exists()

    # Forbidden command was DECLINED immediately without invoking approval_gate.
    forbidden_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.tool_call_id == "call_forbidden_cmd"
    ]
    assert len(forbidden_items) == 1
    assert forbidden_items[0].status == ItemStatus.DECLINED
    assert forbidden_items[0].execution_status == ToolExecutionStatus.DECLINED

    # Approval gate was ONLY called for the second (non-forbidden) command.
    assert len(approval_gate.calls) == 1
    assert approval_gate.calls[0]["details"]["tool_call_id"] == "call_allowed_cmd"

    # Declined status event emitted for forbidden command and never RUNNING.
    forbidden_status_events = [
        ev.execution_status
        for ev in emitted
        if isinstance(ev, ItemStatusChangedEvent) and ev.tool_call_id == "call_forbidden_cmd"
    ]
    assert forbidden_status_events == [ToolExecutionStatus.DECLINED]

    # Exact execpolicy block message passed back to provider.
    second_call_tool_msgs = [
        m
        for m in provider.message_calls[1]
        if m.get("role") == "tool" and m.get("tool_call_id") == "call_forbidden_cmd"
    ]
    assert len(second_call_tool_msgs) == 1
    assert str(second_call_tool_msgs[0]["content"]) == (
        "Command blocked by execpolicy: Recursive force removal is prohibited"
    )

    # Allowed command executed normally.
    allowed_items = [
        item
        for item in turn.items
        if isinstance(item, CommandExecutionItem) and item.tool_call_id == "call_allowed_cmd"
    ]
    assert len(allowed_items) == 1
    assert allowed_items[0].status == ItemStatus.COMPLETED
    assert allowed_items[0].exit_code == 0
    assert "allowed-command-ran" in allowed_items[0].stdout
