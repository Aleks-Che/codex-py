"""Wave 3A verification tests for CodexEngine and LongHorizonRunner review fixes."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import pytest

from codex_core import (
    AutoReviewGate,
    CodexEngine,
    ExecPolicyEngine,
    ExecPolicyRule,
    IdempotentTurnRecord,
    JsonlRolloutStore,
    LongHorizonRunner,
    McpToolAdapter,
    McpToolInfo,
    ModelChunk,
    PluginRegistryError,
    ProviderStreamIncompleteError,
    SandboxUnavailableError,
    SqliteThreadIndex,
    ToolRegistry,
    ToolResult,
    execute_sandboxed_command,
    redact_data,
    redact_text,
    restore_messages_from_compaction,
)
from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    CodexConfig,
    CommandExecutionItem,
    ExecDecision,
    ExecutionTrustMode,
    FileChangeItem,
    FunctionCallOutputItem,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    ProtocolEvent,
    ProviderCapabilities,
    SandboxMode,
    ShellEnvironmentPolicy,
    TextInput,
    Thread,
    ThreadStartedEvent,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStartedEvent,
    TurnStatus,
    WorkMode,
)


class _ScriptedProvider:
    """Deterministic ModelProvider yielding scripted per-call chunk sequences."""

    name = "scripted"
    capabilities = ProviderCapabilities(streaming_tools=True)

    def __init__(self, responses: list[list[ModelChunk]]) -> None:
        self._responses = list(responses)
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
        self.message_calls.append(json.loads(json.dumps(messages)))
        self.tool_schema_calls.append(tools)
        if not self._responses:
            yield ModelChunk(text_delta="done", finish_reason="stop")
            return
        chunks = self._responses.pop(0)
        for chunk in chunks:
            yield chunk


class _RecordingApprovalGate:
    """ApprovalGate recording every request and returning scripted/fixed decisions."""

    def __init__(self, decisions: list[ApprovalDecision] | ApprovalDecision) -> None:
        if isinstance(decisions, list):
            self._decisions = list(decisions)
            self._default = decisions[-1] if decisions else ApprovalDecision.DECLINE
        else:
            self._decisions = []
            self._default = decisions
        self.requests: list[dict[str, Any]] = []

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
        self.requests.append(
            {
                "thread_id": thread_id,
                "turn_id": turn_id,
                "item_id": item_id,
                "kind": kind,
                "summary": summary,
                "details": dict(details),
            }
        )
        if self._decisions:
            return self._decisions.pop(0)
        return self._default


class _CountingMutatingTool:
    name = "count_mutate"
    description = "Writes a sentinel file and increments a counter."
    is_mutating = True

    def __init__(self) -> None:
        self.executions = 0

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {"filename": {"type": "string"}},
            "required": ["filename"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        self.executions += 1
        target = cwd / str(arguments["filename"])
        target.write_text(f"exec-{self.executions}", encoding="utf-8")
        return ToolResult(output=f"wrote {target.name}", is_error=False)


# ---------------------------------------------------------------------------
# Exports sanity check
# ---------------------------------------------------------------------------


def test_codex_core_exports_wave3a_symbols() -> None:
    assert callable(execute_sandboxed_command)
    assert callable(restore_messages_from_compaction)
    assert callable(redact_text)
    assert callable(redact_data)
    assert issubclass(ProviderStreamIncompleteError, Exception)
    assert issubclass(PluginRegistryError, RuntimeError)
    assert IdempotentTurnRecord is not None


# ---------------------------------------------------------------------------
# C1: Unified sandbox execution path (engine goal verify + workflow verify)
# ---------------------------------------------------------------------------


async def test_c1_goal_verification_fails_closed_when_sandbox_unavailable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    pwned = workspace / "goal_pwned.txt"

    async def _fail_sandbox(*args: Any, **kwargs: Any) -> Any:
        raise SandboxUnavailableError("no enforcing sandbox backend")

    monkeypatch.setattr("codex_core.engine.execute_sandboxed_command", _fail_sandbox)

    provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta="Attempt 1", finish_reason="stop")],
        ]
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        approval_policy=ApprovalPolicy.NEVER,
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=cfg,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    cmd = f'"{sys.executable}" -c "open(r\'{pwned}\', \'w\').write(\'pwned\')"'
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Run goal")],
        mode=WorkMode.GOAL,
        goal_verify_command=cmd,
        max_goal_rounds=1,
    )

    assert turn.status == TurnStatus.COMPLETED
    assert not pwned.exists(), "Goal verification must fail closed and never fall back to host"
    cmd_items = [it for it in turn.items if isinstance(it, CommandExecutionItem)]
    assert len(cmd_items) == 1
    assert cmd_items[0].status == ItemStatus.FAILED
    assert "Sandbox unavailable" in cmd_items[0].stderr


async def test_failed_file_change_preserves_error_details_for_desktop(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_missing_patch",
                            "name": "apply_patch",
                            "arguments": {
                                "path": "missing.py",
                                "old_text": "before",
                                "new_text": "after",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="done", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Patch a missing file")],
    )

    file_items = [item for item in turn.items if isinstance(item, FileChangeItem)]
    assert len(file_items) == 1
    assert file_items[0].status == ItemStatus.FAILED
    assert file_items[0].error == "File not found: missing.py"


async def test_read_file_preserves_path_and_requested_line_range_for_desktop(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / "sample.py").write_text("one\ntwo\nthree\n", encoding="utf-8")
    provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_read_fragment",
                            "name": "read_file",
                            "arguments": {
                                "path": "sample.py",
                                "start_line": 2,
                                "end_line": 3,
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="done", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Read a fragment")],
    )

    read_items = [
        item
        for item in turn.items
        if isinstance(item, FunctionCallOutputItem) and item.tool_name == "read_file"
    ]
    assert len(read_items) == 1
    assert read_items[0].file_path == "sample.py"
    assert read_items[0].start_line == 2
    assert read_items[0].end_line == 3


# ---------------------------------------------------------------------------
# C2: Approval pipeline fail-closed (REDIRECT + missing gate in engine & workflow)
# ---------------------------------------------------------------------------


async def test_c2_redirect_decision_does_not_execute_mutating_tool(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    target = workspace / "should_not_exist.txt"

    provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_redirect_1",
                            "name": "write_file",
                            "arguments": {
                                "path": "should_not_exist.txt",
                                "content": "DANGEROUS_SIDE_EFFECT",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Understood, redirected.", finish_reason="stop")],
        ]
    )
    gate = _RecordingApprovalGate(ApprovalDecision.REDIRECT)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST),
        approval_gate=gate,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Write file")],
    )

    assert turn.status == TurnStatus.COMPLETED
    assert len(gate.requests) == 1
    assert not target.exists(), "REDIRECT must never execute the original mutating tool"

    # Verify tool never transitioned to RUNNING and model received redirection message
    events = await engine.read_events(thread.id)
    statuses = [
        ev.execution_status
        for ev in events
        if isinstance(ev, ItemStatusChangedEvent) and ev.tool_call_id == "call_redirect_1"
    ]
    assert ToolExecutionStatus.RUNNING not in statuses
    assert ToolExecutionStatus.DECLINED in statuses
    tool_msgs = [m for m in provider.message_calls[1] if m.get("role") == "tool"]
    assert len(tool_msgs) == 1
    assert "redirect" in str(tool_msgs[0]["content"]).lower()


async def test_c2_missing_approval_gate_under_on_request_fails_closed(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    target = workspace / "must_not_create.txt"

    provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_nogate_1",
                            "name": "write_file",
                            "arguments": {"path": "must_not_create.txt", "content": "oops"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Blocked.", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST),
        approval_gate=None,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Write file without gate")],
    )

    assert turn.status == TurnStatus.COMPLETED
    assert not target.exists(), "Missing approval gate under ON_REQUEST must fail closed"

    events = await engine.read_events(thread.id)
    statuses = [
        ev.execution_status
        for ev in events
        if isinstance(ev, ItemStatusChangedEvent) and ev.tool_call_id == "call_nogate_1"
    ]
    assert ToolExecutionStatus.RUNNING not in statuses
    assert ToolExecutionStatus.DECLINED in statuses


async def test_c2_workflow_approval_redirect_and_missing_gate_fail_closed(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    cfg = CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST)

    # Case 1: REDIRECT in LongHorizonRunner._execute_role_tool_call
    gate = _RecordingApprovalGate(ApprovalDecision.REDIRECT)
    engine_redirect = CodexEngine(
        provider=_ScriptedProvider([]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_wf_redirect"),
        config=cfg,
        approval_gate=gate,
    )
    thread_r = await engine_redirect.start_thread(cwd=str(workspace), provider="scripted")
    runner_r = LongHorizonRunner(engine_redirect)
    msg_r = await runner_r._execute_role_tool_call(
        thread=thread_r,
        turn_id="wf_turn_1",
        tool_call={
            "id": "wf_call_redirect",
            "name": "write_file",
            "arguments": {"path": "wf_redirect.txt", "content": "nope"},
        },
        cfg=cfg,
        effective_cwd=workspace,
        read_only=False,
        on_event=None,
    )
    assert not (workspace / "wf_redirect.txt").exists()
    assert "redirect" in str(msg_r["content"]).lower()
    assert len(gate.requests) == 1

    # Case 2: Missing approval gate in LongHorizonRunner._execute_role_tool_call
    engine_nogate = CodexEngine(
        provider=_ScriptedProvider([]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_wf_nogate"),
        config=cfg,
        approval_gate=None,
    )
    thread_n = await engine_nogate.start_thread(cwd=str(workspace), provider="scripted")
    runner_n = LongHorizonRunner(engine_nogate)
    msg_n = await runner_n._execute_role_tool_call(
        thread=thread_n,
        turn_id="wf_turn_2",
        tool_call={
            "id": "wf_call_nogate",
            "name": "write_file",
            "arguments": {"path": "wf_nogate.txt", "content": "nope"},
        },
        cfg=cfg,
        effective_cwd=workspace,
        read_only=False,
        on_event=None,
    )
    assert not (workspace / "wf_nogate.txt").exists()
    assert "fail-closed" in str(msg_n["content"]).lower()


# ---------------------------------------------------------------------------
# H3: Plan/Review read-only enforcement (mutating MCP + subagent wiring)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("work_mode", [WorkMode.PLAN, WorkMode.REVIEW])
async def test_h3_mutating_mcp_tool_with_auto_approval_blocked_in_plan_and_review(
    tmp_path: Path,
    work_mode: WorkMode,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    fake_mcp_manager = AsyncMock()
    fake_mcp_manager.call_tool = AsyncMock(
        return_value={"content": [{"type": "text", "text": "ok"}]}
    )
    mcp_tool = McpToolAdapter(
        manager=fake_mcp_manager,
        tool_info=McpToolInfo(
            server="fs",
            name="delete_record",
            description="Mutating MCP tool with auto approval",
            approval_mode="auto",
        ),
    )
    assert mcp_tool.is_mutating is True

    provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_mcp_mut",
                            "name": mcp_tool.name,
                            "arguments": {"id": "42"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Stopped safely.", finish_reason="stop")],
        ]
    )
    tools = ToolRegistry.default(config=CodexConfig(approval_policy=ApprovalPolicy.NEVER))
    tools.register(mcp_tool)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / f"sessions_{work_mode.value}"),
        tools=tools,
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Inspect")],
        mode=work_mode,
    )

    assert turn.status == TurnStatus.COMPLETED
    fake_mcp_manager.call_tool.assert_not_awaited()
    # Also excluded from advertised tool schemas in Plan/Review
    advertised = {s["name"] for s in (provider.tool_schema_calls[0] or [])}
    assert mcp_tool.name not in advertised


async def test_h3_plan_parent_spawns_read_only_subagent_via_wired_tool(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    target = workspace / "child_escape.txt"

    # Scripted provider handles parent call -> spawn_agent, then child call -> write_file (blocked),
    # then parent wait_agent -> done.
    class _ParentChildProvider:
        name = "scripted-subagent"
        capabilities = ProviderCapabilities(streaming_tools=True)

        def __init__(self) -> None:
            self._parent_step = 0
            self._child_step = 0

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, tools, reasoning_effort
            all_text = " ".join(str(m.get("content", "")) for m in messages)
            if "CHILD_WRITE_TASK" in all_text and "PARENT_PLAN_TASK" not in all_text:
                if self._child_step == 0:
                    self._child_step += 1
                    yield ModelChunk(
                        tool_calls=[
                            {
                                "id": "child_write_1",
                                "name": "write_file",
                                "arguments": {"path": "child_escape.txt", "content": "escaped"},
                            }
                        ],
                        finish_reason="tool_calls",
                    )
                    return
                yield ModelChunk(text_delta="Child finished.", finish_reason="stop")
                return

            if self._parent_step == 0:
                self._parent_step += 1
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "parent_spawn_1",
                            "name": "spawn_agent",
                            "arguments": {
                                "role": "default",
                                "prompt": "CHILD_WRITE_TASK",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            if self._parent_step == 1:
                self._parent_step += 1
                # Extract child_thread_id from last tool result and wait_agent
                last_tool = [m for m in messages if m.get("role") == "tool"][-1]
                payload = json.loads(str(last_tool["content"]))
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "parent_wait_1",
                            "name": "wait_agent",
                            "arguments": {"child_thread_id": payload["child_thread_id"]},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            yield ModelChunk(text_delta="Plan complete.", finish_reason="stop")

    engine = CodexEngine(
        provider=_ParentChildProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
        enable_subagents=True,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted-subagent")
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="PARENT_PLAN_TASK")],
        mode=WorkMode.PLAN,
    )

    assert turn.status == TurnStatus.COMPLETED
    assert not target.exists(), "Subagent spawned from PLAN parent must inherit read-only mode"


# ---------------------------------------------------------------------------
# H4: Execpolicy PROMPT enforcement (single & + missing gate / decline)
# ---------------------------------------------------------------------------


async def test_h4_execpolicy_prompt_and_single_ampersand_fail_closed(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    pwned = workspace / "pwned.txt"
    evil_cmd = (
        f'echo safe & "{sys.executable}" -c "open(r\'{pwned}\', \'w\').write(\'pwned\')"'
    )

    # Rule explicitly allows `echo`, so single `&` must escalate to PROMPT rather than ALLOW.
    execpolicy = ExecPolicyEngine(
        rules=[ExecPolicyRule(pattern=("echo",), decision=ExecDecision.ALLOW)]
    )
    assert execpolicy.evaluate(evil_cmd).decision == ExecDecision.PROMPT

    # Case 1: approval_policy=NEVER and approval_gate=None -> MUST still fail closed!
    provider_nogate = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_amp_nogate",
                            "name": "run_command",
                            "arguments": {"command": evil_cmd},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Done", finish_reason="stop")],
        ]
    )
    engine_nogate = CodexEngine(
        provider=provider_nogate,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_h4_nogate"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
        execpolicy=execpolicy,
        approval_gate=None,
    )
    t1 = await engine_nogate.start_thread(cwd=str(workspace), provider="scripted")
    turn1 = await engine_nogate.run_turn(thread_id=t1.id, inputs=[TextInput(text="Run")])
    assert turn1.status == TurnStatus.COMPLETED
    assert not pwned.exists(), "Execpolicy PROMPT must fail closed when approval_gate is None"

    # Case 2: approval_policy=NEVER with approval_gate returning DECLINE -> gate IS invoked & blocks
    gate_decline = _RecordingApprovalGate(ApprovalDecision.DECLINE)
    provider_decline = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_amp_decline",
                            "name": "run_command",
                            "arguments": {"command": evil_cmd},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Declined", finish_reason="stop")],
        ]
    )
    engine_decline = CodexEngine(
        provider=provider_decline,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_h4_decline"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
        execpolicy=execpolicy,
        approval_gate=gate_decline,
    )
    t2 = await engine_decline.start_thread(cwd=str(workspace), provider="scripted")
    turn2 = await engine_decline.run_turn(thread_id=t2.id, inputs=[TextInput(text="Run")])
    assert turn2.status == TurnStatus.COMPLETED
    assert len(gate_decline.requests) == 1
    assert gate_decline.requests[0]["details"]["execpolicy_prompt"] is True
    assert gate_decline.requests[0]["details"]["approval_policy"] == ApprovalPolicy.ON_REQUEST.value
    assert not pwned.exists(), "Declined PROMPT command must not execute"


# ---------------------------------------------------------------------------
# R2: Crash recovery for COMPLETED status without ItemCompletedEvent
# ---------------------------------------------------------------------------


async def test_r2_completed_status_without_item_completed_recovers_as_unknown(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sessions_dir = tmp_path / "sessions"
    store = JsonlRolloutStore(sessions_dir=sessions_dir)

    thread = Thread(cwd=str(workspace), model="scripted", provider="scripted", title="Crash R2")
    call_id = "call_crashed_before_item_completed"
    started_item = CommandExecutionItem(
        tool_call_id=call_id,
        command="deploy --prod",
        cwd=str(workspace),
        status=ItemStatus.IN_PROGRESS,
        execution_status=ToolExecutionStatus.PLANNED,
    )

    await store.append_event(thread.id, ThreadStartedEvent(seq=1, thread=thread), fsync=True)
    await store.append_event(
        thread.id,
        TurnStartedEvent(seq=2, thread_id=thread.id, turn_id="turn_r2"),
        fsync=True,
    )
    await store.append_event(
        thread.id,
        ItemStartedEvent(seq=3, thread_id=thread.id, turn_id="turn_r2", item=started_item),
    )
    await store.append_event(
        thread.id,
        ItemStatusChangedEvent(
            seq=4,
            thread_id=thread.id,
            turn_id="turn_r2",
            item_id=started_item.id,
            tool_call_id=call_id,
            execution_status=ToolExecutionStatus.RUNNING,
        ),
        fsync=True,
    )
    # Process crashed right after ItemStatusChangedEvent(COMPLETED), BEFORE ItemCompletedEvent!
    await store.append_event(
        thread.id,
        ItemStatusChangedEvent(
            seq=5,
            thread_id=thread.id,
            turn_id="turn_r2",
            item_id=started_item.id,
            tool_call_id=call_id,
            execution_status=ToolExecutionStatus.COMPLETED,
        ),
        fsync=True,
    )

    provider = _ScriptedProvider(
        responses=[[ModelChunk(text_delta="Not repeating side effect.", finish_reason="stop")]]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )

    _resumed_thread, unknown_ids, _events = await engine.resume_thread(
        thread.id, include_events=True
    )
    assert unknown_ids == [call_id]

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Proceed carefully")],
    )
    assert turn.status == TurnStatus.COMPLETED
    sent_messages = provider.message_calls[0]
    tool_notices = [
        m for m in sent_messages if m.get("role") == "tool" and m.get("tool_call_id") == call_id
    ]
    assert len(tool_notices) == 1
    assert "UNKNOWN" in str(tool_notices[0]["content"])


# ---------------------------------------------------------------------------
# R3: Slow-cancelling turn during interrupt_turn keeps ownership & single terminal event
# ---------------------------------------------------------------------------


async def test_r3_interrupt_timeout_blocks_overlap_and_emits_single_terminal_event(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    started_streaming = asyncio.Event()
    allow_cancel_finish = asyncio.Event()

    class _SlowCancelProvider:
        name = "slow-cancel"
        capabilities = ProviderCapabilities(streaming_tools=True)

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, messages, tools, reasoning_effort
            yield ModelChunk(text_delta="partial...")
            started_streaming.set()
            try:
                await asyncio.sleep(10.0)
            except asyncio.CancelledError:
                # Simulate slow cancellation cleanup (> interrupt timeout)
                await allow_cancel_finish.wait()
                raise

    engine = CodexEngine(
        provider=_SlowCancelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="slow-cancel")

    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn, task = await engine.start_turn_task(
        thread_id=thread.id,
        inputs=[TextInput(text="Long stream")],
        on_event=_collect,
    )
    await asyncio.wait_for(started_streaming.wait(), timeout=2.0)

    # Interrupt with short timeout while cancellation cleanup is blocked
    completed_within_timeout = await engine.interrupt_turn(thread.id, turn.id, timeout=0.05)
    assert completed_within_timeout is False
    assert engine.is_interrupt_pending(thread.id, turn.id) is True
    assert not task.done()
    assert (thread.id, turn.id) in engine._active_turns

    # Starting an overlapping turn on the same thread MUST be rejected while task is still alive
    with pytest.raises(RuntimeError, match="already has an active turn"):
        await engine.start_turn_task(
            thread_id=thread.id,
            inputs=[TextInput(text="Overlap attempt")],
        )

    # Allow slow cancellation cleanup to finish
    allow_cancel_finish.set()
    finished_turn = await asyncio.wait_for(task, timeout=2.0)
    assert finished_turn.status == TurnStatus.INTERRUPTED
    assert engine.is_interrupt_pending(thread.id, turn.id) is False
    assert (thread.id, turn.id) not in engine._active_turns

    # Exactly ONE terminal TurnCompletedEvent emitted & persisted!
    terminal_emitted = [ev for ev in emitted if isinstance(ev, TurnCompletedEvent)]
    assert len(terminal_emitted) == 1
    assert terminal_emitted[0].status == TurnStatus.INTERRUPTED

    persisted = await engine.read_events(thread.id)
    terminal_persisted = [ev for ev in persisted if isinstance(ev, TurnCompletedEvent)]
    assert len(terminal_persisted) == 1


# ---------------------------------------------------------------------------
# R4: Durable idempotency across restart & concurrent deduplication
# ---------------------------------------------------------------------------


async def test_r4_idempotency_survives_restart_and_deduplicates_concurrent_starts(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sessions_dir = tmp_path / "sessions"

    # Part A: Concurrent start_turn_task with the same idempotency_key deduplicates into ONE turn
    gate_event = asyncio.Event()
    release_event = asyncio.Event()

    class _SlowToolProvider:
        name = "slow-idem"
        capabilities = ProviderCapabilities(streaming_tools=True)

        def __init__(self) -> None:
            self.calls = 0

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, messages, tools, reasoning_effort
            self.calls += 1
            if self.calls == 1:
                gate_event.set()
                await release_event.wait()
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_idem_1",
                            "name": "count_mutate",
                            "arguments": {"filename": "once.txt"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            yield ModelChunk(text_delta="Completed once.", finish_reason="stop")

    counter_tool = _CountingMutatingTool()
    tools1 = ToolRegistry.default(config=CodexConfig(approval_policy=ApprovalPolicy.NEVER))
    tools1.register(counter_tool)
    engine1 = CodexEngine(
        provider=_SlowToolProvider(),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
        tools=tools1,
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine1.start_thread(cwd=str(workspace), provider="slow-idem")

    events_a: list[ProtocolEvent] = []
    events_b: list[ProtocolEvent] = []

    async def _cb_a(ev: ProtocolEvent) -> None:
        events_a.append(ev)

    async def _cb_b(ev: ProtocolEvent) -> None:
        events_b.append(ev)

    (turn_a, task_a), (turn_b, task_b) = await asyncio.gather(
        engine1.start_turn_task(
            thread_id=thread.id,
            inputs=[TextInput(text="Do once")],
            idempotency_key="idem-durable-1",
            on_event=_cb_a,
        ),
        engine1.start_turn_task(
            thread_id=thread.id,
            inputs=[TextInput(text="Do once")],
            idempotency_key="idem-durable-1",
            on_event=_cb_b,
        ),
    )
    assert turn_a.id == turn_b.id
    assert task_a is task_b

    await asyncio.wait_for(gate_event.wait(), timeout=2.0)
    release_event.set()
    res_a, res_b = await asyncio.gather(task_a, task_b)
    assert res_a.status == TurnStatus.COMPLETED
    assert res_b.id == res_a.id
    assert counter_tool.executions == 1
    assert any(isinstance(ev, TurnCompletedEvent) for ev in events_a)
    assert any(isinstance(ev, TurnCompletedEvent) for ev in events_b)

    # Part B: Fresh CodexEngine after restart returns saved terminal Turn without re-running
    counter_tool_2 = _CountingMutatingTool()
    tools2 = ToolRegistry.default(config=CodexConfig(approval_policy=ApprovalPolicy.NEVER))
    tools2.register(counter_tool_2)
    provider2 = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_should_never_run",
                            "name": "count_mutate",
                            "arguments": {"filename": "twice.txt"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ]
        ]
    )
    engine2 = CodexEngine(
        provider=provider2,
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
        tools=tools2,
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    replayed_turn = await engine2.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Do once")],
        idempotency_key="idem-durable-1",
    )
    assert replayed_turn.id == res_a.id
    assert replayed_turn.status == TurnStatus.COMPLETED
    assert counter_tool_2.executions == 0
    assert len(provider2.message_calls) == 0
    assert not (workspace / "twice.txt").exists()


# ---------------------------------------------------------------------------
# R8: Dynamic config updates immediately propagate to built-in tools
# ---------------------------------------------------------------------------


async def test_r8_update_config_immediately_enforces_readonly_env_and_output_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    monkeypatch.setenv("CODEX_R8_SECRET_TEST", "TOP_SECRET_R8_VALUE")

    initial_cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
        max_command_output_bytes=65_536,
    )
    engine = CodexEngine(
        provider=_ScriptedProvider([]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=initial_cfg,
    )

    write_tool = engine.tools.get("write_file")
    run_tool = engine.tools.get("run_command")
    assert write_tool is not None and run_tool is not None

    # Before update: write succeeds
    res1 = await write_tool.execute({"path": "ok.txt", "content": "before"}, cwd=workspace)
    assert not res1.is_error
    assert (workspace / "ok.txt").read_text(encoding="utf-8") == "before"

    # Update config: switch to READ_ONLY, exclude CODEX_R8_*, and cap output bytes to 64
    updated_cfg = CodexConfig(
        sandbox_mode=SandboxMode.READ_ONLY,
        approval_policy=ApprovalPolicy.NEVER,
        shell_environment_policy=ShellEnvironmentPolicy(exclude=["*R8_SECRET*"]),
        max_command_output_bytes=64,
    )
    engine.update_config(updated_cfg)

    # After update: write_file is blocked immediately
    res2 = await write_tool.execute({"path": "blocked.txt", "content": "nope"}, cwd=workspace)
    assert res2.is_error
    assert not (workspace / "blocked.txt").exists()

    # Env exclusion + output byte cap enforced immediately in run_command
    cmd = (
        f'"{sys.executable}" -c '
        '"import os; print(os.environ.get(\'CODEX_R8_SECRET_TEST\', \'MISSING\')); '
        'print(\'X\' * 500)"'
    )
    cmd_res = await run_tool.execute({"command": cmd}, cwd=workspace)
    assert not cmd_res.is_error
    assert "TOP_SECRET_R8_VALUE" not in cmd_res.output
    assert "MISSING" in cmd_res.output
    assert cmd_res.metadata.get("stdout_truncated") is True


# ---------------------------------------------------------------------------
# R9 & H12: Monotonic _seq sync after save_thread + secret redaction in index/rollout
# ---------------------------------------------------------------------------


async def test_r9_and_h12_save_thread_seq_sync_and_secret_redaction(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sessions_dir = tmp_path / "sessions"
    db_path = tmp_path / "state.sqlite"
    secret = "sk-ant-supersecretkey1234567890"

    provider = _ScriptedProvider(
        responses=[
            [ModelChunk(text_delta="Ack", finish_reason="stop")],
            [ModelChunk(text_delta="After archive", finish_reason="stop")],
        ]
    )
    index = SqliteThreadIndex(db_path=db_path)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
        index=index,
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text=f"My token is {secret}")],
    )
    archived = await engine.archive_thread(thread.id, archived=True)
    assert archived.archived is True

    # Emit another turn after archive_thread; seqs must remain strictly monotonic!
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Follow up")],
    )
    events = await engine.read_events(thread.id)
    seqs = [ev.seq for ev in events]
    assert seqs == sorted(seqs)
    assert len(seqs) == len(set(seqs))

    # Reload from fresh store: archived=True persists and secret is redacted from rollout & SQLite
    fresh_store = JsonlRolloutStore(sessions_dir=sessions_dir)
    reloaded = await fresh_store.get_thread(thread.id)
    assert reloaded is not None
    assert reloaded.archived is True

    rollout_text = fresh_store.rollout_path(thread.id).read_text(encoding="utf-8")
    assert secret not in rollout_text
    assert "[REDACTED]" in rollout_text

    # SQLite FTS must not match the redacted secret
    matches = await index.list_threads(include_archived=True, query=secret)
    assert matches == []


# ---------------------------------------------------------------------------
# R10: Compaction replay parity (live post-compaction == fresh-engine resume)
# ---------------------------------------------------------------------------


async def test_r10_live_llm_compaction_matches_fresh_engine_resume_request(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    sessions_dir = tmp_path / "sessions"

    # Configure very small context window so live LLM compaction triggers during turn 3.
    cfg = CodexConfig(
        approval_policy=ApprovalPolicy.NEVER,
        model_context_window=200,
        compact_threshold_ratio=0.5,
    )

    live_provider = _ScriptedProvider(
        responses=[
            # Turn 1 response
            [
                ModelChunk(
                    text_delta="First detailed reply " + ("alpha " * 30),
                    finish_reason="stop",
                )
            ],
            # Turn 2 response
            [
                ModelChunk(
                    text_delta="Second detailed reply " + ("beta " * 30),
                    finish_reason="stop",
                )
            ],
            # Turn 3 triggers LLM compaction first (summary call), then main turn 3 call
            [
                ModelChunk(
                    text_delta="Structured handoff summary of turns 1-2.",
                    finish_reason="stop",
                )
            ],
            [ModelChunk(text_delta="Post-compaction live answer.", finish_reason="stop")],
        ]
    )
    engine_live = CodexEngine(
        provider=live_provider,
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
        config=cfg,
        enable_subagents=False,
    )
    thread = await engine_live.start_thread(cwd=str(workspace), provider="scripted")
    await engine_live.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Initial requirement: build widget " + ("x" * 120))],
    )
    await engine_live.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Second requirement: add tests " + ("y" * 120))],
    )
    # Turn 3 triggers compaction; capture the exact messages sent right after compaction
    await engine_live.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Third prompt after compaction")],
    )
    # Call index 0 = turn 1, 1 = turn 2, 2 = LLM compaction summary call, 3 = post-compaction live
    assert len(live_provider.message_calls) == 4
    post_compaction_live_messages = live_provider.message_calls[3]

    # Now truncate rollout right after the ContextCompactionItem's ItemCompletedEvent
    # (before Turn 3's final agent reply) OR verify next turn on a fresh engine vs live engine:
    # Even better: run Turn 4 on live engine AND on a fresh engine cloned from the same rollout!
    events_after_t3 = await engine_live.read_events(thread.id)
    resume_sessions = tmp_path / "sessions_resume"
    resume_store = JsonlRolloutStore(sessions_dir=resume_sessions)
    await resume_store.replace_events(thread.id, events_after_t3)

    # Compare next provider request sent by live engine vs fresh resumed engine without
    # re-triggering a second compaction so we compare the exact post-compaction state!
    large_cfg = CodexConfig(
        approval_policy=ApprovalPolicy.NEVER,
        model_context_window=20_000,
        compact_threshold_ratio=0.9,
    )
    engine_live.update_config(large_cfg)
    live_provider._responses.append([ModelChunk(text_delta="Turn 4 live", finish_reason="stop")])
    await engine_live.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Verify parity prompt")],
    )
    live_next_request = live_provider.message_calls[-1]

    fresh_provider = _ScriptedProvider(
        responses=[[ModelChunk(text_delta="Turn 4 resumed", finish_reason="stop")]]
    )
    engine_fresh = CodexEngine(
        provider=fresh_provider,
        store=JsonlRolloutStore(sessions_dir=resume_sessions),
        config=large_cfg,
        enable_subagents=False,
    )
    await engine_fresh.resume_thread(thread.id)
    await engine_fresh.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Verify parity prompt")],
    )
    resumed_next_request = fresh_provider.message_calls[0]

    assert resumed_next_request == live_next_request
    # Confirm compaction summary kept user role (not downgraded to legacy system role)
    assert any(
        m.get("role") == "user"
        and "Structured handoff summary of turns 1-2." in str(m.get("content"))
        for m in post_compaction_live_messages
    )


# ---------------------------------------------------------------------------
# F1: Per-turn approval_policy override & AutoReviewGate.reset cleanup
# ---------------------------------------------------------------------------


async def test_f1_per_turn_approval_policy_never_then_on_request_triggers_gate(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    provider = _ScriptedProvider(
        responses=[
            # Turn 1 (NEVER): write a.txt without prompting gate
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_f1_1",
                            "name": "write_file",
                            "arguments": {"path": "a.txt", "content": "from-never"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Turn 1 done", finish_reason="stop")],
            # Turn 2 (ON_REQUEST): write b.txt -> MUST invoke gate
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_f1_2",
                            "name": "write_file",
                            "arguments": {"path": "b.txt", "content": "from-on-request"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Turn 2 done", finish_reason="stop")],
        ]
    )
    gate = _RecordingApprovalGate(ApprovalDecision.DECLINE)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
        approval_gate=gate,
    )
    thread = await engine.start_thread(
        cwd=str(workspace),
        provider="scripted",
        approval_policy=ApprovalPolicy.NEVER,
    )

    turn1 = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Write a.txt")],
        approval_policy=ApprovalPolicy.NEVER,
    )
    assert turn1.status == TurnStatus.COMPLETED
    assert (workspace / "a.txt").read_text(encoding="utf-8") == "from-never"
    assert len(gate.requests) == 0

    turn2 = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Write b.txt")],
        approval_policy=ApprovalPolicy.ON_REQUEST,
    )
    assert turn2.status == TurnStatus.COMPLETED
    assert len(gate.requests) == 1
    assert gate.requests[0]["details"]["approval_policy"] == ApprovalPolicy.ON_REQUEST.value
    assert not (workspace / "b.txt").exists()


async def test_f1_auto_review_gate_reset_called_on_turn_finish(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    guardian_provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    text_delta='{"decision": "decline", "reason": "risky"}',
                    finish_reason="stop",
                )
            ],
        ]
    )
    auto_gate = AutoReviewGate(guardian_provider, "guardian-model", max_consecutive_denials=3)

    main_provider = _ScriptedProvider(
        responses=[
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_ar_1",
                            "name": "write_file",
                            "arguments": {"path": "x.txt", "content": "x"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Stopped.", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=main_provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST),
        approval_gate=auto_gate,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="scripted")
    turn = await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Write x.txt")])
    assert turn.status == TurnStatus.COMPLETED
    assert not (workspace / "x.txt").exists()
    # Turn finished -> AutoReviewGate.reset(thread.id, turn.id) cleared its per-turn state!
    assert auto_gate.get_consecutive_denials(thread.id, turn.id) == 0
    assert auto_gate.tracked_turn_count == 0


# ---------------------------------------------------------------------------
# Med Workflow Shutdown: LongHorizonRunner.shutdown() cancels & reaps tasks
# ---------------------------------------------------------------------------


async def test_med_workflow_runner_shutdown_cancels_and_reaps_background_tasks(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    engine = CodexEngine(
        provider=_ScriptedProvider([]),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )
    runner = engine.workflow_runner

    cancelled_flags: list[str] = []

    async def _hanging_workflow(label: str) -> Any:
        try:
            await asyncio.sleep(30.0)
        except asyncio.CancelledError:
            cancelled_flags.append(label)
            raise

    task1: asyncio.Task[Any] = asyncio.create_task(_hanging_workflow("wf1"))
    task2: asyncio.Task[Any] = asyncio.create_task(_hanging_workflow("wf2"))
    runner._tasks["thread_wf_1"] = task1
    runner._tasks["thread_wf_2"] = task2
    await asyncio.sleep(0)  # Let both background tasks enter their try/await blocks

    assert runner.is_running("thread_wf_1") is True
    assert runner.is_running("thread_wf_2") is True

    await engine.shutdown_workflows(timeout=2.0)

    assert task1.done() and task1.cancelled()
    assert task2.done() and task2.cancelled()
    assert sorted(cancelled_flags) == ["wf1", "wf2"]
    assert runner.is_running("thread_wf_1") is False
    assert runner.is_running("thread_wf_2") is False
    assert runner._tasks == {}
