"""Stage 3A unit tests: LongHorizonRunner orchestrator, 3 strategies, failover & rollback."""

from __future__ import annotations

import itertools
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import (
    CodexEngine,
    JsonlRolloutStore,
    LongHorizonRunner,
    ModelChunk,
    ProviderError,
    ToolRegistry,
)
from codex_core.workflow import parse_evaluation_verdict, parse_planner_output
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    CodexConfig,
    ItemCompletedEvent,
    MilestoneStatus,
    ModelQueueEntry,
    PlanItem,
    ProtocolEvent,
    SupervisorFixPolicy,
    TextInput,
    TurnStatus,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowPhase,
    WorkflowStateChangedEvent,
    WorkflowTerminalStatus,
    WorkMode,
)


def _assert_strictly_monotonic(events: list[ProtocolEvent]) -> None:
    assert events
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), f"Non-monotonic seqs: {seqs}"


class _ScriptedProvider:
    """Deterministic scripted provider that records every model/message invocation."""

    def __init__(self, responses: list[list[ModelChunk]], *, name: str = "scripted") -> None:
        self.name = name
        self._responses = [list(r) for r in responses]
        self.calls: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        self.calls.append(
            {
                "model": model,
                "messages": [dict(m) for m in messages],
                "tool_names": [str(t["name"]) for t in (tools or [])],
                "reasoning_effort": reasoning_effort,
            }
        )
        if self._responses:
            for chunk in self._responses.pop(0):
                yield chunk
            return
        yield ModelChunk(text_delta="done", finish_reason="stop")


class _FailingProvider:
    """Provider that fails with a configured ProviderError."""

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
        yield ModelChunk()  # pragma: no cover


def _plan_json(
    *,
    spec: str = "# Spec\nBuild greeting module.",
    criteria: list[str] | None = None,
    questions: list[str] | None = None,
    milestones: list[dict[str, Any]] | None = None,
) -> str:
    payload = {
        "spec_markdown": spec,
        "acceptance_criteria": criteria or ["AC-001: greet() returns 'hello'"],
        "clarification_questions": questions or [],
        "milestones": milestones
        or [
            {
                "id": "M1",
                "title": "Implement greet module",
                "description": "Write greet.py with greet() returning hello.",
                "acceptance_criteria": ["AC-001: greet() returns 'hello'"],
                "verify_commands": [],
            }
        ],
    }
    return "```json\n" + json.dumps(payload, indent=2) + "\n```"


def _verdict_json(
    verdict: str,
    *,
    score: float,
    summary: str,
    issues: list[dict[str, Any]] | None = None,
) -> str:
    payload = {
        "verdict": verdict,
        "score": score,
        "summary": summary,
        "issues": issues or [],
        "evidence_checked": ["workspace", "verify_commands"],
    }
    return "```json\n" + json.dumps(payload, indent=2) + "\n```"


def _write_file_call(call_id: str, path: str, content: str) -> ModelChunk:
    return ModelChunk(
        tool_calls=[
            {
                "id": call_id,
                "name": "write_file",
                "arguments": {"path": path, "content": content},
            }
        ],
        finish_reason="tool_calls",
    )


async def test_phase0_planner_human_gate_revision_and_approval(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[
            # Plan v1
            [
                ModelChunk(
                    text_delta=_plan_json(
                        spec="# Plan v1\nInitial spec.",
                        questions=["Should empty names raise ValueError?"],
                    ),
                    finish_reason="stop",
                )
            ],
            # Plan v2 after user rejection + feedback
            [
                ModelChunk(
                    text_delta=_plan_json(
                        spec="# Plan v2\nRevised spec with edge-case handling.",
                        criteria=["AC-001: greet() handles empty names"],
                    ),
                    finish_reason="stop",
                )
            ],
        ],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            [_write_file_call("c_w1", "greet.py", "def greet():\n    return 'hello'\n")],
            [ModelChunk(text_delta="Implemented greet.py", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "PASS",
                        score=98.0,
                        summary="All criteria satisfied.",
                    ),
                    finish_reason="stop",
                )
            ]
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        store=store,
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-model",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    assert isinstance(engine.workflow_runner, LongHorizonRunner)

    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-model")
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=True,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-model")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-model")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-model")],
    )

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Build greet module")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
        on_event=_collect,
    )
    assert turn.status == TurnStatus.COMPLETED

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.phase == WorkflowPhase.AWAITING_APPROVAL
    assert state.terminal_status == WorkflowTerminalStatus.IN_PROGRESS
    assert "Plan v1" in state.spec_markdown
    assert len(state.clarification_questions) == 1
    assert len(worker_provider.calls) == 0

    # Verify PlanItem emitted with approved=False
    plan_items = [
        ev.item
        for ev in emitted
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, PlanItem)
    ]
    assert len(plan_items) == 1
    assert plan_items[0].approved is False

    # Verify Planner was read-only (no write_file tool schema exposed)
    assert "write_file" not in lead_provider.calls[0]["tool_names"]

    # Reject plan with feedback -> triggers revision and returns to AWAITING_APPROVAL
    revised_state = await engine.workflow_runner.approve_plan(
        thread.id,
        approved=False,
        feedback="Handle empty names explicitly",
        on_event=_collect,
    )
    assert revised_state.phase == WorkflowPhase.AWAITING_APPROVAL
    assert "Plan v2" in revised_state.spec_markdown
    assert any(
        "Handle empty names explicitly" in str(m.get("content", ""))
        for m in lead_provider.calls[1]["messages"]
    )

    # Approve and start asynchronously (non-blocking RPC pattern), then wait
    started_state = await engine.workflow_runner.approve_plan_and_start(
        thread.id,
        approved=True,
        on_event=_collect,
    )
    assert started_state.phase == WorkflowPhase.EXECUTING

    final_state = await engine.workflow_runner.wait_for_workflow(thread.id, timeout=10.0)
    assert final_state is not None
    assert final_state.phase == WorkflowPhase.COMPLETED
    assert final_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert final_state.milestones[0].passes is True
    assert final_state.milestones[0].status == MilestoneStatus.PASSED
    assert (workspace / "greet.py").is_file()

    # Verify FINAL_REPORT.md + SPEC.md + ACCEPTANCE.md + PLAN.json + STATE.json on disk
    wf_dir = engine.workflow_store.workflow_dir(thread.id)
    expected_files = (
        "SPEC.md",
        "ACCEPTANCE.md",
        "PLAN.json",
        "REVIEW.json",
        "STATE.json",
        "FINAL_REPORT.md",
    )
    for filename in expected_files:
        assert (wf_dir / filename).is_file(), f"Missing {filename}"
    assert "accepted" in (wf_dir / "FINAL_REPORT.md").read_text(encoding="utf-8")

    # Verify final AgentMessageItem emitted
    final_msgs = [
        ev.item
        for ev in emitted
        if isinstance(ev, ItemCompletedEvent)
        and isinstance(ev.item, AgentMessageItem)
        and ev.item.phase == "final_answer"
    ]
    assert final_msgs
    assert "Workflow Final Report" in final_msgs[-1].text
    _assert_strictly_monotonic(emitted)


async def test_strategy1_continuous_verify_needs_work_then_pass(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    check_cmd = (
        f'"{sys.executable}" -c "import answer; assert answer.VALUE == 42"'
    )

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[[ModelChunk(text_delta=_plan_json(), finish_reason="stop")]],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            # Iter 1: writes wrong value
            [_write_file_call("c1", "answer.py", "VALUE = 1\n")],
            [
                ModelChunk(
                    text_delta="Wrote initial answer.py with VALUE = 1.",
                    finish_reason="stop",
                )
            ],
            # Iter 2: fixes to 42 (continuous history retained!)
            [_write_file_call("c2", "answer.py", "VALUE = 42\n")],
            [ModelChunk(text_delta="Fixed answer.py to VALUE = 42.", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=45.0,
                        summary="VALUE is 1 instead of 42.",
                        issues=[
                            {
                                "id": "ISS-001",
                                "severity": "major",
                                "criterion": "AC-001",
                                "problem": "VALUE must be 42",
                            }
                        ],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "PASS",
                        score=99.0,
                        summary="VALUE is 42 and verification command passed.",
                    ),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.CONTINUOUS,
        require_plan_approval=False,
        verify_commands=[check_cmd],
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Set answer.VALUE to 42")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )
    assert turn.status == TurnStatus.COMPLETED

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert state.iteration == 2
    assert len(state.reviews) == 2
    assert state.reviews[0].verdict == "NEEDS_WORK"
    assert state.reviews[1].verdict == "PASS"

    # Continuous strategy retains prior assistant/tool messages across iterations
    iter2_msgs = worker_provider.calls[2]["messages"]
    assert any("Wrote initial answer.py" in str(m.get("content", "")) for m in iter2_msgs)
    # MOIM <workflow-context> injected on continuous requests
    assert any(
        m.get("role") == "system" and "<workflow-context>" in str(m.get("content", ""))
        for m in iter2_msgs
    )

    # Disk persistence verified
    loaded_state = engine.workflow_store.load_state(thread.id)
    assert loaded_state is not None
    assert loaded_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert len(engine.workflow_store.load_plan(thread.id)) == 1
    assert len(engine.workflow_store.load_reviews(thread.id)) == 2


async def test_strategy2_ralph_loop_uses_fresh_isolated_worker_contexts(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[[ModelChunk(text_delta=_plan_json(), finish_reason="stop")]],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            # Worker 1 (iter 1)
            [_write_file_call("r1", "calc.py", "def add(a, b):\n    return a - b\n")],
            [
                ModelChunk(
                    text_delta="WORKER_1_SECRET_MARKER implemented calc.py",
                    finish_reason="stop",
                )
            ],
            # Worker 2 (iter 2 — brand new isolated context!)
            [_write_file_call("r2", "calc.py", "def add(a, b):\n    return a + b\n")],
            [ModelChunk(text_delta="Fixed add() to sum a + b", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=30.0,
                        summary="add() subtracts instead of adding.",
                        issues=[
                            {
                                "id": "ISS-ADD",
                                "severity": "critical",
                                "problem": "add(a, b) returns a - b instead of a + b",
                            }
                        ],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json("PASS", score=100.0, summary="add() works."),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=False,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Implement add(a, b)")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert state.iteration == 2

    # Verify Worker 2 has ZERO chat history from Worker 1, and receives REVIEW.json in handoff!
    worker2_first_call_msgs = worker_provider.calls[2]["messages"]
    combined_worker2 = "\n".join(str(m.get("content", "")) for m in worker2_first_call_msgs)
    assert "WORKER_1_SECRET_MARKER" not in combined_worker2
    assert "Workflow Cold-Start Handoff" in combined_worker2
    assert "ISS-ADD" in combined_worker2

    # Verify Evaluator is strictly read-only and has zero Worker chat history
    eval1_msgs = eval_provider.calls[0]["messages"]
    eval1_combined = "\n".join(str(m.get("content", "")) for m in eval1_msgs)
    assert "WORKER_1_SECRET_MARKER" not in eval1_combined
    assert "write_file" not in eval_provider.calls[0]["tool_names"]


async def test_strategy3_hierarchical_supervisor_delegate_fresh_worker(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[
            # Only called once for Phase 0 planning (evaluator has its own queue)
            [ModelChunk(text_delta=_plan_json(), finish_reason="stop")],
        ],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            # Worker 1 fails review
            [ModelChunk(text_delta="Worker 1 attempt", finish_reason="stop")],
            # Fresh Worker 2 fixes
            [_write_file_call("w2", "feature.py", "READY = True\n")],
            [ModelChunk(text_delta="Worker 2 fixed feature.py", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=40.0,
                        summary="Missing feature.py",
                        issues=[{"id": "ISS-1", "severity": "major", "problem": "Missing file"}],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json("PASS", score=96.0, summary="feature.py looks good"),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR,
        supervisor_fix_policy=SupervisorFixPolicy.DELEGATE_FRESH_WORKER,
        require_plan_approval=False,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Implement feature.py")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert state.iteration == 2
    assert len(lead_provider.calls) == 1  # Planner only — never stepped in to fix
    assert len(worker_provider.calls) == 3  # Worker 1 (1 call) + Worker 2 (tool + final)
    assert (workspace / "feature.py").is_file()


async def test_strategy3_hierarchical_supervisor_supervisor_fixes_directly(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[
            # Call 1: Phase 0 Planning
            [ModelChunk(text_delta=_plan_json(), finish_reason="stop")],
            # Call 2 & 3: Direct Supervisor Fix Pass after Worker 1 fails!
            [_write_file_call("sup_fix", "fixed_by_lead.py", "FIXED = True\n")],
            [ModelChunk(text_delta="Lead directly fixed the root cause.", finish_reason="stop")],
        ],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            # Worker 1 runs once and fails review
            [ModelChunk(text_delta="Worker 1 incomplete attempt", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=35.0,
                        summary="Worker missed implementation.",
                        issues=[{"id": "ISS-1", "severity": "critical", "problem": "Not done"}],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json("PASS", score=97.0, summary="Lead fix verified."),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR,
        supervisor_fix_policy=SupervisorFixPolicy.SUPERVISOR_FIXES,
        require_plan_approval=False,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Implement fixed_by_lead.py")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert state.iteration == 2
    assert len(worker_provider.calls) == 1
    assert len(lead_provider.calls) == 3  # 1 planning + 2 for direct fix pass (tool + final)
    assert "Direct Supervisor Fix Pass" in str(lead_provider.calls[1]["messages"][-1]["content"])
    assert (workspace / "fixed_by_lead.py").read_text(encoding="utf-8") == "FIXED = True\n"


async def test_strategy3_hierarchical_supervisor_hybrid_escalates_after_worker_retries(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[
            # Planning
            [ModelChunk(text_delta=_plan_json(), finish_reason="stop")],
            # Escalated direct fix on iter 3 after 2 failed worker attempts
            [_write_file_call("hyb_lead", "hybrid.py", "OK = True\n")],
            [
                ModelChunk(
                    text_delta="Supervisor intervened and fixed hybrid.py.",
                    finish_reason="stop",
                )
            ],
        ],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            [ModelChunk(text_delta="Worker attempt 1 failed", finish_reason="stop")],
            [ModelChunk(text_delta="Worker attempt 2 failed", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=20.0,
                        summary="Attempt 1 incomplete.",
                        issues=[{"id": "ISS-1", "severity": "major", "problem": "Missing module"}],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=55.0,
                        summary="Attempt 2 partial progress.",
                        issues=[{"id": "ISS-2", "severity": "major", "problem": "Still wrong"}],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json("PASS", score=99.0, summary="Hybrid fix passed."),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.HIERARCHICAL_SUPERVISOR,
        supervisor_fix_policy=SupervisorFixPolicy.HYBRID,
        max_worker_retries_per_milestone=2,
        stall_limit=3,
        require_plan_approval=False,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Implement hybrid.py")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert state.iteration == 3
    assert len(worker_provider.calls) == 2  # Worker retried twice
    assert len(lead_provider.calls) == 3  # Plan + escalated direct fix
    assert state.milestones[0].assigned_role == "supervisor"
    assert (workspace / "hybrid.py").is_file()


async def test_cross_role_worker_failover_on_http_402_records_notice(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[[ModelChunk(text_delta=_plan_json(), finish_reason="stop")]],
    )
    worker_primary = _FailingProvider(
        "worker_primary",
        ProviderError("Billing quota exhausted", status_code=402),
    )
    worker_backup = _ScriptedProvider(
        name="worker_backup",
        responses=[
            [_write_file_call("wb1", "resilient.py", "RESILIENT = True\n")],
            [ModelChunk(text_delta="Completed on backup worker.", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json("PASS", score=95.0, summary="Verified."),
                    finish_reason="stop",
                )
            ]
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {
            "lead": lead_provider,
            "worker_primary": worker_primary,
            "worker_backup": worker_backup,
            "evaluator": eval_provider,
        }[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=False,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[
            ModelQueueEntry(provider="worker_primary", model="w-primary"),
            ModelQueueEntry(provider="worker_backup", model="w-backup"),
        ],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    emitted: list[ProtocolEvent] = []

    async def _collect(ev: ProtocolEvent) -> None:
        emitted.append(ev)

    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Create resilient.py")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
        on_event=_collect,
    )
    assert turn.status == TurnStatus.COMPLETED

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert worker_primary.calls == ["w-primary"]
    assert len(worker_backup.calls) == 2
    assert len(state.failover_notices) == 1
    assert "worker_primary/w-primary" in state.failover_notices[0]
    assert "worker_backup/w-backup" in state.failover_notices[0]
    assert (workspace / "resilient.py").is_file()

    # WorkflowStateChangedEvent carried the failover notice
    wf_events = [ev for ev in emitted if isinstance(ev, WorkflowStateChangedEvent)]
    assert any(ev.state.failover_notices for ev in wf_events)


async def test_terminal_stagnated_after_stall_limit(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[[ModelChunk(text_delta=_plan_json(), finish_reason="stop")]],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            [ModelChunk(text_delta="Attempt 1", finish_reason="stop")],
            [ModelChunk(text_delta="Attempt 2", finish_reason="stop")],
            [ModelChunk(text_delta="Attempt 3", finish_reason="stop")],
        ],
    )
    identical_issue = [{"id": "ISS-STALL", "severity": "major", "problem": "Same defect"}]
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK", score=40.0, summary="Stalled", issues=identical_issue
                    ),
                    finish_reason="stop",
                )
            ]
            for _ in range(5)
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=False,
        max_iterations=8,
        stall_limit=2,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Stall test")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.phase == WorkflowPhase.FAILED
    assert state.terminal_status == WorkflowTerminalStatus.STAGNATED
    assert state.iteration == 2
    assert state.stall_count == 2


async def test_terminal_budget_exceeded_and_best_of_n_rollback(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "app.py").write_text("VERSION = 'v0'\n", encoding="utf-8")

    lead_provider = _ScriptedProvider(
        name="lead",
        responses=[[ModelChunk(text_delta=_plan_json(), finish_reason="stop")]],
    )
    worker_provider = _ScriptedProvider(
        name="worker",
        responses=[
            # Iter 1 writes good v1 (scores 82.0)
            [_write_file_call("b1", "app.py", "VERSION = 'good_v1'\n")],
            [ModelChunk(text_delta="Wrote good_v1", finish_reason="stop")],
            # Iter 2 regresses to bad v2 (scores 35.0)
            [_write_file_call("b2", "app.py", "VERSION = 'regressed_v2'\n")],
            [ModelChunk(text_delta="Wrote regressed_v2", finish_reason="stop")],
        ],
    )
    eval_provider = _ScriptedProvider(
        name="evaluator",
        responses=[
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=82.0,
                        summary="Mostly good, minor polish needed.",
                        issues=[{"id": "ISS-1", "severity": "major", "problem": "Minor edge case"}],
                    ),
                    finish_reason="stop",
                )
            ],
            [
                ModelChunk(
                    text_delta=_verdict_json(
                        "NEEDS_WORK",
                        score=35.0,
                        summary="Regression introduced in v2.",
                        issues=[{"id": "ISS-2", "severity": "critical", "problem": "Broke v1"}],
                    ),
                    finish_reason="stop",
                )
            ],
        ],
    )

    def _factory(name: str, _cfg: CodexConfig) -> Any:
        return {"lead": lead_provider, "worker": worker_provider, "evaluator": eval_provider}[name]

    engine = CodexEngine(
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
        config=CodexConfig(
            model_provider="lead",
            model="lead-m",
            approval_policy=ApprovalPolicy.NEVER,
        ),
        provider_factory=_factory,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="lead", model="lead-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=False,
        auto_checkpoint=True,
        max_iterations=2,
        stall_limit=5,
        lead_queue=[ModelQueueEntry(provider="lead", model="lead-m")],
        worker_queue=[ModelQueueEntry(provider="worker", model="worker-m")],
        evaluator_queue=[ModelQueueEntry(provider="evaluator", model="eval-m")],
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Improve app.py")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )

    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.phase == WorkflowPhase.FAILED
    assert state.terminal_status == WorkflowTerminalStatus.BUDGET_EXCEEDED
    assert state.iteration == 2
    assert state.best_score == 82.0
    assert state.best_checkpoint_id is not None

    # Workspace currently holds regressed_v2
    assert (workspace / "app.py").read_text(encoding="utf-8") == "VERSION = 'regressed_v2'\n"

    # Rollback to best_checkpoint_id restores good_v1!
    restore = await engine.workflow_runner.rollback(thread.id, state.best_checkpoint_id)
    assert restore.checkpoint_id == state.best_checkpoint_id
    assert (workspace / "app.py").read_text(encoding="utf-8") == "VERSION = 'good_v1'\n"

    # Also test attach_reference updates REFERENCES/ and state.references
    ref_src = tmp_path / "mockup.txt"
    ref_src.write_text("design spec", encoding="utf-8")
    stored_ref, updated_state = await engine.workflow_runner.attach_reference(thread.id, ref_src)
    assert stored_ref.is_file()
    assert updated_state is not None
    assert str(stored_ref) in updated_state.references


def test_planner_and_evaluator_fallback_parsers() -> None:
    parsed_md = parse_planner_output(
        "# Simple Markdown Plan\nJust build the feature.",
        goal="Build simple CLI",
    )
    assert len(parsed_md.milestones) == 1
    assert parsed_md.milestones[0].id == "M1"
    assert "Simple Markdown Plan" in parsed_md.spec_markdown

    verdict_pass = parse_evaluation_verdict("PASS\nLooks solid.", iteration=1)
    assert verdict_pass.verdict == "PASS"
    assert verdict_pass.score >= 90.0

    verdict_needs = parse_evaluation_verdict("NEEDS_WORK\nTests failed.", iteration=2)
    assert verdict_needs.verdict == "NEEDS_WORK"
    assert verdict_needs.issues

    verdict_blocked = parse_evaluation_verdict("BLOCKED\nMissing credentials.", iteration=3)
    assert verdict_blocked.verdict == "BLOCKED"


async def test_explicit_provider_workflow_and_cancel_and_exports(tmp_path: Path) -> None:
    import codex_core

    for symbol in (
        "FailoverEvent",
        "FailoverModelProvider",
        "build_effective_queue",
        "is_failover_eligible_error",
        "get_workflows_dir",
        "WorkflowStore",
        "UpdatePlanTool",
        "UpdateProgressTool",
        "RecordEvidenceTool",
        "VisualQAResult",
        "VisualQARunner",
        "CaptureVisualQATool",
        "LongHorizonRunner",
    ):
        assert hasattr(codex_core, symbol), f"Missing export: {symbol}"

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    # Single explicit provider (no provider_factory): handles Planner -> Worker -> Evaluator
    single_provider = _ScriptedProvider(
        name="fake",
        responses=[
            [ModelChunk(text_delta=_plan_json(), finish_reason="stop")],
            [ModelChunk(text_delta="Worker done", finish_reason="stop")],
            [ModelChunk(text_delta="PASS\nAll good.", finish_reason="stop")],
        ],
    )
    engine = CodexEngine(
        provider=single_provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="fake", model="fake-m")

    wf_cfg = WorkflowConfig(
        context_strategy=WorkflowContextStrategy.RALPH_LOOP,
        require_plan_approval=True,
    )
    await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Quick single-provider check")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )
    state = engine.workflow_runner.get_state(thread.id)
    assert state is not None
    assert state.phase == WorkflowPhase.AWAITING_APPROVAL

    # Approve and complete with explicit provider
    done_state = await engine.workflow_runner.approve_plan(thread.id, approved=True)
    assert done_state.terminal_status == WorkflowTerminalStatus.ACCEPTED
    assert len(single_provider.calls) == 3

    # Test cancel on another thread in AWAITING_APPROVAL
    thread2 = await engine.start_thread(cwd=str(workspace), provider="fake", model="fake-m")
    await engine.run_turn(
        thread_id=thread2.id,
        inputs=[TextInput(text="To be cancelled")],
        mode=WorkMode.WORKFLOW,
        workflow_config=wf_cfg,
    )
    cancelled = await engine.workflow_runner.cancel(thread2.id)
    assert cancelled is not None
    assert cancelled.terminal_status == WorkflowTerminalStatus.CANCELLED
    assert cancelled.phase == WorkflowPhase.FAILED

