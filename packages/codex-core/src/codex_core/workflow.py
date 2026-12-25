"""Long-Horizon autonomous workflow orchestrator with role-aware failover and 3 strategies."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

from codex_core.checkpoints import RestoreResult
from codex_core.compaction import (
    DEFAULT_MAX_TOOL_OUTPUT_TOKENS,
    is_context_overflow_error,
    truncate_middle_out,
)
from codex_core.failover import FailoverEvent, FailoverModelProvider
from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelProvider, ToolResult
from codex_core.sandbox import SandboxUnavailableError, execute_sandboxed_command
from codex_core.security import build_sanitized_env
from codex_core.workflow_store import WorkflowStore
from codex_core.worktrees import WorktreeError, WorktreeInfo, WorktreeManager
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    CodexConfig,
    CommandExecutionItem,
    ContextCompactionItem,
    EvaluationVerdict,
    ExecDecision,
    InputItem,
    ItemCompletedEvent,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    MilestoneStatus,
    ModelQueueEntry,
    PlanItem,
    ReasoningEffort,
    ReviewIssue,
    SupervisorFixPolicy,
    Thread,
    ToolExecutionStatus,
    Turn,
    WorkflowCheckpointRecord,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowStateChangedEvent,
    WorkflowTerminalStatus,
    WorkflowUpdateItem,
)

if TYPE_CHECKING:
    from codex_core.engine import CodexEngine, EventCallback

WorkflowRole = Literal["lead", "worker", "evaluator"]

_FENCED_BLOCK_RE = re.compile(r"```(?:json)?\s*\n(.*?)```", flags=re.DOTALL | re.IGNORECASE)
_DEFAULT_ROLE_MAX_STEPS = 32
_MAX_DIFF_CHARS = 12_000
_MAX_VERIFY_OUTPUT_CHARS = 6_000

_PLANNER_SYSTEM_PROMPT = (
    "You are the Lead Planner in strict READ-ONLY planning mode for a long-horizon software "
    "engineering workflow. Inspect the workspace with read-only tools if helpful, then produce a "
    "clear specification, objective acceptance criteria, any clarifying questions, and a list of "
    "concrete milestones.\n\n"
    "Output a fenced ```json``` block with the schema:\n"
    "{\n"
    '  "spec_markdown": "# Specification\\n...",\n'
    '  "acceptance_criteria": ["AC-001: ..."],\n'
    '  "clarification_questions": [],\n'
    '  "milestones": [\n'
    "    {\n"
    '      "id": "M1",\n'
    '      "title": "Short title",\n'
    '      "description": "Concrete implementation scope",\n'
    '      "acceptance_criteria": ["AC-001"],\n'
    '      "verify_commands": []\n'
    "    }\n"
    "  ]\n"
    "}\n"
    "Do NOT modify files or run mutating commands during planning."
)

_EVALUATOR_SYSTEM_PROMPT = (
    "You are an independent, skeptical READ-ONLY Evaluator grading a long-horizon workflow "
    "iteration. Verify the workspace and evidence objectively against SPEC.md, ACCEPTANCE.md, "
    "deterministic command outputs, git diff, and visual QA artifacts if present. "
    "Do NOT modify files.\n\n"
    "Respond with a fenced ```json``` block matching:\n"
    "{\n"
    '  "verdict": "PASS" | "NEEDS_WORK" | "BLOCKED",\n'
    '  "score": 0-100,\n'
    '  "summary": "Concise objective evaluation summary",\n'
    '  "issues": [\n'
    "    {\n"
    '      "id": "ISS-001",\n'
    '      "severity": "critical" | "major" | "minor",\n'
    '      "criterion": "AC-001",\n'
    '      "problem": "Exact defect observed",\n'
    '      "expected": "Expected behavior",\n'
    '      "actual": "Actual behavior",\n'
    '      "verification": "How to verify the fix"\n'
    "    }\n"
    "  ],\n"
    '  "evidence_checked": ["..."]\n'
    "}\n"
    "Only return PASS when all requirements and deterministic verification checks succeed with "
    "zero critical or major issues."
)

_SUPERVISOR_SYSTEM_PROMPT = (
    "You are the Lead Supervisor overseeing a long-horizon software engineering workflow. "
    "You maintain architectural continuity across milestones, step in to fix hard issues "
    "directly when escalated, and keep workspace changes clean, minimal, and verified."
)

_WORKER_SYSTEM_PROMPT = (
    "You are a focused implementation Worker executing a single milestone of a long-horizon "
    "workflow from a clean cold-start context. Follow SPEC.md, ACCEPTANCE.md, PLAN.json, "
    "PROGRESS.md, and any latest REVIEW.json issues precisely. Implement the milestone, run "
    "checks as needed, and record progress concisely."
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _coerce_str_list(raw: Any) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, str):
        cleaned = raw.strip()
        return [cleaned] if cleaned else []
    if isinstance(raw, list):
        return [str(item).strip() for item in raw if str(item).strip()]
    return []


def _extract_json_dict(raw_text: str) -> dict[str, Any] | None:
    """Extract the first valid JSON object from fenced blocks, raw text, or balanced braces."""
    text = raw_text.strip()
    if not text:
        return None

    for match in _FENCED_BLOCK_RE.finditer(text):
        candidate = match.group(1).strip()
        if not candidate:
            continue
        try:
            parsed = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            return parsed

    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return parsed

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(text[start : end + 1])
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            return parsed

    return None


@dataclass(slots=True)
class ParsedPlan:
    """Structured result extracted from Phase 0 Planner output."""

    spec_markdown: str
    acceptance_criteria: list[str] = field(default_factory=list)
    clarification_questions: list[str] = field(default_factory=list)
    milestones: list[WorkflowMilestone] = field(default_factory=list)


@dataclass(slots=True)
class CommandVerifyOutcome:
    """Result of executing a deterministic verification command."""

    command: str
    exit_code: int | None
    passed: bool
    timed_out: bool
    stdout: str
    stderr: str


def parse_planner_output(
    raw_text: str,
    *,
    goal: str,
    default_criteria: Sequence[str] | None = None,
    default_verify_commands: Sequence[str] | None = None,
) -> ParsedPlan:
    """Parse structured JSON plan output with a clean markdown single-milestone fallback."""
    clean_goal = goal.strip() or "Complete the requested workflow goal."
    fallback_criteria = [c.strip() for c in (default_criteria or []) if c.strip()]
    fallback_verify = [c.strip() for c in (default_verify_commands or []) if c.strip()]

    data = _extract_json_dict(raw_text)
    if data is not None:
        raw_spec = data.get("spec_markdown") or data.get("spec") or ""
        spec_markdown = str(raw_spec).strip() or f"# Specification\n\n{clean_goal}\n"

        parsed_criteria = _coerce_str_list(data.get("acceptance_criteria"))
        merged_criteria = list(fallback_criteria)
        for crit in parsed_criteria:
            if crit not in merged_criteria:
                merged_criteria.append(crit)
        if not merged_criteria:
            merged_criteria = [f"AC-001: {clean_goal}"]

        clarification_questions = _coerce_str_list(data.get("clarification_questions"))

        milestones: list[WorkflowMilestone] = []
        raw_milestones = data.get("milestones")
        if isinstance(raw_milestones, list):
            seen_ids: set[str] = set()
            for idx, entry in enumerate(raw_milestones, start=1):
                if not isinstance(entry, dict):
                    continue
                mid = str(entry.get("id") or f"M{idx}").strip() or f"M{idx}"
                if mid in seen_ids:
                    mid = f"{mid}_{idx}"
                seen_ids.add(mid)
                title = str(entry.get("title") or f"Milestone {idx}").strip()
                description = str(entry.get("description") or "").strip()
                ms_criteria = _coerce_str_list(entry.get("acceptance_criteria"))
                ms_verify = _coerce_str_list(entry.get("verify_commands"))
                assigned: Literal["supervisor", "worker"] = (
                    "supervisor" if entry.get("assigned_role") == "supervisor" else "worker"
                )
                milestones.append(
                    WorkflowMilestone(
                        id=mid,
                        title=title,
                        description=description,
                        acceptance_criteria=ms_criteria,
                        verify_commands=ms_verify,
                        assigned_role=assigned,
                    )
                )

        if not milestones:
            milestones = [
                WorkflowMilestone(
                    id="M1",
                    title="Implement goal",
                    description=clean_goal,
                    acceptance_criteria=list(merged_criteria),
                    verify_commands=list(fallback_verify),
                )
            ]

        return ParsedPlan(
            spec_markdown=spec_markdown,
            acceptance_criteria=merged_criteria,
            clarification_questions=clarification_questions,
            milestones=milestones,
        )

    # Plain markdown / free-text fallback
    spec_markdown = raw_text.strip() or f"# Specification\n\n{clean_goal}\n"
    criteria = fallback_criteria or [f"AC-001: {clean_goal}"]
    return ParsedPlan(
        spec_markdown=spec_markdown,
        acceptance_criteria=criteria,
        clarification_questions=[],
        milestones=[
            WorkflowMilestone(
                id="M1",
                title="Implement goal",
                description=clean_goal,
                acceptance_criteria=list(criteria),
                verify_commands=list(fallback_verify),
            )
        ],
    )


def parse_evaluation_verdict(
    raw_text: str,
    *,
    iteration: int,
    evaluator_provider: str | None = None,
    evaluator_model: str | None = None,
) -> EvaluationVerdict:
    """Parse structured JSON evaluation verdict with bare line-1 verdict fallback."""
    data = _extract_json_dict(raw_text)
    if data is not None:
        raw_verdict = str(data.get("verdict") or "NEEDS_WORK").strip().upper()
        verdict_map: dict[str, Literal["PASS", "NEEDS_WORK", "BLOCKED"]] = {
            "PASS": "PASS",
            "PASSED": "PASS",
            "APPROVED": "PASS",
            "ACCEPTED": "PASS",
            "NEEDS_WORK": "NEEDS_WORK",
            "FAIL": "NEEDS_WORK",
            "FAILED": "NEEDS_WORK",
            "REJECT": "NEEDS_WORK",
            "BLOCKED": "BLOCKED",
        }
        verdict: Literal["PASS", "NEEDS_WORK", "BLOCKED"] = verdict_map.get(
            raw_verdict,
            "NEEDS_WORK",
        )

        raw_score = data.get("score")
        if isinstance(raw_score, int | float) and not isinstance(raw_score, bool):
            score = max(0.0, min(100.0, float(raw_score)))
        else:
            score = 100.0 if verdict == "PASS" else (0.0 if verdict == "BLOCKED" else 50.0)

        summary = str(data.get("summary") or "").strip()

        issues: list[ReviewIssue] = []
        raw_issues = data.get("issues")
        if isinstance(raw_issues, list):
            for idx, item in enumerate(raw_issues, start=1):
                if isinstance(item, str):
                    cleaned_problem = item.strip()
                    if cleaned_problem:
                        issues.append(
                            ReviewIssue(
                                id=f"ISS-{idx:03d}",
                                severity="major",
                                problem=cleaned_problem,
                            )
                        )
                    continue
                if not isinstance(item, dict):
                    continue
                problem = str(item.get("problem") or item.get("description") or "").strip()
                if not problem:
                    continue
                raw_sev = str(item.get("severity") or "major").strip().lower()
                severity: Literal["critical", "major", "minor"] = (
                    "critical"
                    if raw_sev == "critical"
                    else ("minor" if raw_sev == "minor" else "major")
                )
                issues.append(
                    ReviewIssue(
                        id=str(item.get("id") or f"ISS-{idx:03d}").strip(),
                        severity=severity,
                        criterion=str(item.get("criterion") or "").strip(),
                        problem=problem,
                        expected=str(item.get("expected") or "").strip(),
                        actual=str(item.get("actual") or "").strip(),
                        verification=str(item.get("verification") or "").strip(),
                    )
                )

        evidence_checked = _coerce_str_list(data.get("evidence_checked"))
        return EvaluationVerdict(
            iteration=iteration,
            verdict=verdict,
            score=score,
            summary=summary,
            issues=issues,
            evidence_checked=evidence_checked,
            evaluator_provider=evaluator_provider,
            evaluator_model=evaluator_model,
        )

    # Bare line-1 fallback (e.g. "PASS\n..." or "NEEDS_WORK\n..." or "BLOCKED\n...")
    lines = [line.strip() for line in raw_text.splitlines() if line.strip()]
    first_line = lines[0].lstrip("#*:- ").upper() if lines else ""
    rest = "\n".join(lines[1:]).strip() if len(lines) > 1 else (lines[0] if lines else "")

    if first_line.startswith("PASS"):
        return EvaluationVerdict(
            iteration=iteration,
            verdict="PASS",
            score=95.0,
            summary=rest or "Evaluator returned PASS.",
            issues=[],
            evaluator_provider=evaluator_provider,
            evaluator_model=evaluator_model,
        )
    if first_line.startswith("BLOCKED"):
        return EvaluationVerdict(
            iteration=iteration,
            verdict="BLOCKED",
            score=0.0,
            summary=rest or "Evaluator returned BLOCKED.",
            issues=[
                ReviewIssue(
                    id="ISS-001",
                    severity="critical",
                    problem=rest or "Workflow blocked per evaluator.",
                )
            ],
            evaluator_provider=evaluator_provider,
            evaluator_model=evaluator_model,
        )
    fallback_summary = rest or "Evaluator requested additional work."
    return EvaluationVerdict(
        iteration=iteration,
        verdict="NEEDS_WORK",
        score=40.0,
        summary=fallback_summary,
        issues=[
            ReviewIssue(
                id="ISS-001",
                severity="major",
                problem=fallback_summary[:400],
            )
        ],
        evaluator_provider=evaluator_provider,
        evaluator_model=evaluator_model,
    )


def format_plan_markdown(state: WorkflowState) -> str:
    """Render specification, acceptance criteria, milestones, and questions as Markdown."""
    lines: list[str] = []
    if state.spec_markdown.strip():
        lines.append(state.spec_markdown.strip())
        lines.append("")
    else:
        lines.extend(["# Workflow Plan", "", f"**Goal:** {state.goal}", ""])

    if state.config.acceptance_criteria:
        lines.append("## Acceptance Criteria")
        for crit in state.config.acceptance_criteria:
            lines.append(f"- {crit}")
        lines.append("")

    if state.milestones:
        lines.append("## Milestones")
        for ms in state.milestones:
            mark = "x" if (ms.passes or ms.status == MilestoneStatus.PASSED) else " "
            lines.append(f"- [{mark}] **{ms.id}: {ms.title}** ({ms.status.value})")
            if ms.description.strip():
                lines.append(f"  - {ms.description.strip()}")
            if ms.verify_commands:
                cmds = ", ".join(f"`{cmd}`" for cmd in ms.verify_commands)
                lines.append(f"  - Verify: {cmds}")
        lines.append("")

    if state.clarification_questions:
        lines.append("## Clarification Questions")
        for idx, question in enumerate(state.clarification_questions, start=1):
            lines.append(f"{idx}. {question}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def format_final_report(state: WorkflowState) -> str:
    """Render ``FINAL_REPORT.md`` summarizing workflow execution, reviews, and checkpoints."""
    lines: list[str] = [
        "# Workflow Final Report",
        "",
        f"- **Workflow ID:** `{state.workflow_id}`",
        f"- **Goal:** {state.goal.strip() or '(none)'}",
        f"- **Strategy:** `{state.config.context_strategy.value}`",
        f"- **Terminal Status:** `{state.terminal_status.value}`",
        f"- **Phase:** `{state.phase.value}`",
        f"- **Iterations:** {state.iteration} / {state.config.max_iterations}",
    ]
    if state.best_checkpoint_id:
        score_str = f" (score: {state.best_score:.1f}/100)" if state.best_score is not None else ""
        lines.append(f"- **Best Checkpoint:** `{state.best_checkpoint_id}`{score_str}")
    if state.worktree_path:
        lines.append(f"- **Worktree:** `{state.worktree_path}`")
    lines.append("")

    lines.append("## Milestones")
    if state.milestones:
        for ms in state.milestones:
            mark = "x" if (ms.passes or ms.status == MilestoneStatus.PASSED) else " "
            score_part = f", score={ms.score:.1f}" if ms.score is not None else ""
            lines.append(
                f"- [{mark}] **{ms.id}: {ms.title}** — `{ms.status.value}` "
                f"(attempts={ms.attempts}{score_part})"
            )
            if ms.notes.strip():
                lines.append(f"  - Notes: {ms.notes.strip()}")
    else:
        lines.append("- (no milestones)")
    lines.append("")

    lines.append("## Evaluation History")
    if state.reviews:
        for rev in state.reviews:
            eval_id = (
                f" [{rev.evaluator_provider}/{rev.evaluator_model}]"
                if rev.evaluator_provider and rev.evaluator_model
                else ""
            )
            lines.append(
                f"- Iteration {rev.iteration}: **{rev.verdict}** "
                f"(score {rev.score:.1f}/100){eval_id}"
            )
            if rev.summary.strip():
                lines.append(f"  - {rev.summary.strip()}")
            for issue in rev.issues:
                lines.append(f"  - [{issue.severity}] {issue.id}: {issue.problem}")
    else:
        lines.append("- (no evaluations recorded)")
    lines.append("")

    if state.failover_notices:
        lines.append("## Provider Failover Notices")
        for notice in state.failover_notices:
            lines.append(f"- {notice}")
        lines.append("")

    if state.checkpoints:
        lines.append("## Checkpoints")
        for cp in state.checkpoints:
            score_part = f" (score={cp.score:.1f})" if cp.score is not None else ""
            lines.append(
                f"- `{cp.checkpoint_id}` — iter {cp.iteration}{score_part}: {cp.summary}"
            )
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def _has_blocking_issues(verdict: EvaluationVerdict) -> bool:
    return any(issue.severity in {"critical", "major"} for issue in verdict.issues)


def _verdict_passes_gate(verdict: EvaluationVerdict, verify_passed: bool) -> bool:
    return verify_passed and verdict.verdict == "PASS" and not _has_blocking_issues(verdict)


def _issue_fingerprint(verdict: EvaluationVerdict) -> tuple[Any, ...]:
    if verdict.issues:
        return tuple(
            sorted(
                (
                    issue.severity,
                    issue.criterion.strip().lower(),
                    issue.problem.strip().lower(),
                )
                for issue in verdict.issues
            )
        )
    return (verdict.verdict, verdict.summary.strip().lower())


def _next_pending_milestone(state: WorkflowState) -> WorkflowMilestone | None:
    for ms in state.milestones:
        if not ms.passes and ms.status != MilestoneStatus.PASSED:
            return ms
    return None


def _all_milestones_passed(state: WorkflowState) -> bool:
    return bool(state.milestones) and all(
        ms.passes or ms.status == MilestoneStatus.PASSED for ms in state.milestones
    )


def _format_verify_outcomes(outcomes: Sequence[CommandVerifyOutcome]) -> str:
    if not outcomes:
        return "(no deterministic verification commands configured)"
    blocks: list[str] = []
    for item in outcomes:
        status = "PASS" if item.passed else ("TIMEOUT" if item.timed_out else "FAIL")
        parts = [f"### `{item.command}` — {status} (exit_code={item.exit_code})"]
        if item.stdout.strip():
            out = item.stdout.strip()
            if len(out) > _MAX_VERIFY_OUTPUT_CHARS:
                out = out[:_MAX_VERIFY_OUTPUT_CHARS] + "\n...[truncated]"
            parts.append(f"stdout:\n```\n{out}\n```")
        if item.stderr.strip():
            err = item.stderr.strip()
            if len(err) > _MAX_VERIFY_OUTPUT_CHARS:
                err = err[:_MAX_VERIFY_OUTPUT_CHARS] + "\n...[truncated]"
            parts.append(f"stderr:\n```\n{err}\n```")
        blocks.append("\n".join(parts))
    return "\n\n".join(blocks)


class LongHorizonRunner:
    """Orchestrates multi-hour autonomous workflows with role-aware failover & 3 strategies."""

    def __init__(
        self,
        engine: CodexEngine,
        *,
        store: WorkflowStore | None = None,
        worktree_manager: WorktreeManager | None = None,
    ) -> None:
        self._engine: CodexEngine = engine
        self._store: WorkflowStore = store if store is not None else engine.workflow_store
        self._worktree_manager: WorktreeManager = (
            worktree_manager if worktree_manager is not None else WorktreeManager()
        )
        self._states: dict[str, WorkflowState] = {}
        self._tasks: dict[str, asyncio.Task[WorkflowState]] = {}
        self._pause_requested: set[str] = set()
        self._cancel_requested: set[str] = set()
        self._role_providers: dict[
            tuple[str, WorkflowRole, tuple[tuple[str, str, str | None], ...]],
            tuple[ModelProvider, str, ReasoningEffort | None],
        ] = {}
        self._continuous_messages: dict[str, list[dict[str, Any]]] = {}
        self._supervisor_messages: dict[str, list[dict[str, Any]]] = {}
        self._event_callbacks: dict[str, EventCallback | None] = {}

    @property
    def store(self) -> WorkflowStore:
        """Return the ``WorkflowStore`` used to persist workflow state and artifacts."""
        return self._store

    @property
    def worktree_manager(self) -> WorktreeManager:
        """Return the ``WorktreeManager`` used for optional Git worktree isolation."""
        return self._worktree_manager

    def get_state(self, thread_id: str) -> WorkflowState | None:
        """Load the current ``WorkflowState`` from memory or persisted ``STATE.json``."""
        cached = self._states.get(thread_id)
        if cached is not None:
            return cached
        loaded = self._store.load_state(thread_id)
        if loaded is not None:
            self._states[thread_id] = loaded
        return loaded

    def is_running(self, thread_id: str) -> bool:
        """Return True when a background workflow execution task is active for ``thread_id``."""
        task = self._tasks.get(thread_id)
        return task is not None and not task.done()

    async def wait_for_workflow(
        self,
        thread_id: str,
        *,
        timeout: float | None = None,
    ) -> WorkflowState | None:
        """Wait for any active workflow task on ``thread_id`` to complete."""
        task = self._tasks.get(thread_id)
        if task is None:
            return self.get_state(thread_id)
        try:
            if timeout is not None:
                return await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
            return await asyncio.shield(task)
        except asyncio.CancelledError:
            return self.get_state(thread_id)

    # --- Role-Aware Provider & Failover Resolution ---

    def _resolve_role_queue(
        self,
        thread: Thread,
        cfg: CodexConfig,
        wf_cfg: WorkflowConfig,
        role: WorkflowRole,
    ) -> tuple[str, str, ReasoningEffort | None, list[ModelQueueEntry]]:
        """Select primary target and failover queue according to role fallback rules."""
        if role == "lead":
            role_candidates: list[list[ModelQueueEntry]] = [
                wf_cfg.lead_queue,
                cfg.workflow.lead_queue,
            ]
        elif role == "worker":
            role_candidates = [
                wf_cfg.worker_queue,
                cfg.workflow.worker_queue,
            ]
        else:
            role_candidates = [
                wf_cfg.evaluator_queue,
                wf_cfg.lead_queue,
                cfg.workflow.evaluator_queue,
                cfg.workflow.lead_queue,
            ]

        for candidate in role_candidates:
            enabled = [entry for entry in candidate if entry.enabled]
            if enabled:
                first = enabled[0]
                return first.provider, first.model, first.reasoning_effort, enabled

        return (
            thread.provider,
            thread.model,
            thread.reasoning_effort,
            [entry for entry in cfg.model_failover_queue if entry.enabled],
        )

    def _resolve_role_provider(
        self,
        thread: Thread,
        cfg: CodexConfig,
        state: WorkflowState,
        *,
        role: WorkflowRole,
        on_event: EventCallback | None,
        turn_id: str | None,
    ) -> tuple[ModelProvider, str, str, ReasoningEffort | None]:
        """Resolve (and cache per workflow role) a failover-capable ``ModelProvider``."""
        primary_provider, primary_model, primary_effort, fallback_queue = self._resolve_role_queue(
            thread,
            cfg,
            state.config,
            role,
        )

        queue_sig = tuple(
            (e.provider, e.model, e.reasoning_effort.value if e.reasoning_effort else None)
            for e in (
                fallback_queue
                or [
                    ModelQueueEntry(
                        provider=primary_provider,
                        model=primary_model,
                        reasoning_effort=primary_effort,
                    )
                ]
            )
        )
        cache_key = (thread.id, role, queue_sig)
        cached = self._role_providers.get(cache_key)
        if cached is not None:
            provider, model_name, effort = cached
            if isinstance(provider, FailoverModelProvider):
                return (
                    provider,
                    provider.active_provider_name,
                    provider.active_model_name,
                    provider.active_entry.reasoning_effort or effort,
                )
            return provider, primary_provider, model_name, effort

        async def _on_role_failover(ev: FailoverEvent) -> None:
            notice = (
                f"[{role}] Failover: {ev.from_provider}/{ev.from_model} -> "
                f"{ev.to_provider}/{ev.to_model} ({ev.reason})"
            )
            state.failover_notices.append(notice)
            state.active_role = role
            state.active_provider = ev.to_provider
            state.active_model = ev.to_model
            await self._persist_and_emit(
                thread,
                state,
                summary=notice,
                details={
                    "role": role,
                    "from_provider": ev.from_provider,
                    "from_model": ev.from_model,
                    "to_provider": ev.to_provider,
                    "to_model": ev.to_model,
                    "reason": ev.reason,
                },
                turn_id=turn_id,
                on_event=on_event,
            )

        provider, resolved_model, resolved_effort = self._engine.resolve_provider_for_queue(
            thread,
            cfg,
            primary_provider=primary_provider,
            primary_model=primary_model,
            primary_effort=primary_effort,
            queue=fallback_queue,
            on_event=on_event,
            turn_id=turn_id,
            on_failover=_on_role_failover,
        )
        self._role_providers[cache_key] = (provider, resolved_model, resolved_effort)

        active_provider_name = (
            provider.active_provider_name
            if isinstance(provider, FailoverModelProvider)
            else (
                getattr(provider, "name", primary_provider)
                if self._engine._explicit_provider is not None
                and not self._engine._has_custom_provider_factory
                else primary_provider
            )
        )
        return provider, active_provider_name, resolved_model, resolved_effort

    # --- Persistence & Event Emission ---

    async def _persist_and_emit(
        self,
        thread: Thread,
        state: WorkflowState,
        *,
        summary: str = "",
        details: dict[str, Any] | None = None,
        turn: Turn | None = None,
        turn_id: str | None = None,
        on_event: EventCallback | None = None,
        emit_update_item: bool = True,
    ) -> None:
        state.updated_at = _utcnow()
        self._states[thread.id] = state
        await asyncio.to_thread(self._store.save_state, state)

        await self._engine._emit(
            thread,
            WorkflowStateChangedEvent(
                thread_id=thread.id,
                state=state.model_copy(deep=True),
            ),
            fsync=True,
            on_event=on_event,
        )

        if emit_update_item and summary.strip():
            eff_turn_id = turn.id if turn is not None else (turn_id or f"wf_{state.workflow_id}")
            update_item = WorkflowUpdateItem(
                workflow_id=state.workflow_id,
                phase=state.phase,
                terminal_status=state.terminal_status,
                iteration=state.iteration,
                summary=summary.strip(),
                details=dict(details or {}),
                status=ItemStatus.IN_PROGRESS,
            )
            await self._engine._emit(
                thread,
                ItemStartedEvent(
                    thread_id=thread.id,
                    turn_id=eff_turn_id,
                    item=update_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )
            update_item.status = ItemStatus.COMPLETED
            if turn is not None:
                turn.items.append(update_item)
            await self._engine._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=eff_turn_id,
                    item=update_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )

    async def _emit_plan_item(
        self,
        thread: Thread,
        state: WorkflowState,
        *,
        approved: bool | None,
        turn: Turn | None = None,
        turn_id: str | None = None,
        on_event: EventCallback | None = None,
    ) -> str:
        formatted = format_plan_markdown(state)
        eff_turn_id = turn.id if turn is not None else (turn_id or f"wf_{state.workflow_id}")
        plan_item = PlanItem(
            markdown=formatted,
            approved=approved,
            status=ItemStatus.IN_PROGRESS,
        )
        await self._engine._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=eff_turn_id,
                item=plan_item.model_copy(deep=True),
            ),
            on_event=on_event,
        )
        plan_item.status = ItemStatus.COMPLETED
        if turn is not None:
            turn.items.append(plan_item)
        await self._engine._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=eff_turn_id,
                item=plan_item.model_copy(deep=True),
            ),
            fsync=True,
            on_event=on_event,
        )
        return formatted

    async def _emit_final_agent_message(
        self,
        thread: Thread,
        text: str,
        *,
        turn: Turn | None = None,
        turn_id: str | None = None,
        on_event: EventCallback | None = None,
    ) -> None:
        eff_turn_id = turn.id if turn is not None else (turn_id or f"wf_final_{uuid4().hex[:8]}")
        msg_item = AgentMessageItem(
            text=text,
            phase="final_answer",
            status=ItemStatus.IN_PROGRESS,
        )
        await self._engine._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=eff_turn_id,
                item=msg_item.model_copy(deep=True),
            ),
            on_event=on_event,
        )
        msg_item.status = ItemStatus.COMPLETED
        if turn is not None:
            turn.items.append(msg_item)
        await self._engine._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=eff_turn_id,
                item=msg_item.model_copy(deep=True),
            ),
            fsync=True,
            on_event=on_event,
        )

    # --- Internal Role Agent Loop ---

    async def _execute_role_tool_call(
        self,
        *,
        thread: Thread,
        turn_id: str,
        tool_call: dict[str, Any],
        effective_cwd: Path,
        read_only: bool,
        cfg: CodexConfig,
        on_event: EventCallback | None,
    ) -> dict[str, Any]:
        from codex_core.engine import (
            _CURRENT_THREAD_ID,
            _DECLINED_TOOL_OUTPUT,
            _build_tool_item,
            _extract_tool_call_fields,
            _populate_completed_tool_item,
            _set_execution_status,
        )

        tool_call_id, tool_name, arguments, parse_error = _extract_tool_call_fields(tool_call)
        item, approval_kind, summary = _build_tool_item(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            arguments=arguments,
            cwd=str(effective_cwd),
        )
        await self._engine._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=turn_id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        tool = self._engine.tools.get(tool_name)
        is_mutating = self._engine.tools.is_mutating(tool_name)

        async def _decline(message: str) -> dict[str, Any]:
            _set_execution_status(item, ToolExecutionStatus.DECLINED)
            item.status = ItemStatus.DECLINED
            item.error = message
            if isinstance(item, CommandExecutionItem):
                item.stderr = message
            elif hasattr(item, "output"):
                item.output = message
            await self._engine._emit(
                thread,
                ItemStatusChangedEvent(
                    thread_id=thread.id,
                    turn_id=turn_id,
                    item_id=item.id,
                    tool_call_id=tool_call_id,
                    execution_status=ToolExecutionStatus.DECLINED,
                ),
                fsync=True,
                on_event=on_event,
            )
            await self._engine._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn_id,
                    item=item.model_copy(deep=True),
                ),
                on_event=on_event,
            )
            return {
                "role": "tool",
                "tool_call_id": tool_call_id,
                "name": tool_name,
                "content": message,
            }

        if read_only and is_mutating:
            return await _decline(
                f"Mutating tool '{tool_name}' is forbidden in read-only workflow phase."
            )

        execpolicy_prompt_reason: str | None = None
        if (
            parse_error is None
            and tool_name == "run_command"
            and self._engine.execpolicy is not None
        ):
            raw_cmd = arguments.get("command", "")
            cmd_str = raw_cmd if isinstance(raw_cmd, str) else str(raw_cmd)
            verdict = self._engine.execpolicy.evaluate(cmd_str)
            if verdict.decision == ExecDecision.FORBIDDEN:
                reason = verdict.reason or "command matches a forbidden execpolicy rule"
                return await _decline(f"Command blocked by execpolicy: {reason}")
            if verdict.decision == ExecDecision.PROMPT:
                execpolicy_prompt_reason = (
                    verdict.reason or "command requires explicit approval by execpolicy"
                )

        approval_policy = self._engine._resolve_thread_approval_policy(thread, cfg)
        requires_approval = (
            parse_error is None
            and tool is not None
            and (
                (is_mutating and approval_policy != ApprovalPolicy.NEVER)
                or execpolicy_prompt_reason is not None
            )
        )

        if requires_approval:
            if self._engine.approval_gate is None:
                if execpolicy_prompt_reason is not None:
                    missing_gate_msg = (
                        f"Command requires approval by execpolicy ({execpolicy_prompt_reason}), "
                        "but no approval gate is configured (fail-closed)."
                    )
                else:
                    missing_gate_msg = (
                        f"Mutating tool '{tool_name}' requires approval under policy "
                        f"'{approval_policy.value}', but no approval gate is configured "
                        "(fail-closed)."
                    )
                return await _decline(missing_gate_msg)

            _set_execution_status(item, ToolExecutionStatus.AWAITING_APPROVAL)
            await self._engine._emit(
                thread,
                ItemStatusChangedEvent(
                    thread_id=thread.id,
                    turn_id=turn_id,
                    item_id=item.id,
                    tool_call_id=tool_call_id,
                    execution_status=ToolExecutionStatus.AWAITING_APPROVAL,
                ),
                fsync=True,
                on_event=on_event,
            )
            effective_gate_policy = (
                ApprovalPolicy.ON_REQUEST
                if execpolicy_prompt_reason is not None
                else approval_policy
            )
            gate_details: dict[str, Any] = {
                "tool": tool_name,
                "arguments": arguments,
                "tool_call_id": tool_call_id,
                "approval_policy": effective_gate_policy.value,
            }
            if execpolicy_prompt_reason is not None:
                gate_details["execpolicy_prompt"] = True
                gate_details["execpolicy_reason"] = execpolicy_prompt_reason

            decision = await self._engine.approval_gate.request_approval(
                thread_id=thread.id,
                turn_id=turn_id,
                item_id=item.id,
                kind=approval_kind,
                summary=summary,
                details=gate_details,
            )
            if decision == ApprovalDecision.CANCEL:
                await _decline("Tool execution cancelled by approval gate.")
                raise asyncio.CancelledError("Tool execution cancelled by approval gate")
            if decision == ApprovalDecision.REDIRECT:
                return await _decline(
                    "Tool execution redirected by approval gate; the original operation "
                    "was not executed. Adjust your approach based on user guidance."
                )
            if decision not in (ApprovalDecision.ACCEPT, ApprovalDecision.ACCEPT_FOR_SESSION):
                return await _decline(_DECLINED_TOOL_OUTPUT)

        _set_execution_status(item, ToolExecutionStatus.RUNNING)
        await self._engine._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn_id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=ToolExecutionStatus.RUNNING,
            ),
            fsync=True,
            on_event=on_event,
        )

        # Ensure workflow tools (update_plan/update_progress/record_evidence/capture_visual_qa)
        # always target the parent workflow thread_id even inside ephemeral workers.
        token = _CURRENT_THREAD_ID.set(thread.id)
        try:
            if parse_error is not None:
                result = ToolResult(output=parse_error, is_error=True)
            elif tool is None:
                result = ToolResult(output=f"Unknown tool: {tool_name}", is_error=True)
            else:
                try:
                    result = await tool.execute(arguments, cwd=effective_cwd)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    result = ToolResult(
                        output=f"Tool '{tool_name}' raised an error: {exc}",
                        is_error=True,
                    )
        finally:
            _CURRENT_THREAD_ID.reset(token)

        exec_status = (
            ToolExecutionStatus.FAILED if result.is_error else ToolExecutionStatus.COMPLETED
        )
        item_status = ItemStatus.FAILED if result.is_error else ItemStatus.COMPLETED
        await self._engine._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn_id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=exec_status,
            ),
            fsync=True,
            on_event=on_event,
        )
        _populate_completed_tool_item(
            item,
            result,
            arguments,
            item_status=item_status,
            exec_status=exec_status,
        )
        await self._engine._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=turn_id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )
        history_output, _ = truncate_middle_out(
            result.output,
            max_tokens=DEFAULT_MAX_TOOL_OUTPUT_TOKENS,
        )
        return {
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": tool_name,
            "content": history_output,
        }

    async def _run_role_loop(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        cfg: CodexConfig,
        role: WorkflowRole,
        messages: list[dict[str, Any]],
        effective_cwd: Path,
        read_only: bool = False,
        enable_compaction: bool = False,
        inject_moim: bool = False,
        turn_id: str | None = None,
        on_event: EventCallback | None = None,
    ) -> tuple[str, str, str]:
        """Run a multi-step LLM + tool loop for a workflow role.

        Returns ``(final_text, active_provider_name, active_model_name)``.
        """
        from codex_core.engine import (
            _SUBAGENT_COLLAB_TOOLS,
            _extract_tool_call_fields,
            _inject_system_instruction,
            _iter_with_idle_timeout,
        )

        eff_turn_id = turn_id or f"wf_{state.workflow_id}_{role}_{state.iteration}"
        provider, active_provider_name, active_model, active_effort = self._resolve_role_provider(
            thread,
            cfg,
            state,
            role=role,
            on_event=on_event,
            turn_id=eff_turn_id,
        )
        state.active_role = role
        state.active_provider = active_provider_name
        state.active_model = active_model

        tool_schemas = self._engine.tools.list_schemas()
        if read_only:
            tool_schemas = [
                schema
                for schema in tool_schemas
                if not self._engine.tools.is_mutating(str(schema.get("name", "")))
                and str(schema.get("name", "")) not in _SUBAGENT_COLLAB_TOOLS
            ]

        max_steps = (
            cfg.max_turn_iterations
            if (cfg.max_turn_iterations and not cfg.unlimited_turn_iterations)
            else _DEFAULT_ROLE_MAX_STEPS
        )
        final_text = ""

        for _step in range(max(1, max_steps)):
            if isinstance(provider, FailoverModelProvider):
                active_provider_name = provider.active_provider_name
                active_model = provider.active_model_name
                if provider.active_entry.reasoning_effort is not None:
                    active_effort = provider.active_entry.reasoning_effort

            compacted_this_step = False
            if enable_compaction and self._engine._compactor.should_compact(
                messages,
                cfg,
                provider_id=active_provider_name,
                model_id=active_model,
            ):
                await self._compact_role_messages(
                    thread=thread,
                    messages=messages,
                    provider=provider,
                    active_model=active_model,
                    turn_id=eff_turn_id,
                    on_event=on_event,
                )
                compacted_this_step = True

            while True:
                request_messages = list(messages)
                if inject_moim:
                    moim = self._store.build_moim_context(thread.id)
                    if moim:
                        request_messages = _inject_system_instruction(request_messages, moim)

                text_parts: list[str] = []
                tool_calls: list[dict[str, Any]] = []
                stream_idle_timeout = cfg.effective_stream_idle_timeout(active_provider_name)
                effective_effort = cfg.effective_reasoning_effort(
                    active_provider_name,
                    active_model,
                    override=active_effort,
                )
                try:
                    raw_stream = provider.stream(
                        model=active_model,
                        messages=request_messages,
                        tools=tool_schemas,
                        reasoning_effort=effective_effort,
                    )
                    guarded_stream = _iter_with_idle_timeout(
                        raw_stream,
                        idle_timeout_seconds=stream_idle_timeout,
                        provider_name=getattr(provider, "name", active_provider_name),
                    )
                    async for chunk in guarded_stream:
                        if chunk.text_delta:
                            text_parts.append(chunk.text_delta)
                        if chunk.tool_calls:
                            tool_calls.extend(chunk.tool_calls)
                    if isinstance(provider, FailoverModelProvider):
                        active_provider_name = provider.active_provider_name
                        active_model = provider.active_model_name
                    state.active_role = role
                    state.active_provider = active_provider_name
                    state.active_model = active_model
                    break
                except Exception as exc:
                    if (
                        enable_compaction
                        and not compacted_this_step
                        and not text_parts
                        and not tool_calls
                        and is_context_overflow_error(exc)
                        and len(messages) > 2
                    ):
                        await self._compact_role_messages(
                            thread=thread,
                            messages=messages,
                            provider=provider,
                            active_model=active_model,
                            turn_id=eff_turn_id,
                            on_event=on_event,
                        )
                        compacted_this_step = True
                        continue
                    raise

            step_text = "".join(text_parts)
            if step_text:
                final_text = step_text

            if tool_calls:
                messages.append(
                    {
                        "role": "assistant",
                        "content": step_text,
                        "tool_calls": tool_calls,
                    }
                )
            elif step_text:
                messages.append({"role": "assistant", "content": step_text})

            if not tool_calls:
                break

            all_read_only = all(
                not self._engine.tools.is_mutating(_extract_tool_call_fields(tc)[1])
                for tc in tool_calls
            )
            if all_read_only:
                tool_messages = await asyncio.gather(
                    *(
                        self._execute_role_tool_call(
                            thread=thread,
                            turn_id=eff_turn_id,
                            tool_call=tc,
                            effective_cwd=effective_cwd,
                            read_only=read_only,
                            cfg=cfg,
                            on_event=on_event,
                        )
                        for tc in tool_calls
                    )
                )
                messages.extend(tool_messages)
            else:
                ws_lock = self._engine._get_workspace_lock(str(effective_cwd))
                async with ws_lock:
                    for tc in tool_calls:
                        tool_msg = await self._execute_role_tool_call(
                            thread=thread,
                            turn_id=eff_turn_id,
                            tool_call=tc,
                            effective_cwd=effective_cwd,
                            read_only=read_only,
                            cfg=cfg,
                            on_event=on_event,
                        )
                        messages.append(tool_msg)

        return final_text, active_provider_name, active_model

    async def _compact_role_messages(
        self,
        *,
        thread: Thread,
        messages: list[dict[str, Any]],
        provider: ModelProvider,
        active_model: str,
        turn_id: str,
        on_event: EventCallback | None,
    ) -> None:
        llm_provider = None if isinstance(provider, FakeModelProvider) else provider
        moim_context = self._store.build_moim_context(thread.id)
        compact_kwargs: dict[str, Any] = {
            "provider": llm_provider,
            "model": active_model if llm_provider is not None else None,
        }
        if (
            moim_context
            and "workflow_context"
            in inspect.signature(self._engine._compactor.compact).parameters
        ):
            compact_kwargs["workflow_context"] = moim_context
        compacted, compaction_item = await self._engine._compactor.compact(
            messages,
            **compact_kwargs,
        )
        messages[:] = compacted
        if isinstance(compaction_item, ContextCompactionItem):
            await self._engine._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn_id,
                    item=compaction_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )

    # --- Phase 0: Planner ---

    async def _run_planning_phase(
        self,
        thread: Thread,
        state: WorkflowState,
        *,
        feedback: str = "",
        turn: Turn | None = None,
        on_event: EventCallback | None = None,
    ) -> str:
        cfg = self._engine._resolve_thread_config(thread)
        effective_cwd = Path(state.worktree_path or thread.cwd)

        state.phase = WorkflowPhase.PLANNING
        state.terminal_status = WorkflowTerminalStatus.IN_PROGRESS
        state.active_role = "lead"
        await self._persist_and_emit(
            thread,
            state,
            summary=(
                "Revising workflow plan with user feedback..."
                if feedback.strip()
                else "Planning workflow specification and milestones..."
            ),
            turn=turn,
            on_event=on_event,
        )

        refs = self._store.list_references(thread.id)
        state.references = [str(ref) for ref in refs]

        user_prompt_parts = [
            f"Goal:\n{state.goal}",
            f"Workspace: {effective_cwd}",
            f"Context strategy: {state.config.context_strategy.value}",
        ]
        if state.config.acceptance_criteria:
            user_prompt_parts.append(
                "Existing acceptance criteria:\n"
                + "\n".join(f"- {c}" for c in state.config.acceptance_criteria)
            )
        if state.config.verify_commands:
            user_prompt_parts.append(
                "Configured verification commands:\n"
                + "\n".join(f"- `{c}`" for c in state.config.verify_commands)
            )
        if refs:
            user_prompt_parts.append(
                "Attached references:\n" + "\n".join(f"- {ref.name}: {ref}" for ref in refs)
            )
        if feedback.strip():
            user_prompt_parts.append(
                f"Previous specification:\n{state.spec_markdown}\n\n"
                f"User revision feedback:\n{feedback.strip()}\n"
                "Please revise the specification and milestones to incorporate this feedback."
            )

        planner_messages: list[dict[str, Any]] = [
            {"role": "system", "content": _PLANNER_SYSTEM_PROMPT},
            {"role": "user", "content": "\n\n".join(user_prompt_parts)},
        ]
        raw_plan, _prov, _mod = await self._run_role_loop(
            thread=thread,
            state=state,
            cfg=cfg,
            role="lead",
            messages=planner_messages,
            effective_cwd=effective_cwd,
            read_only=True,
            turn_id=turn.id if turn is not None else None,
            on_event=on_event,
        )

        parsed = parse_planner_output(
            raw_plan,
            goal=state.goal,
            default_criteria=state.config.acceptance_criteria,
            default_verify_commands=state.config.verify_commands,
        )
        state.spec_markdown = parsed.spec_markdown
        state.clarification_questions = parsed.clarification_questions
        state.milestones = parsed.milestones
        state.config.acceptance_criteria = parsed.acceptance_criteria
        state.current_milestone_id = state.milestones[0].id if state.milestones else None

        await asyncio.to_thread(
            self._store.save_spec,
            thread.id,
            state.spec_markdown,
            state.config.acceptance_criteria,
        )
        await asyncio.to_thread(self._store.save_plan, thread.id, state.milestones)

        formatted_plan = await self._emit_plan_item(
            thread,
            state,
            approved=not state.config.require_plan_approval,
            turn=turn,
            on_event=on_event,
        )

        if state.config.require_plan_approval:
            state.phase = WorkflowPhase.AWAITING_APPROVAL
            await self._persist_and_emit(
                thread,
                state,
                summary=(
                    f"Plan ready ({len(state.milestones)} milestone(s)); awaiting user approval."
                ),
                details={"milestone_count": len(state.milestones)},
                turn=turn,
                on_event=on_event,
            )
        else:
            await self._persist_and_emit(
                thread,
                state,
                summary=f"Plan auto-approved ({len(state.milestones)} milestone(s)).",
                details={"milestone_count": len(state.milestones)},
                turn=turn,
                on_event=on_event,
            )
        return formatted_plan

    # --- Entry Points & Controls ---

    async def run_from_turn(
        self,
        *,
        thread: Thread,
        turn: Turn,
        inputs: list[InputItem],
        workflow_config: WorkflowConfig | None = None,
        on_event: EventCallback | None = None,
    ) -> str:
        """Entry point invoked by ``CodexEngine`` when ``turn.mode == WorkMode.WORKFLOW``."""
        from codex_core.engine import _render_inputs

        cfg = self._engine._resolve_thread_config(thread)
        wf_cfg = (
            workflow_config.model_copy(deep=True)
            if workflow_config is not None
            else cfg.workflow.model_copy(deep=True)
        )
        goal = _render_inputs(inputs).strip()

        self._pause_requested.discard(thread.id)
        self._cancel_requested.discard(thread.id)
        self._continuous_messages.pop(thread.id, None)
        self._supervisor_messages.pop(thread.id, None)
        self._event_callbacks[thread.id] = on_event

        refs = [str(p) for p in self._store.list_references(thread.id)]
        state = WorkflowState(
            thread_id=thread.id,
            goal=goal,
            phase=WorkflowPhase.PLANNING,
            terminal_status=WorkflowTerminalStatus.IN_PROGRESS,
            config=wf_cfg,
            references=refs,
        )
        turn.workflow_id = state.workflow_id
        self._states[thread.id] = state

        formatted_plan = await self._run_planning_phase(
            thread,
            state,
            turn=turn,
            on_event=on_event,
        )
        if wf_cfg.require_plan_approval:
            return formatted_plan

        task = self._start_background_execution(
            thread,
            state,
            turn=turn,
            on_event=on_event,
        )
        try:
            final_state = await task
        except asyncio.CancelledError:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            raise
        return final_state.final_report or formatted_plan

    async def approve_plan(
        self,
        thread_id: str,
        *,
        approved: bool = True,
        feedback: str = "",
        updated_spec: str | None = None,
        updated_milestones: list[WorkflowMilestone] | None = None,
        on_event: EventCallback | None = None,
        run_in_background: bool = False,
    ) -> WorkflowState:
        """Approve or request revision of a workflow plan awaiting user approval."""
        state = self.get_state(thread_id)
        if state is None:
            raise KeyError(f"No workflow found for thread: {thread_id}")
        thread = await self._engine.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        effective_on_event = on_event if on_event is not None else self._event_callbacks.get(
            thread_id
        )
        if on_event is not None:
            self._event_callbacks[thread_id] = on_event

        if updated_spec is not None:
            state.spec_markdown = updated_spec
        if updated_milestones is not None:
            state.milestones = [ms.model_copy(deep=True) for ms in updated_milestones]
            state.current_milestone_id = state.milestones[0].id if state.milestones else None

        if not approved:
            await self._run_planning_phase(
                thread,
                state,
                feedback=feedback,
                on_event=effective_on_event,
            )
            return state.model_copy(deep=True)

        if feedback.strip():
            note = f"\n\n## User Approval Notes\n{feedback.strip()}\n"
            state.spec_markdown = (state.spec_markdown.rstrip() + note).strip() + "\n"

        await asyncio.to_thread(
            self._store.save_spec,
            thread.id,
            state.spec_markdown,
            state.config.acceptance_criteria,
        )
        await asyncio.to_thread(self._store.save_plan, thread.id, state.milestones)
        await self._emit_plan_item(
            thread,
            state,
            approved=True,
            on_event=effective_on_event,
        )

        self._pause_requested.discard(thread_id)
        self._cancel_requested.discard(thread_id)
        state.phase = WorkflowPhase.EXECUTING
        state.terminal_status = WorkflowTerminalStatus.IN_PROGRESS
        await self._persist_and_emit(
            thread,
            state,
            summary="Plan approved; starting autonomous workflow execution.",
            on_event=effective_on_event,
        )

        task = self._start_background_execution(
            thread,
            state,
            on_event=effective_on_event,
        )
        if run_in_background:
            return state.model_copy(deep=True)
        final_state = await task
        return final_state.model_copy(deep=True)

    async def approve_plan_and_start(
        self,
        thread_id: str,
        *,
        approved: bool = True,
        feedback: str = "",
        updated_spec: str | None = None,
        updated_milestones: list[WorkflowMilestone] | None = None,
        on_event: EventCallback | None = None,
    ) -> WorkflowState:
        """Approve a plan and immediately return while executing asynchronously in background."""
        return await self.approve_plan(
            thread_id,
            approved=approved,
            feedback=feedback,
            updated_spec=updated_spec,
            updated_milestones=updated_milestones,
            on_event=on_event,
            run_in_background=True,
        )

    async def pause(
        self,
        thread_id: str,
        *,
        on_event: EventCallback | None = None,
    ) -> WorkflowState | None:
        """Pause an active workflow and cancel its background execution task cleanly."""
        state = self.get_state(thread_id)
        if state is None:
            return None
        self._pause_requested.add(thread_id)

        task = self._tasks.get(thread_id)
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        if state.terminal_status == WorkflowTerminalStatus.IN_PROGRESS:
            state.phase = WorkflowPhase.PAUSED
        thread = await self._engine.get_thread(thread_id)
        effective_on_event = on_event if on_event is not None else self._event_callbacks.get(
            thread_id
        )
        if thread is not None:
            await self._persist_and_emit(
                thread,
                state,
                summary="Workflow paused by user.",
                on_event=effective_on_event,
            )
        else:
            await asyncio.to_thread(self._store.save_state, state)
        return state.model_copy(deep=True)

    async def resume(
        self,
        thread_id: str,
        *,
        on_event: EventCallback | None = None,
        run_in_background: bool = True,
    ) -> WorkflowState:
        """Resume a persisted workflow from ``STATE.json`` in a tracked background task."""
        state = self.get_state(thread_id)
        if state is None:
            raise KeyError(f"No workflow found for thread: {thread_id}")
        thread = await self._engine.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        effective_on_event = on_event if on_event is not None else self._event_callbacks.get(
            thread_id
        )
        if on_event is not None:
            self._event_callbacks[thread_id] = on_event

        if state.phase == WorkflowPhase.AWAITING_APPROVAL:
            return state.model_copy(deep=True)
        if state.terminal_status == WorkflowTerminalStatus.ACCEPTED:
            return state.model_copy(deep=True)
        if self.is_running(thread_id):
            return state.model_copy(deep=True)

        self._pause_requested.discard(thread_id)
        self._cancel_requested.discard(thread_id)
        state.phase = WorkflowPhase.EXECUTING
        state.terminal_status = WorkflowTerminalStatus.IN_PROGRESS
        await self._persist_and_emit(
            thread,
            state,
            summary=f"Resuming workflow execution from iteration {state.iteration}.",
            on_event=effective_on_event,
        )

        task = self._start_background_execution(
            thread,
            state,
            on_event=effective_on_event,
        )
        if run_in_background:
            return state.model_copy(deep=True)
        final_state = await task
        return final_state.model_copy(deep=True)

    async def cancel(
        self,
        thread_id: str,
        *,
        on_event: EventCallback | None = None,
    ) -> WorkflowState | None:
        """Cancel an active workflow and mark terminal status ``CANCELLED``."""
        state = self.get_state(thread_id)
        if state is None:
            return None
        self._cancel_requested.add(thread_id)

        task = self._tasks.get(thread_id)
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        thread = await self._engine.get_thread(thread_id)
        effective_on_event = on_event if on_event is not None else self._event_callbacks.get(
            thread_id
        )
        state.phase = WorkflowPhase.FAILED
        state.terminal_status = WorkflowTerminalStatus.CANCELLED
        state.final_report = format_final_report(state)
        if thread is not None:
            await self._persist_and_emit(
                thread,
                state,
                summary="Workflow cancelled by user.",
                on_event=effective_on_event,
            )
        else:
            await asyncio.to_thread(self._store.save_state, state)
        return state.model_copy(deep=True)

    async def rollback(
        self,
        thread_id: str,
        checkpoint_id: str,
        *,
        force: bool = True,
        on_event: EventCallback | None = None,
    ) -> RestoreResult:
        """Restore workspace files to ``checkpoint_id`` via the engine checkpoint manager."""
        thread = await self._engine.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        state = self.get_state(thread_id)
        worktree_path = state.worktree_path if state is not None else None
        if worktree_path and Path(worktree_path).is_dir() and worktree_path != thread.cwd:
            ws_lock = self._engine._get_workspace_lock(worktree_path)
            async with ws_lock:
                cp_mgr = self._engine._resolve_checkpoint_manager(worktree_path)
                result = await asyncio.to_thread(
                    cp_mgr.restore_checkpoint,
                    checkpoint_id,
                    force=force,
                )
        else:
            result = await self._engine.restore_checkpoint(
                thread_id,
                checkpoint_id,
                force=force,
            )

        if state is not None:
            effective_on_event = (
                on_event if on_event is not None else self._event_callbacks.get(thread_id)
            )
            await self._persist_and_emit(
                thread,
                state,
                summary=(
                    f"Rolled back workspace to checkpoint '{checkpoint_id}' "
                    f"(restored={len(result.restored_files)}, deleted={len(result.deleted_files)})."
                ),
                details={
                    "checkpoint_id": checkpoint_id,
                    "restored_files": result.restored_files,
                    "deleted_files": result.deleted_files,
                },
                on_event=effective_on_event,
            )
        return result

    async def attach_reference(
        self,
        thread_id: str,
        path: str | Path,
        *,
        on_event: EventCallback | None = None,
    ) -> tuple[Path, WorkflowState | None]:
        """Copy a reference file into ``REFERENCES/`` and emit updated ``WorkflowState``."""
        stored_path = await asyncio.to_thread(self._store.attach_reference, thread_id, path)
        refs = [str(ref) for ref in self._store.list_references(thread_id)]

        state = self.get_state(thread_id)
        if state is not None:
            state.references = refs
            thread = await self._engine.get_thread(thread_id)
            effective_on_event = (
                on_event if on_event is not None else self._event_callbacks.get(thread_id)
            )
            if thread is not None:
                await self._persist_and_emit(
                    thread,
                    state,
                    summary=f"Attached reference '{stored_path.name}'.",
                    details={"reference_path": str(stored_path)},
                    on_event=effective_on_event,
                )
            else:
                await asyncio.to_thread(self._store.save_state, state)
        return stored_path, (state.model_copy(deep=True) if state is not None else None)

    # --- Background Task Lifecycle ---

    def _start_background_execution(
        self,
        thread: Thread,
        state: WorkflowState,
        *,
        turn: Turn | None = None,
        on_event: EventCallback | None = None,
    ) -> asyncio.Task[WorkflowState]:
        existing = self._tasks.get(thread.id)
        if existing is not None and not existing.done():
            return existing

        task: asyncio.Task[WorkflowState] = asyncio.create_task(
            self._run_execution_loop(
                thread=thread,
                state=state,
                turn=turn,
                on_event=on_event,
            ),
            name=f"codex-workflow-{state.workflow_id}",
        )
        self._tasks[thread.id] = task

        def _cleanup(done_task: asyncio.Task[WorkflowState]) -> None:
            if self._tasks.get(thread.id) is done_task:
                self._tasks.pop(thread.id, None)

        task.add_done_callback(_cleanup)
        return task

    async def shutdown(self, *, timeout: float = 5.0) -> None:
        """Cancel all active background workflow tasks and await their completion."""
        active_items = [
            (tid, task) for tid, task in list(self._tasks.items()) if not task.done()
        ]
        if not active_items:
            self._tasks.clear()
            return

        for tid, task in active_items:
            self._cancel_requested.add(tid)
            task.cancel()

        tasks = [task for _, task in active_items]
        try:
            if timeout > 0:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=timeout,
                )
            else:
                await asyncio.gather(*tasks, return_exceptions=True)
        except TimeoutError:
            for task in tasks:
                if not task.done():
                    task.cancel()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=1.0,
                )
        finally:
            for tid, task in list(self._tasks.items()):
                if task.done():
                    self._tasks.pop(tid, None)
                    self._cancel_requested.discard(tid)

    # --- Workspace, Checkpoint, Verify & Evaluator Helpers ---

    async def _prepare_effective_cwd(
        self,
        thread: Thread,
        state: WorkflowState,
        *,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> Path:
        effective_cwd = Path(state.worktree_path or thread.cwd)
        if (
            state.config.use_worktree
            and not state.worktree_path
            and not thread.worktree_path
            and effective_cwd.is_dir()
            and await self._worktree_manager.is_git_repo(effective_cwd)
        ):
            try:
                wt_info = await self._worktree_manager.create_worktree(effective_cwd)
                self._worktree_manager.bind_thread(wt_info.path, thread.id)
                state.worktree_path = str(wt_info.path)
                effective_cwd = wt_info.path
                await self._persist_and_emit(
                    thread,
                    state,
                    summary=f"Created isolated Git worktree at {wt_info.path}",
                    details={"worktree_path": str(wt_info.path)},
                    turn=turn,
                    on_event=on_event,
                )
            except WorktreeError:
                # Gracefully fall back to thread.cwd when worktree creation fails.
                pass
        return effective_cwd

    async def _create_workflow_checkpoint(
        self,
        thread: Thread,
        state: WorkflowState,
        effective_cwd: Path,
        *,
        label: str,
        summary: str,
        milestone_id: str | None = None,
        turn: Turn | None = None,
    ) -> str | None:
        if not state.config.auto_checkpoint:
            return None
        cp_id: str | None = None
        if str(effective_cwd) == thread.cwd:
            cp_id = await self._engine.create_checkpoint(thread.id, label=label)
        elif effective_cwd.is_dir():
            try:
                cp_mgr = self._engine._resolve_checkpoint_manager(effective_cwd)
                record = await asyncio.to_thread(cp_mgr.create_checkpoint, label)
                cp_id = record.id
            except (OSError, ValueError):
                cp_id = None
        if cp_id is not None:
            state.checkpoints.append(
                WorkflowCheckpointRecord(
                    checkpoint_id=cp_id,
                    iteration=state.iteration,
                    milestone_id=milestone_id,
                    summary=summary,
                )
            )
            if turn is not None and turn.checkpoint_ref is None:
                turn.checkpoint_ref = cp_id
        return cp_id

    def _update_best_checkpoint(
        self,
        state: WorkflowState,
        checkpoint_id: str | None,
        score: float,
    ) -> None:
        if checkpoint_id is None:
            return
        for cp in reversed(state.checkpoints):
            if cp.checkpoint_id == checkpoint_id:
                cp.score = score
                break
        if state.best_score is None or score > state.best_score:
            state.best_score = score
            state.best_checkpoint_id = checkpoint_id

    async def _run_deterministic_verification(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        effective_cwd: Path,
        cfg: CodexConfig,
        target_milestone: WorkflowMilestone | None,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> tuple[bool, list[CommandVerifyOutcome], str]:
        commands: list[str] = []
        seen: set[str] = set()
        raw_cmds: list[str] = []
        if target_milestone is not None:
            raw_cmds.extend(target_milestone.verify_commands)
        raw_cmds.extend(state.config.verify_commands)
        for cmd in raw_cmds:
            cleaned = cmd.strip()
            if cleaned and cleaned not in seen:
                seen.add(cleaned)
                commands.append(cleaned)

        state.phase = WorkflowPhase.VERIFYING
        await self._persist_and_emit(
            thread,
            state,
            summary=(
                f"Running {len(commands)} deterministic verification command(s)..."
                if commands
                else "Checking verification & visual QA context..."
            ),
            turn=turn,
            on_event=on_event,
        )

        eff_turn_id = (
            turn.id if turn is not None else f"wf_{state.workflow_id}_verify_{state.iteration}"
        )
        outcomes: list[CommandVerifyOutcome] = []
        all_passed = True

        for idx, cmd in enumerate(commands, start=1):
            call_id = f"wf_verify_{state.iteration}_{idx}_{uuid4().hex[:6]}"
            cmd_item = CommandExecutionItem(
                tool_call_id=call_id,
                command=cmd,
                cwd=str(effective_cwd),
                status=ItemStatus.IN_PROGRESS,
                execution_status=ToolExecutionStatus.RUNNING,
            )
            await self._engine._emit(
                thread,
                ItemStartedEvent(
                    thread_id=thread.id,
                    turn_id=eff_turn_id,
                    item=cmd_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )

            ws_lock = self._engine._get_workspace_lock(str(effective_cwd))
            sandbox_error: str | None = None
            res = None
            async with ws_lock:
                env = build_sanitized_env(cfg.shell_environment_policy)
                try:
                    res = await execute_sandboxed_command(
                        cmd,
                        cwd=effective_cwd,
                        config=cfg,
                        workspace_root=effective_cwd,
                        env=env,
                        max_output_bytes=cfg.max_command_output_bytes,
                    )
                except SandboxUnavailableError as exc:
                    sandbox_error = f"Sandbox unavailable (fail-closed): {exc}"

            if sandbox_error is not None or res is None:
                passed = False
                all_passed = False
                exit_code = None
                timed_out = False
                stdout = ""
                stderr = sandbox_error or "Sandbox unavailable (fail-closed)."
                stdout_truncated = False
                stderr_truncated = False
            else:
                passed = (not res.timed_out) and (res.exit_code == 0)
                if not passed:
                    all_passed = False
                exit_code = res.exit_code
                timed_out = res.timed_out
                stdout = res.stdout
                stderr = res.stderr
                stdout_truncated = res.stdout_truncated
                stderr_truncated = res.stderr_truncated

            outcomes.append(
                CommandVerifyOutcome(
                    command=cmd,
                    exit_code=exit_code,
                    passed=passed,
                    timed_out=timed_out,
                    stdout=stdout,
                    stderr=stderr,
                )
            )
            await asyncio.to_thread(
                self._store.append_evidence,
                thread.id,
                {
                    "kind": "command",
                    "summary": (
                        f"{cmd} ({stderr})"
                        if sandbox_error is not None
                        else f"{cmd} (exit_code={exit_code})"
                    ),
                    "passed": passed,
                    "milestone_id": target_milestone.id if target_milestone else None,
                },
            )

            cmd_item.stdout = stdout
            cmd_item.stderr = stderr
            cmd_item.exit_code = exit_code
            cmd_item.stdout_truncated = stdout_truncated
            cmd_item.stderr_truncated = stderr_truncated
            cmd_item.status = ItemStatus.COMPLETED if passed else ItemStatus.FAILED
            cmd_item.execution_status = (
                ToolExecutionStatus.COMPLETED if passed else ToolExecutionStatus.FAILED
            )
            if turn is not None:
                turn.items.append(cmd_item)
            await self._engine._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=eff_turn_id,
                    item=cmd_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )

        visual_qa_summary = ""
        if state.config.enable_visual_qa:
            qa_res = await asyncio.to_thread(self._engine.visual_qa.list_qa_context, thread.id)
            state.artifacts = list(qa_res.screenshot_paths)
            state.references = list(qa_res.reference_paths)
            visual_qa_summary = (
                f"{qa_res.summary}\n"
                f"Screenshots: {qa_res.screenshot_paths}\n"
                f"References: {qa_res.reference_paths}"
            )
        else:
            state.artifacts = [str(p) for p in self._store.list_artifacts(thread.id)]
            state.references = [str(p) for p in self._store.list_references(thread.id)]

        return all_passed, outcomes, visual_qa_summary

    async def _collect_git_diff_summary(self, effective_cwd: Path) -> str:
        if not effective_cwd.is_dir():
            return "(workspace directory unavailable)"
        if not await self._worktree_manager.is_git_repo(effective_cwd):
            return "(not a git repository)"
        cfg = self._engine._current_effective_config()
        try:
            status_res = await execute_sandboxed_command(
                "git status --short",
                cwd=effective_cwd,
                config=cfg,
                workspace_root=effective_cwd,
                timeout_seconds=15.0,
            )
            diff_res = await execute_sandboxed_command(
                "git diff --stat",
                cwd=effective_cwd,
                config=cfg,
                workspace_root=effective_cwd,
                timeout_seconds=15.0,
            )
        except SandboxUnavailableError as exc:
            return f"(git diff unavailable: {exc})"
        parts: list[str] = []
        if status_res.stdout.strip():
            parts.append(f"git status --short:\n{status_res.stdout.strip()}")
        if diff_res.stdout.strip():
            parts.append(f"git diff --stat:\n{diff_res.stdout.strip()}")
        combined = "\n\n".join(parts) if parts else "(clean working tree)"
        if len(combined) > _MAX_DIFF_CHARS:
            return combined[:_MAX_DIFF_CHARS] + "\n...[truncated]"
        return combined

    async def _run_evaluator(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        effective_cwd: Path,
        cfg: CodexConfig,
        target_milestone: WorkflowMilestone | None,
        verify_passed: bool,
        verify_outcomes: Sequence[CommandVerifyOutcome],
        visual_qa_summary: str,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> EvaluationVerdict:
        """Run the independent Evaluator in a fresh isolated read-only context."""
        state.phase = WorkflowPhase.EVALUATING
        state.active_role = "evaluator"
        await self._persist_and_emit(
            thread,
            state,
            summary=f"Evaluating iteration {state.iteration} in isolated read-only context...",
            turn=turn,
            on_event=on_event,
        )

        spec_md = self._store.load_spec(thread.id) or state.spec_markdown
        acceptance_md = self._store.load_acceptance(thread.id)
        diff_summary = await self._collect_git_diff_summary(effective_cwd)
        verify_report = _format_verify_outcomes(verify_outcomes)

        ms_section = "(evaluating full workflow)"
        if target_milestone is not None:
            ms_section = (
                f"Milestone {target_milestone.id}: {target_milestone.title}\n"
                f"Description: {target_milestone.description}\n"
                f"Acceptance criteria: {target_milestone.acceptance_criteria}\n"
                f"Verify commands: {target_milestone.verify_commands}"
            )

        eval_prompt_parts = [
            f"# Evaluation Request (Iteration {state.iteration})",
            f"## Target Milestone\n{ms_section}",
            f"## Specification (SPEC.md)\n{spec_md or '(none)'}",
            f"## Acceptance Criteria (ACCEPTANCE.md)\n{acceptance_md or '(none)'}",
            f"## Deterministic Verification Output\n{verify_report}",
            f"## Git Diff Summary\n{diff_summary}",
            f"## Artifacts (ARTIFACTS/)\n{state.artifacts or '(none)'}",
            f"## References (REFERENCES/)\n{state.references or '(none)'}",
        ]
        if visual_qa_summary:
            eval_prompt_parts.append(f"## Visual QA Context\n{visual_qa_summary}")

        # Ephemeral child thread guarantees zero shared build conversation history.
        eval_child = await self._engine.start_thread(
            cwd=str(effective_cwd),
            model=thread.model,
            provider=thread.provider,
            title=f"Workflow Evaluator iter-{state.iteration}",
            ephemeral=True,
        )
        try:
            eval_messages: list[dict[str, Any]] = [
                {"role": "system", "content": _EVALUATOR_SYSTEM_PROMPT},
                {"role": "user", "content": "\n\n".join(eval_prompt_parts)},
            ]
            raw_eval, eval_provider, eval_model = await self._run_role_loop(
                thread=thread,
                state=state,
                cfg=cfg,
                role="evaluator",
                messages=eval_messages,
                effective_cwd=effective_cwd,
                read_only=True,
                enable_compaction=False,
                inject_moim=False,
                turn_id=turn.id if turn is not None else None,
                on_event=on_event,
            )
        finally:
            await self._engine.delete_thread(eval_child.id)

        verdict = parse_evaluation_verdict(
            raw_eval,
            iteration=state.iteration,
            evaluator_provider=eval_provider,
            evaluator_model=eval_model,
        )

        # Deterministic Quality Gate safeguard: failing shell verify commands cannot PASS.
        if not verify_passed and verdict.verdict == "PASS":
            failed_cmds = [o.command for o in verify_outcomes if not o.passed]
            verdict.verdict = "NEEDS_WORK"
            verdict.score = min(verdict.score, 49.0)
            verdict.issues.append(
                ReviewIssue(
                    id=f"ISS-VERIFY-{state.iteration}",
                    severity="critical",
                    problem=(
                        "Deterministic verification command(s) failed: "
                        + ", ".join(failed_cmds)
                    ),
                )
            )

        state.reviews.append(verdict)
        await asyncio.to_thread(self._store.save_reviews, thread.id, state.reviews)
        await self._persist_and_emit(
            thread,
            state,
            summary=(
                f"Evaluation iter {state.iteration}: {verdict.verdict} "
                f"(score {verdict.score:.1f}/100)"
            ),
            details={
                "verdict": verdict.verdict,
                "score": verdict.score,
                "issue_count": len(verdict.issues),
                "evaluator_provider": verdict.evaluator_provider,
                "evaluator_model": verdict.evaluator_model,
            },
            turn=turn,
            on_event=on_event,
        )
        return verdict

    async def _run_fresh_worker(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        cfg: CodexConfig,
        target_ms: WorkflowMilestone,
        effective_cwd: Path,
        use_worker_worktree: bool,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> str:
        """Spawn a zero-history fresh Ralph Worker hydrated via ``build_cold_start_handoff``."""
        worker_cwd = effective_cwd
        worker_wt: WorktreeInfo | None = None
        if (
            use_worker_worktree
            and effective_cwd.is_dir()
            and await self._worktree_manager.is_git_repo(effective_cwd)
        ):
            try:
                worker_wt = await self._worktree_manager.create_worktree(effective_cwd)
                worker_cwd = worker_wt.path
            except WorktreeError:
                worker_wt = None

        handoff = self._store.build_cold_start_handoff(
            thread.id,
            milestone_id=target_ms.id,
        )
        worker_child = await self._engine.start_thread(
            cwd=str(worker_cwd),
            model=thread.model,
            provider=thread.provider,
            title=f"Workflow Worker {target_ms.id} iter-{state.iteration}",
            ephemeral=True,
        )
        try:
            fresh_messages: list[dict[str, Any]] = [
                {
                    "role": "system",
                    "content": (
                        f"{_WORKER_SYSTEM_PROMPT}\nWorkspace: {worker_cwd}\n"
                        f"Ephemeral worker session: {worker_child.id}"
                    ),
                },
                {
                    "role": "user",
                    "content": (
                        f"{handoff}\n\nImplement or fix milestone {target_ms.id} "
                        f"({target_ms.title}) and satisfy all acceptance criteria."
                    ),
                },
            ]
            output, _prov, _mod = await self._run_role_loop(
                thread=thread,
                state=state,
                cfg=cfg,
                role="worker",
                messages=fresh_messages,
                effective_cwd=worker_cwd,
                read_only=False,
                enable_compaction=True,
                inject_moim=True,
                turn_id=turn.id if turn is not None else None,
                on_event=on_event,
            )

            if worker_wt is not None:
                handoff_res = await self._worktree_manager.handoff_to_main(
                    worker_wt.path,
                    effective_cwd,
                )
                if not handoff_res.applied and handoff_res.conflict_error:
                    target_ms.notes = (
                        f"Worker worktree handoff conflict: {handoff_res.conflict_error}"
                    )
            return output
        finally:
            await self._engine.delete_thread(worker_child.id)
            if worker_wt is not None:
                with contextlib.suppress(WorktreeError, OSError):
                    await self._worktree_manager.remove_worktree(
                        effective_cwd,
                        worker_wt.path,
                        force=True,
                    )

    # --- Stall & Verdict State Transitions ---

    def _update_stall_and_milestone(
        self,
        *,
        state: WorkflowState,
        target_ms: WorkflowMilestone,
        verdict: EvaluationVerdict,
        verify_passed: bool,
        post_cp_id: str | None,
        prev_score: float | None,
        prev_fingerprint: tuple[Any, ...] | None,
    ) -> tuple[bool, float, tuple[Any, ...]]:
        """Apply verdict to milestone and stall tracker.

        Returns ``(milestone_passed, verdict.score, current_fingerprint)``.
        """
        fp = _issue_fingerprint(verdict)
        if _verdict_passes_gate(verdict, verify_passed):
            target_ms.passes = True
            target_ms.status = MilestoneStatus.PASSED
            target_ms.score = verdict.score
            if post_cp_id is not None:
                target_ms.checkpoint_ref = post_cp_id
            state.stall_count = 0
            return True, verdict.score, fp

        if verdict.verdict == "BLOCKED":
            target_ms.status = MilestoneStatus.BLOCKED
            return False, verdict.score, fp

        # NEEDS_WORK without milestone progress
        same_fingerprint = prev_fingerprint is not None and fp == prev_fingerprint
        improved_score = prev_score is not None and verdict.score > prev_score
        if prev_score is None:
            state.stall_count = 1
        elif same_fingerprint or not improved_score:
            state.stall_count += 1
        else:
            state.stall_count = 0

        return False, verdict.score, fp

    def _check_control_stop(self, thread_id: str) -> Literal["pause", "cancel"] | None:
        if thread_id in self._cancel_requested:
            return "cancel"
        if thread_id in self._pause_requested:
            return "pause"
        return None

    # --- Strategy Implementations ---

    async def _execute_continuous(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        cfg: CodexConfig,
        effective_cwd: Path,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> None:
        messages = self._continuous_messages.get(thread.id)
        if messages is None:
            messages = [
                {
                    "role": "system",
                    "content": (
                        f"{_WORKER_SYSTEM_PROMPT}\nWorkspace: {effective_cwd}\n"
                        "You are executing in CONTINUOUS strategy mode; maintain continuity "
                        "across iterations while respecting <workflow-context>."
                    ),
                }
            ]
            self._continuous_messages[thread.id] = messages

        prev_score: float | None = state.reviews[-1].score if state.reviews else None
        prev_fp: tuple[Any, ...] | None = (
            _issue_fingerprint(state.reviews[-1]) if state.reviews else None
        )

        while state.iteration < state.config.max_iterations:
            if self._check_control_stop(thread.id) is not None:
                return

            target_ms = _next_pending_milestone(state)
            if target_ms is None:
                state.phase = WorkflowPhase.COMPLETED
                state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                return

            state.iteration += 1
            state.current_milestone_id = target_ms.id
            target_ms.status = MilestoneStatus.IN_PROGRESS
            target_ms.attempts += 1
            state.phase = WorkflowPhase.EXECUTING
            state.active_role = "worker"

            await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}",
                summary=f"Pre-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )
            await self._persist_and_emit(
                thread,
                state,
                summary=(
                    f"[continuous] Iteration {state.iteration}/{state.config.max_iterations}: "
                    f"working on {target_ms.id} ({target_ms.title})"
                ),
                turn=turn,
                on_event=on_event,
            )

            latest_review = state.reviews[-1] if state.reviews else None
            iter_prompt_parts = [
                (
                    f"Iteration {state.iteration} — Target Milestone: "
                    f"{target_ms.id} ({target_ms.title})"
                ),
                f"Description: {target_ms.description or state.goal}",
            ]
            if target_ms.acceptance_criteria:
                iter_prompt_parts.append(
                    "Milestone acceptance criteria:\n"
                    + "\n".join(f"- {c}" for c in target_ms.acceptance_criteria)
                )
            if latest_review is not None and latest_review.verdict != "PASS":
                issues_text = "\n".join(
                    f"- [{iss.severity}] {iss.id}: {iss.problem}" for iss in latest_review.issues
                )
                iter_prompt_parts.append(
                    f"Address issues from iteration {latest_review.iteration} evaluation:\n"
                    f"{latest_review.summary}\n{issues_text}"
                )
            messages.append({"role": "user", "content": "\n\n".join(iter_prompt_parts)})

            await self._run_role_loop(
                thread=thread,
                state=state,
                cfg=cfg,
                role="worker",
                messages=messages,
                effective_cwd=effective_cwd,
                read_only=False,
                enable_compaction=True,
                inject_moim=True,
                turn_id=turn.id if turn is not None else None,
                on_event=on_event,
            )

            post_cp_id = await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}-result",
                summary=f"Post-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )

            verify_passed, verify_outcomes, visual_summary = (
                await self._run_deterministic_verification(
                    thread=thread,
                    state=state,
                    effective_cwd=effective_cwd,
                    cfg=cfg,
                    target_milestone=target_ms,
                    turn=turn,
                    on_event=on_event,
                )
            )
            verdict = await self._run_evaluator(
                thread=thread,
                state=state,
                effective_cwd=effective_cwd,
                cfg=cfg,
                target_milestone=target_ms,
                verify_passed=verify_passed,
                verify_outcomes=verify_outcomes,
                visual_qa_summary=visual_summary,
                turn=turn,
                on_event=on_event,
            )
            self._update_best_checkpoint(state, post_cp_id, verdict.score)

            ms_passed, prev_score, prev_fp = self._update_stall_and_milestone(
                state=state,
                target_ms=target_ms,
                verdict=verdict,
                verify_passed=verify_passed,
                post_cp_id=post_cp_id,
                prev_score=prev_score,
                prev_fingerprint=prev_fp,
            )

            if verdict.verdict == "BLOCKED":
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.BLOCKED
                return
            if ms_passed and _all_milestones_passed(state):
                state.phase = WorkflowPhase.COMPLETED
                state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                return
            if state.stall_count >= state.config.stall_limit:
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.STAGNATED
                return

        state.phase = WorkflowPhase.FAILED
        state.terminal_status = WorkflowTerminalStatus.BUDGET_EXCEEDED

    async def _execute_ralph_loop(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        cfg: CodexConfig,
        effective_cwd: Path,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> None:
        prev_score: float | None = state.reviews[-1].score if state.reviews else None
        prev_fp: tuple[Any, ...] | None = (
            _issue_fingerprint(state.reviews[-1]) if state.reviews else None
        )

        while state.iteration < state.config.max_iterations:
            if self._check_control_stop(thread.id) is not None:
                return

            target_ms = _next_pending_milestone(state)
            if target_ms is None:
                state.phase = WorkflowPhase.COMPLETED
                state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                return

            state.iteration += 1
            state.current_milestone_id = target_ms.id
            target_ms.status = MilestoneStatus.IN_PROGRESS
            target_ms.attempts += 1
            state.phase = WorkflowPhase.EXECUTING
            state.active_role = "worker"

            await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}",
                summary=f"Pre-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )
            await self._persist_and_emit(
                thread,
                state,
                summary=(
                    f"[ralph_loop] Iteration {state.iteration}/{state.config.max_iterations}: "
                    f"spawning fresh worker for {target_ms.id} ({target_ms.title})"
                ),
                turn=turn,
                on_event=on_event,
            )

            await self._run_fresh_worker(
                thread=thread,
                state=state,
                cfg=cfg,
                target_ms=target_ms,
                effective_cwd=effective_cwd,
                use_worker_worktree=False,
                turn=turn,
                on_event=on_event,
            )

            post_cp_id = await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}-result",
                summary=f"Post-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )

            verify_passed, verify_outcomes, visual_summary = (
                await self._run_deterministic_verification(
                    thread=thread,
                    state=state,
                    effective_cwd=effective_cwd,
                    cfg=cfg,
                    target_milestone=target_ms,
                    turn=turn,
                    on_event=on_event,
                )
            )
            verdict = await self._run_evaluator(
                thread=thread,
                state=state,
                effective_cwd=effective_cwd,
                cfg=cfg,
                target_milestone=target_ms,
                verify_passed=verify_passed,
                verify_outcomes=verify_outcomes,
                visual_qa_summary=visual_summary,
                turn=turn,
                on_event=on_event,
            )
            self._update_best_checkpoint(state, post_cp_id, verdict.score)

            ms_passed, prev_score, prev_fp = self._update_stall_and_milestone(
                state=state,
                target_ms=target_ms,
                verdict=verdict,
                verify_passed=verify_passed,
                post_cp_id=post_cp_id,
                prev_score=prev_score,
                prev_fingerprint=prev_fp,
            )

            if verdict.verdict == "BLOCKED":
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.BLOCKED
                return
            if ms_passed and _all_milestones_passed(state):
                state.phase = WorkflowPhase.COMPLETED
                state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                return
            if state.stall_count >= state.config.stall_limit:
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.STAGNATED
                return

        state.phase = WorkflowPhase.FAILED
        state.terminal_status = WorkflowTerminalStatus.BUDGET_EXCEEDED

    async def _execute_hierarchical_supervisor(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        cfg: CodexConfig,
        effective_cwd: Path,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> None:
        supervisor_messages = self._supervisor_messages.get(thread.id)
        if supervisor_messages is None:
            supervisor_messages = [
                {
                    "role": "system",
                    "content": (
                        f"{_SUPERVISOR_SYSTEM_PROMPT}\nWorkspace: {effective_cwd}\n"
                        f"Fix policy: {state.config.supervisor_fix_policy.value}"
                    ),
                }
            ]
            self._supervisor_messages[thread.id] = supervisor_messages

        worker_attempts: dict[str, int] = {}
        next_actor: dict[str, Literal["worker", "supervisor"]] = {}
        prev_score: float | None = state.reviews[-1].score if state.reviews else None
        prev_fp: tuple[Any, ...] | None = (
            _issue_fingerprint(state.reviews[-1]) if state.reviews else None
        )

        while state.iteration < state.config.max_iterations:
            if self._check_control_stop(thread.id) is not None:
                return

            target_ms = _next_pending_milestone(state)
            if target_ms is None:
                state.phase = WorkflowPhase.COMPLETED
                state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                return

            actor = next_actor.get(target_ms.id, "worker")
            state.iteration += 1
            state.current_milestone_id = target_ms.id
            target_ms.status = MilestoneStatus.IN_PROGRESS
            target_ms.attempts += 1

            await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}",
                summary=f"Pre-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )

            if actor == "worker":
                target_ms.assigned_role = "worker"
                state.phase = WorkflowPhase.EXECUTING
                state.active_role = "worker"
                attempt_num = worker_attempts.get(target_ms.id, 0) + 1
                await self._persist_and_emit(
                    thread,
                    state,
                    summary=(
                        f"[supervisor] Iteration {state.iteration}/{state.config.max_iterations}: "
                        f"delegating {target_ms.id} ({target_ms.title}) to fresh worker "
                        f"(worker attempt {attempt_num})"
                    ),
                    details={"actor": "worker", "milestone_id": target_ms.id},
                    turn=turn,
                    on_event=on_event,
                )
                await self._run_fresh_worker(
                    thread=thread,
                    state=state,
                    cfg=cfg,
                    target_ms=target_ms,
                    effective_cwd=effective_cwd,
                    use_worker_worktree=state.config.parallel_worker_worktrees,
                    turn=turn,
                    on_event=on_event,
                )
                worker_attempts[target_ms.id] = attempt_num
            else:
                target_ms.assigned_role = "supervisor"
                state.phase = WorkflowPhase.EXECUTING
                state.active_role = "lead"
                await self._persist_and_emit(
                    thread,
                    state,
                    summary=(
                        f"[supervisor] Iteration {state.iteration}/{state.config.max_iterations}: "
                        f"Lead Supervisor stepping in directly to fix {target_ms.id} "
                        f"({target_ms.title})"
                    ),
                    details={"actor": "supervisor", "milestone_id": target_ms.id},
                    turn=turn,
                    on_event=on_event,
                )
                handoff = self._store.build_cold_start_handoff(
                    thread.id,
                    milestone_id=target_ms.id,
                )
                supervisor_messages.append(
                    {
                        "role": "user",
                        "content": (
                            f"Direct Supervisor Fix Pass (Iteration {state.iteration}) "
                            f"for milestone {target_ms.id}: {target_ms.title}\n\n"
                            f"{handoff}\n\n"
                            "Fix the root cause directly in the workspace and ensure all "
                            "verification checks and review issues are resolved."
                        ),
                    }
                )
                await self._run_role_loop(
                    thread=thread,
                    state=state,
                    cfg=cfg,
                    role="lead",
                    messages=supervisor_messages,
                    effective_cwd=effective_cwd,
                    read_only=False,
                    enable_compaction=True,
                    inject_moim=True,
                    turn_id=turn.id if turn is not None else None,
                    on_event=on_event,
                )

            post_cp_id = await self._create_workflow_checkpoint(
                thread,
                state,
                effective_cwd,
                label=f"iter-{state.iteration}-result",
                summary=f"Post-iteration {state.iteration} snapshot",
                milestone_id=target_ms.id,
                turn=turn,
            )

            verify_passed, verify_outcomes, visual_summary = (
                await self._run_deterministic_verification(
                    thread=thread,
                    state=state,
                    effective_cwd=effective_cwd,
                    cfg=cfg,
                    target_milestone=target_ms,
                    turn=turn,
                    on_event=on_event,
                )
            )
            verdict = await self._run_evaluator(
                thread=thread,
                state=state,
                effective_cwd=effective_cwd,
                cfg=cfg,
                target_milestone=target_ms,
                verify_passed=verify_passed,
                verify_outcomes=verify_outcomes,
                visual_qa_summary=visual_summary,
                turn=turn,
                on_event=on_event,
            )
            self._update_best_checkpoint(state, post_cp_id, verdict.score)

            ms_passed, prev_score, prev_fp = self._update_stall_and_milestone(
                state=state,
                target_ms=target_ms,
                verdict=verdict,
                verify_passed=verify_passed,
                post_cp_id=post_cp_id,
                prev_score=prev_score,
                prev_fingerprint=prev_fp,
            )

            if verdict.verdict == "BLOCKED":
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.BLOCKED
                return

            if ms_passed:
                next_actor.pop(target_ms.id, None)
                supervisor_messages.append(
                    {
                        "role": "system",
                        "content": (
                            f"Milestone {target_ms.id} ({target_ms.title}) PASSED "
                            f"with score {verdict.score:.1f}/100."
                        ),
                    }
                )
                if _all_milestones_passed(state):
                    state.phase = WorkflowPhase.COMPLETED
                    state.terminal_status = WorkflowTerminalStatus.ACCEPTED
                    return
                continue

            if state.stall_count >= state.config.stall_limit:
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.STAGNATED
                return

            # Enforce supervisor_fix_policy on NEEDS_WORK
            policy = state.config.supervisor_fix_policy
            attempts_so_far = worker_attempts.get(target_ms.id, 0)
            if policy == SupervisorFixPolicy.SUPERVISOR_FIXES:
                next_actor[target_ms.id] = "supervisor"
            elif policy == SupervisorFixPolicy.DELEGATE_FRESH_WORKER:
                if attempts_so_far <= state.config.max_worker_retries_per_milestone:
                    next_actor[target_ms.id] = "worker"
                else:
                    target_ms.status = MilestoneStatus.FAILED
                    state.phase = WorkflowPhase.FAILED
                    state.terminal_status = WorkflowTerminalStatus.BLOCKED
                    return
            else:
                # HYBRID: delegate to fresh worker up to max_worker_retries_per_milestone,
                # then escalate to Strong Supervisor direct fix!
                if attempts_so_far < state.config.max_worker_retries_per_milestone:
                    next_actor[target_ms.id] = "worker"
                else:
                    next_actor[target_ms.id] = "supervisor"

        state.phase = WorkflowPhase.FAILED
        state.terminal_status = WorkflowTerminalStatus.BUDGET_EXCEEDED

    # --- Top-Level Execution Loop & Finalization ---

    async def _run_execution_loop(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> WorkflowState:
        cfg = self._engine._resolve_thread_config(thread)
        try:
            effective_cwd = await self._prepare_effective_cwd(
                thread,
                state,
                turn=turn,
                on_event=on_event,
            )

            strategy = state.config.context_strategy
            if strategy == WorkflowContextStrategy.CONTINUOUS:
                await self._execute_continuous(
                    thread=thread,
                    state=state,
                    cfg=cfg,
                    effective_cwd=effective_cwd,
                    turn=turn,
                    on_event=on_event,
                )
            elif strategy == WorkflowContextStrategy.RALPH_LOOP:
                await self._execute_ralph_loop(
                    thread=thread,
                    state=state,
                    cfg=cfg,
                    effective_cwd=effective_cwd,
                    turn=turn,
                    on_event=on_event,
                )
            else:
                await self._execute_hierarchical_supervisor(
                    thread=thread,
                    state=state,
                    cfg=cfg,
                    effective_cwd=effective_cwd,
                    turn=turn,
                    on_event=on_event,
                )

            control_stop = self._check_control_stop(thread.id)
            if control_stop == "pause":
                state.phase = WorkflowPhase.PAUSED
                await self._persist_and_emit(
                    thread,
                    state,
                    summary="Workflow paused cleanly.",
                    turn=turn,
                    on_event=on_event,
                )
                return state
            if control_stop == "cancel":
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.CANCELLED

            await self._finalize_workflow(
                thread=thread,
                state=state,
                turn=turn,
                on_event=on_event,
            )
            return state
        except asyncio.CancelledError:
            if thread.id in self._cancel_requested:
                state.phase = WorkflowPhase.FAILED
                state.terminal_status = WorkflowTerminalStatus.CANCELLED
            elif state.terminal_status == WorkflowTerminalStatus.IN_PROGRESS:
                state.phase = WorkflowPhase.PAUSED
            await asyncio.to_thread(self._store.save_state, state)
            raise
        except Exception as exc:
            state.phase = WorkflowPhase.FAILED
            state.terminal_status = WorkflowTerminalStatus.BLOCKED
            state.final_report = (
                format_final_report(state) + f"\n\n## Error\nWorkflow failed: {exc}\n"
            )
            await self._persist_and_emit(
                thread,
                state,
                summary=f"Workflow failed with error: {exc}",
                turn=turn,
                on_event=on_event,
            )
            raise

    async def _finalize_workflow(
        self,
        *,
        thread: Thread,
        state: WorkflowState,
        turn: Turn | None,
        on_event: EventCallback | None,
    ) -> None:
        report_md = format_final_report(state)
        state.final_report = report_md
        await asyncio.to_thread(self._store.save_final_report, thread.id, report_md)
        await self._persist_and_emit(
            thread,
            state,
            summary=(
                f"Workflow finished with status '{state.terminal_status.value}' "
                f"after {state.iteration} iteration(s)."
            ),
            details={
                "terminal_status": state.terminal_status.value,
                "iterations": state.iteration,
                "best_checkpoint_id": state.best_checkpoint_id,
                "best_score": state.best_score,
            },
            turn=turn,
            on_event=on_event,
        )
        await self._emit_final_agent_message(
            thread,
            report_md,
            turn=turn,
            on_event=on_event,
        )
