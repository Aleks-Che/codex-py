"""Durable file-backed workflow store and plan/progress/evidence agent tools."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from codex_core.interfaces import ToolResult
from codex_core.paths import get_codex_home
from codex_protocol.items import (
    EvaluationVerdict,
    MilestoneStatus,
    WorkflowMilestone,
    WorkflowState,
)

SPEC_FILENAME = "SPEC.md"
ACCEPTANCE_FILENAME = "ACCEPTANCE.md"
PLAN_FILENAME = "PLAN.json"
PROGRESS_FILENAME = "PROGRESS.md"
REVIEW_FILENAME = "REVIEW.json"
STATE_FILENAME = "STATE.json"
FINAL_REPORT_FILENAME = "FINAL_REPORT.md"
EVIDENCE_FILENAME = ".evidence.json"
REFERENCES_DIRNAME = "REFERENCES"
ARTIFACTS_DIRNAME = "ARTIFACTS"

VALID_EVIDENCE_KINDS = frozenset({"test", "command", "screenshot", "diff", "manual"})
_AC_PREFIX_RE = re.compile(r"^AC-\d+\b", flags=re.IGNORECASE)
_UNSAFE_NAME_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def _validate_thread_id(thread_id: str) -> str:
    cleaned = thread_id.strip()
    if (
        not cleaned
        or cleaned in {".", ".."}
        or "/" in cleaned
        or "\\" in cleaned
        or "\x00" in cleaned
    ):
        raise ValueError(f"Invalid workflow thread_id: {thread_id!r}")
    return cleaned


def _atomic_write_bytes(target: Path, data: bytes) -> Path:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{uuid4().hex[:8]}.tmp"
    try:
        with tmp_path.open("wb") as handle:
            handle.write(data)
            handle.flush()
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def _atomic_write_text(target: Path, text: str) -> Path:
    return _atomic_write_bytes(target, text.encode("utf-8"))


def _format_acceptance_markdown(criteria: list[str]) -> str:
    lines = ["# Acceptance Criteria", ""]
    idx = 0
    for raw in criteria:
        text = raw.strip()
        if not text:
            continue
        idx += 1
        if _AC_PREFIX_RE.match(text):
            lines.append(f"- {text}")
        else:
            lines.append(f"- AC-{idx:03d}: {text}")
    if idx == 0:
        lines.append("- (none)")
    lines.append("")
    return "\n".join(lines)


def _sanitize_reference_filename(name: str) -> str:
    cleaned = _UNSAFE_NAME_CHARS_RE.sub("_", name).strip(" .")
    if not cleaned or cleaned in {".", ".."}:
        return "reference"
    return cleaned


def _resolve_artifact_target(artifacts_dir: Path, filename: str) -> Path:
    raw = filename.strip()
    if not raw or "\x00" in raw:
        raise ValueError(f"Invalid artifact filename: {filename!r}")

    normalized = raw.replace("\\", "/")
    rel = Path(normalized)
    if rel.is_absolute() or rel.drive or any(part in {"", ".", ".."} for part in rel.parts):
        raise ValueError(f"Artifact filename must be a safe relative path: {filename!r}")

    base = artifacts_dir.resolve()
    candidate = (base / rel).resolve()
    if not candidate.is_relative_to(base) or candidate == base:
        raise ValueError(f"Artifact path escapes ARTIFACTS directory: {filename!r}")
    return artifacts_dir / rel


def _normalize_str_list(value: Any, *, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        lines = [line.strip() for line in value.splitlines() if line.strip()]
        return lines
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return [item.strip() for item in value if item.strip()]
    raise ValueError(f"Invalid argument '{field_name}': expected a list of strings.")


def _format_progress_markdown(
    *,
    done: list[str],
    in_progress: list[str],
    next_steps: list[str],
    decisions: list[str],
    notes: list[str],
) -> str:
    sections: list[tuple[str, list[str]]] = [
        ("Done", done),
        ("In Progress", in_progress),
        ("Next", next_steps),
        ("Decisions", decisions),
        ("Notes", notes),
    ]
    lines = ["# Workflow Progress", ""]
    for heading, items in sections:
        lines.append(f"## {heading}")
        if items:
            for item in items:
                lines.append(f"- {item}")
        else:
            lines.append("- (none)")
        lines.append("")
    return "\n".join(lines)


class WorkflowStore:
    """File-backed persistence store for long-horizon workflow artifacts per thread."""

    def __init__(self, root_dir: Path | None = None) -> None:
        self._root = (
            root_dir.expanduser().resolve()
            if root_dir is not None
            else (get_codex_home() / "workflows").resolve()
        )

    @property
    def root_dir(self) -> Path:
        return self._root

    def workflow_dir(self, thread_id: str) -> Path:
        return self._root / _validate_thread_id(thread_id)

    def save_state(self, state: WorkflowState) -> Path:
        """Atomically persist ``STATE.json`` and synchronize companion artifacts when non-empty."""
        wdir = self.workflow_dir(state.thread_id)
        state_path = _atomic_write_text(
            wdir / STATE_FILENAME,
            state.model_dump_json(indent=2) + "\n",
        )

        if state.milestones:
            self.save_plan(state.thread_id, state.milestones)
        if state.reviews:
            self.save_reviews(state.thread_id, state.reviews)
        if state.spec_markdown.strip():
            criteria = state.config.acceptance_criteria or None
            self.save_spec(state.thread_id, state.spec_markdown, acceptance_criteria=criteria)
        elif state.config.acceptance_criteria:
            _atomic_write_text(
                wdir / ACCEPTANCE_FILENAME,
                _format_acceptance_markdown(state.config.acceptance_criteria),
            )
        if state.final_report.strip():
            self.save_final_report(state.thread_id, state.final_report)

        return state_path

    def load_state(self, thread_id: str) -> WorkflowState | None:
        state_path = self.workflow_dir(thread_id) / STATE_FILENAME
        if not state_path.is_file():
            return None
        return WorkflowState.model_validate_json(state_path.read_text(encoding="utf-8"))

    def save_plan(self, thread_id: str, milestones: list[WorkflowMilestone]) -> Path:
        payload = [milestone.model_dump(mode="json") for milestone in milestones]
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        return _atomic_write_text(self.workflow_dir(thread_id) / PLAN_FILENAME, text)

    def load_plan(self, thread_id: str) -> list[WorkflowMilestone]:
        plan_path = self.workflow_dir(thread_id) / PLAN_FILENAME
        if not plan_path.is_file():
            return []
        raw = json.loads(plan_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"Expected JSON array in {plan_path}")
        return [WorkflowMilestone.model_validate(item) for item in raw]

    def save_progress(self, thread_id: str, markdown: str) -> Path:
        return _atomic_write_text(self.workflow_dir(thread_id) / PROGRESS_FILENAME, markdown)

    def load_progress(self, thread_id: str) -> str:
        progress_path = self.workflow_dir(thread_id) / PROGRESS_FILENAME
        if not progress_path.is_file():
            return ""
        return progress_path.read_text(encoding="utf-8")

    def save_reviews(self, thread_id: str, reviews: list[EvaluationVerdict]) -> Path:
        payload = [review.model_dump(mode="json") for review in reviews]
        text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
        return _atomic_write_text(self.workflow_dir(thread_id) / REVIEW_FILENAME, text)

    def load_reviews(self, thread_id: str) -> list[EvaluationVerdict]:
        review_path = self.workflow_dir(thread_id) / REVIEW_FILENAME
        if not review_path.is_file():
            return []
        raw = json.loads(review_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"Expected JSON array in {review_path}")
        return [EvaluationVerdict.model_validate(item) for item in raw]

    def save_spec(
        self,
        thread_id: str,
        spec_markdown: str,
        acceptance_criteria: list[str] | None = None,
    ) -> Path:
        wdir = self.workflow_dir(thread_id)
        spec_path = _atomic_write_text(wdir / SPEC_FILENAME, spec_markdown)
        if acceptance_criteria is not None:
            _atomic_write_text(
                wdir / ACCEPTANCE_FILENAME,
                _format_acceptance_markdown(acceptance_criteria),
            )
        return spec_path

    def load_spec(self, thread_id: str) -> str:
        spec_path = self.workflow_dir(thread_id) / SPEC_FILENAME
        if not spec_path.is_file():
            return ""
        return spec_path.read_text(encoding="utf-8")

    def load_acceptance(self, thread_id: str) -> str:
        acceptance_path = self.workflow_dir(thread_id) / ACCEPTANCE_FILENAME
        if not acceptance_path.is_file():
            return ""
        return acceptance_path.read_text(encoding="utf-8")

    def save_final_report(self, thread_id: str, markdown: str) -> Path:
        return _atomic_write_text(self.workflow_dir(thread_id) / FINAL_REPORT_FILENAME, markdown)

    def load_final_report(self, thread_id: str) -> str:
        report_path = self.workflow_dir(thread_id) / FINAL_REPORT_FILENAME
        if not report_path.is_file():
            return ""
        return report_path.read_text(encoding="utf-8")

    def attach_reference(self, thread_id: str, source_path: str | Path) -> Path:
        src = Path(source_path).expanduser().resolve()
        if not src.exists():
            raise FileNotFoundError(f"Reference file not found: {source_path}")
        if not src.is_file():
            raise ValueError(f"Reference path is not a file: {source_path}")

        refs_dir = self.workflow_dir(thread_id) / REFERENCES_DIRNAME
        refs_dir.mkdir(parents=True, exist_ok=True)

        safe_name = _sanitize_reference_filename(src.name)
        candidate = refs_dir / safe_name
        if candidate.exists():
            stem = Path(safe_name).stem
            suffix = Path(safe_name).suffix
            counter = 1
            while True:
                candidate = refs_dir / f"{stem}_{counter}{suffix}"
                if not candidate.exists():
                    break
                counter += 1

        data = src.read_bytes()
        return _atomic_write_bytes(candidate, data)

    def list_references(self, thread_id: str) -> list[Path]:
        refs_dir = self.workflow_dir(thread_id) / REFERENCES_DIRNAME
        if not refs_dir.is_dir():
            return []
        return sorted(
            (
                path
                for path in refs_dir.iterdir()
                if path.is_file() and not path.name.endswith(".tmp")
            ),
            key=lambda p: p.name.lower(),
        )

    def record_artifact(self, thread_id: str, filename: str, content: bytes | str) -> Path:
        artifacts_dir = self.workflow_dir(thread_id) / ARTIFACTS_DIRNAME
        target = _resolve_artifact_target(artifacts_dir, filename)
        if isinstance(content, bytes):
            return _atomic_write_bytes(target, content)
        return _atomic_write_text(target, content)

    def list_artifacts(self, thread_id: str) -> list[Path]:
        artifacts_dir = self.workflow_dir(thread_id) / ARTIFACTS_DIRNAME
        if not artifacts_dir.is_dir():
            return []
        return sorted(
            (
                path
                for path in artifacts_dir.rglob("*")
                if path.is_file() and not path.name.endswith(".tmp")
            ),
            key=lambda p: p.relative_to(artifacts_dir).as_posix().lower(),
        )

    def append_evidence(self, thread_id: str, entry: dict[str, Any]) -> None:
        records = self.load_evidence(thread_id)
        stored = dict(entry)
        stored.setdefault("recorded_at", datetime.now(UTC).isoformat())
        records.append(stored)
        text = json.dumps(records, indent=2, ensure_ascii=False) + "\n"
        _atomic_write_text(self.workflow_dir(thread_id) / EVIDENCE_FILENAME, text)

    def load_evidence(self, thread_id: str) -> list[dict[str, Any]]:
        evidence_path = self.workflow_dir(thread_id) / EVIDENCE_FILENAME
        if not evidence_path.is_file():
            return []
        raw = json.loads(evidence_path.read_text(encoding="utf-8"))
        if not isinstance(raw, list):
            raise ValueError(f"Expected JSON array in {evidence_path}")
        return [dict(item) for item in raw if isinstance(item, dict)]

    def clear_evidence(self, thread_id: str) -> None:
        wdir = self.workflow_dir(thread_id)
        if not wdir.exists():
            return
        _atomic_write_text(wdir / EVIDENCE_FILENAME, "[]\n")

    def build_moim_context(self, thread_id: str) -> str:
        """Build a compact, compaction-safe ``<workflow-context>`` block for prompt injection."""
        state = self.load_state(thread_id)
        milestones = self.load_plan(thread_id)
        if not milestones and state is not None:
            milestones = state.milestones
        reviews = self.load_reviews(thread_id)
        if not reviews and state is not None:
            reviews = state.reviews
        references = self.list_references(thread_id)

        if state is None and not milestones and not reviews and not references:
            return ""

        lines: list[str] = ["<workflow-context>"]
        if state is not None:
            if state.goal.strip():
                lines.append(f"Goal: {state.goal.strip()}")
            lines.append(
                f"Phase: {state.phase.value} | "
                f"Strategy: {state.config.context_strategy.value} | "
                f"Status: {state.terminal_status.value}"
            )
            remaining = max(0, state.config.max_iterations - state.iteration)
            lines.append(
                f"Iteration budget: {state.iteration} / {state.config.max_iterations} "
                f"(remaining: {remaining})"
            )
            if state.current_milestone_id:
                lines.append(f"Current milestone: {state.current_milestone_id}")

        if milestones:
            lines.append("Milestones:")
            for milestone in milestones:
                is_done = milestone.passes or milestone.status == MilestoneStatus.PASSED
                mark = "x" if is_done else " "
                marker = (
                    " [CURRENT]"
                    if state is not None and state.current_milestone_id == milestone.id
                    else ""
                )
                lines.append(
                    f"- [{mark}] {milestone.id}: {milestone.title} "
                    f"({milestone.status.value}){marker}"
                )

        if reviews:
            latest = reviews[-1]
            lines.append(
                f"Latest evaluation (iter {latest.iteration}): "
                f"{latest.verdict} (score {latest.score:.1f}/100)"
            )
            if latest.summary.strip():
                lines.append(f"  Summary: {latest.summary.strip()}")
            for issue in latest.issues:
                crit = f" [{issue.criterion}]" if issue.criterion.strip() else ""
                lines.append(
                    f"  - [{issue.severity}] {issue.id}{crit}: {issue.problem}"
                )

        if references:
            lines.append("References:")
            for ref in references:
                lines.append(f"- {ref.name} ({ref})")

        lines.append("</workflow-context>")
        return "\n".join(lines)

    def build_cold_start_handoff(
        self,
        thread_id: str,
        *,
        milestone_id: str | None = None,
    ) -> str:
        """Build full cold-start prompt context for a fresh Ralph Loop worker."""
        state = self.load_state(thread_id)
        spec_md = self.load_spec(thread_id)
        if not spec_md and state is not None:
            spec_md = state.spec_markdown
        acceptance_md = self.load_acceptance(thread_id)
        if not acceptance_md and state is not None and state.config.acceptance_criteria:
            acceptance_md = _format_acceptance_markdown(state.config.acceptance_criteria)
        milestones = self.load_plan(thread_id)
        if not milestones and state is not None:
            milestones = state.milestones
        progress_md = self.load_progress(thread_id)
        reviews = self.load_reviews(thread_id)
        if not reviews and state is not None:
            reviews = state.reviews
        references = self.list_references(thread_id)

        if (
            state is None
            and not spec_md.strip()
            and not acceptance_md.strip()
            and not milestones
            and not progress_md.strip()
            and not reviews
            and not references
        ):
            return ""

        target_mid = milestone_id or (state.current_milestone_id if state is not None else None)
        lines: list[str] = ["# Workflow Cold-Start Handoff", ""]

        if state is not None:
            remaining = max(0, state.config.max_iterations - state.iteration)
            lines.append("## Workflow Summary")
            if state.goal.strip():
                lines.append(f"- Goal: {state.goal.strip()}")
            lines.append(f"- Phase: {state.phase.value}")
            lines.append(f"- Strategy: {state.config.context_strategy.value}")
            lines.append(
                f"- Iteration budget: {state.iteration} / {state.config.max_iterations} "
                f"(remaining: {remaining})"
            )
            if target_mid:
                lines.append(f"- Target milestone: {target_mid}")
            lines.append("")

        lines.append("## Target Specification (SPEC.md)")
        lines.append(spec_md.strip() if spec_md.strip() else "(no specification recorded)")
        lines.append("")

        lines.append("## Acceptance Criteria (ACCEPTANCE.md)")
        lines.append(
            acceptance_md.strip()
            if acceptance_md.strip()
            else "(no acceptance criteria recorded)"
        )
        lines.append("")

        lines.append("## Plan (PLAN.json)")
        if milestones:
            focused: WorkflowMilestone | None = None
            for milestone in milestones:
                is_done = milestone.passes or milestone.status == MilestoneStatus.PASSED
                mark = "x" if is_done else " "
                is_target = target_mid is not None and milestone.id == target_mid
                if is_target:
                    focused = milestone
                prefix = ">>> TARGET MILESTONE: " if is_target else ""
                lines.append(
                    f"- [{mark}] {prefix}{milestone.id}: {milestone.title} "
                    f"[{milestone.status.value}]"
                )
                if milestone.description.strip():
                    lines.append(f"  Description: {milestone.description.strip()}")
                if milestone.acceptance_criteria:
                    lines.append(
                        f"  Criteria: {', '.join(milestone.acceptance_criteria)}"
                    )
                if milestone.verify_commands:
                    lines.append(
                        f"  Verify: {', '.join(milestone.verify_commands)}"
                    )
                if milestone.notes.strip():
                    lines.append(f"  Notes: {milestone.notes.strip()}")
            if focused is not None:
                lines.append("")
                lines.append(f"### Active Milestone Focus ({focused.id})")
                lines.append(f"Title: {focused.title}")
                if focused.description.strip():
                    lines.append(f"Description: {focused.description.strip()}")
                if focused.acceptance_criteria:
                    lines.append("Acceptance criteria:")
                    for crit in focused.acceptance_criteria:
                        lines.append(f"- {crit}")
                if focused.verify_commands:
                    lines.append("Verify commands:")
                    for cmd in focused.verify_commands:
                        lines.append(f"- `{cmd}`")
        else:
            lines.append("(no milestones planned yet)")
        lines.append("")

        lines.append("## Progress Handoff (PROGRESS.md)")
        lines.append(progress_md.strip() if progress_md.strip() else "(no progress recorded yet)")
        lines.append("")

        lines.append("## Latest Review Issues (REVIEW.json)")
        if reviews:
            latest = reviews[-1]
            lines.append(
                f"Verdict: {latest.verdict} | Score: {latest.score:.1f}/100 "
                f"(iteration {latest.iteration})"
            )
            if latest.summary.strip():
                lines.append(f"Summary: {latest.summary.strip()}")
            if latest.issues:
                for issue in latest.issues:
                    crit = f" (criterion: {issue.criterion})" if issue.criterion.strip() else ""
                    lines.append(f"- [{issue.severity}] {issue.id}{crit}: {issue.problem}")
                    if issue.expected.strip():
                        lines.append(f"  Expected: {issue.expected.strip()}")
                    if issue.actual.strip():
                        lines.append(f"  Actual: {issue.actual.strip()}")
                    if issue.verification.strip():
                        lines.append(f"  Verification: {issue.verification.strip()}")
            else:
                lines.append("- No open issues.")
        else:
            lines.append("(no evaluator reviews recorded yet)")
        lines.append("")

        lines.append("## References (REFERENCES/)")
        if references:
            for ref in references:
                lines.append(f"- {ref.name}: {ref}")
        else:
            lines.append("(no reference files attached)")

        return "\n".join(lines).strip() + "\n"


def _has_passing_evidence(
    evidence: list[dict[str, Any]],
    *,
    milestone_id: str,
) -> bool:
    for entry in evidence:
        if entry.get("passed") is not True:
            continue
        entry_mid = entry.get("milestone_id")
        if entry_mid is None or entry_mid == "" or entry_mid == milestone_id:
            return True
    return False


class UpdatePlanTool:
    """Metadata tool for adding or updating workflow plan milestones safely."""

    name: str = "update_plan"
    description: str = (
        "Add new milestones or update status/notes/checkpoint_ref of existing workflow "
        "milestones in PLAN.json. Deleting existing milestones, mutating locked "
        "acceptance_criteria, or marking passes=true without recorded passing evidence is blocked."
    )
    is_mutating: bool = False

    def __init__(
        self,
        store: WorkflowStore,
        thread_id_getter: Callable[[], str | None],
        *,
        allow_pass_override: bool = False,
    ) -> None:
        self._store = store
        self._thread_id_getter = thread_id_getter
        self.allow_pass_override = allow_pass_override

    def json_schema(self) -> dict[str, Any]:
        milestone_props: dict[str, Any] = {
            "id": {"type": "string", "description": "Unique milestone ID (e.g. 'M1')."},
            "title": {"type": "string", "description": "Milestone title (required when adding)."},
            "description": {"type": "string", "description": "Milestone description."},
            "acceptance_criteria": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Locked acceptance criteria for new milestones.",
            },
            "verify_commands": {
                "type": "array",
                "items": {"type": "string"},
                "description": "Commands used to verify this milestone.",
            },
            "status": {
                "type": "string",
                "enum": [status.value for status in MilestoneStatus],
                "description": "Milestone lifecycle status.",
            },
            "passes": {
                "type": "boolean",
                "description": "Whether milestone passed objective verification.",
            },
            "assigned_role": {
                "type": "string",
                "enum": ["supervisor", "worker"],
            },
            "attempts": {"type": "integer", "minimum": 0},
            "checkpoint_ref": {"type": ["string", "null"]},
            "score": {"type": ["number", "null"]},
            "notes": {"type": "string", "description": "Progress or verification notes."},
        }
        return {
            "type": "object",
            "properties": {
                "milestones": {
                    "type": "array",
                    "description": (
                        "Full milestone list including all existing milestone IDs "
                        "(plus any newly added milestones)."
                    ),
                    "items": {
                        "type": "object",
                        "properties": milestone_props,
                        "required": ["id"],
                        "additionalProperties": False,
                    },
                },
                "milestone_id": {
                    "type": "string",
                    "description": "Single milestone ID to add or update in place.",
                },
                "title": {"type": "string"},
                "description": {"type": "string"},
                "acceptance_criteria": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "verify_commands": {
                    "type": "array",
                    "items": {"type": "string"},
                },
                "status": {
                    "type": "string",
                    "enum": [status.value for status in MilestoneStatus],
                },
                "passes": {"type": "boolean"},
                "assigned_role": {
                    "type": "string",
                    "enum": ["supervisor", "worker"],
                },
                "attempts": {"type": "integer", "minimum": 0},
                "checkpoint_ref": {"type": ["string", "null"]},
                "score": {"type": ["number", "null"]},
                "notes": {"type": "string"},
            },
            "additionalProperties": False,
        }

    def _apply_milestone_update(
        self,
        existing: WorkflowMilestone | None,
        patch: dict[str, Any],
        *,
        evidence: list[dict[str, Any]],
    ) -> tuple[WorkflowMilestone | None, str | None]:
        raw_id = patch.get("id")
        if not isinstance(raw_id, str) or not raw_id.strip():
            return None, "Invalid milestone 'id': expected a non-empty string."
        mid = raw_id.strip()

        if "status" in patch and patch["status"] is not None:
            raw_status = patch["status"]
            if not isinstance(raw_status, str):
                return None, f"Invalid 'status' for milestone '{mid}': expected a string."
            try:
                parsed_status: MilestoneStatus | None = MilestoneStatus(raw_status)
            except ValueError:
                return None, f"Invalid status '{raw_status}' for milestone '{mid}'."
        else:
            parsed_status = None

        if "passes" in patch and not isinstance(patch["passes"], bool):
            return None, f"Invalid 'passes' for milestone '{mid}': expected a boolean."

        if existing is None:
            raw_title = patch.get("title")
            if not isinstance(raw_title, str) or not raw_title.strip():
                return (
                    None,
                    f"Cannot add new milestone '{mid}' without a non-empty 'title'.",
                )
            data: dict[str, Any] = {
                "id": mid,
                "title": raw_title.strip(),
            }
            for key in (
                "description",
                "acceptance_criteria",
                "verify_commands",
                "assigned_role",
                "attempts",
                "checkpoint_ref",
                "score",
                "notes",
            ):
                if key in patch:
                    data[key] = patch[key]
            if parsed_status is not None:
                data["status"] = parsed_status
            if "passes" in patch:
                data["passes"] = patch["passes"]

            try:
                candidate = WorkflowMilestone.model_validate(data)
            except Exception as exc:
                return None, f"Invalid milestone '{mid}': {exc}"

            wants_pass = candidate.passes or candidate.status == MilestoneStatus.PASSED
            if (
                wants_pass
                and not self.allow_pass_override
                and not _has_passing_evidence(evidence, milestone_id=mid)
            ):
                return (
                    None,
                    f"Cannot mark milestone '{mid}' as passed without recorded passing "
                    "verification evidence. Call record_evidence first.",
                )
            return candidate, None

        # Existing milestone: guard locked acceptance_criteria
        if "acceptance_criteria" in patch:
            new_ac = patch["acceptance_criteria"]
            if not isinstance(new_ac, list) or not all(isinstance(item, str) for item in new_ac):
                return (
                    None,
                    f"Invalid 'acceptance_criteria' for milestone '{mid}': expected list[str].",
                )
            if existing.acceptance_criteria and new_ac != existing.acceptance_criteria:
                return (
                    None,
                    f"Cannot mutate locked acceptance_criteria for milestone '{mid}'.",
                )

        merged = existing.model_dump()
        for key in (
            "title",
            "description",
            "acceptance_criteria",
            "verify_commands",
            "assigned_role",
            "attempts",
            "checkpoint_ref",
            "score",
            "notes",
        ):
            if key in patch:
                merged[key] = patch[key]
        if parsed_status is not None:
            merged["status"] = parsed_status
        if "passes" in patch:
            merged["passes"] = patch["passes"]

        try:
            updated = WorkflowMilestone.model_validate(merged)
        except Exception as exc:
            return None, f"Invalid update for milestone '{mid}': {exc}"

        transitioning_to_pass = (updated.passes and not existing.passes) or (
            updated.status == MilestoneStatus.PASSED
            and existing.status != MilestoneStatus.PASSED
        )
        if (
            transitioning_to_pass
            and not self.allow_pass_override
            and not _has_passing_evidence(evidence, milestone_id=mid)
        ):
            return (
                None,
                f"Cannot mark milestone '{mid}' as passed without recorded passing "
                "verification evidence. Call record_evidence first.",
            )

        return updated, None

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        thread_id = self._thread_id_getter()
        if not thread_id or not thread_id.strip():
            return ToolResult(output="No active workflow thread_id available.", is_error=True)

        existing_plan = self._store.load_plan(thread_id)
        existing_state = self._store.load_state(thread_id)
        if not existing_plan and existing_state is not None and existing_state.milestones:
            existing_plan = list(existing_state.milestones)

        existing_by_id = {m.id: m for m in existing_plan}
        evidence = self._store.load_evidence(thread_id)

        if "milestones" in arguments and arguments["milestones"] is not None:
            raw_list = arguments["milestones"]
            if not isinstance(raw_list, list):
                return ToolResult(
                    output="Invalid argument 'milestones': expected a list of milestone objects.",
                    is_error=True,
                )

            submitted_ids: list[str] = []
            seen: set[str] = set()
            updated_plan: list[WorkflowMilestone] = []
            for item in raw_list:
                if not isinstance(item, dict):
                    return ToolResult(
                        output="Each entry in 'milestones' must be an object.",
                        is_error=True,
                    )
                raw_id = item.get("id")
                if not isinstance(raw_id, str) or not raw_id.strip():
                    return ToolResult(
                        output="Each milestone must include a non-empty string 'id'.",
                        is_error=True,
                    )
                mid = raw_id.strip()
                if mid in seen:
                    return ToolResult(
                        output=f"Duplicate milestone id '{mid}' in 'milestones'.",
                        is_error=True,
                    )
                seen.add(mid)
                submitted_ids.append(mid)

                updated, err = self._apply_milestone_update(
                    existing_by_id.get(mid),
                    item,
                    evidence=evidence,
                )
                if err is not None or updated is None:
                    return ToolResult(output=err or "Invalid milestone update.", is_error=True)
                updated_plan.append(updated)

            missing_ids = [m.id for m in existing_plan if m.id not in seen]
            if missing_ids:
                missing_str = ", ".join(missing_ids)
                return ToolResult(
                    output=(
                        f"Cannot delete existing milestone(s): {missing_str}. "
                        "Existing milestones must be retained."
                    ),
                    is_error=True,
                )
        elif "milestone_id" in arguments and arguments["milestone_id"] is not None:
            raw_mid = arguments["milestone_id"]
            if not isinstance(raw_mid, str) or not raw_mid.strip():
                return ToolResult(
                    output="Invalid argument 'milestone_id': expected a non-empty string.",
                    is_error=True,
                )
            mid = raw_mid.strip()
            patch = {k: v for k, v in arguments.items() if k not in {"milestone_id", "milestones"}}
            patch["id"] = mid
            updated, err = self._apply_milestone_update(
                existing_by_id.get(mid),
                patch,
                evidence=evidence,
            )
            if err is not None or updated is None:
                return ToolResult(output=err or "Invalid milestone update.", is_error=True)

            if mid in existing_by_id:
                updated_plan = [updated if m.id == mid else m for m in existing_plan]
            else:
                updated_plan = [*existing_plan, updated]
        else:
            return ToolResult(
                output="Provide either 'milestones' or 'milestone_id' to update the workflow plan.",
                is_error=True,
            )

        plan_path = self._store.save_plan(thread_id, updated_plan)
        if existing_state is not None:
            existing_state.milestones = updated_plan
            existing_state.updated_at = datetime.now(UTC)
            self._store.save_state(existing_state)

        summary = [
            f"- [{'x' if m.passes else ' '}] {m.id}: {m.title} ({m.status.value})"
            for m in updated_plan
        ]
        return ToolResult(
            output=f"Updated plan ({len(updated_plan)} milestone(s)):\n" + "\n".join(summary),
            is_error=False,
            metadata={
                "thread_id": thread_id,
                "path": str(plan_path),
                "milestone_count": len(updated_plan),
                "milestone_ids": [m.id for m in updated_plan],
            },
        )


class UpdateProgressTool:
    """Metadata tool for writing structured 5-section cold-start handoff logs."""

    name: str = "update_progress"
    description: str = (
        "Update PROGRESS.md with structured cold-start handoff sections: "
        "done, in_progress, next_steps, decisions, and notes."
    )
    is_mutating: bool = False

    def __init__(
        self,
        store: WorkflowStore,
        thread_id_getter: Callable[[], str | None],
    ) -> None:
        self._store = store
        self._thread_id_getter = thread_id_getter

    def json_schema(self) -> dict[str, Any]:
        section_schema: dict[str, Any] = {
            "type": "array",
            "items": {"type": "string"},
        }
        return {
            "type": "object",
            "properties": {
                "done": {**section_schema, "description": "Completed items."},
                "in_progress": {**section_schema, "description": "Items currently in progress."},
                "next_steps": {**section_schema, "description": "Immediate next actions."},
                "decisions": {**section_schema, "description": "Key architectural decisions."},
                "notes": {**section_schema, "description": "Caveats, blockers, or handoff notes."},
            },
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        thread_id = self._thread_id_getter()
        if not thread_id or not thread_id.strip():
            return ToolResult(output="No active workflow thread_id available.", is_error=True)

        try:
            done = _normalize_str_list(arguments.get("done"), field_name="done")
            in_progress = _normalize_str_list(
                arguments.get("in_progress"), field_name="in_progress"
            )
            next_steps = _normalize_str_list(arguments.get("next_steps"), field_name="next_steps")
            decisions = _normalize_str_list(arguments.get("decisions"), field_name="decisions")
            notes = _normalize_str_list(arguments.get("notes"), field_name="notes")
        except ValueError as exc:
            return ToolResult(output=str(exc), is_error=True)

        markdown = _format_progress_markdown(
            done=done,
            in_progress=in_progress,
            next_steps=next_steps,
            decisions=decisions,
            notes=notes,
        )
        progress_path = self._store.save_progress(thread_id, markdown)
        return ToolResult(
            output=f"Updated {PROGRESS_FILENAME} for thread '{thread_id}'.",
            is_error=False,
            metadata={
                "thread_id": thread_id,
                "path": str(progress_path),
                "counts": {
                    "done": len(done),
                    "in_progress": len(in_progress),
                    "next_steps": len(next_steps),
                    "decisions": len(decisions),
                    "notes": len(notes),
                },
            },
        )


class RecordEvidenceTool:
    """Metadata tool for recording objective verification evidence into ``.evidence.json``."""

    name: str = "record_evidence"
    description: str = (
        "Record objective verification evidence (test, command, screenshot, diff, or manual) "
        "into the workflow evidence ledger (.evidence.json) for Quality Gate checks."
    )
    is_mutating: bool = False

    def __init__(
        self,
        store: WorkflowStore,
        thread_id_getter: Callable[[], str | None],
    ) -> None:
        self._store = store
        self._thread_id_getter = thread_id_getter

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "criterion_id": {
                    "type": "string",
                    "description": "Acceptance criterion ID (e.g. 'AC-001').",
                },
                "kind": {
                    "type": "string",
                    "enum": sorted(VALID_EVIDENCE_KINDS),
                    "description": "Type of objective verification evidence.",
                },
                "summary": {
                    "type": "string",
                    "description": "Concise summary of the verification outcome.",
                },
                "artifact_path": {
                    "type": ["string", "null"],
                    "description": "Optional path to screenshot, log, or diff artifact.",
                },
                "passed": {
                    "type": "boolean",
                    "description": "Whether the verification check passed.",
                },
                "milestone_id": {
                    "type": "string",
                    "description": "Optional milestone ID associated with this evidence.",
                },
            },
            "required": ["criterion_id", "kind", "summary", "passed"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        thread_id = self._thread_id_getter()
        if not thread_id or not thread_id.strip():
            return ToolResult(output="No active workflow thread_id available.", is_error=True)

        criterion_id = arguments.get("criterion_id")
        if not isinstance(criterion_id, str) or not criterion_id.strip():
            return ToolResult(
                output="Invalid argument 'criterion_id': expected a non-empty string.",
                is_error=True,
            )

        kind = arguments.get("kind")
        if not isinstance(kind, str) or kind not in VALID_EVIDENCE_KINDS:
            allowed = ", ".join(sorted(VALID_EVIDENCE_KINDS))
            return ToolResult(
                output=f"Invalid argument 'kind': expected one of {allowed}.",
                is_error=True,
            )

        summary = arguments.get("summary")
        if not isinstance(summary, str) or not summary.strip():
            return ToolResult(
                output="Invalid argument 'summary': expected a non-empty string.",
                is_error=True,
            )

        passed = arguments.get("passed")
        if not isinstance(passed, bool):
            return ToolResult(
                output="Invalid argument 'passed': expected a boolean.",
                is_error=True,
            )

        raw_artifact = arguments.get("artifact_path")
        if raw_artifact is not None and not isinstance(raw_artifact, str):
            return ToolResult(
                output="Invalid argument 'artifact_path': expected a string or null.",
                is_error=True,
            )
        artifact_path = raw_artifact.strip() if isinstance(raw_artifact, str) else None
        if artifact_path == "":
            artifact_path = None

        raw_mid = arguments.get("milestone_id")
        if raw_mid is not None and (not isinstance(raw_mid, str) or not raw_mid.strip()):
            return ToolResult(
                output="Invalid argument 'milestone_id': expected a non-empty string.",
                is_error=True,
            )

        entry: dict[str, Any] = {
            "criterion_id": criterion_id.strip(),
            "kind": kind,
            "summary": summary.strip(),
            "artifact_path": artifact_path,
            "passed": passed,
            "recorded_at": datetime.now(UTC).isoformat(),
        }
        if isinstance(raw_mid, str):
            entry["milestone_id"] = raw_mid.strip()

        self._store.append_evidence(thread_id, entry)
        status_label = "PASS" if passed else "FAIL"
        return ToolResult(
            output=(
                f"Recorded {kind} evidence for {entry['criterion_id']} "
                f"({status_label}): {entry['summary']}"
            ),
            is_error=False,
            metadata=entry,
        )
