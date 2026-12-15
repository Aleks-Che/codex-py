"""Unit tests for durable WorkflowStore and workflow metadata tools."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from codex_core.tools import ToolRegistry
from codex_core.workflow_store import (
    RecordEvidenceTool,
    UpdatePlanTool,
    UpdateProgressTool,
    WorkflowStore,
)
from codex_protocol.items import (
    EvaluationVerdict,
    MilestoneStatus,
    ReviewIssue,
    WorkflowCheckpointRecord,
    WorkflowConfig,
    WorkflowContextStrategy,
    WorkflowMilestone,
    WorkflowPhase,
    WorkflowState,
    WorkflowTerminalStatus,
)


def _sample_state(thread_id: str = "thr_wf_001") -> WorkflowState:
    return WorkflowState(
        workflow_id="wf_abc123",
        thread_id=thread_id,
        goal="Build durable workflow persistence layer",
        spec_markdown="# Target Specification\n\nPersist workflow artifacts safely.",
        phase=WorkflowPhase.EXECUTING,
        terminal_status=WorkflowTerminalStatus.IN_PROGRESS,
        config=WorkflowConfig(
            context_strategy=WorkflowContextStrategy.RALPH_LOOP,
            max_iterations=8,
            acceptance_criteria=[
                "All workflow artifacts persist atomically",
                "AC-002: Plan tool blocks milestone deletion",
            ],
        ),
        milestones=[
            WorkflowMilestone(
                id="M1",
                title="Implement WorkflowStore",
                description="Atomic persistence for all workflow files",
                acceptance_criteria=["AC-001"],
                verify_commands=["uv run pytest tests/unit/test_workflow_store.py"],
                status=MilestoneStatus.PASSED,
                passes=True,
                checkpoint_ref="ckpt_001",
                score=96.0,
                notes="Verified with unit tests.",
            ),
            WorkflowMilestone(
                id="M2",
                title="Implement metadata tools",
                description="Plan, progress, and evidence tools",
                acceptance_criteria=["AC-002"],
                verify_commands=["uv run ruff check packages tests"],
                status=MilestoneStatus.IN_PROGRESS,
                passes=False,
                notes="Implementing quality gate checks.",
            ),
        ],
        current_milestone_id="M2",
        iteration=3,
        reviews=[
            EvaluationVerdict(
                iteration=2,
                verdict="NEEDS_WORK",
                score=78.5,
                summary="Almost ready, one edge case remains.",
                issues=[
                    ReviewIssue(
                        id="ISS-1",
                        severity="major",
                        criterion="AC-002",
                        problem="Missing collision suffix test for reference attachments.",
                        expected="Duplicate attachment names receive _1, _2 suffixes.",
                        actual="Only single attachment was tested.",
                        verification="Run test_attach_reference_collision",
                    )
                ],
                evidence_checked=["pytest"],
                evaluator_provider="openai",
                evaluator_model="gpt-5",
            )
        ],
        checkpoints=[
            WorkflowCheckpointRecord(
                checkpoint_id="ckpt_001",
                iteration=1,
                milestone_id="M1",
                score=96.0,
                summary="M1 complete",
            )
        ],
        final_report="# Final Report\n\nAll milestones completed successfully.",
    )


def test_full_round_trip_persistence(tmp_path: Path) -> None:
    store = WorkflowStore(root_dir=tmp_path / "workflows")
    state = _sample_state("thr_roundtrip")

    state_path = store.save_state(state)
    assert state_path.is_file()
    assert state_path.name == "STATE.json"

    wdir = store.workflow_dir("thr_roundtrip")
    assert (wdir / "SPEC.md").is_file()
    assert (wdir / "ACCEPTANCE.md").is_file()
    assert (wdir / "PLAN.json").is_file()
    assert (wdir / "REVIEW.json").is_file()
    assert (wdir / "FINAL_REPORT.md").is_file()

    # No leftover atomic temp files
    assert not list(wdir.glob("*.tmp"))

    loaded_state = store.load_state("thr_roundtrip")
    assert loaded_state is not None
    assert loaded_state.workflow_id == state.workflow_id
    assert loaded_state.goal == state.goal
    assert loaded_state.phase == WorkflowPhase.EXECUTING
    assert loaded_state.iteration == 3
    assert len(loaded_state.milestones) == 2
    assert len(loaded_state.reviews) == 1
    assert len(loaded_state.checkpoints) == 1

    loaded_plan = store.load_plan("thr_roundtrip")
    assert [m.id for m in loaded_plan] == ["M1", "M2"]
    assert loaded_plan[0].passes is True
    assert loaded_plan[1].status == MilestoneStatus.IN_PROGRESS

    loaded_reviews = store.load_reviews("thr_roundtrip")
    assert len(loaded_reviews) == 1
    assert loaded_reviews[0].verdict == "NEEDS_WORK"
    assert loaded_reviews[0].issues[0].id == "ISS-1"

    assert "Persist workflow artifacts safely." in store.load_spec("thr_roundtrip")
    acceptance = store.load_acceptance("thr_roundtrip")
    assert "AC-001: All workflow artifacts persist atomically" in acceptance
    assert "AC-002: Plan tool blocks milestone deletion" in acceptance
    assert "AC-002: AC-002" not in acceptance

    progress_md = "# Workflow Progress\n\n## Done\n- M1\n"
    store.save_progress("thr_roundtrip", progress_md)
    assert store.load_progress("thr_roundtrip") == progress_md

    assert "All milestones completed successfully." in store.load_final_report("thr_roundtrip")

    # Independent spec update preserves explicit acceptance criteria formatting
    store.save_spec("thr_roundtrip", "# Updated Spec\n", ["Zero warnings", "100% pass"])
    assert store.load_spec("thr_roundtrip") == "# Updated Spec\n"
    updated_ac = store.load_acceptance("thr_roundtrip")
    assert "- AC-001: Zero warnings" in updated_ac
    assert "- AC-002: 100% pass" in updated_ac

    # Missing thread returns empty defaults safely
    assert store.load_state("thr_missing") is None
    assert store.load_plan("thr_missing") == []
    assert store.load_reviews("thr_missing") == []
    assert store.load_spec("thr_missing") == ""
    assert store.load_progress("thr_missing") == ""
    assert store.load_evidence("thr_missing") == []


def test_attach_reference_collision_and_artifacts(tmp_path: Path) -> None:
    store = WorkflowStore(root_dir=tmp_path / "workflows")
    tid = "thr_assets"

    src_dir_a = tmp_path / "src_a"
    src_dir_b = tmp_path / "src_b"
    src_dir_c = tmp_path / "src_c"
    for d in (src_dir_a, src_dir_b, src_dir_c):
        d.mkdir()

    ref_a = src_dir_a / "mockup.png"
    ref_b = src_dir_b / "mockup.png"
    ref_c = src_dir_c / "mockup.png"
    ref_a.write_bytes(b"\x89PNG-first")
    ref_b.write_bytes(b"\x89PNG-second")
    ref_c.write_bytes(b"\x89PNG-third")

    dst_a = store.attach_reference(tid, ref_a)
    dst_b = store.attach_reference(tid, str(ref_b))
    dst_c = store.attach_reference(tid, ref_c)

    assert dst_a.name == "mockup.png"
    assert dst_b.name == "mockup_1.png"
    assert dst_c.name == "mockup_2.png"
    assert dst_a.read_bytes() == b"\x89PNG-first"
    assert dst_b.read_bytes() == b"\x89PNG-second"
    assert dst_c.read_bytes() == b"\x89PNG-third"

    listed_refs = store.list_references(tid)
    assert [p.name for p in listed_refs] == ["mockup.png", "mockup_1.png", "mockup_2.png"]

    with pytest.raises(FileNotFoundError):
        store.attach_reference(tid, tmp_path / "does_not_exist.png")

    art_txt = store.record_artifact(tid, "qa_console.log", "OK: 12 passed\n")
    art_bin = store.record_artifact(tid, "screenshots/home.png", b"\x89PNG\r\n\x1a\n")
    assert art_txt.read_text(encoding="utf-8") == "OK: 12 passed\n"
    assert art_bin.read_bytes() == b"\x89PNG\r\n\x1a\n"

    artifacts = store.list_artifacts(tid)
    assert len(artifacts) == 2
    assert {p.name for p in artifacts} == {"qa_console.log", "home.png"}

    # Path traversal in artifact filename or thread_id is rejected
    with pytest.raises(ValueError):
        store.record_artifact(tid, "../escape.txt", "nope")
    with pytest.raises(ValueError):
        store.workflow_dir("../bad_thread")


def test_build_moim_context_and_cold_start_handoff(tmp_path: Path) -> None:
    store = WorkflowStore(root_dir=tmp_path / "workflows")
    tid = "thr_handoff"
    state = _sample_state(tid)
    store.save_state(state)
    store.save_progress(
        tid,
        "# Workflow Progress\n\n## Done\n- Implemented WorkflowStore\n\n"
        "## In Progress\n- Writing metadata tools\n\n## Next\n- Run pytest\n\n"
        "## Decisions\n- Use os.replace for atomic writes\n\n## Notes\n- Ready for M2\n",
    )

    ref_file = tmp_path / "design_spec.md"
    ref_file.write_text("Reference spec content", encoding="utf-8")
    store.attach_reference(tid, ref_file)

    moim = store.build_moim_context(tid)
    assert moim.startswith("<workflow-context>")
    assert moim.endswith("</workflow-context>")
    assert "Build durable workflow persistence layer" in moim
    assert "Phase: executing" in moim
    assert "Strategy: ralph_loop" in moim
    assert "3 / 8" in moim
    assert "- [x] M1: Implement WorkflowStore" in moim
    assert "- [ ] M2: Implement metadata tools" in moim
    assert "ISS-1" in moim
    assert "Missing collision suffix test for reference attachments." in moim
    assert "design_spec.md" in moim

    handoff = store.build_cold_start_handoff(tid, milestone_id="M2")
    assert "# Workflow Cold-Start Handoff" in handoff
    assert "Build durable workflow persistence layer" in handoff
    assert "Persist workflow artifacts safely." in handoff
    assert "AC-001: All workflow artifacts persist atomically" in handoff
    assert ">>> TARGET MILESTONE: M2: Implement metadata tools" in handoff
    assert "### Active Milestone Focus (M2)" in handoff
    assert "Implemented WorkflowStore" in handoff
    assert "ISS-1" in handoff
    assert "design_spec.md" in handoff

    assert store.build_moim_context("thr_empty") == ""
    assert store.build_cold_start_handoff("thr_empty") == ""


@pytest.mark.asyncio
async def test_update_plan_and_record_evidence_guards(tmp_path: Path) -> None:
    store = WorkflowStore(root_dir=tmp_path / "workflows")
    tid = "thr_plan_guard"
    state = _sample_state(tid)
    store.save_state(state)

    plan_tool = UpdatePlanTool(store, lambda: tid)
    evidence_tool = RecordEvidenceTool(store, lambda: tid)

    registry = ToolRegistry()
    registry.register(plan_tool)
    registry.register(evidence_tool)
    assert registry.is_mutating("update_plan") is False
    assert registry.is_mutating("record_evidence") is False

    # 1. Deleting an existing milestone via milestones list is forbidden
    del_res = await plan_tool.execute(
        {"milestones": [{"id": "M1", "notes": "Trying to drop M2"}]},
        cwd=tmp_path,
    )
    assert del_res.is_error is True
    assert "Cannot delete existing milestone(s): M2" in del_res.output

    # 2. Mutating locked acceptance_criteria on an existing milestone is forbidden
    ac_res = await plan_tool.execute(
        {
            "milestone_id": "M2",
            "acceptance_criteria": ["AC-999-tampered"],
        },
        cwd=tmp_path,
    )
    assert ac_res.is_error is True
    assert "locked acceptance_criteria" in ac_res.output

    # 3. Setting passes=True with NO evidence is rejected
    pass_no_ev = await plan_tool.execute(
        {"milestone_id": "M2", "status": "passed", "passes": True},
        cwd=tmp_path,
    )
    assert pass_no_ev.is_error is True
    assert "record_evidence" in pass_no_ev.output

    # 4. Recording FAILING evidence still does NOT unlock passes=True
    fail_ev = await evidence_tool.execute(
        {
            "criterion_id": "AC-002",
            "kind": "test",
            "summary": "1 test failed",
            "passed": False,
        },
        cwd=tmp_path,
    )
    assert fail_ev.is_error is False
    pass_after_fail = await plan_tool.execute(
        {"milestone_id": "M2", "passes": True},
        cwd=tmp_path,
    )
    assert pass_after_fail.is_error is True

    # 5. Recording PASSING evidence unlocks passes=True!
    ok_ev = await evidence_tool.execute(
        {
            "criterion_id": "AC-002",
            "kind": "test",
            "summary": "uv run pytest tests/unit/test_workflow_store.py passed",
            "artifact_path": "ARTIFACTS/pytest.log",
            "passed": True,
        },
        cwd=tmp_path,
    )
    assert ok_ev.is_error is False

    stored_evidence = store.load_evidence(tid)
    assert len(stored_evidence) == 2
    assert stored_evidence[-1]["criterion_id"] == "AC-002"
    assert stored_evidence[-1]["kind"] == "test"
    assert stored_evidence[-1]["passed"] is True

    pass_ok = await plan_tool.execute(
        {
            "milestone_id": "M2",
            "status": "passed",
            "passes": True,
            "checkpoint_ref": "ckpt_002",
            "notes": "Verified via pytest",
        },
        cwd=tmp_path,
    )
    assert pass_ok.is_error is False

    # 6. Adding a new milestone M3 while preserving M1 & M2 succeeds
    add_res = await plan_tool.execute(
        {
            "milestone_id": "M3",
            "title": "Add evaluator integration",
            "acceptance_criteria": ["AC-003"],
            "status": "pending",
        },
        cwd=tmp_path,
    )
    assert add_res.is_error is False

    plan = store.load_plan(tid)
    assert [m.id for m in plan] == ["M1", "M2", "M3"]
    assert plan[1].passes is True
    assert plan[1].checkpoint_ref == "ckpt_002"

    # STATE.json is synchronized too
    synced_state = store.load_state(tid)
    assert synced_state is not None
    assert [m.id for m in synced_state.milestones] == ["M1", "M2", "M3"]
    assert synced_state.milestones[1].passes is True

    # 7. Orchestrator allow_pass_override bypasses evidence gate when explicitly enabled
    store.clear_evidence(tid)
    assert store.load_evidence(tid) == []
    override_tool = UpdatePlanTool(store, lambda: tid, allow_pass_override=True)
    override_res = await override_tool.execute(
        {"milestone_id": "M3", "status": "passed", "passes": True},
        cwd=tmp_path,
    )
    assert override_res.is_error is False
    assert store.load_plan(tid)[2].passes is True


@pytest.mark.asyncio
async def test_update_progress_tool_writes_five_sections(tmp_path: Path) -> None:
    store = WorkflowStore(root_dir=tmp_path / "workflows")
    tid = "thr_progress"
    tool = UpdateProgressTool(store, lambda: tid)

    registry = ToolRegistry()
    registry.register(tool)
    assert registry.is_mutating("update_progress") is False

    res = await tool.execute(
        {
            "done": ["Created WorkflowStore", "Added atomic JSON persistence"],
            "in_progress": ["Adding Ralph Loop handoff builder"],
            "next_steps": ["Wire tools into CodexEngine"],
            "decisions": ["Store workflow files under ~/.codex-py/workflows/<thread_id>/"],
            "notes": ["Windows os.replace tested cleanly"],
        },
        cwd=tmp_path,
    )
    assert res.is_error is False
    assert res.metadata["counts"]["done"] == 2

    content = store.load_progress(tid)
    assert "## Done" in content
    assert "## In Progress" in content
    assert "## Next" in content
    assert "## Decisions" in content
    assert "## Notes" in content
    assert "- Created WorkflowStore" in content
    assert "- Adding Ralph Loop handoff builder" in content
    assert "- Wire tools into CodexEngine" in content
    assert "- Store workflow files under ~/.codex-py/workflows/<thread_id>/" in content
    assert "- Windows os.replace tested cleanly" in content

    # Verify raw PLAN.json is valid pretty-printed JSON
    store.save_plan(tid, [WorkflowMilestone(id="M1", title="Init")])
    raw_plan_text = (store.workflow_dir(tid) / "PLAN.json").read_text(encoding="utf-8")
    parsed_plan = json.loads(raw_plan_text)
    assert isinstance(parsed_plan, list)
    assert parsed_plan[0]["id"] == "M1"
