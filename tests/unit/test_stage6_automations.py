"""Unit tests for Stage 6 Block B: Automations, OS Sandbox Security Gate, Triage Inbox, and RPC."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    WorktreeManager,
)
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    ExecutionTrustMode,
    RpcRequest,
    TokenUsage,
)
from codex_server import (
    AutomationScheduler,
    AutomationSecurityError,
    AutomationTask,
    CodexAppServer,
    TriageItem,
    compute_next_run,
)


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
    (repo / "README.md").write_text("# Automation Repo\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    return repo


def _make_engine(
    tmp_path: Path,
    *,
    trust_mode: ExecutionTrustMode = ExecutionTrustMode.OS_SANDBOXED,
    scripted_responses: list[list[ModelChunk]] | None = None,
) -> CodexEngine:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    provider = FakeModelProvider(scripted_responses=scripted_responses)
    cfg = CodexConfig(execution_trust_mode=trust_mode)
    return CodexEngine(provider=provider, store=store, config=cfg)


# ---------------------------------------------------------------------------
# Schedule calculation tests (RRULE + 5-field cron)
# ---------------------------------------------------------------------------


def test_compute_next_run_rrule_variants() -> None:
    anchor = datetime(2026, 6, 15, 10, 0, 0, tzinfo=UTC)

    assert compute_next_run("FREQ=MINUTELY;INTERVAL=10", after=anchor) == datetime(
        2026, 6, 15, 10, 10, 0, tzinfo=UTC
    )
    assert compute_next_run("FREQ=HOURLY;INTERVAL=2", after=anchor) == datetime(
        2026, 6, 15, 12, 0, 0, tzinfo=UTC
    )
    assert compute_next_run("FREQ=DAILY;INTERVAL=1", after=anchor) == datetime(
        2026, 6, 16, 10, 0, 0, tzinfo=UTC
    )
    assert compute_next_run("FREQ=WEEKLY;INTERVAL=1", after=anchor) == datetime(
        2026, 6, 22, 10, 0, 0, tzinfo=UTC
    )
    assert compute_next_run("RRULE:FREQ=HOURLY", after=anchor) == datetime(
        2026, 6, 15, 11, 0, 0, tzinfo=UTC
    )


def test_compute_next_run_cron_variants() -> None:
    # */15 * * * * mid-interval, boundary, and hour rollover
    assert compute_next_run(
        "*/15 * * * *",
        after=datetime(2026, 6, 15, 10, 7, 30, tzinfo=UTC),
    ) == datetime(2026, 6, 15, 10, 15, 0, tzinfo=UTC)

    assert compute_next_run(
        "*/15 * * * *",
        after=datetime(2026, 6, 15, 10, 15, 0, tzinfo=UTC),
    ) == datetime(2026, 6, 15, 10, 30, 0, tzinfo=UTC)

    assert compute_next_run(
        "*/15 * * * *",
        after=datetime(2026, 6, 15, 10, 45, 0, tzinfo=UTC),
    ) == datetime(2026, 6, 15, 11, 0, 0, tzinfo=UTC)

    # 30 9 * * * before, exact, and after target time
    assert compute_next_run(
        "30 9 * * *",
        after=datetime(2026, 6, 15, 8, 0, 0, tzinfo=UTC),
    ) == datetime(2026, 6, 15, 9, 30, 0, tzinfo=UTC)

    assert compute_next_run(
        "30 9 * * *",
        after=datetime(2026, 6, 15, 9, 30, 0, tzinfo=UTC),
    ) == datetime(2026, 6, 16, 9, 30, 0, tzinfo=UTC)

    assert compute_next_run(
        "30 9 * * *",
        after=datetime(2026, 6, 15, 14, 0, 0, tzinfo=UTC),
    ) == datetime(2026, 6, 16, 9, 30, 0, tzinfo=UTC)


@pytest.mark.parametrize(
    "bad_schedule",
    [
        "",
        "   ",
        "not a schedule",
        "FREQ=MONTHLY;INTERVAL=1",
        "FREQ=DAILY;INTERVAL=0",
        "FREQ=DAILY;INTERVAL=-3",
        "FREQ=DAILY;INTERVAL=abc",
        "FREQ=DAILY;BYDAY=MO",
        "INTERVAL=2",
        "*/0 * * * *",
        "*/60 * * * *",
        "60 9 * * *",
        "30 24 * * *",
        "0 9 1 * *",
        "0 9 * 1 *",
        "0 9 * * 1",
        "*/15 * * *",
    ],
)
def test_compute_next_run_rejects_invalid_schedules(bad_schedule: str) -> None:
    with pytest.raises(ValueError):
        compute_next_run(bad_schedule, after=datetime(2026, 6, 15, 10, 0, 0, tzinfo=UTC))


# ---------------------------------------------------------------------------
# Security DoD tests (fail-closed OS sandbox enforcement)
# ---------------------------------------------------------------------------


async def test_security_gate_blocks_trusted_local_dev_and_unavailable_sandbox(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    engine = _make_engine(tmp_path, trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV)

    # 1) TRUSTED_LOCAL_DEV must fail-closed even if sandbox_checker returns True
    dev_scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "auto_dev",
        trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV,
        sandbox_checker=lambda: True,
    )
    dev_task = dev_scheduler.create_task(
        name="Blocked Dev Task",
        prompt="Summarize repo",
        cwd=str(workspace),
        schedule_rrule="FREQ=HOURLY;INTERVAL=1",
    )
    with pytest.raises(AutomationSecurityError):
        await dev_scheduler.run_task_now(dev_task.id)
    assert dev_scheduler.list_triage() == []

    # 2) OS_SANDBOXED with unavailable OS sandbox must ALSO fail-closed
    no_sandbox_scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "auto_no_sandbox",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_checker=lambda: False,
    )
    sb_task = no_sandbox_scheduler.create_task(
        name="Blocked No Sandbox Task",
        prompt="Summarize repo",
        cwd=str(workspace),
        schedule_rrule="FREQ=DAILY;INTERVAL=1",
    )
    with pytest.raises(AutomationSecurityError):
        await no_sandbox_scheduler.run_task_now(sb_task.id)
    assert no_sandbox_scheduler.list_triage() == []
    assert await engine.list_threads() == []


# ---------------------------------------------------------------------------
# Full execution in isolated git worktree + Triage Inbox + tick()
# ---------------------------------------------------------------------------


async def test_automation_full_run_in_worktree_triage_and_tick(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    long_reply = "A" * 620
    engine = _make_engine(
        tmp_path,
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        scripted_responses=[
            [
                ModelChunk(text_delta=long_reply),
                ModelChunk(
                    usage=TokenUsage(input_tokens=10, output_tokens=20),
                    finish_reason="stop",
                ),
            ],
            [
                ModelChunk(text_delta="Scheduled tick completed cleanly."),
                ModelChunk(
                    usage=TokenUsage(input_tokens=5, output_tokens=8),
                    finish_reason="stop",
                ),
            ],
        ],
    )
    wt_manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    storage_dir = tmp_path / "automations"

    scheduler = AutomationScheduler(
        engine,
        storage_dir=storage_dir,
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        worktree_manager=wt_manager,
        sandbox_checker=lambda: True,
    )

    task = scheduler.create_task(
        name="Nightly Audit",
        prompt="Audit repository health",
        cwd=str(repo),
        schedule_rrule="FREQ=HOURLY;INTERVAL=2",
        use_worktree=True,
    )
    assert isinstance(task, AutomationTask)
    assert task.enabled is True
    assert task.next_run_at is not None

    # Execute immediately inside an isolated git worktree
    triage = await scheduler.run_task_now(task.id)
    assert isinstance(triage, TriageItem)
    assert triage.task_id == task.id
    assert triage.task_name == "Nightly Audit"
    assert triage.status == "completed"
    assert len(triage.summary) == 500
    assert triage.summary == "A" * 500
    assert triage.acknowledged is False
    assert triage.worktree_path is not None

    wt_path = Path(triage.worktree_path).resolve()
    assert wt_path.is_dir()
    assert wt_path != repo.resolve()
    assert wt_path.is_relative_to(wt_manager.worktrees_dir)

    # Verify thread ran inside the worktree with ApprovalPolicy.NEVER
    thread = await engine.store.get_thread(triage.thread_id)
    assert thread is not None
    assert Path(thread.cwd).resolve() == wt_path
    assert engine._thread_approval_policies[thread.id] == ApprovalPolicy.NEVER

    # Verify atomic persistence & reload
    assert (storage_dir / "tasks.json").is_file()
    assert (storage_dir / "triage.json").is_file()

    # Acknowledge triage item
    acked = scheduler.acknowledge_triage(triage.id)
    assert acked.acknowledged is True
    assert scheduler.list_triage(unacknowledged_only=True) == []
    assert len(scheduler.list_triage(unacknowledged_only=False)) == 1

    # Disabled tasks are skipped by tick()
    scheduler.set_enabled(task.id, False)
    far_future = datetime.now(UTC) + timedelta(hours=5)
    assert await scheduler.tick(now=far_future) == []

    # Re-enable and tick() runs due task and advances next_run_at
    scheduler.set_enabled(task.id, True)
    tick_items = await scheduler.tick(now=far_future)
    assert len(tick_items) == 1
    assert tick_items[0].summary == "Scheduled tick completed cleanly."
    assert tick_items[0].worktree_path is not None
    assert Path(tick_items[0].worktree_path).resolve() != wt_path

    # Second tick at the same timestamp does not re-run because next_run_at moved forward
    assert await scheduler.tick(now=far_future) == []

    # Reload into a brand-new scheduler instance to verify persistence roundtrip
    reloaded = AutomationScheduler(
        engine,
        storage_dir=storage_dir,
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        worktree_manager=wt_manager,
        sandbox_checker=lambda: True,
    )
    reloaded_tasks = reloaded.list_tasks()
    assert len(reloaded_tasks) == 1
    assert reloaded_tasks[0].id == task.id
    assert reloaded_tasks[0].last_run_at is not None
    assert len(reloaded.list_triage()) == 2
    assert len(reloaded.list_triage(unacknowledged_only=True)) == 1


# ---------------------------------------------------------------------------
# JSON-RPC automations/* roundtrip through CodexAppServer
# ---------------------------------------------------------------------------


async def test_json_rpc_automations_roundtrip(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path / "rpc_repo")
    engine = _make_engine(tmp_path, trust_mode=ExecutionTrustMode.OS_SANDBOXED)
    scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "rpc_automations",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        worktree_manager=WorktreeManager(worktrees_dir=tmp_path / "rpc_worktrees"),
        sandbox_checker=lambda: True,
    )
    server = CodexAppServer(engine=engine, automations=scheduler)
    assert server.automations is scheduler

    # 1) automations/create
    create_resp = await server.handle_request(
        RpcRequest(
            id="c_1",
            method="automations/create",
            params={
                "name": "RPC Daily Check",
                "prompt": "Check status",
                "cwd": str(repo),
                "schedule_rrule": "30 9 * * *",
                "use_worktree": True,
            },
        )
    )
    assert not create_resp.is_error
    task_data = create_resp.result["task"]
    task_id = task_data["id"]
    assert task_data["name"] == "RPC Daily Check"

    # 2) automations/list
    list_resp = await server.handle_request(
        RpcRequest(id="c_2", method="automations/list", params={})
    )
    assert not list_resp.is_error
    assert len(list_resp.result["tasks"]) == 1
    assert list_resp.result["tasks"][0]["id"] == task_id

    # 3) automations/run
    run_resp = await server.handle_request(
        RpcRequest(id="c_3", method="automations/run", params={"task_id": task_id})
    )
    assert not run_resp.is_error
    triage_data = run_resp.result["triage"]
    triage_id = triage_data["id"]
    assert triage_data["task_id"] == task_id
    assert triage_data["status"] == "completed"
    assert "Fake response to: Check status" in triage_data["summary"]
    assert triage_data["worktree_path"] is not None

    # 4) automations/triage/list
    triage_list_resp = await server.handle_request(
        RpcRequest(
            id="c_4",
            method="automations/triage/list",
            params={"unacknowledged_only": True},
        )
    )
    assert not triage_list_resp.is_error
    assert len(triage_list_resp.result["items"]) == 1
    assert triage_list_resp.result["items"][0]["id"] == triage_id

    # 5) automations/triage/ack
    ack_resp = await server.handle_request(
        RpcRequest(
            id="c_5",
            method="automations/triage/ack",
            params={"item_id": triage_id},
        )
    )
    assert not ack_resp.is_error
    assert ack_resp.result["item"]["acknowledged"] is True

    triage_unacked_resp = await server.handle_request(
        RpcRequest(
            id="c_6",
            method="automations/triage/list",
            params={"unacknowledged_only": True},
        )
    )
    assert not triage_unacked_resp.is_error
    assert triage_unacked_resp.result["items"] == []

    # 6) automations/delete
    del_resp = await server.handle_request(
        RpcRequest(id="c_7", method="automations/delete", params={"task_id": task_id})
    )
    assert not del_resp.is_error
    assert del_resp.result["deleted"] is True

    list_after_del = await server.handle_request(
        RpcRequest(id="c_8", method="automations/list", params={})
    )
    assert not list_after_del.is_error
    assert list_after_del.result["tasks"] == []

    # 7) Default TRUSTED_LOCAL_DEV server returns JSON-RPC security error on automations/run
    dev_engine = _make_engine(
        tmp_path / "dev_rpc",
        trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV,
    )
    dev_server = CodexAppServer(
        engine=dev_engine,
        automations=AutomationScheduler(
            dev_engine,
            storage_dir=tmp_path / "dev_rpc_automations",
            trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV,
        ),
    )
    dev_create = await dev_server.handle_request(
        RpcRequest(
            id="c_9",
            method="automations/create",
            params={
                "name": "Unsafe Dev Task",
                "prompt": "Should fail",
                "cwd": str(repo),
                "schedule_rrule": "FREQ=DAILY;INTERVAL=1",
            },
        )
    )
    assert not dev_create.is_error
    dev_run = await dev_server.handle_request(
        RpcRequest(
            id="c_10",
            method="automations/run",
            params={"task_id": dev_create.result["task"]["id"]},
        )
    )
    assert dev_run.is_error
    assert dev_run.error is not None
    assert dev_run.error.code == -32003
