"""Unit tests for CodexEngine retention pruning and Wave C1 top-level exports."""

from __future__ import annotations

import asyncio
import json
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import codex_core
from codex_core import (
    CodexEngine,
    JsonlRolloutStore,
    ManagedSandboxProxy,
    ModelChunk,
    NamedPipeProxyBridge,
    PruneReport,
    SandboxProxyEndpoint,
    SqliteThreadIndex,
    WindowsNamedPipeProxyBridge,
    build_named_pipe_sddl,
    build_uds_proxy_shim_code,
    grant_permission_path,
    list_permission_paths,
    revoke_permission_path,
    validate_grantable_path,
    validate_windows_sid,
)
from codex_core.engine import _CURRENT_THREAD_ID
from codex_core.permissions import resolve_permission_profile
from codex_protocol import (
    CodexConfig,
    ExecutionTrustMode,
    PermissionProfile,
    ProviderCapabilities,
    SandboxMode,
    TextInput,
    ThreadStartedEvent,
    TurnCompletedEvent,
    TurnStatus,
)


class _StaticProvider:
    """Minimal deterministic ModelProvider for engine retention tests."""

    name = "static"
    capabilities = ProviderCapabilities(streaming_tools=True)

    def __init__(self, reply: str = "ok") -> None:
        self._reply = reply

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        yield ModelChunk(text_delta=self._reply, finish_reason="stop")


class _BlockingProvider:
    """Provider that blocks mid-turn until released so active-turn protection can be verified."""

    name = "blocking"
    capabilities = ProviderCapabilities(streaming_tools=True)

    def __init__(self) -> None:
        self.started = asyncio.Event()
        self.release = asyncio.Event()

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        self.started.set()
        await self.release.wait()
        yield ModelChunk(text_delta="finished after release", finish_reason="stop")


def _backdate_rollout_file(path: Path, timestamp: datetime) -> None:
    """Rewrite event timestamps and mtime on a rollout JSONL file for retention testing."""
    iso = timestamp.astimezone(UTC).isoformat()
    rewritten: list[str] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        payload = json.loads(raw_line)
        payload["timestamp"] = iso
        if isinstance(payload.get("thread"), dict):
            payload["thread"]["created_at"] = iso
            payload["thread"]["updated_at"] = iso
        rewritten.append(json.dumps(payload, ensure_ascii=False, separators=(",", ":")))
    path.write_text("\n".join(rewritten) + "\n", encoding="utf-8")
    epoch = timestamp.astimezone(UTC).timestamp()
    os.utime(path, (epoch, epoch))


def _make_engine(
    tmp_path: Path,
    *,
    provider: Any = None,
    config: CodexConfig | None = None,
) -> tuple[CodexEngine, JsonlRolloutStore, SqliteThreadIndex]:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    index = SqliteThreadIndex(db_path=tmp_path / "state.sqlite")
    engine = CodexEngine(
        provider=provider if provider is not None else _StaticProvider(),
        store=store,
        index=index,
        config=config if config is not None else CodexConfig(),
        enable_subagents=False,
    )
    return engine, store, index


def test_codex_core_exports_wave_c1_symbols() -> None:
    expected = {
        "PruneReport": PruneReport,
        "validate_grantable_path": validate_grantable_path,
        "grant_permission_path": grant_permission_path,
        "revoke_permission_path": revoke_permission_path,
        "list_permission_paths": list_permission_paths,
        "ManagedSandboxProxy": ManagedSandboxProxy,
        "SandboxProxyEndpoint": SandboxProxyEndpoint,
        "NamedPipeProxyBridge": NamedPipeProxyBridge,
        "WindowsNamedPipeProxyBridge": WindowsNamedPipeProxyBridge,
        "build_uds_proxy_shim_code": build_uds_proxy_shim_code,
        "build_named_pipe_sddl": build_named_pipe_sddl,
        "validate_windows_sid": validate_windows_sid,
    }
    for name, symbol in expected.items():
        assert name in codex_core.__all__
        assert getattr(codex_core, name) is symbol


async def test_apply_retention_policy_disabled_by_default(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(tmp_path)

    old_thread = await engine.start_thread(cwd=str(workspace), title="Ancient session")
    _backdate_rollout_file(
        store.rollout_path(old_thread.id),
        datetime.now(UTC) - timedelta(days=365),
    )

    result = await engine.apply_retention_policy_if_configured()

    assert result is None
    assert store.rollout_path(old_thread.id).exists()
    assert await index.get_thread(old_thread.id) is not None


async def test_prune_threads_by_retention_days_deletes_rollout_index_and_memory(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(
        tmp_path,
        provider=_StaticProvider(reply="unique_prune_reply_token"),
    )

    old_thread = await engine.start_thread(cwd=str(workspace), title="Legacy alpha")
    await engine.run_turn(
        thread_id=old_thread.id,
        inputs=[TextInput(text="findable_old_quantum_needle")],
    )
    fresh_thread = await engine.start_thread(cwd=str(workspace), title="Recent beta")
    await engine.run_turn(
        thread_id=fresh_thread.id,
        inputs=[TextInput(text="findable_fresh_nebula_needle")],
    )

    # Confirm both threads are searchable in FTS5 before pruning.
    assert [t.id for t in await index.list_threads(query="findable_old_quantum_needle")] == [
        old_thread.id
    ]
    assert [t.id for t in await index.list_threads(query="findable_fresh_nebula_needle")] == [
        fresh_thread.id
    ]

    _backdate_rollout_file(
        store.rollout_path(old_thread.id),
        datetime.now(UTC) - timedelta(days=10),
    )

    report = await engine.prune_threads(retention_days=7)

    assert isinstance(report, PruneReport)
    assert report.dry_run is False
    assert report.pruned_thread_ids == [old_thread.id]
    assert report.skipped_active_ids == []
    assert report.freed_bytes > 0

    # Deleted from rollout store, SQLite metadata + FTS5 index, and engine in-memory caches.
    assert not store.rollout_path(old_thread.id).exists()
    assert await store.get_thread(old_thread.id) is None
    assert await index.get_thread(old_thread.id) is None
    assert await index.list_threads(query="findable_old_quantum_needle") == []
    assert old_thread.id not in engine._seq
    assert old_thread.id not in engine._thread_configs
    assert old_thread.id not in engine._thread_approval_policies
    assert old_thread.id not in engine._thread_messages
    assert old_thread.id not in engine._thread_last_usage

    # Fresh thread remains intact everywhere.
    assert store.rollout_path(fresh_thread.id).exists()
    assert [t.id for t in await index.list_threads(query="findable_fresh_nebula_needle")] == [
        fresh_thread.id
    ]
    assert fresh_thread.id in engine._seq


async def test_prune_threads_dry_run_leaves_rollout_and_sqlite_untouched(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(tmp_path)

    older = await engine.start_thread(cwd=str(workspace), title="Older thread")
    _backdate_rollout_file(
        store.rollout_path(older.id),
        datetime.now(UTC) - timedelta(hours=2),
    )
    newer = await engine.start_thread(cwd=str(workspace), title="Newer thread")

    older_size = store.rollout_path(older.id).stat().st_size

    report = await engine.prune_threads(max_sessions=1, dry_run=True)

    assert report.dry_run is True
    assert report.pruned_thread_ids == [older.id]
    assert report.skipped_active_ids == []
    assert report.freed_bytes == older_size

    # Both rollout files, SQLite rows, and engine caches remain untouched.
    assert store.rollout_path(older.id).exists()
    assert store.rollout_path(newer.id).exists()
    assert await index.get_thread(older.id) is not None
    assert await index.get_thread(newer.id) is not None
    assert older.id in engine._seq
    assert newer.id in engine._seq


async def test_prune_threads_protects_active_in_flight_thread(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    provider = _BlockingProvider()
    engine, store, index = _make_engine(tmp_path, provider=provider)

    active_thread = await engine.start_thread(cwd=str(workspace), title="Active in-flight")
    turn_task = asyncio.create_task(
        engine.run_turn(
            thread_id=active_thread.id,
            inputs=[TextInput(text="still running")],
        )
    )
    try:
        await asyncio.wait_for(provider.started.wait(), timeout=5.0)
        # Create a strictly newer thread so active_thread is excess under max_sessions=1.
        await asyncio.sleep(0.02)
        newer_thread = await engine.start_thread(cwd=str(workspace), title="Newer idle")

        report = await engine.prune_threads(max_sessions=1)

        assert report.pruned_thread_ids == []
        assert report.skipped_active_ids == [active_thread.id]
        assert report.freed_bytes == 0
        assert store.rollout_path(active_thread.id).exists()
        assert await index.get_thread(active_thread.id) is not None
        assert store.rollout_path(newer_thread.id).exists()
    finally:
        provider.release.set()
        turn = await asyncio.wait_for(turn_task, timeout=5.0)
        assert turn.status == TurnStatus.COMPLETED


async def test_apply_retention_policy_when_configured_respects_archived_only(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    cfg = CodexConfig(
        session_retention_days=7,
        retention_archived_only=True,
    )
    engine, store, index = _make_engine(tmp_path, config=cfg)

    old_unarchived = await engine.start_thread(cwd=str(workspace), title="Old active-status")
    old_archived = await engine.start_thread(cwd=str(workspace), title="Old archived")
    await engine.archive_thread(old_archived.id, archived=True)

    ten_days_ago = datetime.now(UTC) - timedelta(days=10)
    _backdate_rollout_file(store.rollout_path(old_unarchived.id), ten_days_ago)
    _backdate_rollout_file(store.rollout_path(old_archived.id), ten_days_ago)

    report = await engine.apply_retention_policy_if_configured()

    assert report is not None
    assert report.pruned_thread_ids == [old_archived.id]
    assert not store.rollout_path(old_archived.id).exists()
    assert await index.get_thread(old_archived.id) is None
    assert store.rollout_path(old_unarchived.id).exists()
    assert await index.get_thread(old_unarchived.id) is not None


async def test_h11_prune_threads_protects_thread_paused_mid_start_turn_task(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(tmp_path, provider=_StaticProvider(reply="reply-ok"))

    starting_thread = await engine.start_thread(cwd=str(workspace), title="Starting thread")
    first_turn = await engine.run_turn(
        thread_id=starting_thread.id,
        inputs=[TextInput(text="initial history message")],
    )
    assert first_turn.status == TurnStatus.COMPLETED

    _backdate_rollout_file(
        store.rollout_path(starting_thread.id),
        datetime.now(UTC) - timedelta(hours=3),
    )
    newer_thread = await engine.start_thread(cwd=str(workspace), title="Newer thread")

    entered_get_thread = asyncio.Event()
    resume_get_thread = asyncio.Event()
    original_get_thread = store.get_thread

    async def _paused_get_thread(thread_id: str) -> Any:
        if thread_id == starting_thread.id and not entered_get_thread.is_set():
            entered_get_thread.set()
            await resume_get_thread.wait()
        return await original_get_thread(thread_id)

    store.get_thread = _paused_get_thread  # type: ignore[method-assign]

    start_coro = asyncio.create_task(
        engine.start_turn_task(
            thread_id=starting_thread.id,
            inputs=[TextInput(text="second turn prompt")],
        )
    )
    try:
        await asyncio.wait_for(entered_get_thread.wait(), timeout=5.0)
        # Turn has not yet registered in _active_turns, but must already be protected.
        assert not any(tid == starting_thread.id for tid, _ in engine._active_turns)
        assert engine._pending_turn_threads.get(starting_thread.id, 0) == 1

        report = await engine.prune_threads(max_sessions=1)

        assert report.pruned_thread_ids == []
        assert report.skipped_active_ids == [starting_thread.id]
        assert report.freed_bytes == 0
        assert store.rollout_path(starting_thread.id).exists()
        assert await index.get_thread(starting_thread.id) is not None
        assert store.rollout_path(newer_thread.id).exists()
    finally:
        resume_get_thread.set()

    _turn, exec_task = await asyncio.wait_for(start_coro, timeout=5.0)
    completed = await asyncio.wait_for(exec_task, timeout=5.0)
    assert completed.status == TurnStatus.COMPLETED
    assert starting_thread.id not in engine._pending_turn_threads

    # Original ThreadStartedEvent and prior turn history must survive intact.
    events = await store.read_events(starting_thread.id, after_seq=0)
    assert isinstance(events[0], ThreadStartedEvent)
    assert events[0].thread.id == starting_thread.id
    completed_events = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 2


async def test_h11_prune_threads_guard_catches_turn_starting_after_snapshot(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(tmp_path, provider=_StaticProvider(reply="guarded-ok"))

    raced_thread = await engine.start_thread(cwd=str(workspace), title="Raced thread")
    _backdate_rollout_file(
        store.rollout_path(raced_thread.id),
        datetime.now(UTC) - timedelta(hours=3),
    )
    await engine.start_thread(cwd=str(workspace), title="Newer thread")

    entered_get_thread = asyncio.Event()
    resume_get_thread = asyncio.Event()
    original_get_thread = store.get_thread
    original_reconstruct = store.reconstruct_thread
    start_task_holder: list[asyncio.Task[Any]] = []

    async def _paused_get_thread(thread_id: str) -> Any:
        if thread_id == raced_thread.id and not entered_get_thread.is_set():
            entered_get_thread.set()
            await resume_get_thread.wait()
        return await original_get_thread(thread_id)

    async def _interleaving_reconstruct(thread_id: str) -> Any:
        result = await original_reconstruct(thread_id)
        if thread_id == raced_thread.id and not start_task_holder:
            # Start a turn AFTER prune_threads already computed its initial active_ids snapshot.
            task = asyncio.create_task(
                engine.start_turn_task(
                    thread_id=raced_thread.id,
                    inputs=[TextInput(text="raced startup")],
                )
            )
            start_task_holder.append(task)
            await asyncio.wait_for(entered_get_thread.wait(), timeout=5.0)
        return result

    store.get_thread = _paused_get_thread  # type: ignore[method-assign]
    store.reconstruct_thread = _interleaving_reconstruct  # type: ignore[method-assign]

    try:
        report = await engine.prune_threads(max_sessions=1)
        assert report.pruned_thread_ids == []
        assert report.skipped_active_ids == [raced_thread.id]
        assert store.rollout_path(raced_thread.id).exists()
        assert await index.get_thread(raced_thread.id) is not None
    finally:
        resume_get_thread.set()

    assert len(start_task_holder) == 1
    _turn, exec_task = await asyncio.wait_for(start_task_holder[0], timeout=5.0)
    completed = await asyncio.wait_for(exec_task, timeout=5.0)
    assert completed.status == TurnStatus.COMPLETED
    events = await store.read_events(raced_thread.id, after_seq=0)
    assert isinstance(events[0], ThreadStartedEvent)


async def test_h8_update_permission_roots_preserves_thread_modes_and_dynamic_config(
    tmp_path: Path,
) -> None:
    ws_a = tmp_path / "project_a"
    ws_b = tmp_path / "project_b"
    shared_ro = tmp_path / "shared_ro"
    ws_a.mkdir()
    ws_b.mkdir()
    shared_ro.mkdir()
    (shared_ro / "doc.txt").write_text("hello", encoding="utf-8")

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    index = SqliteThreadIndex(db_path=tmp_path / "state.sqlite")
    # Explicitly construct with config=None so _explicit_config stays None.
    engine = CodexEngine(
        provider=_StaticProvider(),
        store=store,
        index=index,
        config=None,
        enable_subagents=False,
    )
    assert engine._explicit_config is None

    thread_a = await engine.start_thread(cwd=str(ws_a), title="Read-only project")
    thread_b = await engine.start_thread(cwd=str(ws_b), title="Workspace-write project")

    engine._thread_configs[thread_a.id] = CodexConfig(
        sandbox_mode=SandboxMode.READ_ONLY,
        default_permissions=":read-only",
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        model="model-a",
        model_provider="provider-a",
    )
    engine._thread_configs[thread_b.id] = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        default_permissions=":workspace",
        model="model-b",
        model_provider="provider-b",
    )

    extra_ro = str(shared_ro.resolve())
    engine.update_permission_roots(
        sandbox_extra_readable_roots=[extra_ro],
        sandbox_extra_writable_roots=[],
    )

    # _explicit_config MUST remain None so future per-CWD config loading still works.
    assert engine._explicit_config is None
    assert engine._config.sandbox_extra_readable_roots == [extra_ro]
    assert engine._config.sandbox_extra_writable_roots == []

    cfg_a = engine._thread_configs[thread_a.id]
    cfg_b = engine._thread_configs[thread_b.id]
    assert cfg_a.sandbox_mode == SandboxMode.READ_ONLY
    assert cfg_a.default_permissions == ":read-only"
    assert cfg_a.execution_trust_mode == ExecutionTrustMode.OS_SANDBOXED
    assert cfg_a.model == "model-a"
    assert cfg_a.model_provider == "provider-a"
    assert cfg_a.sandbox_extra_readable_roots == [extra_ro]
    assert cfg_a.sandbox_extra_writable_roots == []

    assert cfg_b.sandbox_mode == SandboxMode.WORKSPACE_WRITE
    assert cfg_b.default_permissions == ":workspace"
    assert cfg_b.model == "model-b"
    assert cfg_b.model_provider == "provider-b"
    assert cfg_b.sandbox_extra_readable_roots == [extra_ro]
    assert cfg_b.sandbox_extra_writable_roots == []

    # Live per-thread effective config exposes the new readable root to both threads
    # while keeping Thread A strictly read-only.
    tok_a = _CURRENT_THREAD_ID.set(thread_a.id)
    try:
        profile_a = resolve_permission_profile(
            engine._current_effective_config(), workspace_root=ws_a
        )
        assert extra_ro in profile_a.readable_roots
        assert profile_a.writable_roots == []
    finally:
        _CURRENT_THREAD_ID.reset(tok_a)

    tok_b = _CURRENT_THREAD_ID.set(thread_b.id)
    try:
        profile_b = resolve_permission_profile(
            engine._current_effective_config(), workspace_root=ws_b
        )
        assert extra_ro in profile_b.readable_roots
        assert "." in profile_b.writable_roots or str(ws_b.resolve()) in profile_b.writable_roots
    finally:
        _CURRENT_THREAD_ID.reset(tok_b)

    # Passing permissions updates named profiles too without altering modes or _explicit_config.
    custom_profile = PermissionProfile(name="custom", readable_roots=[extra_ro])
    engine.update_permission_roots(
        sandbox_extra_readable_roots=[extra_ro],
        sandbox_extra_writable_roots=[],
        permissions={"custom": custom_profile},
    )
    assert engine._explicit_config is None
    assert engine._config.permissions["custom"].readable_roots == [extra_ro]
    assert engine._thread_configs[thread_a.id].permissions["custom"].readable_roots == [extra_ro]
    assert engine._thread_configs[thread_a.id].sandbox_mode == SandboxMode.READ_ONLY
    assert engine._thread_configs[thread_b.id].permissions["custom"].readable_roots == [extra_ro]
    assert engine._thread_configs[thread_b.id].sandbox_mode == SandboxMode.WORKSPACE_WRITE


async def test_r7_same_engine_completed_turn_after_scan_prevents_stale_prune(
    tmp_path: Path,
) -> None:
    """R7: A full turn completing after scan prevents stale-snapshot pruning of the thread."""
    workspace = tmp_path / "ws"
    workspace.mkdir()
    engine, store, index = _make_engine(
        tmp_path,
        provider=_StaticProvider(reply="fresh-turn-reply"),
    )

    target_thread = await engine.start_thread(cwd=str(workspace), title="Raced completed turn")
    first_turn = await engine.run_turn(
        thread_id=target_thread.id,
        inputs=[TextInput(text="old turn message")],
    )
    assert first_turn.status == TurnStatus.COMPLETED

    _backdate_rollout_file(
        store.rollout_path(target_thread.id),
        datetime.now(UTC) - timedelta(days=10),
    )

    original_reconstruct = store.reconstruct_thread
    turn_ran = False

    async def _pause_and_complete_turn(thread_id: str) -> Any:
        nonlocal turn_ran
        # Return the stale snapshot first so candidate selection marks target_thread eligible,
        # then run and COMPLETE a brand-new turn before prune enters the deletion guard.
        stale_thread = await original_reconstruct(thread_id)
        if thread_id == target_thread.id and not turn_ran:
            turn_ran = True
            completed = await engine.run_turn(
                thread_id=target_thread.id,
                inputs=[TextInput(text="new turn completed after scan")],
            )
            assert completed.status == TurnStatus.COMPLETED
        return stale_thread

    store.reconstruct_thread = _pause_and_complete_turn  # type: ignore[method-assign]

    report = await engine.prune_threads(retention_days=7)

    assert turn_ran is True
    assert report.pruned_thread_ids == []
    assert report.skipped_active_ids == [target_thread.id]
    assert report.freed_bytes == 0
    assert store.rollout_path(target_thread.id).exists()
    assert await index.get_thread(target_thread.id) is not None

    events = await store.read_events(target_thread.id, after_seq=0)
    assert isinstance(events[0], ThreadStartedEvent)
    completed_events = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 2
    assert completed_events[-1].final_response == "fresh-turn-reply"
