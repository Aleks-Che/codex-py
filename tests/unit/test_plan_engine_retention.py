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
from codex_protocol import CodexConfig, ProviderCapabilities, TextInput, TurnStatus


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
