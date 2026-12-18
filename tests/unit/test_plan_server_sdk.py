"""Unit tests for Wave C2 Server & SDK: permissions/*Path, thread/prune, and startup retention."""

from __future__ import annotations

import json
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, SqliteThreadIndex
from codex_protocol import (
    JSONRPC_INVALID_PARAMS,
    CodexConfig,
    PermissionPathGrantResult,
    PermissionPathListResult,
    PermissionPathRevokeResult,
    ProviderCapabilities,
    RpcRequest,
    ThreadPruneResult,
)
from codex_sdk import AsyncCodex, Codex, InProcessTransport, RpcCallError
from codex_server import CodexAppServer


class _StaticProvider:
    """Minimal deterministic ModelProvider for server/SDK unit tests."""

    name = "scripted"
    capabilities = ProviderCapabilities(streaming_tools=True)

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
        output_schema: dict[str, Any] | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort, output_schema
        yield ModelChunk(text_delta="ok", finish_reason="stop")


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


def _make_server(
    tmp_path: Path,
    *,
    config: CodexConfig | None = None,
) -> tuple[CodexAppServer, CodexEngine, JsonlRolloutStore, SqliteThreadIndex]:
    cfg = (
        config
        if config is not None
        else CodexConfig(model_provider="scripted", model="scripted-model")
    )
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    index = SqliteThreadIndex(db_path=tmp_path / "state.sqlite")
    engine = CodexEngine(
        provider=_StaticProvider(),
        store=store,
        index=index,
        config=cfg,
        enable_subagents=False,
    )
    server = CodexAppServer(engine=engine, config=cfg)
    return server, engine, store, index


# ---------------------------------------------------------------------------
# Permissions grant / list / revoke via AsyncCodex & Codex
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_sdk_permissions_grant_list_revoke_updates_live_engine_and_rejects_invalid(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AsyncCodex permissions_*_path RPCs persist, update live engine config, and reject -32602."""
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    ro_dir = tmp_path / "shared_docs"
    rw_dir = tmp_path / "shared_out"
    ro_dir.mkdir()
    rw_dir.mkdir()

    server, engine, _store, _index = _make_server(tmp_path)

    async with AsyncCodex(InProcessTransport(server)) as client:
        # Initially empty
        initial = await client.permissions_list_paths()
        assert isinstance(initial, PermissionPathListResult)
        assert initial.profile is None
        assert initial.readable_roots == []
        assert initial.writable_roots == []

        # Grant RO path
        granted_ro = await client.permissions_grant_path(str(ro_dir), access="ro")
        assert isinstance(granted_ro, PermissionPathGrantResult)
        assert granted_ro.path == str(ro_dir.resolve())
        assert granted_ro.access == "ro"
        assert granted_ro.profile is None
        assert granted_ro.readable_roots == [str(ro_dir.resolve())]
        assert granted_ro.writable_roots == []

        # Live engine config updated while preserving runtime model/provider overrides
        assert engine.config.sandbox_extra_readable_roots == [str(ro_dir.resolve())]
        assert engine.config.sandbox_extra_writable_roots == []
        assert engine.config.model_provider == "scripted"
        assert engine.config.model == "scripted-model"

        # Grant RW path
        granted_rw = await client.permissions_grant_path(str(rw_dir), access="rw")
        assert granted_rw.path == str(rw_dir.resolve())
        assert granted_rw.access == "rw"
        assert granted_rw.readable_roots == [str(ro_dir.resolve())]
        assert granted_rw.writable_roots == [str(rw_dir.resolve())]
        assert engine.config.sandbox_extra_writable_roots == [str(rw_dir.resolve())]

        # List reflects both roots
        listed = await client.permissions_list_paths()
        assert listed.readable_roots == [str(ro_dir.resolve())]
        assert listed.writable_roots == [str(rw_dir.resolve())]

        # Custom profile grant/list/revoke
        custom_grant = await client.permissions_grant_path(
            str(ro_dir),
            access="ro",
            profile="ci_reader",
        )
        assert custom_grant.profile == "ci_reader"
        assert custom_grant.readable_roots == [str(ro_dir.resolve())]
        assert "ci_reader" in engine.config.permissions

        custom_listed = await client.permissions_list_paths(profile="ci_reader")
        assert custom_listed.profile == "ci_reader"
        assert custom_listed.readable_roots == [str(ro_dir.resolve())]
        assert custom_listed.writable_roots == []

        # Revoke RO global root
        revoked_ro = await client.permissions_revoke_path(str(ro_dir), access="ro")
        assert isinstance(revoked_ro, PermissionPathRevokeResult)
        assert revoked_ro.path == str(ro_dir.resolve())
        assert revoked_ro.removed is True
        assert revoked_ro.readable_roots == []
        assert revoked_ro.writable_roots == [str(rw_dir.resolve())]
        assert engine.config.sandbox_extra_readable_roots == []
        assert engine.config.sandbox_extra_writable_roots == [str(rw_dir.resolve())]

        # Revoking same path again returns removed=False cleanly
        revoked_again = await client.permissions_revoke_path(str(ro_dir), access="all")
        assert revoked_again.removed is False
        assert revoked_again.writable_roots == [str(rw_dir.resolve())]

        # Revoke RW global root with default access="all"
        revoked_rw = await client.permissions_revoke_path(str(rw_dir))
        assert revoked_rw.removed is True
        assert revoked_rw.writable_roots == []
        assert engine.config.sandbox_extra_writable_roots == []

        # Invalid path (nonexistent) -> JSON-RPC -32602
        with pytest.raises(RpcCallError) as missing_exc:
            await client.permissions_grant_path(str(tmp_path / "does_not_exist"), access="ro")
        assert missing_exc.value.code == JSONRPC_INVALID_PARAMS

        # Filesystem root rejection -> JSON-RPC -32602
        fs_root = Path(tmp_path.anchor)
        with pytest.raises(RpcCallError) as root_exc:
            await client.permissions_grant_path(str(fs_root), access="rw")
        assert root_exc.value.code == JSONRPC_INVALID_PARAMS

        # Built-in profile mutation rejection -> JSON-RPC -32602
        with pytest.raises(RpcCallError) as builtin_exc:
            await client.permissions_grant_path(str(ro_dir), access="ro", profile=":workspace")
        assert builtin_exc.value.code == JSONRPC_INVALID_PARAMS

        # Unknown profile list rejection -> JSON-RPC -32602
        with pytest.raises(RpcCallError) as unknown_profile_exc:
            await client.permissions_list_paths(profile="no_such_profile")
        assert unknown_profile_exc.value.code == JSONRPC_INVALID_PARAMS

    assert (codex_home / "config.toml").is_file()


def test_sync_sdk_permissions_grant_list_revoke_and_invalid_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sync Codex facade exposes permissions_grant_path/list_paths/revoke_path cleanly."""
    codex_home = tmp_path / "codex_home_sync"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    ro_dir = tmp_path / "sync_ro"
    rw_dir = tmp_path / "sync_rw"
    ro_dir.mkdir()
    rw_dir.mkdir()

    server, engine, _store, _index = _make_server(tmp_path)

    with Codex(InProcessTransport(server)) as client:
        res_ro = client.permissions_grant_path(str(ro_dir), access="ro")
        assert res_ro.readable_roots == [str(ro_dir.resolve())]
        assert res_ro.writable_roots == []

        res_rw = client.permissions_grant_path(str(rw_dir), access="rw")
        assert res_rw.readable_roots == [str(ro_dir.resolve())]
        assert res_rw.writable_roots == [str(rw_dir.resolve())]

        listed = client.permissions_list_paths()
        assert listed.readable_roots == [str(ro_dir.resolve())]
        assert listed.writable_roots == [str(rw_dir.resolve())]
        assert engine.config.sandbox_extra_readable_roots == [str(ro_dir.resolve())]
        assert engine.config.sandbox_extra_writable_roots == [str(rw_dir.resolve())]

        revoked = client.permissions_revoke_path(str(rw_dir), access="rw")
        assert revoked.removed is True
        assert revoked.writable_roots == []
        assert engine.config.sandbox_extra_writable_roots == []

        with pytest.raises(RpcCallError) as exc_info:
            client.permissions_grant_path(str(Path(tmp_path.anchor)), access="ro")
        assert exc_info.value.code == JSONRPC_INVALID_PARAMS


# ---------------------------------------------------------------------------
# thread/prune via AsyncCodex & Codex
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_async_sdk_thread_prune_dry_run_and_execute(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """AsyncCodex.thread_prune supports dry_run preview and actual pruning across store & index."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_prune"))
    workspace = tmp_path / "ws_prune"
    workspace.mkdir()

    server, _engine, store, index = _make_server(tmp_path)

    async with AsyncCodex(InProcessTransport(server)) as client:
        old_thread = await client.thread_start(cwd=str(workspace), title="Old Thread")
        fresh_thread = await client.thread_start(cwd=str(workspace), title="Fresh Thread")

        _backdate_rollout_file(
            store.rollout_path(old_thread.id),
            datetime.now(UTC) - timedelta(days=14),
        )

        # Dry run previews deletion without removing files or index entries
        preview = await client.thread_prune(retention_days=7, dry_run=True)
        assert isinstance(preview, ThreadPruneResult)
        assert preview.dry_run is True
        assert preview.pruned_thread_ids == [old_thread.id]
        assert preview.skipped_active_ids == []
        assert preview.freed_bytes > 0
        assert store.rollout_path(old_thread.id).exists()
        assert await index.get_thread(old_thread.id) is not None

        # Actual prune deletes the old thread and preserves the fresh one
        actual = await client.thread_prune(retention_days=7, dry_run=False)
        assert actual.dry_run is False
        assert actual.pruned_thread_ids == [old_thread.id]
        assert actual.skipped_active_ids == []
        assert actual.freed_bytes > 0
        assert not store.rollout_path(old_thread.id).exists()
        assert await index.get_thread(old_thread.id) is None
        assert old_thread.id not in server._known_threads

        remaining = await client.thread_list(include_archived=True)
        assert [t.id for t in remaining] == [fresh_thread.id]


def test_sync_sdk_thread_prune_dry_run_and_execute(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sync Codex.thread_prune supports dry_run and live pruning."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_prune_sync"))
    workspace = tmp_path / "ws_prune_sync"
    workspace.mkdir()

    server, _engine, store, _index = _make_server(tmp_path)

    with Codex(InProcessTransport(server)) as client:
        older = client.thread_start(cwd=str(workspace), title="Older Sync")
        _backdate_rollout_file(
            store.rollout_path(older.id),
            datetime.now(UTC) - timedelta(hours=3),
        )
        newer = client.thread_start(cwd=str(workspace), title="Newer Sync")

        preview = client.thread_prune(max_sessions=1, dry_run=True)
        assert preview.dry_run is True
        assert preview.pruned_thread_ids == [older.id]
        assert store.rollout_path(older.id).exists()

        pruned = client.thread_prune(max_sessions=1, dry_run=False)
        assert pruned.dry_run is False
        assert pruned.pruned_thread_ids == [older.id]
        assert not store.rollout_path(older.id).exists()
        assert store.rollout_path(newer.id).exists()


# ---------------------------------------------------------------------------
# Server startup retention policy on initialize
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_server_initialize_does_not_prune_when_retention_unset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """With default retention settings (both None), server initialize deletes nothing."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_noop"))
    workspace = tmp_path / "ws_noop"
    workspace.mkdir()

    server, engine, store, index = _make_server(tmp_path)
    ancient = await engine.start_thread(cwd=str(workspace), title="Ancient Thread")
    _backdate_rollout_file(
        store.rollout_path(ancient.id),
        datetime.now(UTC) - timedelta(days=400),
    )

    async with AsyncCodex(InProcessTransport(server)) as client:
        threads = await client.thread_list(include_archived=True)
        assert [t.id for t in threads] == [ancient.id]

    assert store.rollout_path(ancient.id).exists()
    assert await index.get_thread(ancient.id) is not None


@pytest.mark.asyncio
async def test_server_initialize_applies_configured_retention_once_and_survives_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Server applies configured retention once on initialize, and logs errors without failing."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_ret"))
    workspace = tmp_path / "ws_ret"
    workspace.mkdir()

    cfg = CodexConfig(
        model_provider="scripted",
        model="scripted-model",
        session_retention_days=7,
    )
    server, engine, store, index = _make_server(tmp_path, config=cfg)

    old_t1 = await engine.start_thread(cwd=str(workspace), title="Expired Before Start")
    keep_t = await engine.start_thread(cwd=str(workspace), title="Recent Thread")
    _backdate_rollout_file(
        store.rollout_path(old_t1.id),
        datetime.now(UTC) - timedelta(days=15),
    )

    # First initialize applies retention and deletes old_t1
    async with AsyncCodex(InProcessTransport(server)) as client:
        threads = await client.thread_list(include_archived=True)
        assert [t.id for t in threads] == [keep_t.id]

    assert not store.rollout_path(old_t1.id).exists()
    assert await index.get_thread(old_t1.id) is None

    # Create another backdated thread after initial startup; a second initialize must NOT prune it
    old_t2 = await engine.start_thread(cwd=str(workspace), title="Expired After Init")
    _backdate_rollout_file(
        store.rollout_path(old_t2.id),
        datetime.now(UTC) - timedelta(days=15),
    )

    resp = await server.handle_request(
        RpcRequest(
            id="init_2",
            method="initialize",
            params={"client_info": {"name": "second-client", "version": "0.1.0"}},
        )
    )
    assert not resp.is_error
    assert store.rollout_path(old_t2.id).exists()

    # Verify initialize still succeeds if apply_retention_policy_if_configured raises unexpectedly
    failing_server, failing_engine, _store2, _index2 = _make_server(
        tmp_path / "err_case",
        config=cfg,
    )

    async def _boom() -> None:
        raise RuntimeError("simulated retention failure")

    monkeypatch.setattr(failing_engine, "apply_retention_policy_if_configured", _boom)

    async with AsyncCodex(InProcessTransport(failing_server)) as client:
        assert client.server_info is not None
        assert client.server_info.capabilities.supports_workflow is True
