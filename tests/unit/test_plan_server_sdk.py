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
from codex_core.config_loader import load_config
from codex_core.permissions import resolve_permission_profile
from codex_core.subagents import _SUBAGENT_READONLY_PROFILE_NAME, _enforce_readonly_config
from codex_protocol import (
    JSONRPC_INVALID_PARAMS,
    CodexConfig,
    PermissionPathGrantResult,
    PermissionPathListResult,
    PermissionPathRevokeResult,
    PermissionProfile,
    ProviderCapabilities,
    RpcRequest,
    SandboxMode,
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


# ---------------------------------------------------------------------------
# Review Fix R6 regressions: H7 (RPC), H8, H9, L1 (RPC)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_h8_permissions_grant_revoke_preserves_per_thread_sandbox_mode_and_lazy_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H8: permissions/*Path updates roots narrowly without clobbering thread modes/config."""
    codex_home = tmp_path / "codex_home_h8"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    ws_ro = tmp_path / "ws_ro"
    ws_rw = tmp_path / "ws_rw"
    extra_dir = tmp_path / "extra_shared"
    ws_ro.mkdir()
    ws_rw.mkdir()
    extra_dir.mkdir()

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions_h8")
    index = SqliteThreadIndex(db_path=tmp_path / "state_h8.sqlite")
    engine = CodexEngine(
        provider=_StaticProvider(),
        store=store,
        index=index,
        config=None,
        enable_subagents=False,
    )
    server = CodexAppServer(engine=engine)

    assert engine._explicit_config is None
    assert server._config is None

    async with AsyncCodex(InProcessTransport(server)) as client:
        t_ro = await client.thread_start(cwd=str(ws_ro), title="RO Thread")
        t_rw = await client.thread_start(cwd=str(ws_rw), title="RW Thread")

        engine._thread_configs[t_ro.id] = CodexConfig(
            sandbox_mode=SandboxMode.READ_ONLY,
            model="ro-model",
        )
        engine._thread_configs[t_rw.id] = CodexConfig(
            sandbox_mode=SandboxMode.WORKSPACE_WRITE,
            model="rw-model",
        )

        granted = await client.permissions_grant_path(str(extra_dir), access="ro")
        resolved_extra = str(extra_dir.resolve())
        assert granted.readable_roots == [resolved_extra]
        assert granted.writable_roots == []

        # Per-thread security modes and fields stay intact, and _explicit_config stays None
        assert engine._explicit_config is None
        assert server._config is None
        assert engine._thread_configs[t_ro.id].sandbox_mode == SandboxMode.READ_ONLY
        assert engine._thread_configs[t_ro.id].model == "ro-model"
        assert engine._thread_configs[t_ro.id].sandbox_extra_readable_roots == [resolved_extra]
        assert engine._thread_configs[t_rw.id].sandbox_mode == SandboxMode.WORKSPACE_WRITE
        assert engine._thread_configs[t_rw.id].model == "rw-model"
        assert engine._thread_configs[t_rw.id].sandbox_extra_readable_roots == [resolved_extra]

        revoked = await client.permissions_revoke_path(str(extra_dir), access="ro")
        assert revoked.removed is True
        assert revoked.readable_roots == []
        assert engine._explicit_config is None
        assert server._config is None
        assert engine._thread_configs[t_ro.id].sandbox_mode == SandboxMode.READ_ONLY
        assert engine._thread_configs[t_ro.id].sandbox_extra_readable_roots == []
        assert engine._thread_configs[t_rw.id].sandbox_mode == SandboxMode.WORKSPACE_WRITE
        assert engine._thread_configs[t_rw.id].sandbox_extra_readable_roots == []


@pytest.mark.asyncio
async def test_h9_bare_server_initialize_runs_user_config_retention(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H9: Bare CodexAppServer() applies session_retention_days from CODEX_PY_HOME/config.toml."""
    codex_home = tmp_path / "codex_home_h9"
    codex_home.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    (codex_home / "config.toml").write_text("session_retention_days = 1\n", encoding="utf-8")

    workspace = tmp_path / "ws_h9"
    workspace.mkdir()

    # Seed an expired thread and a fresh thread in CODEX_PY_HOME storage
    store = JsonlRolloutStore(sessions_dir=codex_home / "sessions")
    index = SqliteThreadIndex(db_path=codex_home / "state.sqlite")
    seed_engine = CodexEngine(
        provider=_StaticProvider(),
        store=store,
        index=index,
        config=CodexConfig(model_provider="scripted", model="scripted-model"),
        enable_subagents=False,
    )
    expired_thread = await seed_engine.start_thread(
        cwd=str(workspace),
        title="Expired Bare Thread",
    )
    fresh_thread = await seed_engine.start_thread(
        cwd=str(workspace),
        title="Fresh Bare Thread",
    )

    _backdate_rollout_file(
        store.rollout_path(expired_thread.id),
        datetime.now(UTC) - timedelta(days=5),
    )

    # Bare CodexAppServer() with no injected engine and no injected config
    server = CodexAppServer()
    assert server._engine is None
    assert server._config is None

    async with AsyncCodex(InProcessTransport(server)) as client:
        remaining = await client.thread_list(include_archived=True)
        assert [t.id for t in remaining] == [fresh_thread.id]

    assert not store.rollout_path(expired_thread.id).exists()
    assert await index.get_thread(expired_thread.id) is None
    assert store.rollout_path(fresh_thread.id).exists()
    assert await index.get_thread(fresh_thread.id) is not None

    # Verify zero-overhead no-op when user config has no retention configured
    noop_home = tmp_path / "codex_home_h9_noop"
    noop_home.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(noop_home))
    noop_server = CodexAppServer()
    async with AsyncCodex(InProcessTransport(noop_server)) as client:
        assert client.server_info is not None
    assert noop_server._engine is None
    assert noop_server._config is None


@pytest.mark.asyncio
async def test_h7_rpc_grant_rw_then_ro_downgrades_exclusively_to_readable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """H7 (RPC): Re-granting a path from rw -> ro removes it from writable_roots."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_h7"))
    target_dir = tmp_path / "shared_h7"
    target_dir.mkdir()
    resolved = str(target_dir.resolve())

    server, engine, _store, _index = _make_server(tmp_path)

    async with AsyncCodex(InProcessTransport(server)) as client:
        rw_res = await client.permissions_grant_path(str(target_dir), access="rw")
        assert rw_res.writable_roots == [resolved]
        assert rw_res.readable_roots == []

        ro_res = await client.permissions_grant_path(str(target_dir), access="ro")
        assert ro_res.readable_roots == [resolved]
        assert ro_res.writable_roots == []

        listed = await client.permissions_list_paths()
        assert listed.readable_roots == [resolved]
        assert listed.writable_roots == []
        assert engine.config.sandbox_extra_readable_roots == [resolved]
        assert engine.config.sandbox_extra_writable_roots == []

        # Same downgrade guarantee on a custom profile
        prof_rw = await client.permissions_grant_path(
            str(target_dir), access="rw", profile="downgrade_prof"
        )
        assert prof_rw.writable_roots == [resolved]
        assert prof_rw.readable_roots == []

        prof_ro = await client.permissions_grant_path(
            str(target_dir), access="ro", profile="downgrade_prof"
        )
        assert prof_ro.readable_roots == [resolved]
        assert prof_ro.writable_roots == []


@pytest.mark.asyncio
async def test_l1_rpc_revoke_unknown_or_builtin_profile_returns_invalid_params(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """L1 (RPC): permissions/revokePath rejects unknown and built-in profiles with -32602."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home_l1"))
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()

    server, _engine, _store, _index = _make_server(tmp_path)

    async with AsyncCodex(InProcessTransport(server)) as client:
        with pytest.raises(RpcCallError) as unknown_exc:
            await client.permissions_revoke_path(str(dir_a), profile="typo_nonexistent")
        assert unknown_exc.value.code == JSONRPC_INVALID_PARAMS

        with pytest.raises(RpcCallError) as builtin_exc:
            await client.permissions_revoke_path(str(dir_a), profile=":workspace")
        assert builtin_exc.value.code == JSONRPC_INVALID_PARAMS

        # Existing custom profile with an ungranted path returns removed=False cleanly
        await client.permissions_grant_path(str(dir_a), access="ro", profile="known_prof")
        not_present = await client.permissions_revoke_path(str(dir_b), profile="known_prof")
        assert not_present.removed is False
        assert not_present.readable_roots == [str(dir_a.resolve())]
        assert not_present.writable_roots == []


# ---------------------------------------------------------------------------
# Followup Review regressions: R9 (H8 subagent private profile), R10 (M1 RPC roundtrip)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r9_global_and_profile_grants_preserve_readonly_subagent_private_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R9/H8: Unrelated permissions/grantPath preserves thread-private subagent RO profiles."""
    codex_home = tmp_path / "codex_home_r9"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    workspace = tmp_path / "ws_r9"
    workspace.mkdir()
    extra_dir = tmp_path / "extra_r9"
    extra_dir.mkdir()

    base_cfg = CodexConfig(
        model_provider="scripted",
        model="scripted-model",
        default_permissions="parent_custom",
        permissions={
            "parent_custom": PermissionProfile(
                name="parent_custom",
                extends=":workspace",
                read_only_paths=[".git", ".codex", "secrets_dir"],
            )
        },
    )
    server, engine, _store, _index = _make_server(tmp_path, config=base_cfg)

    async with AsyncCodex(InProcessTransport(server)) as client:
        subagent_thread = await client.thread_start(cwd=str(workspace), title="RO Subagent")
        subagent_cfg = base_cfg.model_copy(deep=True)
        _enforce_readonly_config(subagent_cfg, workspace)
        assert subagent_cfg.default_permissions == _SUBAGENT_READONLY_PROFILE_NAME
        assert _SUBAGENT_READONLY_PROFILE_NAME in subagent_cfg.permissions
        engine._thread_configs[subagent_thread.id] = subagent_cfg

        # 1) Unrelated global RW grant MUST NOT wipe __codex_subagent_readonly__ or escalate writes.
        await client.permissions_grant_path(str(extra_dir), access="rw")
        live_sub_cfg = engine._thread_configs[subagent_thread.id]
        assert _SUBAGENT_READONLY_PROFILE_NAME in live_sub_cfg.permissions
        resolved_after_global = resolve_permission_profile(live_sub_cfg, workspace_root=workspace)
        assert resolved_after_global.name == _SUBAGENT_READONLY_PROFILE_NAME
        assert resolved_after_global.writable_roots == []
        assert "secrets_dir" in resolved_after_global.read_only_paths

        # 2) Unrelated named-profile grant MUST also preserve __codex_subagent_readonly__.
        await client.permissions_grant_path(str(extra_dir), access="ro", profile="other_profile")
        live_sub_cfg_2 = engine._thread_configs[subagent_thread.id]
        assert _SUBAGENT_READONLY_PROFILE_NAME in live_sub_cfg_2.permissions
        assert "other_profile" in live_sub_cfg_2.permissions
        resolved_after_profile = resolve_permission_profile(
            live_sub_cfg_2,
            workspace_root=workspace,
        )
        assert resolved_after_profile.name == _SUBAGENT_READONLY_PROFILE_NAME
        assert resolved_after_profile.writable_roots == []

        # 3) Revoking global path also leaves __codex_subagent_readonly__ intact and strictly RO.
        await client.permissions_revoke_path(str(extra_dir), access="all")
        live_sub_cfg_3 = engine._thread_configs[subagent_thread.id]
        assert _SUBAGENT_READONLY_PROFILE_NAME in live_sub_cfg_3.permissions
        resolved_after_revoke = resolve_permission_profile(
            live_sub_cfg_3,
            workspace_root=workspace,
        )
        assert resolved_after_revoke.writable_roots == []


@pytest.mark.asyncio
async def test_r10_rpc_config_read_update_roundtrip_preserves_readonly_default_permissions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R10/M1: Full RPC config/read -> config/update -> resolve round-trip works for :read-only."""
    codex_home = tmp_path / "codex_home_r10"
    codex_home.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    workspace = tmp_path / "ws_r10"
    workspace.mkdir()

    # Hand-written config.toml with ONLY default_permissions = ":read-only".
    (codex_home / "config.toml").write_text(
        'default_permissions = ":read-only"\n',
        encoding="utf-8",
    )
    loaded_cfg = load_config(cwd=workspace, home=codex_home).config
    assert loaded_cfg.default_permissions == ":read-only"
    assert "sandbox_mode" not in loaded_cfg.model_fields_set

    server, engine, _store, _index = _make_server(tmp_path / "srv_builtin", config=loaded_cfg)

    # 1) Raw JSON-RPC config/read -> modify unrelated field -> config/update(persist=True)
    read_resp = await server.handle_request(RpcRequest(id="r10_read", method="config/read"))
    assert not read_resp.is_error
    assert isinstance(read_resp.result, dict)
    raw_cfg = dict(read_resp.result["config"])
    assert "sandbox_mode" not in raw_cfg
    raw_cfg["model"] = "gpt-5"

    update_resp = await server.handle_request(
        RpcRequest(
            id="r10_update",
            method="config/update",
            params={"config": raw_cfg, "persist": True},
        )
    )
    assert not update_resp.is_error
    assert engine.config.model == "gpt-5"
    assert engine.config.default_permissions == ":read-only"
    assert "sandbox_mode" not in engine.config.model_fields_set

    resolved = resolve_permission_profile(engine.config, workspace_root=workspace)
    assert resolved.name == ":read-only"
    assert resolved.writable_roots == []

    # Reloading persisted TOML from disk also resolves cleanly as :read-only.
    reloaded = load_config(cwd=workspace, home=codex_home).config
    assert reloaded.model == "gpt-5"
    assert reloaded.default_permissions == ":read-only"
    assert resolve_permission_profile(reloaded, workspace_root=workspace).writable_roots == []

    # 2) SDK config_read -> modify -> config_update (omits unset sandbox_mode when
    #    default_permissions is active) MUST succeed and remain :read-only!
    async with AsyncCodex(InProcessTransport(server)) as client:
        sdk_cfg = await client.config_read()
        assert "sandbox_mode" not in sdk_cfg.model_fields_set
        sdk_cfg.model = "gpt-5-mini"
        updated_sdk_cfg = await client.config_update(sdk_cfg, persist=True)
        assert updated_sdk_cfg.model == "gpt-5-mini"
        assert "sandbox_mode" not in updated_sdk_cfg.model_fields_set
        assert (
            resolve_permission_profile(updated_sdk_cfg, workspace_root=workspace).writable_roots
            == []
        )
        assert (
            resolve_permission_profile(engine.config, workspace_root=workspace).writable_roots
            == []
        )

    reloaded_sdk = load_config(cwd=workspace, home=codex_home).config
    assert reloaded_sdk.model == "gpt-5-mini"
    assert resolve_permission_profile(reloaded_sdk, workspace_root=workspace).writable_roots == []

    # 3) Custom profile extending ":read-only" survives full SDK round-trip as well.
    custom_home = tmp_path / "codex_home_r10_custom"
    custom_home.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(custom_home))
    docs_dir = tmp_path / "r10_docs"
    docs_dir.mkdir()
    escaped_docs = str(docs_dir.resolve()).replace("\\", "\\\\")
    (custom_home / "config.toml").write_text(
        "\n".join(
            [
                'default_permissions = "docs_ro"',
                "",
                "[permissions.docs_ro]",
                'extends = ":read-only"',
                f'readable_roots = ["{escaped_docs}"]',
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    custom_loaded = load_config(cwd=workspace, home=custom_home).config
    custom_server, custom_engine, _s2, _i2 = _make_server(
        tmp_path / "srv_custom",
        config=custom_loaded,
    )
    async with AsyncCodex(InProcessTransport(custom_server)) as client:
        cfg_ro = await client.config_read()
        cfg_ro.model = "gpt-5"
        updated_ro = await client.config_update(cfg_ro, persist=True)
        resolved_custom = resolve_permission_profile(custom_engine.config, workspace_root=workspace)
        assert resolved_custom.name == "docs_ro"
        assert resolved_custom.writable_roots == []
        assert resolved_custom.readable_roots == [str(docs_dir.resolve())]
        assert resolve_permission_profile(updated_ro, workspace_root=workspace).writable_roots == []

    # 4) Explicit conflicting sandbox_mode ("read-only" + ":workspace") is rejected (-32602).
    conflict_resp = await server.handle_request(
        RpcRequest(
            id="r10_conflict",
            method="config/update",
            params={
                "config": {
                    "sandbox_mode": "read-only",
                    "default_permissions": ":workspace",
                }
            },
        )
    )
    assert conflict_resp.is_error
    assert conflict_resp.error is not None
    assert conflict_resp.error.code == JSONRPC_INVALID_PARAMS


@pytest.mark.asyncio
async def test_t6_explicit_conflicting_config_update_rpc_payloads_rejected_with_32602(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """T6: Raw RPC and explicit SDK config/update MUST reject both conflict directions (-32602)."""
    codex_home = tmp_path / "codex_home_t6"
    codex_home.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "ws_t6"
    workspace.mkdir()

    # Start server with default config (sandbox_mode unset) AND with explicit :read-only config.
    default_server, default_engine, _s1, _i1 = _make_server(
        tmp_path / "srv_default",
        config=CodexConfig(model_provider="scripted", model="scripted-model"),
    )
    ro_server, ro_engine, _s2, _i2 = _make_server(
        tmp_path / "srv_ro",
        config=CodexConfig(
            model_provider="scripted",
            model="scripted-model",
            default_permissions=":read-only",
        ),
    )

    for label, srv, eng in (
        ("default", default_server, default_engine),
        ("readonly", ro_server, ro_engine),
    ):
        before_model = eng.config.model
        # Direction A: ":read-only" + explicit "workspace-write" -> MUST fail with -32602!
        resp_a = await srv.handle_request(
            RpcRequest(
                id=f"t6_a_{label}",
                method="config/update",
                params={
                    "config": {
                        "default_permissions": ":read-only",
                        "sandbox_mode": "workspace-write",
                        "model": "should-not-apply",
                    }
                },
            )
        )
        assert resp_a.is_error is True
        assert resp_a.error is not None
        assert resp_a.error.code == JSONRPC_INVALID_PARAMS
        assert eng.config.model == before_model

        # Direction B: ":workspace" + explicit "read-only" -> MUST fail with -32602!
        resp_b = await srv.handle_request(
            RpcRequest(
                id=f"t6_b_{label}",
                method="config/update",
                params={
                    "config": {
                        "default_permissions": ":workspace",
                        "sandbox_mode": "read-only",
                        "model": "should-not-apply",
                    }
                },
            )
        )
        assert resp_b.is_error is True
        assert resp_b.error is not None
        assert resp_b.error.code == JSONRPC_INVALID_PARAMS
        assert eng.config.model == before_model

    # SDK explicit conflict also fails with -32602 (since sandbox_mode IS in model_fields_set).
    async with AsyncCodex(InProcessTransport(ro_server)) as client:
        with pytest.raises(RpcCallError) as sdk_conflict:
            await client.config_update(
                CodexConfig(
                    default_permissions=":read-only",
                    sandbox_mode=SandboxMode.WORKSPACE_WRITE,
                )
            )
        assert sdk_conflict.value.code == JSONRPC_INVALID_PARAMS

        # Clean read -> tweak unrelated field -> update still succeeds!
        clean_resp = await ro_server.handle_request(RpcRequest(id="t6_read", method="config/read"))
        assert not clean_resp.is_error
        assert isinstance(clean_resp.result, dict)
        clean_cfg = dict(clean_resp.result["config"])
        assert "sandbox_mode" not in clean_cfg
        clean_cfg["model"] = "gpt-5-clean"

        clean_update = await ro_server.handle_request(
            RpcRequest(
                id="t6_update",
                method="config/update",
                params={"config": clean_cfg},
            )
        )
        assert not clean_update.is_error
        assert ro_engine.config.model == "gpt-5-clean"
        assert (
            resolve_permission_profile(ro_engine.config, workspace_root=workspace).writable_roots
            == []
        )
