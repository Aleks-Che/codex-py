"""Unit tests for Wave D2 CLI & TUI commands: permissions paths and threads prune."""

from __future__ import annotations

import asyncio
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Input
from typer.testing import CliRunner

from codex_cli.main import app as cli_app
from codex_cli.tui import CodexTuiApp, _split_slash_args
from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    SqliteThreadIndex,
    get_sessions_dir,
    get_state_db_path,
)
from codex_protocol import ApprovalPolicy, Thread, ThreadStartedEvent


def _seed_persisted_thread(
    *,
    thread_id: str,
    title: str,
    cwd: Path,
    age_days: int,
    archived: bool = False,
) -> Thread:
    """Create a persisted rollout + SQLite index entry with a controlled timestamp."""
    ts = datetime.now(UTC) - timedelta(days=age_days)
    thread = Thread(
        id=thread_id,
        title=title,
        cwd=str(cwd),
        model="fake-model",
        provider="fake",
        archived=archived,
        created_at=ts,
        updated_at=ts,
    )

    async def _write() -> Path:
        store = JsonlRolloutStore(get_sessions_dir())
        await store.append_event(
            thread_id,
            ThreadStartedEvent(seq=1, timestamp=ts, thread=thread),
            fsync=True,
        )
        index = SqliteThreadIndex(get_state_db_path())
        await index.upsert_thread(thread)
        return store.rollout_path(thread_id)

    rollout_path = asyncio.run(_write())
    epoch = ts.timestamp()
    os.utime(rollout_path, (epoch, epoch))
    return thread


# ---------------------------------------------------------------------------
# CLI: codex-py permissions grant-path / list-paths / revoke-path
# ---------------------------------------------------------------------------


def test_cli_permissions_grant_list_revoke_json_and_rich(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "home"))
    docs_dir = tmp_path / "shared docs"
    docs_dir.mkdir()
    scratch_dir = tmp_path / "scratch"
    scratch_dir.mkdir()

    runner = CliRunner()

    # 1. Grant read-only path (--json)
    grant_ro = runner.invoke(
        cli_app,
        ["permissions", "grant-path", str(docs_dir), "--mode", "ro", "--json"],
    )
    assert grant_ro.exit_code == 0, grant_ro.output
    ro_payload = json.loads(grant_ro.stdout)
    assert Path(ro_payload["path"]).resolve() == docs_dir.resolve()
    assert ro_payload["access"] == "ro"
    assert ro_payload["profile"] is None
    assert str(docs_dir.resolve()) in ro_payload["readable_roots"]
    assert ro_payload["writable_roots"] == []

    # 2. Grant read-write path (Rich human output)
    grant_rw = runner.invoke(
        cli_app,
        ["permissions", "grant-path", str(scratch_dir), "--mode", "rw"],
    )
    assert grant_rw.exit_code == 0, grant_rw.output
    assert "Granted" in grant_rw.stdout
    assert str(scratch_dir.resolve()) in grant_rw.stdout

    # 3. List paths (--json)
    listed = runner.invoke(cli_app, ["permissions", "list-paths", "--json"])
    assert listed.exit_code == 0, listed.output
    list_payload = json.loads(listed.stdout)
    assert str(docs_dir.resolve()) in list_payload["readable_roots"]
    assert str(scratch_dir.resolve()) in list_payload["writable_roots"]

    # 4. List paths (Rich table)
    listed_rich = runner.invoke(cli_app, ["permissions", "list-paths"])
    assert listed_rich.exit_code == 0, listed_rich.output
    compact_rich = "".join(ch for ch in listed_rich.stdout if not ch.isspace() and ch != "│")
    assert str(docs_dir.resolve()).replace(" ", "") in compact_rich
    assert str(scratch_dir.resolve()).replace(" ", "") in compact_rich

    # 5. Revoke read-only path (--json)
    revoked = runner.invoke(
        cli_app,
        ["permissions", "revoke-path", str(docs_dir), "--json"],
    )
    assert revoked.exit_code == 0, revoked.output
    revoke_payload = json.loads(revoked.stdout)
    assert revoke_payload["removed"] is True
    assert revoke_payload["readable_roots"] == []
    assert str(scratch_dir.resolve()) in revoke_payload["writable_roots"]

    # 6. Revoking again reports removed=False cleanly
    revoked_again = runner.invoke(
        cli_app,
        ["permissions", "revoke-path", str(docs_dir), "--json"],
    )
    assert revoked_again.exit_code == 0, revoked_again.output
    assert json.loads(revoked_again.stdout)["removed"] is False


def test_cli_permissions_grant_rejects_root_nonexistent_and_invalid_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "home"))
    valid_dir = tmp_path / "valid"
    valid_dir.mkdir()
    missing_dir = tmp_path / "does_not_exist"
    fs_root = Path(tmp_path.resolve().anchor)

    runner = CliRunner()

    # Filesystem root must be rejected
    root_res = runner.invoke(
        cli_app,
        ["permissions", "grant-path", str(fs_root), "--mode", "ro", "--json"],
    )
    assert root_res.exit_code != 0
    root_err = json.loads(root_res.stdout)
    assert root_err["type"] == "error"

    # Nonexistent path must be rejected
    missing_res = runner.invoke(
        cli_app,
        ["permissions", "grant-path", str(missing_dir), "--mode", "ro"],
    )
    assert missing_res.exit_code != 0

    # Invalid mode must be rejected
    bad_mode_res = runner.invoke(
        cli_app,
        ["permissions", "grant-path", str(valid_dir), "--mode", "admin", "--json"],
    )
    assert bad_mode_res.exit_code != 0
    assert json.loads(bad_mode_res.stdout)["type"] == "error"

    # Invalid revoke mode must be rejected
    bad_revoke = runner.invoke(
        cli_app,
        ["permissions", "revoke-path", str(valid_dir), "--mode", "bogus"],
    )
    assert bad_revoke.exit_code != 0


def test_cli_permissions_custom_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "home"))
    custom_dir = tmp_path / "custom_root"
    custom_dir.mkdir()

    runner = CliRunner()

    grant_res = runner.invoke(
        cli_app,
        [
            "permissions",
            "grant-path",
            str(custom_dir),
            "--mode",
            "rw",
            "--profile",
            "team_profile",
            "--json",
        ],
    )
    assert grant_res.exit_code == 0, grant_res.output
    data = json.loads(grant_res.stdout)
    assert data["profile"] == "team_profile"
    assert str(custom_dir.resolve()) in data["writable_roots"]

    list_res = runner.invoke(
        cli_app,
        ["permissions", "list-paths", "--profile", "team_profile", "--json"],
    )
    assert list_res.exit_code == 0, list_res.output
    assert str(custom_dir.resolve()) in json.loads(list_res.stdout)["writable_roots"]

    # Built-in profile cannot be mutated
    builtin_res = runner.invoke(
        cli_app,
        [
            "permissions",
            "grant-path",
            str(custom_dir),
            "--profile",
            ":workspace",
        ],
    )
    assert builtin_res.exit_code != 0


# ---------------------------------------------------------------------------
# CLI: codex-py threads (backward compatible) & codex-py threads prune
# ---------------------------------------------------------------------------


def test_cli_threads_list_backward_compat_and_prune(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "home"))
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    _seed_persisted_thread(
        thread_id="thr_old_active",
        title="Old Active Thread",
        cwd=workspace,
        age_days=20,
        archived=False,
    )
    _seed_persisted_thread(
        thread_id="thr_old_archived",
        title="Old Archived Thread",
        cwd=workspace,
        age_days=25,
        archived=True,
    )
    _seed_persisted_thread(
        thread_id="thr_recent",
        title="Recent Thread",
        cwd=workspace,
        age_days=1,
        archived=False,
    )

    runner = CliRunner()

    # 1. Backward-compatible `codex-py threads` listing (unarchived by default)
    list_default = runner.invoke(cli_app, ["threads"])
    assert list_default.exit_code == 0, list_default.output
    assert "thr_recent" in list_default.stdout
    assert "thr_old_active" in list_default.stdout
    assert "thr_old_archived" not in list_default.stdout

    # `--all` and `--archived` both include archived threads
    list_all = runner.invoke(cli_app, ["threads", "--all"])
    assert list_all.exit_code == 0, list_all.output
    assert "thr_old_archived" in list_all.stdout

    list_archived_json = runner.invoke(
        cli_app,
        ["threads", "--archived", "--limit", "10", "--json"],
    )
    assert list_archived_json.exit_code == 0, list_archived_json.output
    listed_ids = {t["id"] for t in json.loads(list_archived_json.stdout)["threads"]}
    assert listed_ids == {"thr_old_active", "thr_old_archived", "thr_recent"}

    list_query = runner.invoke(cli_app, ["threads", "--query", "Recent Thread"])
    assert list_query.exit_code == 0, list_query.output
    assert "thr_recent" in list_query.stdout
    assert "thr_old_active" not in list_query.stdout

    # 2. `threads prune` with no flags and no config retention informs user cleanly
    disabled_msg = runner.invoke(cli_app, ["threads", "prune"])
    assert disabled_msg.exit_code == 0, disabled_msg.output
    assert "disabled" in disabled_msg.stdout.lower()
    assert "--days" in disabled_msg.stdout

    # 3. `threads prune --days 7 --archived-only --dry-run --json` previews archived old only
    dry_archived = runner.invoke(
        cli_app,
        ["threads", "prune", "--days", "7", "--archived-only", "--dry-run", "--json"],
    )
    assert dry_archived.exit_code == 0, dry_archived.output
    dry_archived_data = json.loads(dry_archived.stdout)
    assert dry_archived_data["dry_run"] is True
    assert dry_archived_data["pruned_thread_ids"] == ["thr_old_archived"]
    assert dry_archived_data["freed_bytes"] > 0

    # 4. `threads prune --days 7 --dry-run --json` previews BOTH old sessions without deleting
    dry_all = runner.invoke(
        cli_app,
        ["threads", "prune", "--days", "7", "--dry-run", "--json"],
    )
    assert dry_all.exit_code == 0, dry_all.output
    dry_all_data = json.loads(dry_all.stdout)
    assert dry_all_data["dry_run"] is True
    assert set(dry_all_data["pruned_thread_ids"]) == {"thr_old_active", "thr_old_archived"}

    # Confirm dry-run did not delete anything
    after_dry = runner.invoke(cli_app, ["threads", "--all", "--json"])
    assert len(json.loads(after_dry.stdout)["threads"]) == 3

    # 5. Non-dry-run `threads prune --days 7 --json` deletes old sessions and keeps recent
    actual_prune = runner.invoke(
        cli_app,
        ["threads", "prune", "--days", "7", "--json"],
    )
    assert actual_prune.exit_code == 0, actual_prune.output
    actual_data = json.loads(actual_prune.stdout)
    assert actual_data["dry_run"] is False
    assert set(actual_data["pruned_thread_ids"]) == {"thr_old_active", "thr_old_archived"}
    assert actual_data["freed_bytes"] > 0

    remaining = runner.invoke(cli_app, ["threads", "--all", "--json"])
    assert remaining.exit_code == 0, remaining.output
    remaining_ids = [t["id"] for t in json.loads(remaining.stdout)["threads"]]
    assert remaining_ids == ["thr_recent"]


def test_cli_threads_prune_dry_run_respects_config_without_deleting(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    codex_home.mkdir(parents=True, exist_ok=True)
    (codex_home / "config.toml").write_text("session_retention_days = 7\n", encoding="utf-8")

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    _seed_persisted_thread(
        thread_id="thr_cfg_old",
        title="Config Old",
        cwd=workspace,
        age_days=14,
    )

    runner = CliRunner()
    dry_res = runner.invoke(cli_app, ["threads", "prune", "--dry-run", "--json"])
    assert dry_res.exit_code == 0, dry_res.output
    payload = json.loads(dry_res.stdout)
    assert payload["dry_run"] is True
    assert payload["pruned_thread_ids"] == ["thr_cfg_old"]

    # Rollout file must still exist after dry-run
    assert (get_sessions_dir() / "thr_cfg_old.jsonl").is_file()


# ---------------------------------------------------------------------------
# TUI: /permissions grant / revoke / paths + Windows path quoting
# ---------------------------------------------------------------------------


def test_split_slash_args_preserves_windows_backslashes_and_quotes() -> None:
    assert _split_slash_args(r"grant C:\Users\Alice\docs ro") == [
        "grant",
        r"C:\Users\Alice\docs",
        "ro",
    ]
    assert _split_slash_args(r'grant "C:\Users\Alice\My Shared Docs" rw') == [
        "grant",
        r"C:\Users\Alice\My Shared Docs",
        "rw",
    ]
    assert _split_slash_args(r"revoke 'C:\Program Files\My Tool' all") == [
        "revoke",
        r"C:\Program Files\My Tool",
        "all",
    ]


async def test_tui_permissions_slash_commands_and_sdk_calls(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "home"))
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    simple_dir = tmp_path / "extra_ro"
    simple_dir.mkdir()
    spaced_dir = tmp_path / "My Folder With Spaces"
    spaced_dir.mkdir()

    engine = CodexEngine(provider=FakeModelProvider())
    tui_app = CodexTuiApp(cwd=workspace, provider="fake", engine=engine)

    grant_calls: list[dict[str, Any]] = []
    revoke_calls: list[dict[str, Any]] = []
    list_calls: int = 0

    async with tui_app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert tui_app._client is not None

        real_grant = tui_app._client.permissions_grant_path
        real_revoke = tui_app._client.permissions_revoke_path
        real_list = tui_app._client.permissions_list_paths

        async def _spy_grant(path: str, *, access: Any = "ro", profile: str | None = None) -> Any:
            grant_calls.append({"path": path, "access": access, "profile": profile})
            return await real_grant(path, access=access, profile=profile)

        async def _spy_revoke(
            path: str,
            *,
            access: Any = "all",
            profile: str | None = None,
        ) -> Any:
            revoke_calls.append({"path": path, "access": access, "profile": profile})
            return await real_revoke(path, access=access, profile=profile)

        async def _spy_list(*, profile: str | None = None) -> Any:
            nonlocal list_calls
            list_calls += 1
            return await real_list(profile=profile)

        monkeypatch.setattr(tui_app._client, "permissions_grant_path", _spy_grant)
        monkeypatch.setattr(tui_app._client, "permissions_revoke_path", _spy_revoke)
        monkeypatch.setattr(tui_app._client, "permissions_list_paths", _spy_list)

        async def submit(text: str) -> None:
            prompt_input = tui_app.query_one("#prompt-input", Input)
            prompt_input.value = text
            await prompt_input.action_submit()
            await pilot.pause()
            await tui_app.wait_for_idle()
            await pilot.pause()

        # 1. Existing policy switching still works
        await submit("/permissions")
        assert any("Current approval policy: on-request" in line for line in tui_app.log_history)
        await submit("/permissions never")
        assert tui_app.approval_policy == ApprovalPolicy.NEVER
        await submit("/permissions on-request")
        assert tui_app.approval_policy == ApprovalPolicy.ON_REQUEST

        # 2. /permissions grant <dir> ro (unquoted, preserves Windows backslashes)
        await submit(f"/permissions grant {simple_dir} ro")
        assert len(grant_calls) == 1
        assert grant_calls[0]["path"] == str(simple_dir)
        assert grant_calls[0]["access"] == "ro"
        assert any(
            "Granted ro access" in line and str(simple_dir.resolve()) in line
            for line in tui_app.log_history
        )

        # 3. /permissions grant "<dir with spaces>" rw (quoted Windows path with spaces)
        await submit(f'/permissions grant "{spaced_dir}" rw')
        assert len(grant_calls) == 2
        assert grant_calls[1]["path"] == str(spaced_dir)
        assert grant_calls[1]["access"] == "rw"
        assert any(
            "Granted rw access" in line and str(spaced_dir.resolve()) in line
            for line in tui_app.log_history
        )

        # 4. /permissions paths displays both readable and writable roots
        await submit("/permissions paths")
        assert list_calls == 1
        assert any(
            str(simple_dir.resolve()) in line and str(spaced_dir.resolve()) in line
            for line in tui_app.log_history
        )

        # 5. /permissions revoke <dir> (default access="all") and quoted path with explicit mode
        await submit(f"/permissions revoke {simple_dir}")
        assert len(revoke_calls) == 1
        assert revoke_calls[0]["path"] == str(simple_dir)
        assert revoke_calls[0]["access"] == "all"
        assert any(
            "Revoked all access" in line and str(simple_dir.resolve()) in line
            for line in tui_app.log_history
        )

        await submit(f'/permissions revoke "{spaced_dir}" rw')
        assert len(revoke_calls) == 2
        assert revoke_calls[1]["path"] == str(spaced_dir)
        assert revoke_calls[1]["access"] == "rw"

        # 6. Verify both roots are now gone
        listed_after = await real_list()
        assert listed_after.readable_roots == []
        assert listed_after.writable_roots == []
