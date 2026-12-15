"""Unit tests for Stage 4 Block B: Git worktrees and prompt-level filesystem checkpoints."""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

import pytest

from codex_core.checkpoints import (
    DEFAULT_SKIP_DIRS,
    CheckpointManager,
    DirtyWorkspaceError,
)
from codex_core.worktrees import WorktreeError, WorktreeManager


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
    (repo / ".gitignore").write_text(".env.example\nlocal.txt\nsecrets/\n", encoding="utf-8")
    (repo / "app.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _git(repo, "add", ".gitignore", "app.py", "README.md")
    _git(repo, "commit", "-m", "initial commit")
    return repo


# ---------------------------------------------------------------------------
# WorktreeManager tests
# ---------------------------------------------------------------------------


async def test_create_worktree_copies_worktreeinclude_and_agents_override(tmp_path: Path) -> None:
    outside_secret = tmp_path / "outside.txt"
    outside_secret.write_text("do-not-copy", encoding="utf-8")

    repo = _init_git_repo(tmp_path / "repo")
    (repo / ".env.example").write_text("API_KEY=demo\n", encoding="utf-8")
    (repo / "local.txt").write_text("local-settings\n", encoding="utf-8")
    (repo / "secrets").mkdir()
    (repo / "secrets" / "token.txt").write_text("tok-123\n", encoding="utf-8")
    (repo / "AGENTS.override.md").write_text("# Local Agent Rules\n", encoding="utf-8")
    (repo / ".worktreeinclude").write_text(
        "\n".join(
            [
                "# Included ignored local files",
                "",
                ".env.example",
                "local.txt",
                "secrets/*.txt",
                "../outside.txt",
                "/etc/passwd",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    info = await manager.create_worktree(repo, name="feature-a")

    assert info.id == "feature-a"
    assert info.path.is_dir()
    assert info.repo_root == repo.resolve()
    assert info.base_ref == "HEAD"
    assert len(info.head_sha) >= 7
    assert (info.path / ".env.example").read_text(encoding="utf-8") == "API_KEY=demo\n"
    assert (info.path / "local.txt").read_text(encoding="utf-8") == "local-settings\n"
    assert (info.path / "secrets" / "token.txt").read_text(encoding="utf-8") == "tok-123\n"
    assert (info.path / "AGENTS.override.md").read_text(encoding="utf-8") == "# Local Agent Rules\n"
    assert not (info.path / "outside.txt").exists()

    listed = await manager.list_worktrees(repo)
    assert [w.id for w in listed] == ["feature-a"]


async def test_worktree_handoff_to_main_applies_tracked_and_new_files(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    (repo / "AGENTS.override.md").write_text("# Override\n", encoding="utf-8")

    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    wt = await manager.create_worktree(repo, name="wt-handoff")

    # Edit tracked file and add a new untracked file in the worktree
    (wt.path / "app.py").write_text("line1\nline2_edited\nline3\n", encoding="utf-8")
    (wt.path / "new_module.py").write_text("VALUE = 42\n", encoding="utf-8")

    result = await manager.handoff_to_main(wt.path, repo)

    assert result.applied is True
    assert result.conflict_error is None
    assert set(result.changed_files) == {"app.py", "new_module.py"}
    assert "line2_edited" in result.diff
    assert (repo / "app.py").read_text(encoding="utf-8") == "line1\nline2_edited\nline3\n"
    assert (repo / "new_module.py").read_text(encoding="utf-8") == "VALUE = 42\n"

    # Verify handoff did not permanently stage anything in the worktree
    staged = _git(wt.path, "diff", "--cached", "--name-only")
    assert staged == ""


async def test_worktree_handoff_conflict_leaves_main_untouched(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    wt = await manager.create_worktree(repo, name="wt-conflict")

    # Conflicting edit on the same line in both worktree and main repo
    (wt.path / "app.py").write_text("line1\nworktree_change\nline3\n", encoding="utf-8")
    (wt.path / "extra.py").write_text("should_not_be_written = True\n", encoding="utf-8")
    main_content = "line1\nmain_repo_change\nline3\n"
    (repo / "app.py").write_text(main_content, encoding="utf-8")

    result = await manager.handoff_to_main(wt.path, repo)

    assert result.applied is False
    assert result.conflict_error is not None
    assert len(result.conflict_error) > 0
    # Main repo must remain completely unmodified
    assert (repo / "app.py").read_text(encoding="utf-8") == main_content
    assert not (repo / "extra.py").exists()


async def test_remove_and_prune_worktrees(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees", max_retention=2)

    wt1 = await manager.create_worktree(repo, name="wt-1")
    await asyncio.sleep(0.01)
    wt2 = await manager.create_worktree(repo, name="wt-2")
    await asyncio.sleep(0.01)
    wt3 = await manager.create_worktree(repo, name="wt-3")

    assert [w.id for w in await manager.list_worktrees(repo)] == ["wt-1", "wt-2", "wt-3"]

    # Prune should remove oldest (wt-1), keeping max_retention=2
    pruned = await manager.prune_old_worktrees(repo)
    assert pruned == 1
    assert not wt1.path.exists()
    assert [w.id for w in await manager.list_worktrees(repo)] == ["wt-2", "wt-3"]

    # Explicit remove_worktree cleans up cleanly
    removed = await manager.remove_worktree(repo, wt2.path)
    assert removed is True
    assert not wt2.path.exists()
    assert [w.id for w in await manager.list_worktrees(repo)] == ["wt-3"]

    # Removing an already-absent worktree returns False
    assert await manager.remove_worktree(repo, wt2.path) is False

    # Dirty worktree requires force=True
    (wt3.path / "dirty.txt").write_text("untracked", encoding="utf-8")
    with pytest.raises(WorktreeError):
        await manager.remove_worktree(repo, wt3.path, force=False)
    assert await manager.remove_worktree(repo, wt3.path, force=True) is True
    assert not wt3.path.exists()
    assert await manager.list_worktrees(repo) == []


async def test_create_worktree_rejects_non_git_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    not_a_repo = tmp_path / "plain"
    not_a_repo.mkdir()
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.resolve()))
    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")

    with pytest.raises(WorktreeError):
        await manager.create_worktree(not_a_repo)


# ---------------------------------------------------------------------------
# CheckpointManager tests
# ---------------------------------------------------------------------------


def test_checkpoint_snapshot_and_restore_cycle(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.py").write_text("a = 1\n", encoding="utf-8")
    (workspace / "b.py").write_text("b = 2\n", encoding="utf-8")
    (workspace / "pkg").mkdir()
    (workspace / "pkg" / "stay.py").write_text("stay = True\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    record = manager.create_checkpoint(label="before-agent-turn")

    assert record.label == "before-agent-turn"
    assert set(record.file_hashes) == {"a.py", "b.py", "pkg/stay.py"}

    # Simulate agent turn: modify a.py, delete b.py, create c.py
    (workspace / "a.py").write_text("a = 999\n", encoding="utf-8")
    (workspace / "b.py").unlink()
    (workspace / "c.py").write_text("c = 3\n", encoding="utf-8")
    (workspace / "new_dir").mkdir()
    (workspace / "new_dir" / "temp.py").write_text("tmp = 1\n", encoding="utf-8")

    manager.record_agent_state(record.id)

    result = manager.restore_checkpoint(record.id)

    assert result.checkpoint_id == record.id
    assert result.restored_files == ["a.py", "b.py"]
    assert result.deleted_files == ["c.py", "new_dir/temp.py"]
    assert (workspace / "a.py").read_text(encoding="utf-8") == "a = 1\n"
    assert (workspace / "b.py").read_text(encoding="utf-8") == "b = 2\n"
    assert (workspace / "pkg" / "stay.py").read_text(encoding="utf-8") == "stay = True\n"
    assert not (workspace / "c.py").exists()
    assert not (workspace / "new_dir").exists()


def test_checkpoint_dirty_check_protects_manual_edits_until_forced(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.py").write_text("original\n", encoding="utf-8")
    (workspace / "b.py").write_text("keep\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    record = manager.create_checkpoint(label="turn-1")

    # Agent edits a.py and deletes b.py
    (workspace / "a.py").write_text("agent edit\n", encoding="utf-8")
    (workspace / "b.py").unlink()
    manager.record_agent_state(record.id)

    # User manually edits a.py after agent turn finishes
    (workspace / "a.py").write_text("manual user edit\n", encoding="utf-8")

    # Dirty check must fail and leave workspace completely untouched
    with pytest.raises(DirtyWorkspaceError) as exc_info:
        manager.restore_checkpoint(record.id, force=False)

    assert exc_info.value.modified_paths == ["a.py"]
    assert (workspace / "a.py").read_text(encoding="utf-8") == "manual user edit\n"
    assert not (workspace / "b.py").exists()

    # Force restore overrides dirty protection
    res = manager.restore_checkpoint(record.id, force=True)
    assert res.restored_files == ["a.py", "b.py"]
    assert (workspace / "a.py").read_text(encoding="utf-8") == "original\n"
    assert (workspace / "b.py").read_text(encoding="utf-8") == "keep\n"


def test_checkpoint_skips_default_dirs_and_oversized_files(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "small.py").write_text("ok = True\n", encoding="utf-8")
    (workspace / "big.bin").write_bytes(b"x" * 2048)

    for skip_dir in (".venv", "node_modules", "__pycache__"):
        assert skip_dir in DEFAULT_SKIP_DIRS
        d = workspace / skip_dir
        d.mkdir()
        (d / "ignored.txt").write_text("ignore me", encoding="utf-8")

    manager = CheckpointManager(
        workspace,
        storage_dir=tmp_path / "cp_store",
        max_file_bytes=1024,
    )
    record = manager.create_checkpoint(label="skip-test")

    assert list(record.file_hashes) == ["small.py"]
    assert "big.bin" in record.skipped_paths
    assert not any(
        p.startswith((".venv/", "node_modules/", "__pycache__/")) for p in record.file_hashes
    )

    # Modify small.py and record agent state; restore must not delete skipped dirs or oversized file
    (workspace / "small.py").write_text("changed\n", encoding="utf-8")
    manager.record_agent_state(record.id)

    res = manager.restore_checkpoint(record.id)
    assert res.restored_files == ["small.py"]
    assert res.deleted_files == []
    assert (workspace / "small.py").read_text(encoding="utf-8") == "ok = True\n"
    assert (workspace / "big.bin").read_bytes() == b"x" * 2048
    assert (workspace / ".venv" / "ignored.txt").read_text(encoding="utf-8") == "ignore me"
    assert (workspace / "node_modules" / "ignored.txt").read_text(encoding="utf-8") == "ignore me"


def test_checkpoint_list_and_dirty_check_without_agent_state(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "file.txt").write_text("v1\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    cp1 = manager.create_checkpoint(label="first")
    (workspace / "file.txt").write_text("v2\n", encoding="utf-8")
    cp2 = manager.create_checkpoint(label="second")

    listed = manager.list_checkpoints()
    assert [c.id for c in listed] == [cp1.id, cp2.id]
    assert [c.label for c in listed] == ["first", "second"]

    # Without record_agent_state, editing file.txt triggers dirty-check against cp2 baseline
    (workspace / "file.txt").write_text("v3\n", encoding="utf-8")
    with pytest.raises(DirtyWorkspaceError) as exc_info:
        manager.restore_checkpoint(cp2.id, force=False)
    assert exc_info.value.modified_paths == ["file.txt"]
