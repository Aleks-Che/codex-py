"""End-to-end tests for Session Forking and Alternative Git Worktree workflows."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPointF
from PySide6.QtGui import QEnterEvent
from PySide6.QtWidgets import QApplication

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    WorktreeManager,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.widgets import (
    ChatPanelWidget,
    ForkSessionDialog,
    MessageCardWidget,
    ProjectSidebarWidget,
)
from codex_protocol import ApprovalPolicy, CodexConfig, UserMessageItem


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication([])


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Codex Tester"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    (repo_dir / "main.py").write_text("print('v1')\n", encoding="utf-8")
    subprocess.run(["git", "add", "."], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial commit"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )


async def test_fork_at_latest_and_earlier_item_plus_isolated_worktree_handoff(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    repo_dir = tmp_path / "my_repo"
    _init_git_repo(repo_dir)
    wt_dir = tmp_path / "worktrees"
    wt_mgr = WorktreeManager(worktrees_dir=wt_dir)

    scripted = [
        [ModelChunk(text_delta="Answer to turn 1", finish_reason="stop")],
        [ModelChunk(text_delta="Answer to turn 2", finish_reason="stop")],
        # Turn inside isolated worktree edits main.py
        [
            ModelChunk(
                tool_calls=[
                    {
                        "id": "call_wt_edit",
                        "name": "write_file",
                        "arguments": {"path": "main.py", "content": "print('v2-from-worktree')\n"},
                    }
                ],
                finish_reason="tool_calls",
            )
        ],
        [ModelChunk(text_delta="Updated main.py in isolated worktree!", finish_reason="stop")],
    ]
    engine = CodexEngine(
        provider=FakeModelProvider(scripted_responses=scripted),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST),
    )
    ctrl = DesktopBackendController(
        engine=engine,
        persist_state=False,
        worktree_manager=wt_mgr,
    )
    ctrl.set_auto_approve(True)

    async with ctrl:
        assert await ctrl.is_git_repo(repo_dir) is True
        non_git = tmp_path / "plain_dir"
        non_git.mkdir()
        assert await ctrl.is_git_repo(non_git) is False

        # Run 2 turns on the parent thread
        parent = await ctrl.create_thread(
            cwd=str(repo_dir),
            provider="fake",
            model="m1",
            title="Original Chat",
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        h1 = await ctrl.send_prompt(parent.thread.id, "First prompt")
        await h1.wait()
        h2 = await ctrl.send_prompt(parent.thread.id, "Second prompt")
        await h2.wait()

        parent_model = ctrl.get_thread_model(parent.thread.id)
        assert parent_model is not None
        user_items = [
            it for it in parent_model.items.values() if isinstance(it, UserMessageItem)
        ]
        assert len(user_items) == 2
        second_user_id = user_items[1].id

        # 1. Fork strictly BEFORE second user message (same working directory)
        early_fork, early_wt = await ctrl.fork_thread(
            parent.thread.id,
            title="Early Branch",
            before_item_id=second_user_id,
            in_new_worktree=False,
        )
        assert early_wt is None
        assert early_fork.thread.parent_thread_id == parent.thread.id
        assert early_fork.thread.title == "Early Branch"
        assert early_fork.thread.worktree_path is None
        early_users = [
            it for it in early_fork.items.values() if isinstance(it, UserMessageItem)
        ]
        assert len(early_users) == 1  # Strictly before Turn 2!

        # 2. Fork at latest state INTO A NEW ISOLATED GIT WORKTREE
        wt_fork, created_wt = await ctrl.fork_thread(
            parent.thread.id,
            title="Worktree Experiment",
            in_new_worktree=True,
            worktree_base_ref="HEAD",
            worktree_name="exp-branch",
        )
        assert created_wt is not None
        assert created_wt.id == "exp-branch"
        assert created_wt.owner_thread_id == wt_fork.thread.id
        assert wt_fork.thread.parent_thread_id == parent.thread.id
        assert wt_fork.thread.worktree_path == str(created_wt.path)
        assert Path(ctrl.resolve_thread_project_root(wt_fork.thread)) == repo_dir.resolve()

        # Both parent turns were copied into the worktree fork
        wt_users = [it for it in wt_fork.items.values() if isinstance(it, UserMessageItem)]
        assert len(wt_users) == 2

        # Run a mutating turn inside the isolated worktree -> main repo MUST stay untouched!
        h_wt = await ctrl.send_prompt(wt_fork.thread.id, "Change main.py")
        await h_wt.wait()
        assert (created_wt.path / "main.py").read_text(encoding="utf-8") == (
            "print('v2-from-worktree')\n"
        )
        assert (repo_dir / "main.py").read_text(encoding="utf-8") == "print('v1')\n"

        # Listed worktrees show owner_thread_id bound to wt_fork
        listed = await ctrl.list_worktrees(str(repo_dir))
        assert len(listed) == 1
        assert listed[0].id == "exp-branch"
        assert listed[0].owner_thread_id == wt_fork.thread.id

        # Apply changes from isolated worktree cleanly back to main repo!
        handoff = await ctrl.handoff_worktree_to_main(str(created_wt.path))
        assert handoff.applied is True
        assert "main.py" in handoff.changed_files
        assert (repo_dir / "main.py").read_text(encoding="utf-8") == (
            "print('v2-from-worktree')\n"
        )

        # Clean up worktree (force=True because worktree has modified main.py)
        removed = await ctrl.remove_worktree(str(repo_dir), str(created_wt.path), force=True)
        assert removed is True
        assert await ctrl.list_worktrees(str(repo_dir)) == []

        # 3. Standalone new chat in a fresh isolated worktree
        fresh_wt_model, fresh_wt = await ctrl.create_worktree_thread(
            repo_cwd=str(repo_dir),
            name="standalone-wt",
            provider="fake",
            model="m1",
        )
        assert fresh_wt.owner_thread_id == fresh_wt_model.thread.id
        assert fresh_wt_model.thread.worktree_path == str(fresh_wt.path)
        await ctrl.remove_worktree(str(repo_dir), str(fresh_wt.path), force=True)


def test_fork_dialog_chat_banners_and_sidebar_buttons() -> None:
    _ensure_qapp()

    # 1. ForkSessionDialog toggles worktree inputs properly
    dlg = ForkSessionDialog(
        default_title="Game (fork)",
        is_git_repo=True,
        prefer_worktree=True,
        cutoff_label="Before prompt #2",
    )
    assert dlg.fork_title() == "Game (fork)"
    assert dlg.use_new_worktree() is True
    assert dlg.base_ref_edit.isEnabled() is True
    dlg.current_checkout_radio.setChecked(True)
    assert dlg.use_new_worktree() is False
    assert dlg.base_ref_edit.isEnabled() is False
    dlg.close()

    non_git_dlg = ForkSessionDialog(default_title="Plain (fork)", is_git_repo=False)
    assert non_git_dlg.new_worktree_radio.isEnabled() is False
    assert non_git_dlg.use_new_worktree() is False
    non_git_dlg.close()

    # 2. Sidebar exposes Fork & Worktrees buttons
    sidebar = ProjectSidebarWidget()
    assert "Fork" in sidebar.fork_thread_button.text()
    assert "Worktrees" in sidebar.worktrees_button.text()

    # 3. ChatPanel renders Forked-from banner, Worktree bar, and hover Fork button on final answer
    from codex_desktop.state import ThreadUiModel
    from codex_protocol import AgentMessageItem, TextInput, Thread

    panel = ChatPanelWidget()
    forked_thread = Thread(
        cwd="/tmp/wt-1",
        worktree_path="/tmp/wt-1",
        parent_thread_id="thr_parent_123",
        title="Experiment",
        provider="fake",
        model="m1",
    )
    ui_model = ThreadUiModel(thread=forked_thread)
    u_item = UserMessageItem(content=[TextInput(text="Try idea B")])
    a_item = AgentMessageItem(text="Done trying idea B.", phase="final_answer")
    ui_model.upsert_item(u_item, turn_id="t1")
    ui_model.upsert_item(a_item, turn_id="t1")

    parent_clicks: list[str] = []
    apply_clicks: list[str] = []
    fork_item_clicks: list[str] = []
    panel.parent_thread_clicked.connect(parent_clicks.append)
    panel.apply_worktree_requested.connect(apply_clicks.append)
    panel.fork_from_item_requested.connect(fork_item_clicks.append)

    panel.render_thread(ui_model, parent_title="Original Chat")
    assert panel.fork_banner_button.isHidden() is False
    assert "Original Chat" in panel.fork_banner_button.text()
    assert panel.worktree_banner.isHidden() is False

    panel.fork_banner_button.click()
    assert parent_clicks == ["thr_parent_123"]

    panel.apply_worktree_button.click()
    assert apply_clicks == ["/tmp/wt-1"]

    user_card = panel.item_widgets[u_item.id]
    assert isinstance(user_card, MessageCardWidget)
    assert user_card.fork_button is None
    assert user_card.copy_button is not None
    assert user_card.edit_button is not None

    agent_card = panel.item_widgets[a_item.id]
    assert isinstance(agent_card, MessageCardWidget)
    assert agent_card.fork_button is not None
    assert agent_card.fork_button.isHidden() is True
    enter_ev = QEnterEvent(QPointF(10.0, 10.0), QPointF(10.0, 10.0), QPointF(10.0, 10.0))
    QApplication.sendEvent(agent_card, enter_ev)
    assert agent_card.fork_button.isHidden() is False
    agent_card.fork_button.click()
    assert fork_item_clicks == [a_item.id]
