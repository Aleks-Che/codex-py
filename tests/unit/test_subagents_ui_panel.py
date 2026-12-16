"""Tests for the right-pane Subagents tab, live child-thread streaming, and activity viewer."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import aiosqlite
import pytest

from codex_core import (
    CodexEngine,
    JsonlRolloutStore,
    ModelChunk,
    SqliteThreadIndex,
    ToolRegistry,
)
from codex_desktop.controller import DesktopBackendController
from codex_protocol import (
    AgentMessageItem,
    CodexConfig,
    CollabToolCallItem,
    CommandExecutionItem,
    FileChangeEntry,
    FileChangeItem,
    ItemCompletedEvent,
    ItemStartedEvent,
    ItemStatus,
    ProviderCapabilities,
    ReasoningItem,
    TextInput,
    Thread,
    ThreadStartedEvent,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
)


class _SubagentScriptedProvider:
    name = "fake-sub"
    capabilities = ProviderCapabilities(streaming_tools=True)

    def __init__(self) -> None:
        self._parent_step = 0
        self._child_calls = 0

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort
        sys_text = "\n".join(
            str(m.get("content", "")) for m in messages if m.get("role") == "system"
        )
        if "Subagent Role (explorer)" in sys_text:
            self._child_calls += 1
            yield ModelChunk(reasoning_delta="Inspecting workspace structure.")
            yield ModelChunk(
                text_delta="Explorer found 2 Python modules.",
                finish_reason="stop",
            )
            return

        if self._parent_step == 0:
            self._parent_step += 1
            yield ModelChunk(
                tool_calls=[
                    {
                        "id": "call_spawn_1",
                        "name": "spawn_agent",
                        "arguments": {
                            "role": "explorer",
                            "prompt": "Survey the project layout",
                        },
                    }
                ],
                finish_reason="tool_calls",
            )
            return

        if self._parent_step == 1:
            self._parent_step += 1
            # Extract child_thread_id from the tool response of spawn_agent.
            last_tool_msg = next(
                (str(m.get("content", "")) for m in reversed(messages) if m.get("role") == "tool"),
                "",
            )
            child_id = ""
            for token in last_tool_msg.split():
                if token.startswith("thr_"):
                    child_id = token.strip(".,;:'\"()")
                    break
            yield ModelChunk(
                tool_calls=[
                    {
                        "id": "call_wait_1",
                        "name": "wait_agent",
                        "arguments": {"child_thread_id": child_id},
                    }
                ],
                finish_reason="tool_calls",
            )
            return

        yield ModelChunk(text_delta="Subagent exploration finished.", finish_reason="stop")


async def test_sqlite_index_migrates_and_persists_subagent_role(tmp_path: Path) -> None:
    db_path = tmp_path / "state.db"

    # Simulate a legacy SQLite DB created before the `subagent_role` column existed.
    async with aiosqlite.connect(db_path) as db:
        await db.execute(
            """
            CREATE TABLE threads (
                id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                cwd TEXT NOT NULL,
                model TEXT NOT NULL,
                provider TEXT NOT NULL,
                parent_thread_id TEXT,
                last_seq INTEGER NOT NULL,
                archived INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                body_text TEXT NOT NULL DEFAULT ''
            )
            """
        )
        await db.commit()

    index = SqliteThreadIndex(db_path=db_path)
    child = Thread(
        id="thr_child_sub",
        title="[explorer] Survey repo",
        cwd=str(tmp_path),
        model="gpt-5",
        provider="fake",
        parent_thread_id="thr_parent_1",
        subagent_role="explorer",
        last_seq=4,
    )
    await index.upsert_thread(child, body_text="Explorer findings")

    loaded = await index.get_thread("thr_child_sub")
    assert loaded is not None
    assert loaded.parent_thread_id == "thr_parent_1"
    assert loaded.subagent_role == "explorer"

    listed = await index.list_threads()
    assert any(t.id == "thr_child_sub" and t.subagent_role == "explorer" for t in listed)


async def test_live_subagent_events_stream_to_desktop_controller(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    cfg = CodexConfig()
    cfg.model_providers["fake-sub"] = cfg.model_providers["ollama"].model_copy(
        update={"name": "fake-sub", "max_concurrent_sessions": 4}
    )
    provider = _SubagentScriptedProvider()
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        provider=provider,
        store=store,
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
        enable_subagents=True,
    )

    controller = DesktopBackendController(
        engine=engine,
        config=cfg,
        persist_state=False,
    )
    await controller.start()
    try:
        parent_ui = await controller.create_thread(
            cwd=str(workspace),
            provider="fake-sub",
            model="fake-model",
        )
        handle = await controller.send_prompt(
            parent_ui.thread.id,
            "Explore the repository using a subagent",
            provider="fake-sub",
            model="fake-model",
        )
        await asyncio.wait_for(handle.wait(), timeout=10.0)
        # Allow queued child-thread notifications to settle.
        await asyncio.sleep(0.05)

        subagents = controller.get_subagents_for_thread(parent_ui.thread.id)
        assert len(subagents) == 1
        child_id, child_model, collab_items = subagents[0]
        assert child_model is not None
        assert child_model.thread.parent_thread_id == parent_ui.thread.id
        assert child_model.thread.subagent_role == "explorer"
        assert controller.is_subagent_thread(child_id) is True
        assert controller.is_subagent_thread(parent_ui.thread.id) is False
        assert collab_items

        # Live child items streamed directly to DesktopBackendController without manual reload!
        child_texts = [
            item.text
            for item in child_model.ordered_items()
            if isinstance(item, AgentMessageItem)
        ]
        assert any("Explorer found 2 Python modules." in t for t in child_texts)
    finally:
        await controller.close()


async def test_desktop_subagents_tab_inactive_by_default_and_opens_activity_viewer(
    tmp_path: Path,
) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from codex_desktop.i18n import get_language, set_language
    from codex_desktop.window import CodexMainWindow

    app = QApplication.instance()
    if app is None:
        app = QApplication([])

    prev_lang = get_language()
    controller = DesktopBackendController(
        config=CodexConfig(),
        persist_state=False,
    )
    window = CodexMainWindow(controller=controller, cwd=str(tmp_path))
    try:
        set_language("ru")
        window.retranslate_ui()

        # 1) By default, right pane has 3 tabs and tab 2 ("Субагенты") is disabled / greyed out.
        assert window.right_tabs.count() == 3
        assert window.right_tabs.tabText(2) == "Субагенты"
        assert window.right_tabs.isTabEnabled(2) is False

        # 2) Create two regular chats + a user fork; none use subagents -> tab 2 stays disabled.
        chat_plain = Thread(
            id="thr_plain",
            title="Plain Chat",
            cwd=str(tmp_path),
            model="gpt-5",
            provider="ollama",
        )
        chat_parent = Thread(
            id="thr_parent",
            title="Parent Chat",
            cwd=str(tmp_path),
            model="gpt-5",
            provider="ollama",
        )
        chat_fork = Thread(
            id="thr_user_fork",
            title="Parent Chat (fork)",
            cwd=str(tmp_path),
            model="gpt-5",
            provider="ollama",
            parent_thread_id="thr_parent",
        )
        for thr in (chat_plain, chat_parent, chat_fork):
            await controller._handle_event(ThreadStartedEvent(seq=1, thread=thr))

        window.select_thread("thr_parent")
        assert window.right_tabs.isTabEnabled(2) is False

        # 3) Spawn a subagent child thread + CollabToolCallItem on thr_parent.
        sub_child = Thread(
            id="thr_sub_1",
            title="[worker] Implement parser",
            cwd=str(tmp_path),
            model="gpt-5-mini",
            provider="ollama",
            parent_thread_id="thr_parent",
            subagent_role="worker",
        )
        await controller._handle_event(ThreadStartedEvent(seq=1, thread=sub_child))
        await controller._handle_event(
            ItemCompletedEvent(
                seq=2,
                thread_id="thr_parent",
                turn_id="turn_p1",
                item=CollabToolCallItem(
                    id="item_collab_1",
                    tool_call_id="call_sub_1",
                    agent_role="worker",
                    child_thread_id="thr_sub_1",
                    prompt="Implement JSON parser and tests",
                    status=ItemStatus.COMPLETED,
                    execution_status=ToolExecutionStatus.COMPLETED,
                ),
            )
        )

        # Tab 2 is now enabled with count, while subagent thread is hidden from left sidebar.
        assert window.right_tabs.isTabEnabled(2) is True
        assert window.right_tabs.tabText(2) == "Субагенты (1)"
        assert window.subagents_panel.subagents_list.count() == 1

        visible_sidebar_ids = window._visible_thread_ids()
        assert "thr_parent" in visible_sidebar_ids
        assert "thr_user_fork" in visible_sidebar_ids
        assert "thr_sub_1" not in visible_sidebar_ids

        # 4) Stream rich activity into the subagent child thread.
        await controller._handle_event(
            TurnStartedEvent(seq=2, thread_id="thr_sub_1", turn_id="turn_c1")
        )
        await controller._handle_event(
            ItemCompletedEvent(
                seq=3,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                item=UserMessageItem(
                    id="c_u1",
                    content=[TextInput(text="Implement JSON parser and tests")],
                    status=ItemStatus.COMPLETED,
                ),
            )
        )
        await controller._handle_event(
            ItemCompletedEvent(
                seq=4,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                item=ReasoningItem(
                    id="c_r1",
                    summary="Checking existing parser helpers first.",
                    status=ItemStatus.COMPLETED,
                ),
            )
        )
        await controller._handle_event(
            ItemCompletedEvent(
                seq=5,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                item=CommandExecutionItem(
                    id="c_cmd1",
                    command="pytest tests/unit/test_parser.py",
                    cwd=str(tmp_path),
                    exit_code=0,
                    stdout="3 passed in 0.12s",
                    status=ItemStatus.COMPLETED,
                    execution_status=ToolExecutionStatus.COMPLETED,
                ),
            )
        )
        await controller._handle_event(
            ItemCompletedEvent(
                seq=6,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                item=FileChangeItem(
                    id="c_fc1",
                    changes=[
                        FileChangeEntry(path="src/parser.py", kind="create", diff="+def p():")
                    ],
                    status=ItemStatus.COMPLETED,
                    execution_status=ToolExecutionStatus.COMPLETED,
                ),
            )
        )
        await controller._handle_event(
            ItemStartedEvent(
                seq=7,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                item=AgentMessageItem(id="c_msg1", text="", status=ItemStatus.IN_PROGRESS),
            )
        )

        # Clicking the subagent in the top list opens its live activity viewer in the bottom half.
        window.right_tabs.setCurrentIndex(2)
        assert window.subagents_panel.select_subagent("thr_sub_1") is True
        viewer_text = window.subagents_panel.activity_viewer.toPlainText()
        assert "Implement JSON parser and tests" in viewer_text
        assert "Checking existing parser helpers first." in viewer_text
        assert "pytest tests/unit/test_parser.py" in viewer_text
        assert "3 passed in 0.12s" in viewer_text
        assert "src/parser.py" in viewer_text

        # Streaming delta into selected subagent updates the bottom activity viewer live!
        controller.throttler.push("thr_sub_1", "c_msg1", "text", "Parser implemented cleanly.")
        controller.throttler.flush_now()
        assert "Parser implemented cleanly." in window.subagents_panel.activity_viewer.toPlainText()

        await controller._handle_event(
            TurnCompletedEvent(
                seq=8,
                thread_id="thr_sub_1",
                turn_id="turn_c1",
                status=TurnStatus.COMPLETED,
                final_response="Parser implemented cleanly.",
            )
        )

        # 5) Theme & language toggle work cleanly on SubagentsPanelWidget.
        window.set_theme("light")
        window.set_language("en")
        assert window.right_tabs.tabText(2) == "Subagents (1)"

        # 6) Switching to a plain chat without subagents disables tab 2 & leaves tab 2 cleanly.
        window.select_thread("thr_plain")
        assert window.right_tabs.isTabEnabled(2) is False
        assert window.right_tabs.currentIndex() == 0
        assert window.right_tabs.tabText(2) == "Subagents"

        # 7) Switching back to thr_parent re-enables tab 2 (historical subagents preserved!).
        window.select_thread("thr_parent")
        assert window.right_tabs.isTabEnabled(2) is True
        assert window.subagents_panel.subagents_list.count() == 1
    finally:
        set_language(prev_lang)
        await window.shutdown_backend()
        window.close()
