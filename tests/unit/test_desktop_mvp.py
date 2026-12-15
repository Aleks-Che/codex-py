"""Headless offscreen Qt and async backend controller tests for codex-desktop Stage 3 MVP."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless
# across Windows, macOS, and Linux CI without requiring Xvfb or a desktop display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtGui import QTextCursor
from PySide6.QtWidgets import QApplication

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    SqliteThreadIndex,
)
from codex_desktop.controller import DesktopBackendController
from codex_desktop.main import main as desktop_main
from codex_desktop.state import DeltaKey, RenderThrottler, ThreadRunState, ThreadUiModel
from codex_desktop.theme import ThemeName
from codex_desktop.widgets.diff_viewer import (
    DiffSyntaxHighlighter,
    NativeDiffPanelWidget,
)
from codex_desktop.window import CodexMainWindow
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CodexConfig,
    FileChangeEntry,
    FileChangeItem,
    TokenUsage,
    ToolExecutionStatus,
)


def _current_run_state(model: ThreadUiModel) -> ThreadRunState:
    return model.run_state


def _current_theme(window: CodexMainWindow) -> ThemeName:
    return window.current_theme


def _ensure_qapp() -> QApplication:
    """Return the singleton QApplication instance in offscreen mode."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-test"])


async def _wait_until(
    predicate: object,
    *,
    timeout: float = 5.0,
    interval: float = 0.01,
) -> None:
    """Poll a zero-arg callable predicate until True or raise TimeoutError."""
    assert callable(predicate)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise TimeoutError(f"Condition not met within {timeout:.1f}s")
        await asyncio.sleep(interval)


async def test_render_throttler_coalesces_parallel_streams() -> None:
    """300 rapid deltas across 3 parallel threads coalesce cleanly with 100% text fidelity."""
    emitted_batches: list[dict[DeltaKey, str]] = []
    reconstructed: dict[DeltaKey, list[str]] = {}

    def _on_flush(batch: dict[DeltaKey, str]) -> None:
        emitted_batches.append(dict(batch))
        for key, chunk in batch.items():
            reconstructed.setdefault(key, []).append(chunk)

    throttler = RenderThrottler(on_flush=_on_flush, interval_ms=25)

    thread_ids = ("thr_alpha", "thr_beta", "thr_gamma")
    expected: dict[DeltaKey, str] = {}
    for tid in thread_ids:
        key: DeltaKey = (tid, f"msg_{tid}", "text")
        expected[key] = "".join(f"[{tid}:{idx}]" for idx in range(100))

    # Interleave 300 rapid deltas across 3 parallel streams (100 chunks per thread).
    for idx in range(100):
        for tid in thread_ids:
            throttler.push(tid, f"msg_{tid}", "text", f"[{tid}:{idx}]")
        # Yield briefly halfway through so real asyncio timer flushing is also exercised.
        if idx == 49:
            await asyncio.sleep(0.035)

    # Wait for the final scheduled timer flush to emit automatically.
    await _wait_until(lambda: not throttler.has_pending, timeout=2.0)

    assert throttler.deltas_received == 300
    assert throttler.flushes_emitted >= 1
    assert throttler.flushes_emitted < 20
    assert len(emitted_batches) == throttler.flushes_emitted

    actual = {key: "".join(parts) for key, parts in reconstructed.items()}
    assert actual == expected


def test_native_diff_viewer_highlighting_and_inline_comment() -> None:
    """NativeDiffPanelWidget highlights unified diffs and emits inline comment metadata."""
    app = _ensure_qapp()

    unified_diff = "\n".join(
        [
            "--- a/src/app.py",
            "+++ b/src/app.py",
            "@@ -1,3 +1,4 @@",
            " def greet(name: str) -> str:",
            "-    return f'hi {name}'",
            "+    cleaned = name.strip()",
            "+    return f'hello {cleaned}'",
        ]
    )

    widget = NativeDiffPanelWidget()
    try:
        # Verify highlighter instance is attached to the native QPlainTextEdit document.
        highlighters = widget.diff_view.document().findChildren(DiffSyntaxHighlighter)
        assert len(highlighters) == 1

        widget.set_changes(
            {
                "src/app.py": FileChangeEntry(
                    path="src/app.py",
                    kind="modify",
                    diff=unified_diff,
                )
            }
        )
        app.processEvents()

        assert widget.current_file_path == "src/app.py"
        assert widget.file_list.count() == 1
        assert widget.comment_button.isEnabled()

        # File-level diff headers (--- / +++) are stripped; visible blocks are:
        # 0: @@ -1,3 +1,4 @@
        # 1:  def greet(name: str) -> str:       (L1)
        # 2: -    return f'hi {name}'            (old L2)
        # 3: +    cleaned = name.strip()         (new L2)
        # 4: +    return f'hello {cleaned}'      (new L3)
        doc = widget.diff_view.document()
        assert "--- a/src/app.py" not in widget.diff_view.toPlainText()
        assert "+++ b/src/app.py" not in widget.diff_view.toPlainText()
        start_block = doc.findBlockByNumber(2)
        end_block = doc.findBlockByNumber(4)
        assert start_block.isValid()
        assert end_block.isValid()

        cursor = widget.diff_view.textCursor()
        cursor.setPosition(start_block.position())
        cursor.setPosition(
            end_block.position() + len(end_block.text()),
            QTextCursor.MoveMode.KeepAnchor,
        )
        widget.diff_view.setTextCursor(cursor)

        captured: list[tuple[str, str, str]] = []
        widget.inline_comment_requested.connect(
            lambda path, line_range, selected: captured.append((path, line_range, selected))
        )

        widget.comment_button.click()
        app.processEvents()

        assert len(captured) == 1
        emitted_path, emitted_range, emitted_text = captured[0]
        assert emitted_path == "src/app.py"
        assert emitted_range == "L2-L3"
        assert emitted_text == "\n".join(
            [
                "-    return f'hi {name}'",
                "+    cleaned = name.strip()",
                "+    return f'hello {cleaned}'",
            ]
        )
    finally:
        widget.close()
        app.processEvents()


async def test_desktop_controller_parallel_threads_and_approvals(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """DesktopBackendController runs 3 parallel threads cleanly and resolves ACCEPT/DECLINE."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    # Part 1: 3 parallel threads with concurrent interleaved streaming turns.
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_c = tmp_path / "ws_c"
    for ws in (ws_a, ws_b, ws_c):
        ws.mkdir()

    parallel_engine = CodexEngine(
        provider=FakeModelProvider(chunk_delay_seconds=0.005),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_parallel"),
        index=SqliteThreadIndex(db_path=tmp_path / "state_parallel.sqlite"),
        config=CodexConfig(approval_policy=ApprovalPolicy.NEVER),
    )

    async with DesktopBackendController(engine=parallel_engine) as controller:
        models = await asyncio.gather(
            controller.create_thread(
                cwd=str(ws_a),
                provider="fake",
                model="fake-model",
                title="Thread A",
                approval_policy=ApprovalPolicy.NEVER,
            ),
            controller.create_thread(
                cwd=str(ws_b),
                provider="fake",
                model="fake-model",
                title="Thread B",
                approval_policy=ApprovalPolicy.NEVER,
            ),
            controller.create_thread(
                cwd=str(ws_c),
                provider="fake",
                model="fake-model",
                title="Thread C",
                approval_policy=ApprovalPolicy.NEVER,
            ),
        )

        prompts = [
            "unique prompt alpha-111",
            "unique prompt beta-222",
            "unique prompt gamma-333",
        ]
        handles = await asyncio.gather(
            *(
                controller.send_prompt(model.thread.id, prompt)
                for model, prompt in zip(models, prompts, strict=True)
            )
        )
        await asyncio.gather(*(handle.wait() for handle in handles))

        for model, prompt in zip(models, prompts, strict=True):
            ui_model = controller.get_thread_model(model.thread.id)
            assert ui_model is not None
            await _wait_until(lambda m=ui_model: m.run_state == "idle", timeout=3.0)

            agent_messages = [
                item.text
                for item in ui_model.items.values()
                if isinstance(item, AgentMessageItem)
            ]
            combined = "\n".join(agent_messages)
            assert f"Fake response to: {prompt}" in combined
            for other_prompt in prompts:
                if other_prompt != prompt:
                    assert other_prompt not in combined

    # Part 2: Interactive approvals (both ACCEPT and DECLINE) on mutating write_file calls.
    approval_ws = tmp_path / "ws_approvals"
    approval_ws.mkdir()

    scripted_provider = FakeModelProvider(
        scripted_responses=[
            # Turn 1: request write_file (will be ACCEPTED)
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_accept_1",
                            "name": "write_file",
                            "arguments": {
                                "path": "accepted.txt",
                                "content": "approved content\n",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [
                ModelChunk(text_delta="Accepted write completed."),
                ModelChunk(
                    usage=TokenUsage(input_tokens=15, output_tokens=6),
                    finish_reason="stop",
                ),
            ],
            # Turn 2: request write_file (will be DECLINED)
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_decline_1",
                            "name": "write_file",
                            "arguments": {
                                "path": "declined.txt",
                                "content": "must not be written\n",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [
                ModelChunk(text_delta="Understood, write was declined."),
                ModelChunk(
                    usage=TokenUsage(input_tokens=18, output_tokens=7),
                    finish_reason="stop",
                ),
            ],
        ]
    )

    approval_engine = CodexEngine(
        provider=scripted_provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_approvals"),
        index=SqliteThreadIndex(db_path=tmp_path / "state_approvals.sqlite"),
        config=CodexConfig(approval_policy=ApprovalPolicy.ON_REQUEST),
    )

    approval_events: list[ApprovalRequestedEvent] = []
    resolved_ids: list[tuple[str, str]] = []

    async with DesktopBackendController(
        engine=approval_engine,
        on_approval_requested=approval_events.append,
        on_approval_resolved=lambda tid, req_id: resolved_ids.append((tid, req_id)),
    ) as controller:
        thread_model = await controller.create_thread(
            cwd=str(approval_ws),
            provider="fake",
            model="fake-model",
            title="Approval Thread",
            approval_policy=ApprovalPolicy.ON_REQUEST,
        )
        tid = thread_model.thread.id

        # 2a) ACCEPT flow
        handle_accept = await controller.send_prompt(tid, "Write accepted.txt")
        await _wait_until(lambda: len(approval_events) == 1, timeout=3.0)
        ev_accept = approval_events[0]
        assert ev_accept.thread_id == tid
        assert _current_run_state(thread_model) == "needs_approval"

        assert controller.resolve_approval(tid, ev_accept.request_id, ApprovalDecision.ACCEPT)
        await handle_accept.wait()
        await _wait_until(lambda: _current_run_state(thread_model) == "idle", timeout=3.0)

        assert (approval_ws / "accepted.txt").read_text(encoding="utf-8") == "approved content\n"
        assert (tid, ev_accept.request_id) in resolved_ids

        # 2b) DECLINE flow
        handle_decline = await controller.send_prompt(tid, "Write declined.txt")
        await _wait_until(lambda: len(approval_events) == 2, timeout=3.0)
        ev_decline = approval_events[1]
        assert ev_decline.thread_id == tid
        assert _current_run_state(thread_model) == "needs_approval"

        assert controller.resolve_approval(tid, ev_decline.request_id, ApprovalDecision.DECLINE)
        await handle_decline.wait()
        await _wait_until(lambda: _current_run_state(thread_model) == "idle", timeout=3.0)

        assert not (approval_ws / "declined.txt").exists()
        assert (tid, ev_decline.request_id) in resolved_ids

        declined_items = [
            item
            for item in thread_model.items.values()
            if isinstance(item, FileChangeItem)
            and item.execution_status == ToolExecutionStatus.DECLINED
        ]
        assert len(declined_items) == 1


def test_main_window_offscreen_smoke(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """CodexMainWindow initializes 3 panes, toggles themes, wires diff comments, and closes."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()

    project_a = tmp_path / "project_a"
    project_b = tmp_path / "project_b"
    project_a.mkdir()
    project_b.mkdir()

    fake_engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_window"),
        index=SqliteThreadIndex(db_path=tmp_path / "state_window.sqlite"),
    )
    controller = DesktopBackendController(engine=fake_engine)
    window = CodexMainWindow(
        controller=controller,
        provider="fake",
        model="fake-model",
        cwd=str(project_a),
        theme="dark",
    )

    try:
        # Verify all 3 native panes exist and initial workspace is registered.
        assert window.sidebar is not None
        assert window.chat_panel is not None
        assert window.diff_viewer is not None
        assert window.sidebar.projects_list.count() == 1

        # Add a second project via the sidebar signal and verify state + widget sync.
        window.sidebar.project_added.emit(str(project_b))
        app.processEvents()
        assert len(controller.list_projects()) == 2
        assert window.sidebar.projects_list.count() == 2

        # Verify dark -> light -> dark theme toggle updates QSS AND QPalette cleanly.
        assert _current_theme(window) == "dark"
        assert "Dark" in window.theme_button.text()
        dark_qss = window.styleSheet()
        assert window.palette().window().color().lightness() < 60

        window.theme_button.click()
        app.processEvents()
        assert _current_theme(window) == "light"
        assert "Light" in window.theme_button.text()
        light_qss = window.styleSheet()
        assert light_qss != dark_qss
        assert window.palette().window().color().lightness() > 200
        assert window.palette().base().color().lightness() > 200

        window.toggle_theme()
        app.processEvents()
        assert _current_theme(window) == "dark"
        assert window.palette().window().color().lightness() < 60

        # Verify inline diff comment injects selected diff snippet directly into chat prompt.
        diff_text = "--- a/demo.py\n+++ b/demo.py\n@@ -1 +1 @@\n-old()\n+new()"
        window.diff_viewer.set_changes(
            {"demo.py": FileChangeEntry(path="demo.py", kind="modify", diff=diff_text)}
        )
        doc = window.diff_viewer.diff_view.document()
        target_block = doc.findBlockByNumber(2)  # "+new()" (headers stripped)
        cursor = window.diff_viewer.diff_view.textCursor()
        cursor.setPosition(target_block.position())
        cursor.setPosition(
            target_block.position() + len(target_block.text()),
            QTextCursor.MoveMode.KeepAnchor,
        )
        window.diff_viewer.diff_view.setTextCursor(cursor)
        window.diff_viewer.comment_button.click()
        app.processEvents()

        prompt_text = window.chat_panel.prompt_edit.toPlainText()
        assert "demo.py" in prompt_text
        assert "L1-L1" in prompt_text
        assert "+new()" in prompt_text
    finally:
        assert window.close()
        app.processEvents()

    # Verify CLI --smoke-exit entrypoint exits cleanly with status 0 in offscreen mode.
    assert desktop_main(["--smoke-exit", "--cwd", str(project_a)]) == 0
