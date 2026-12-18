"""Regression tests for R12: single-owner / shared desktop shutdown task."""

from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless
# across Windows, macOS, and Linux CI without requiring Xvfb or a desktop display.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
import qasync  # type: ignore[import-untyped]
from PySide6.QtWidgets import QApplication

from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore, SqliteThreadIndex
from codex_desktop.controller import DesktopBackendController
from codex_desktop.main import _run_desktop_event_loop
from codex_desktop.window import CodexMainWindow


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-shutdown-test"])


def _build_window(tmp_path: Path, name: str) -> tuple[DesktopBackendController, CodexMainWindow]:
    workspace = tmp_path / f"ws_{name}"
    workspace.mkdir()
    engine = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / f"sessions_{name}"),
        index=SqliteThreadIndex(db_path=tmp_path / f"state_{name}.sqlite"),
    )
    controller = DesktopBackendController(engine=engine, persist_state=False)
    window = CodexMainWindow(
        controller=controller,
        provider="fake",
        model="fake-model",
        cwd=str(workspace),
        theme="dark",
    )
    return controller, window


async def test_close_event_and_shutdown_backend_share_single_task_and_wait_for_delayed_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """closeEvent() + shutdown_backend() await one shared task and never return early."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    controller, window = _build_window(tmp_path, "shared")

    orig_close = controller.close
    close_calls = 0
    close_finished = False
    delay_seconds = 0.25

    async def _delayed_close() -> None:
        nonlocal close_calls, close_finished
        close_calls += 1
        await asyncio.sleep(delay_seconds)
        await orig_close()
        close_finished = True

    monkeypatch.setattr(controller, "close", _delayed_close)

    await window.start_backend()
    assert controller.is_started

    # Trigger a background UI task to ensure shutdown cancels it before finishing.
    bg_cancelled = False

    async def _background_work() -> None:
        nonlocal bg_cancelled
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            bg_cancelled = True
            raise

    bg_task = window._schedule_task(_background_work())
    assert bg_task is not None

    started_at = time.monotonic()
    assert window.close()
    app.processEvents()

    # closeEvent() must have started the single shared shutdown task immediately.
    shared_task = window.shutdown_task
    assert shared_task is not None
    assert not close_finished

    # Immediately awaiting shutdown_backend() must NOT return early; it must wait
    # for the exact same in-flight task until controller.close() completes.
    await window.shutdown_backend()
    elapsed = time.monotonic() - started_at

    assert close_finished is True
    assert close_calls == 1
    assert elapsed >= delay_seconds * 0.8
    assert window.is_shutdown_complete is True
    assert window.shutdown_task is shared_task
    assert not controller.is_started
    assert bg_cancelled is True

    # Subsequent calls remain idempotent and never invoke controller.close() again.
    await window.shutdown_backend()
    assert close_calls == 1


async def test_concurrent_shutdown_callers_and_caller_cancellation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Cancelling one shutdown waiter must not abort the shared shutdown task for others."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    controller, window = _build_window(tmp_path, "cancel_waiter")

    orig_close = controller.close
    close_calls = 0
    close_entered = asyncio.Event()
    close_finished = False

    async def _delayed_close() -> None:
        nonlocal close_calls, close_finished
        close_calls += 1
        close_entered.set()
        await asyncio.sleep(0.2)
        await orig_close()
        close_finished = True

    monkeypatch.setattr(controller, "close", _delayed_close)

    await window.start_backend()
    try:
        waiter_one = asyncio.create_task(window.shutdown_backend())
        waiter_two = asyncio.create_task(window.shutdown_backend())

        await asyncio.wait_for(close_entered.wait(), timeout=2.0)
        assert not close_finished

        waiter_one.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter_one

        # Waiter two must still observe completion of the single underlying shutdown task.
        await waiter_two
        assert close_finished is True
        assert close_calls == 1
        assert window.is_shutdown_complete is True
    finally:
        window.close()
        app.processEvents()


async def test_shutdown_propagates_controller_close_error_without_suppressing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Errors raised by controller.close() must propagate to shutdown_backend() callers."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    controller, window = _build_window(tmp_path, "error")

    orig_close = controller.close
    close_calls = 0

    async def _failing_close() -> None:
        nonlocal close_calls
        close_calls += 1
        await asyncio.sleep(0.05)
        await orig_close()
        raise RuntimeError("simulated close failure")

    monkeypatch.setattr(controller, "close", _failing_close)

    await window.start_backend()
    assert window.close()
    app.processEvents()

    with pytest.raises(RuntimeError, match="simulated close failure"):
        await window.shutdown_backend()

    assert close_calls == 1
    assert window.is_shutdown_complete is False


def test_run_desktop_event_loop_waits_for_delayed_shutdown_on_window_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_run_desktop_event_loop awaits delayed controller.close() before closing qasync loop."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    orig_quit_on_last = app.quitOnLastWindowClosed()
    controller, window = _build_window(tmp_path, "qasync_close")

    orig_close = controller.close
    orig_start_backend = window.start_backend
    close_calls = 0
    close_finished = False
    loop_open_at_close_end = False
    delay_seconds = 0.25

    loop = qasync.QEventLoop(app)
    asyncio.set_event_loop(loop)

    async def _delayed_close() -> None:
        nonlocal close_calls, close_finished, loop_open_at_close_end
        close_calls += 1
        await asyncio.sleep(delay_seconds)
        await orig_close()
        loop_open_at_close_end = not loop.is_closed()
        close_finished = True

    async def _start_then_close() -> None:
        await orig_start_backend()
        loop.call_later(0.02, window.close)

    monkeypatch.setattr(controller, "close", _delayed_close)
    monkeypatch.setattr(window, "start_backend", _start_then_close)

    started_at = time.monotonic()
    _run_desktop_event_loop(app, window, loop)
    elapsed = time.monotonic() - started_at

    assert close_calls == 1
    assert close_finished is True
    assert loop_open_at_close_end is True
    assert window.is_shutdown_complete is True
    assert not controller.is_started
    assert elapsed >= delay_seconds * 0.8
    assert loop.is_closed()
    assert app.quitOnLastWindowClosed() == orig_quit_on_last


def test_run_desktop_event_loop_finishes_shutdown_when_app_quit_stops_loop_early(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If app.quit() stops Qt exec() early, _run_desktop_event_loop still finishes cleanup."""
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))
    app = _ensure_qapp()
    orig_quit_on_last = app.quitOnLastWindowClosed()
    controller, window = _build_window(tmp_path, "qasync_quit")

    orig_close = controller.close
    orig_start_backend = window.start_backend
    close_calls = 0
    close_finished = False

    loop = qasync.QEventLoop(app)
    asyncio.set_event_loop(loop)

    async def _delayed_close() -> None:
        nonlocal close_calls, close_finished
        close_calls += 1
        await asyncio.sleep(0.15)
        await orig_close()
        close_finished = True

    async def _start_then_quit() -> None:
        await orig_start_backend()

        def _close_and_force_quit() -> None:
            window.close()
            app.quit()

        loop.call_later(0.02, _close_and_force_quit)

    monkeypatch.setattr(controller, "close", _delayed_close)
    monkeypatch.setattr(window, "start_backend", _start_then_quit)

    _run_desktop_event_loop(app, window, loop)

    assert close_calls == 1
    assert close_finished is True
    assert window.is_shutdown_complete is True
    assert not controller.is_started
    assert loop.is_closed()
    assert app.quitOnLastWindowClosed() == orig_quit_on_last
