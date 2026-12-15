"""Unit tests for Visual / E2E QA runner and CaptureVisualQATool."""

from __future__ import annotations

import importlib
import json
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from codex_core.interfaces import Tool
from codex_core.visual_qa import (
    CODEX_QA_ARTIFACTS_DIR_ENV,
    CaptureVisualQATool,
    VisualQAResult,
    VisualQARunner,
)

# Minimal valid 1x1 PNG bytes for dummy screenshot tests.
_DUMMY_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\x0bIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _python_cmd(code: str) -> str:
    return f'"{sys.executable}" -c "{code}"'


async def test_run_visual_command_sets_env_detects_png_and_lists_references(
    tmp_path: Path,
) -> None:
    artifacts_root = tmp_path / "workflows"
    runner = VisualQARunner(artifacts_root=artifacts_root)
    thread_id = "thr_visual_ok"

    refs_dir = runner.references_dir(thread_id)
    refs_dir.mkdir(parents=True, exist_ok=True)
    ref_file = refs_dir / "design_mockup.png"
    ref_file.write_bytes(_DUMMY_PNG_BYTES)

    script = (
        "import os, pathlib; "
        f"d = pathlib.Path(os.environ['{CODEX_QA_ARTIFACTS_DIR_ENV}']); "
        "(d / 'frame_01.png').write_bytes(b'PNGDATA'); "
        "print('captured frame_01.png')"
    )
    result = await runner.run_visual_command(
        thread_id=thread_id,
        command=_python_cmd(script),
        cwd=tmp_path,
        label="smoke frame",
    )

    assert result.ok is True
    assert result.mode == "command"
    assert result.command_exit_code == 0
    assert "captured frame_01.png" in result.command_output

    expected_png = str((runner.artifacts_dir(thread_id) / "frame_01.png").resolve())
    assert result.screenshot_paths == [expected_png]
    assert Path(expected_png).read_bytes() == b"PNGDATA"

    assert result.reference_paths == [str(ref_file.resolve())]

    output_logs = list(runner.artifacts_dir(thread_id).glob("*_smoke_frame-output.txt"))
    assert len(output_logs) == 1
    log_text = output_logs[0].read_text(encoding="utf-8")
    assert "exit_code: 0" in log_text
    assert "captured frame_01.png" in log_text


async def test_run_visual_command_failing_command_returns_not_ok(tmp_path: Path) -> None:
    runner = VisualQARunner(artifacts_root=tmp_path / "workflows")
    thread_id = "thr_visual_fail"

    script = "import sys; sys.stderr.write('boom failure\\n'); sys.exit(3)"
    result = await runner.run_visual_command(
        thread_id=thread_id,
        command=_python_cmd(script),
        cwd=tmp_path,
        label="failing_e2e",
    )

    assert result.ok is False
    assert result.mode == "command"
    assert result.command_exit_code == 3
    assert "boom failure" in result.command_output
    assert result.screenshot_paths == []

    output_logs = list(runner.artifacts_dir(thread_id).glob("*_failing_e2e-output.txt"))
    assert len(output_logs) == 1
    assert "exit_code: 3" in output_logs[0].read_text(encoding="utf-8")


async def test_capture_url_gracefully_handles_missing_playwright(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = VisualQARunner(artifacts_root=tmp_path / "workflows")
    thread_id = "thr_no_pw"

    refs_dir = runner.references_dir(thread_id)
    refs_dir.mkdir(parents=True, exist_ok=True)
    ref_doc = refs_dir / "spec.md"
    ref_doc.write_text("# Visual spec", encoding="utf-8")

    monkeypatch.setattr(runner, "playwright_available", lambda: False)

    result = await runner.capture_url(
        thread_id=thread_id,
        url="http://127.0.0.1:8080/dashboard",
        label="dashboard",
    )

    assert result.ok is False
    assert result.mode == "playwright"
    assert result.screenshot_paths == []
    assert result.reference_paths == [str(ref_doc.resolve())]
    assert "Playwright is not installed" in result.summary
    assert "command mode" in result.summary


async def test_capture_url_with_mocked_playwright_captures_actions_and_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = VisualQARunner(artifacts_root=tmp_path / "workflows")
    thread_id = "thr_pw_mock"
    recorded_calls: list[tuple[str, Any]] = []

    class _FakeConsoleMsg:
        def __init__(self, msg_type: str, text: str) -> None:
            self.type = msg_type
            self.text = text

    class _FakePage:
        def __init__(self) -> None:
            self._handlers: dict[str, list[Any]] = {}

        def on(self, event: str, handler: Any) -> None:
            self._handlers.setdefault(event, []).append(handler)

        async def goto(self, url: str, *, wait_until: str = "load") -> None:
            recorded_calls.append(("goto", (url, wait_until)))
            for handler in self._handlers.get("console", []):
                handler(_FakeConsoleMsg("log", "app booted"))
                handler(_FakeConsoleMsg("error", "Uncaught TypeError: bad prop"))
            for handler in self._handlers.get("pageerror", []):
                handler(RuntimeError("page crash"))

        async def click(self, selector: str) -> None:
            recorded_calls.append(("click", selector))

        async def fill(self, selector: str, value: str) -> None:
            recorded_calls.append(("fill", (selector, value)))

        async def wait_for_timeout(self, ms: int) -> None:
            recorded_calls.append(("wait", ms))

        async def screenshot(self, *, path: str, full_page: bool = True) -> None:
            recorded_calls.append(("screenshot", full_page))
            Path(path).write_bytes(_DUMMY_PNG_BYTES)

    class _FakeContext:
        async def new_page(self) -> _FakePage:
            return _FakePage()

    class _FakeBrowser:
        async def new_context(self, *, viewport: dict[str, int]) -> _FakeContext:
            recorded_calls.append(("viewport", viewport))
            return _FakeContext()

        async def close(self) -> None:
            recorded_calls.append(("close", True))

    class _FakeChromium:
        async def launch(self, *, headless: bool = True) -> _FakeBrowser:
            recorded_calls.append(("launch", headless))
            return _FakeBrowser()

    class _FakePlaywrightCM:
        async def __aenter__(self) -> Any:
            return types.SimpleNamespace(chromium=_FakeChromium())

        async def __aexit__(self, *args: object) -> None:
            return None

    fake_module = types.SimpleNamespace(async_playwright=lambda: _FakePlaywrightCM())

    orig_import_module = importlib.import_module

    def _fake_import(name: str) -> Any:
        if name == "playwright.async_api":
            return fake_module
        return orig_import_module(name)

    monkeypatch.setattr(runner, "playwright_available", lambda: True)
    monkeypatch.setattr(importlib, "import_module", _fake_import)

    result = await runner.capture_url(
        thread_id=thread_id,
        url="http://localhost:3000/app",
        label="home screen",
        viewport_width=1440,
        viewport_height=900,
        wait_ms=250,
        actions=[
            {"type": "fill", "selector": "#search", "value": "codex"},
            {"type": "click", "selector": "#submit"},
            {"type": "wait", "ms": 100},
        ],
    )

    assert result.ok is False
    assert result.mode == "playwright"
    assert len(result.screenshot_paths) == 1
    assert Path(result.screenshot_paths[0]).read_bytes() == _DUMMY_PNG_BYTES
    assert result.console_errors == ["Uncaught TypeError: bad prop"]
    assert result.page_errors == ["page crash"]

    assert ("viewport", {"width": 1440, "height": 900}) in recorded_calls
    assert ("fill", ("#search", "codex")) in recorded_calls
    assert ("click", "#submit") in recorded_calls
    assert ("wait", 100) in recorded_calls
    assert ("wait", 250) in recorded_calls
    assert ("screenshot", True) in recorded_calls
    assert ("close", True) in recorded_calls

    console_logs = list(runner.artifacts_dir(thread_id).glob("*_home_screen-console.txt"))
    assert len(console_logs) == 1
    console_text = console_logs[0].read_text(encoding="utf-8")
    assert "[log] app booted" in console_text
    assert "[error] Uncaught TypeError: bad prop" in console_text
    assert "[pageerror] page crash" in console_text


async def test_capture_visual_qa_tool_list_and_command_modes(tmp_path: Path) -> None:
    runner = VisualQARunner(artifacts_root=tmp_path / "workflows")
    active_thread: dict[str, str | None] = {"id": "thr_tool_qa"}

    tool: Tool = CaptureVisualQATool(
        runner=runner,
        thread_id_getter=lambda: active_thread["id"],
    )
    assert tool.name == "capture_visual_qa"
    assert getattr(tool, "is_mutating", True) is False

    # Prepare a reference file before invoking tool.
    refs_dir = runner.references_dir("thr_tool_qa")
    refs_dir.mkdir(parents=True, exist_ok=True)
    ref_img = refs_dir / "target_ui.png"
    ref_img.write_bytes(_DUMMY_PNG_BYTES)

    # 1. Command mode creates a screenshot artifact and returns clean JSON.
    script = (
        "import os, pathlib; "
        f"d = pathlib.Path(os.environ['{CODEX_QA_ARTIFACTS_DIR_ENV}']); "
        "(d / 'tool_shot.png').write_bytes(b'TOOLPNG'); "
        "print('qa_ok')"
    )
    cmd_res = await tool.execute(
        {
            "mode": "command",
            "command": _python_cmd(script),
            "label": "tool_check",
        },
        cwd=tmp_path,
    )
    assert cmd_res.is_error is False
    cmd_payload = json.loads(cmd_res.output)
    parsed_cmd = VisualQAResult.model_validate(cmd_payload)
    assert parsed_cmd.ok is True
    assert parsed_cmd.mode == "command"
    assert parsed_cmd.command_exit_code == 0
    assert any(path.endswith("tool_shot.png") for path in parsed_cmd.screenshot_paths)
    assert parsed_cmd.reference_paths == [str(ref_img.resolve())]

    # 2. List mode inspects existing ARTIFACTS/ screenshots and REFERENCES/.
    list_res = await tool.execute({"mode": "list"}, cwd=tmp_path)
    assert list_res.is_error is False
    list_payload = json.loads(list_res.output)
    parsed_list = VisualQAResult.model_validate(list_payload)
    assert parsed_list.ok is True
    assert parsed_list.mode == "inspect_artifacts"
    assert len(parsed_list.screenshot_paths) == 1
    assert parsed_list.screenshot_paths[0].endswith("tool_shot.png")
    assert parsed_list.reference_paths == [str(ref_img.resolve())]

    # 3. Missing thread_id returns a clean tool error without raising.
    active_thread["id"] = None
    no_thread_res = await tool.execute({"mode": "list"}, cwd=tmp_path)
    assert no_thread_res.is_error is True
    assert "thread ID" in no_thread_res.output


async def test_visual_qa_rejects_path_traversal_thread_id(tmp_path: Path) -> None:
    runner = VisualQARunner(artifacts_root=tmp_path / "workflows")
    with pytest.raises(ValueError, match="Invalid thread_id"):
        runner.list_qa_context("../escape")

    tool = CaptureVisualQATool(runner=runner, thread_id_getter=lambda: "../escape")
    res = await tool.execute({"mode": "list"}, cwd=tmp_path)
    assert res.is_error is True
    assert "Invalid thread_id" in res.output
