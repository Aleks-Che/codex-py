"""Stage 2 unit tests for Textual TUI, @mentions, and Stage 2 CLI commands."""

from __future__ import annotations

import asyncio
import json
import re
import subprocess
from pathlib import Path

import pytest
from textual.widgets import Input, Static
from typer.testing import CliRunner

from codex_cli.main import app as cli_app
from codex_cli.tui import CodexTuiApp, expand_at_mentions
from codex_core import CodexEngine, FakeModelProvider
from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    MentionInput,
    TextInput,
    WorkMode,
)


def test_expand_at_mentions(tmp_path: Path) -> None:
    (tmp_path / "README.md").write_text("# Demo\n", encoding="utf-8")
    (tmp_path / "docs").mkdir()

    items = expand_at_mentions("Check @README.md please", tmp_path)
    assert len(items) == 2
    assert isinstance(items[0], TextInput)
    assert items[0].text == "Check @README.md please"
    assert isinstance(items[1], MentionInput)
    assert items[1].kind == "file"
    assert items[1].target == "README.md"

    # Trailing punctuation, folder detection, deduplication, and email exclusion
    mixed = expand_at_mentions(
        "Review @README.md, @docs, @README.md and email dev@example.com",
        tmp_path,
    )
    assert len(mixed) == 3
    assert isinstance(mixed[0], TextInput)
    assert isinstance(mixed[1], MentionInput)
    assert mixed[1].kind == "file"
    assert mixed[1].target == "README.md"
    assert isinstance(mixed[2], MentionInput)
    assert mixed[2].kind == "folder"
    assert mixed[2].target == "docs"

    # Empty input yields no items
    assert expand_at_mentions("   ", tmp_path) == []


async def test_tui_headless_commands_and_prompt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    engine = CodexEngine(provider=FakeModelProvider())
    tui_app = CodexTuiApp(cwd=workspace, provider="fake", engine=engine)

    async with tui_app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()

        assert tui_app.thread_id is not None
        original_thread_id = tui_app.thread_id
        assert original_thread_id in tui_app.status_text

        async def submit(text: str) -> None:
            prompt_input = tui_app.query_one("#prompt-input", Input)
            prompt_input.value = text
            await prompt_input.action_submit()
            await pilot.pause()
            await tui_app.wait_for_idle()
            await pilot.pause()

        # /help
        await submit("/help")
        assert any("/compact" in line and "/fork" in line for line in tui_app.log_history)

        # /status
        await submit("/status")
        assert any(original_thread_id in line for line in tui_app.log_history)

        def current_mode() -> WorkMode:
            return tui_app.work_mode

        def current_policy() -> ApprovalPolicy:
            return tui_app.approval_policy

        # /plan toggles WorkMode.PLAN <-> WorkMode.DEFAULT
        assert current_mode() == WorkMode.DEFAULT
        await submit("/plan")
        assert current_mode() == WorkMode.PLAN
        assert "| plan |" in tui_app.status_text
        await submit("/plan")
        assert current_mode() == WorkMode.DEFAULT
        assert "| default |" in tui_app.status_text

        # /model & /permissions
        await submit("/model fake-model-v2")
        assert tui_app.active_model == "fake-model-v2"
        assert "fake-model-v2" in tui_app.status_text

        await submit("/permissions never")
        assert current_policy() == ApprovalPolicy.NEVER
        await submit("/permissions on-request")
        assert current_policy() == ApprovalPolicy.ON_REQUEST

        # /init creates AGENTS.md without overwriting existing content
        agents_file = workspace / "AGENTS.md"
        assert not agents_file.exists()
        await submit("/init")
        assert agents_file.exists()
        agents_file.write_text("# Custom Agents Guide\n", encoding="utf-8")
        await submit("/init")
        assert agents_file.read_text(encoding="utf-8") == "# Custom Agents Guide\n"

        # Regular prompt
        await submit("Hello TUI")
        assert any("Fake response to: Hello TUI" in line for line in tui_app.log_history)
        assert tui_app.total_tokens > 0
        assert f"tokens: {tui_app.total_tokens}" in tui_app.status_text

        # /compact
        await submit("/compact")
        assert any("Compacted thread" in line for line in tui_app.log_history)

        # /fork switches active thread and updates status bar
        await submit("/fork")
        assert tui_app.thread_id is not None
        forked_thread_id = tui_app.thread_id
        assert forked_thread_id != original_thread_id
        assert forked_thread_id in tui_app.status_text

        # /resume switches back to original thread
        await submit(f"/resume {original_thread_id}")
        assert tui_app.thread_id == original_thread_id
        assert original_thread_id in tui_app.status_text

        # Verify approval banner interaction via keyboard
        approval_event = ApprovalRequestedEvent(
            request_id="s_test_1",
            thread_id=original_thread_id,
            turn_id="turn_test_1",
            item_id="item_test_1",
            kind="commandExecution",
            summary="Run command: echo hi",
        )
        approval_task = asyncio.create_task(tui_app._handle_approval(approval_event))
        await pilot.pause()

        banner = tui_app.query_one("#approval-banner", Static)
        assert banner.has_class("visible")

        await pilot.press("a")
        await pilot.pause()
        decision = await asyncio.wait_for(approval_task, timeout=5.0)
        assert decision == ApprovalDecision.ACCEPT
        assert not banner.has_class("visible")


def test_cli_threads_fork_resume_and_review(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    sample = repo_dir / "hello.py"
    sample.write_text("print('v1')\n", encoding="utf-8")

    # Initialize a real git repo with an uncommitted modification for `review`
    subprocess.run(["git", "init"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )
    subprocess.run(["git", "add", "hello.py"], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial"],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )
    sample.write_text("print('v2')\n", encoding="utf-8")

    runner = CliRunner()

    # 1. Create a persisted thread using `exec --transport inprocess --provider fake --json`
    exec_res = runner.invoke(
        cli_app,
        [
            "exec",
            "Seed thread prompt",
            "--transport",
            "inprocess",
            "--provider",
            "fake",
            "--cwd",
            str(repo_dir),
            "--json",
        ],
    )
    assert exec_res.exit_code == 0, exec_res.output
    events = [json.loads(line) for line in exec_res.stdout.splitlines() if line.strip()]
    started = next(ev for ev in events if ev["type"] == "thread.started")
    thread_id = started["thread"]["id"]

    # 2. `codex-py threads` lists the saved thread
    threads_res = runner.invoke(cli_app, ["threads"])
    assert threads_res.exit_code == 0, threads_res.output
    assert thread_id in threads_res.stdout

    # 3. `codex-py fork <thread_id> --title ...` creates a forked thread
    fork_res = runner.invoke(
        cli_app,
        ["fork", thread_id, "--title", "My Forked Thread"],
    )
    assert fork_res.exit_code == 0, fork_res.output
    assert "Forked thread" in fork_res.stdout
    match = re.search(r"->\s+(thr_[a-f0-9]+)", fork_res.stdout)
    assert match is not None
    forked_id = match.group(1)
    assert forked_id != thread_id

    filtered_threads = runner.invoke(cli_app, ["threads", "--query", "My Forked Thread"])
    assert filtered_threads.exit_code == 0, filtered_threads.output
    assert forked_id in filtered_threads.stdout

    # 4. `codex-py resume <thread_id>` (inspect and follow-up prompt)
    resume_info = runner.invoke(cli_app, ["resume", thread_id])
    assert resume_info.exit_code == 0, resume_info.output
    assert thread_id in resume_info.stdout

    resume_turn = runner.invoke(cli_app, ["resume", thread_id, "Follow-up check"])
    assert resume_turn.exit_code == 0, resume_turn.output
    assert "Fake response to: Follow-up check" in resume_turn.stdout

    # 5. `codex-py review --provider fake` runs read-only WorkMode.REVIEW
    review_res = runner.invoke(
        cli_app,
        ["review", "--provider", "fake", "--cwd", str(repo_dir)],
    )
    assert review_res.exit_code == 0, review_res.output
    assert "Fake response to:" in review_res.stdout
    assert "P1" in review_res.stdout
    assert "print('v2')" in review_res.stdout

    # Also verify `codex-py review --provider fake --json` emits valid JSONL ProtocolEvents
    review_json = runner.invoke(
        cli_app,
        ["review", "--provider", "fake", "--cwd", str(repo_dir), "--json"],
    )
    assert review_json.exit_code == 0, review_json.output
    review_events = [json.loads(line) for line in review_json.stdout.splitlines() if line.strip()]
    assert any(ev["type"] == "turn.completed" for ev in review_events)
