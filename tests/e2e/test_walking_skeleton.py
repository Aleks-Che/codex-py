"""End-to-end Walking Skeleton tests over real stdio subprocesses and CLI."""

from __future__ import annotations

import itertools
import os
import shutil
import subprocess
import sys
from pathlib import Path

from pydantic import TypeAdapter

from codex_protocol import (
    FunctionCallOutputItem,
    ItemCompletedEvent,
    ItemStatusChangedEvent,
    ProtocolEvent,
    ThreadStartedEvent,
    ToolExecutionStatus,
    TurnCompletedEvent,
    TurnStatus,
)
from codex_sdk import AsyncCodex, StdioTransport

_EVENT_ADAPTER: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)


def _codex_cli_command() -> list[str]:
    exe = shutil.which("codex-py")
    if exe:
        return [exe]
    return [sys.executable, "-m", "codex_cli.main"]


def _assert_strictly_monotonic_seq(events: list[ProtocolEvent]) -> None:
    assert events, "Expected at least one ProtocolEvent"
    seqs = [ev.seq for ev in events]
    assert seqs[0] >= 1
    assert all(b > a for a, b in itertools.pairwise(seqs)), (
        f"Expected strictly increasing seq values, got {seqs}"
    )


async def test_e2e_stdio_sdk_read_file_and_rollout(tmp_path: Path) -> None:
    codex_home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    notes_content = "E2E Notes Secret Marker: GAMMA-7331"
    (workspace / "notes.txt").write_text(notes_content, encoding="utf-8")

    transport = StdioTransport(
        command=[sys.executable, "-m", "codex_server"],
        env={"CODEX_PY_HOME": str(codex_home)},
    )

    streamed_events: list[ProtocolEvent] = []
    async with AsyncCodex(transport, client_name="e2e-pytest") as client:
        thread = await client.thread_start(
            cwd=str(workspace.resolve()),
            provider="fake",
        )
        handle = await client.turn_start(thread.id, "Read notes.txt")
        async for event in handle.stream():
            streamed_events.append(event)

    _assert_strictly_monotonic_seq(streamed_events)

    status_events = [ev for ev in streamed_events if isinstance(ev, ItemStatusChangedEvent)]
    statuses = [ev.execution_status for ev in status_events]
    assert ToolExecutionStatus.RUNNING in statuses
    assert ToolExecutionStatus.COMPLETED in statuses
    assert statuses.index(ToolExecutionStatus.RUNNING) < statuses.index(
        ToolExecutionStatus.COMPLETED
    )

    fn_outputs = [
        ev.item
        for ev in streamed_events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, FunctionCallOutputItem)
    ]
    assert len(fn_outputs) == 1
    assert fn_outputs[0].tool_name == "read_file"
    assert notes_content in fn_outputs[0].output

    completed_events = [ev for ev in streamed_events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed_events) == 1
    assert completed_events[0].status == TurnStatus.COMPLETED
    assert notes_content in completed_events[0].final_response

    sessions_dir = codex_home / "sessions"
    rollout_file = sessions_dir / f"{thread.id}.jsonl"
    assert rollout_file.is_file()

    raw_lines = [line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line]
    persisted_events = [_EVENT_ADAPTER.validate_json(line) for line in raw_lines]
    _assert_strictly_monotonic_seq(persisted_events)
    assert isinstance(persisted_events[0], ThreadStartedEvent)
    assert persisted_events[0].thread.id == thread.id
    assert any(
        isinstance(ev, TurnCompletedEvent) and notes_content in ev.final_response
        for ev in persisted_events
    )


def test_e2e_cli_exec_json_stdio_and_output_file(tmp_path: Path) -> None:
    codex_home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    notes_content = "CLI E2E Marker: DELTA-9001"
    (workspace / "notes.txt").write_text(notes_content, encoding="utf-8")
    out_file = tmp_path / "out" / "last_message.txt"

    env = dict(os.environ)
    env["CODEX_PY_HOME"] = str(codex_home)
    env["PYTHONUTF8"] = "1"

    cmd = [
        *_codex_cli_command(),
        "exec",
        "--json",
        "--provider",
        "fake",
        "--transport",
        "stdio",
        "--cwd",
        str(workspace),
        "-o",
        str(out_file),
        "Read notes.txt",
    ]
    proc = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=30,
        check=False,
    )

    assert proc.returncode == 0, f"CLI failed (rc={proc.returncode}): stderr={proc.stderr}"

    stdout_lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert stdout_lines, "Expected JSONL lines on stdout"

    parsed_events = [_EVENT_ADAPTER.validate_json(line) for line in stdout_lines]
    _assert_strictly_monotonic_seq(parsed_events)
    assert isinstance(parsed_events[0], ThreadStartedEvent)
    thread_id = parsed_events[0].thread.id

    completed = [ev for ev in parsed_events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed) == 1
    assert completed[0].status == TurnStatus.COMPLETED
    assert notes_content in completed[0].final_response

    assert out_file.is_file()
    assert out_file.read_text(encoding="utf-8") == completed[0].final_response

    rollout_file = codex_home / "sessions" / f"{thread_id}.jsonl"
    assert rollout_file.is_file()
    rollout_lines = [
        line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    rollout_events = [_EVENT_ADAPTER.validate_json(line) for line in rollout_lines]
    _assert_strictly_monotonic_seq(rollout_events)


def test_e2e_cli_exec_rejects_unknown_provider(tmp_path: Path) -> None:
    env = dict(os.environ)
    env["CODEX_PY_HOME"] = str(tmp_path / "home")
    env["PYTHONUTF8"] = "1"

    cmd = [
        *_codex_cli_command(),
        "exec",
        "--provider",
        "unknown-provider",
        "--cwd",
        str(tmp_path),
        "Hello",
    ]
    proc = subprocess.run(
        cmd,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )

    assert proc.returncode == 2
    assert "unknown-provider" in (proc.stderr + proc.stdout)
