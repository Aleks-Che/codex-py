"""Targeted regression tests for project review Wave 2C-CLI (F1, F2, F3, R6-CLI)."""

from __future__ import annotations

import json
import os
import stat
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Input
from typer.testing import CliRunner

from codex_cli import _helpers
from codex_cli._helpers import collect_git_diff, resolve_git_base_ref
from codex_cli.main import app as cli_app
from codex_cli.tui import CodexTuiApp
from codex_core import CodexEngine, FakeModelProvider
from codex_protocol import (
    ApprovalPolicy,
    ProtocolEvent,
    WorkMode,
)
from codex_sdk import AsyncCodex


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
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


def _git_commit_file(repo_dir: Path, rel_path: str, content: str, message: str) -> None:
    target = repo_dir / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    subprocess.run(["git", "add", rel_path], cwd=str(repo_dir), check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", message],
        cwd=str(repo_dir),
        check=True,
        capture_output=True,
    )


# ---------------------------------------------------------------------------
# F1: TUI /model and /permissions propagate into client.turn_start(...)
# ---------------------------------------------------------------------------


async def test_f1_tui_model_and_permissions_passed_to_turn_start(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    engine = CodexEngine(provider=FakeModelProvider())
    # Start explicitly with ApprovalPolicy.NEVER to prove switching back to ON_REQUEST works.
    tui_app = CodexTuiApp(
        cwd=workspace,
        provider="fake",
        model="fake-model-v1",
        engine=engine,
        approval_policy=ApprovalPolicy.NEVER,
    )

    recorded_calls: list[dict[str, Any]] = []

    async with tui_app.run_test(size=(120, 40)) as pilot:
        await pilot.pause()
        assert tui_app._client is not None
        real_turn_start = tui_app._client.turn_start

        async def _spy_turn_start(*args: Any, **kwargs: Any) -> Any:
            recorded_calls.append({"args": args, "kwargs": dict(kwargs)})
            return await real_turn_start(*args, **kwargs)

        monkeypatch.setattr(tui_app._client, "turn_start", _spy_turn_start)

        async def submit(text: str) -> None:
            prompt_input = tui_app.query_one("#prompt-input", Input)
            prompt_input.value = text
            await prompt_input.action_submit()
            await pilot.pause()
            await tui_app.wait_for_idle()
            await pilot.pause()

        # Turn 1: initial settings (fake / fake-model-v1 / NEVER)
        await submit("First prompt")
        assert len(recorded_calls) == 1
        assert recorded_calls[-1]["kwargs"]["provider"] == "fake"
        assert recorded_calls[-1]["kwargs"]["model"] == "fake-model-v1"
        assert recorded_calls[-1]["kwargs"]["approval_policy"] == ApprovalPolicy.NEVER
        assert "fake-model-v1" in tui_app.status_text
        assert "never" in tui_app.status_text

        # Switch model and switch permissions NEVER -> ON_REQUEST
        await submit("/model fake-model-v2")
        await submit("/permissions on-request")
        assert tui_app.active_model == "fake-model-v2"
        assert tui_app.approval_policy == ApprovalPolicy.ON_REQUEST
        assert "fake-model-v2" in tui_app.status_text
        assert "on-request" in tui_app.status_text

        # Turn 2: updated model and restored ON_REQUEST must be sent to turn_start
        await submit("Second prompt")
        assert len(recorded_calls) == 2
        assert recorded_calls[-1]["kwargs"]["provider"] == "fake"
        assert recorded_calls[-1]["kwargs"]["model"] == "fake-model-v2"
        assert recorded_calls[-1]["kwargs"]["approval_policy"] == ApprovalPolicy.ON_REQUEST
        assert recorded_calls[-1]["kwargs"]["mode"] == WorkMode.DEFAULT

        # Switch provider + model together and permissions back to NEVER
        await submit("/model fake fake-model-v3")
        await submit("/permissions never")
        assert tui_app.provider == "fake"
        assert tui_app.active_model == "fake-model-v3"
        assert tui_app.approval_policy == ApprovalPolicy.NEVER
        assert "fake-model-v3" in tui_app.status_text
        assert "never" in tui_app.status_text

        await submit("Third prompt")
        assert len(recorded_calls) == 3
        assert recorded_calls[-1]["kwargs"]["provider"] == "fake"
        assert recorded_calls[-1]["kwargs"]["model"] == "fake-model-v3"
        assert recorded_calls[-1]["kwargs"]["approval_policy"] == ApprovalPolicy.NEVER


# ---------------------------------------------------------------------------
# F2: --base git option injection protection
# ---------------------------------------------------------------------------


def test_f2_base_ref_rejects_git_option_injection(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "app.py", "x = 1\n", "c1")
    _git_commit_file(repo_dir, "app.py", "x = 2\n", "c2")

    pwned_target = tmp_path / "pwned_output.txt"
    assert not pwned_target.exists()

    malicious_base = f"--output={pwned_target}"

    with pytest.raises(ValueError, match="must not start with '-'"):
        resolve_git_base_ref(repo_dir, malicious_base)

    ok, msg = collect_git_diff(repo_dir, base=malicious_base, stat_only=False)
    assert ok is False
    assert "Invalid git base ref" in msg
    assert not pwned_target.exists()

    ok_stat, msg_stat = collect_git_diff(repo_dir, base=malicious_base, stat_only=True)
    assert ok_stat is False
    assert "Invalid git base ref" in msg_stat
    assert not pwned_target.exists()

    # Empty and nonexistent refs must also fail cleanly
    ok_empty, _ = collect_git_diff(repo_dir, base="", stat_only=False)
    assert ok_empty is False
    ok_missing, _ = collect_git_diff(repo_dir, base="refs/heads/does-not-exist", stat_only=False)
    assert ok_missing is False

    # End-to-end CLI `review --base --output=...` fails with exit code 2 and does not create file
    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        ["review", "--provider", "fake", "--cwd", str(repo_dir), "--base", malicious_base],
    )
    assert res.exit_code == 2
    assert not pwned_target.exists()


def test_f2_valid_base_ref_works(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "app.py", "x = 1\n", "c1")
    _git_commit_file(repo_dir, "app.py", "x = 2\n", "c2")

    oid = resolve_git_base_ref(repo_dir, "HEAD~1")
    assert len(oid) >= 40

    ok, diff_text = collect_git_diff(repo_dir, base="HEAD~1", stat_only=False)
    assert ok is True
    assert "-x = 1" in diff_text
    assert "+x = 2" in diff_text

    ok_stat, stat_text = collect_git_diff(repo_dir, base="HEAD~1", stat_only=True)
    assert ok_stat is True
    assert "app.py" in stat_text


# ---------------------------------------------------------------------------
# F3: Untracked text, binary, symlink safety, and staged diff error handling
# ---------------------------------------------------------------------------


def test_f3_untracked_text_and_binary_files_included(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "tracked.py", "a = 1\n", "initial")

    # Add untracked text file and untracked binary file
    (repo_dir / "brand_new.py").write_text(
        "def greet() -> str:\n    return 'hi'\n",
        encoding="utf-8",
    )
    (repo_dir / "blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x01\x02\xff")

    ok, diff_text = collect_git_diff(repo_dir, stat_only=False)
    assert ok is True
    assert "# Untracked files" in diff_text
    assert "diff --git a/brand_new.py b/brand_new.py" in diff_text
    assert "new file mode 100644" in diff_text
    assert "--- /dev/null" in diff_text
    assert "+++ b/brand_new.py" in diff_text
    assert "@@ -0,0 +1,2 @@" in diff_text
    assert "+def greet() -> str:" in diff_text
    assert "+    return 'hi'" in diff_text
    assert "Binary file blob.bin (untracked, 12 bytes)" in diff_text

    # Stat mode (/diff) must also list untracked text and binary files
    ok_stat, stat_text = collect_git_diff(repo_dir, stat_only=True)
    assert ok_stat is True
    assert "Untracked:" in stat_text
    assert "brand_new.py" in stat_text
    assert "blob.bin" in stat_text
    assert "Bin (untracked, 12 bytes)" in stat_text


def test_f3_untracked_symlink_does_not_leak_external_contents(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "tracked.py", "ok = True\n", "initial")

    secret_file = tmp_path / "external_secret.txt"
    secret_marker = "TOP_SECRET_CREDENTIAL_DO_NOT_LEAK_98765"
    secret_file.write_text(secret_marker + "\n", encoding="utf-8")

    link_path = repo_dir / "leak_link.txt"
    created_real_symlink = False
    try:
        os.symlink(secret_file, link_path)
        created_real_symlink = True
    except OSError:
        # On Windows without Developer Mode / SeCreateSymbolicLinkPrivilege, simulate a symlink
        # entry returned by lstat so we still strictly verify the symlink handling branch.
        link_path.write_text(secret_marker + "\n", encoding="utf-8")
        real_lstat = os.lstat

        def _fake_lstat(path: os.PathLike[str] | str) -> os.stat_result:
            st = real_lstat(path)
            if Path(path).name == "leak_link.txt":
                values = list(st)
                values[0] = stat.S_IFLNK | 0o777
                return os.stat_result(values)
            return st

        monkeypatch.setattr(_helpers.os, "lstat", _fake_lstat)

    ok, diff_text = collect_git_diff(repo_dir, stat_only=False)
    assert ok is True
    assert secret_marker not in diff_text
    assert "leak_link.txt" in diff_text
    assert "not followed" in diff_text

    ok_stat, stat_text = collect_git_diff(repo_dir, stat_only=True)
    assert ok_stat is True
    assert secret_marker not in stat_text
    assert "leak_link.txt" in stat_text
    assert "symlink" in stat_text

    # Sanity check marker is still untouched externally
    assert secret_file.read_text(encoding="utf-8").strip() == secret_marker
    if created_real_symlink:
        assert link_path.is_symlink()


def test_f3_staged_diff_failure_is_surfaced(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)

    real_run_git = _helpers._run_git

    def _failing_cached_diff(
        cwd: Path,
        args: list[str],
        *,
        timeout: float = 15.0,
    ) -> tuple[int, str, str]:
        if args[:2] == ["diff", "--cached"]:
            return (128, "", "fatal: corrupt index")
        return real_run_git(cwd, args, timeout=timeout)

    monkeypatch.setattr(_helpers, "_run_git", _failing_cached_diff)

    ok, err = collect_git_diff(repo_dir, stat_only=False)
    assert ok is False
    assert "corrupt index" in err

    ok_stat, err_stat = collect_git_diff(repo_dir, stat_only=True)
    assert ok_stat is False
    assert "corrupt index" in err_stat


def test_f3_untracked_files_bounded_by_caps(tmp_path: Path) -> None:
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "base.txt", "ok\n", "init")

    # Create a file larger than the per-file cap (64 KiB)
    big_content = ("line-of-code-0123456789\n") * 5000
    (repo_dir / "huge.txt").write_text(big_content, encoding="utf-8")

    ok, diff_text = collect_git_diff(repo_dir, stat_only=False, max_chars=200_000)
    assert ok is True
    assert "huge.txt" in diff_text
    assert "untracked file truncated" in diff_text


# ---------------------------------------------------------------------------
# R6-CLI: Transport / timeout errors exit non-zero cleanly
# ---------------------------------------------------------------------------


class _FailingTurnHandle:
    def __init__(
        self,
        turn_id: str,
        exc: BaseException | None,
        events: list[ProtocolEvent] | None = None,
    ) -> None:
        self.turn_id = turn_id
        self._exc = exc
        self._events = events or []

    async def stream(self) -> AsyncIterator[ProtocolEvent]:
        for ev in self._events:
            yield ev
        if self._exc is not None:
            raise self._exc


@pytest.mark.parametrize(
    ("exc", "expected_code", "expected_text"),
    [
        (
            ConnectionError("stdio server died unexpectedly"),
            "connection_error",
            "stdio server died",
        ),
        (
            TimeoutError("turn timed out waiting for server"),
            "timeout_error",
            "turn timed out",
        ),
        (
            OSError("broken pipe on transport"),
            "transport_error",
            "broken pipe",
        ),
    ],
)
def test_r6_cli_exec_stream_transport_error_exits_nonzero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    expected_code: str,
    expected_text: str,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    async def _fake_turn_start(
        self: AsyncCodex,
        thread_id: str,
        inputs: Any,
        **kwargs: Any,
    ) -> Any:
        return _FailingTurnHandle("turn_fail_1", exc)

    monkeypatch.setattr(AsyncCodex, "turn_start", _fake_turn_start)

    runner = CliRunner()

    # Non-JSON mode: clean stderr message, non-zero exit, no raw traceback
    res_plain = runner.invoke(
        cli_app,
        [
            "exec",
            "hello",
            "--transport",
            "inprocess",
            "--provider",
            "fake",
            "--cwd",
            str(workspace),
        ],
    )
    assert res_plain.exit_code != 0
    assert res_plain.exception is None or isinstance(res_plain.exception, SystemExit)
    assert expected_text in res_plain.output

    # JSON mode: emits valid JSONL ErrorEvent on stdout and exits non-zero
    res_json = runner.invoke(
        cli_app,
        [
            "exec",
            "hello",
            "--transport",
            "inprocess",
            "--provider",
            "fake",
            "--cwd",
            str(workspace),
            "--json",
        ],
    )
    assert res_json.exit_code != 0
    assert res_json.exception is None or isinstance(res_json.exception, SystemExit)
    lines = [json.loads(line) for line in res_json.stdout.splitlines() if line.strip()]
    error_events = [ev for ev in lines if ev.get("type") == "error"]
    assert len(error_events) == 1
    assert error_events[0]["code"] == expected_code
    assert expected_text in error_events[0]["message"]


def test_r6_cli_exec_connect_error_and_premature_close_exit_nonzero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    runner = CliRunner()

    # Case 1: connect() raises ConnectionError
    async def _failing_connect(self: AsyncCodex) -> Any:
        raise ConnectionError("cannot reach server")

    with monkeypatch.context() as mp:
        mp.setattr(AsyncCodex, "connect", _failing_connect)
        res_connect = runner.invoke(
            cli_app,
            [
                "exec",
                "hello",
                "--transport",
                "inprocess",
                "--provider",
                "fake",
                "--cwd",
                str(workspace),
                "--json",
            ],
        )
        assert res_connect.exit_code != 0
        parsed = [json.loads(line) for line in res_connect.stdout.splitlines() if line.strip()]
        assert any(
            ev.get("type") == "error" and "cannot reach server" in ev.get("message", "")
            for ev in parsed
        )

    # Case 2: handle.stream() ends silently without any terminal event -> must NOT exit 0
    async def _empty_stream_turn_start(
        self: AsyncCodex,
        thread_id: str,
        inputs: Any,
        **kwargs: Any,
    ) -> Any:
        return _FailingTurnHandle("turn_premature_1", None, events=[])

    with monkeypatch.context() as mp:
        mp.setattr(AsyncCodex, "turn_start", _empty_stream_turn_start)
        res_premature = runner.invoke(
            cli_app,
            [
                "exec",
                "hello",
                "--transport",
                "inprocess",
                "--provider",
                "fake",
                "--cwd",
                str(workspace),
            ],
        )
        assert res_premature.exit_code != 0
        assert "closed before completion" in res_premature.output


def test_r6_cli_review_transport_error_exits_nonzero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    repo_dir = tmp_path / "repo"
    _init_git_repo(repo_dir)
    _git_commit_file(repo_dir, "demo.py", "v = 1\n", "init")
    (repo_dir / "demo.py").write_text("v = 2\n", encoding="utf-8")

    async def _failing_turn_start(
        self: AsyncCodex,
        thread_id: str,
        inputs: Any,
        **kwargs: Any,
    ) -> Any:
        return _FailingTurnHandle("turn_rev_1", ConnectionError("transport lost mid-review"))

    monkeypatch.setattr(AsyncCodex, "turn_start", _failing_turn_start)

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        ["review", "--provider", "fake", "--cwd", str(repo_dir), "--json"],
    )
    assert res.exit_code != 0
    lines = [json.loads(line) for line in res.stdout.splitlines() if line.strip()]
    error_events = [ev for ev in lines if ev.get("type") == "error"]
    assert len(error_events) == 1
    assert error_events[0]["code"] == "connection_error"
    assert "transport lost mid-review" in error_events[0]["message"]


def test_r6_cli_exec_happy_path_still_returns_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    codex_home = tmp_path / "codex_home"
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    runner = CliRunner()
    res = runner.invoke(
        cli_app,
        [
            "exec",
            "Sanity check",
            "--transport",
            "inprocess",
            "--provider",
            "fake",
            "--cwd",
            str(workspace),
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Fake response to: Sanity check" in res.stdout
