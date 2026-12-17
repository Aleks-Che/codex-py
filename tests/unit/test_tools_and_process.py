"""Unit tests for Stage 1 Block C: security, process-tree cleanup, and 6 built-in tools."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import os
import signal
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from codex_core.process import run_command_bounded
from codex_core.security import (
    PathGuard,
    PathSecurityError,
    PolicyApprovalGate,
    build_sanitized_env,
)
from codex_core.tools import (
    ApplyPatchTool,
    GrepSearchTool,
    ListDirTool,
    ReadFileTool,
    RunCommandTool,
    ToolRegistry,
    WriteFileTool,
)
from codex_protocol import ApprovalDecision, ApprovalPolicy, CodexConfig, ShellEnvironmentPolicy


def _is_pid_alive(pid: int) -> bool:
    """Return True if a process with ``pid`` is currently running."""
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE

        get_exit_code = kernel32.GetExitCodeProcess
        get_exit_code.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        get_exit_code.restype = wintypes.BOOL

        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        process_query_limited_info = 0x1000
        still_active = 259

        handle = open_process(process_query_limited_info, False, pid)
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD(0)
            if not get_exit_code(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == still_active
        finally:
            close_handle(handle)

    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _force_kill_pid_best_effort(pid: int) -> None:
    """Cleanup helper so a failing test never leaks a sleeping background process."""
    if sys.platform == "win32":
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        open_process = kernel32.OpenProcess
        open_process.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        open_process.restype = wintypes.HANDLE
        terminate_process = kernel32.TerminateProcess
        terminate_process.argtypes = [wintypes.HANDLE, wintypes.UINT]
        terminate_process.restype = wintypes.BOOL
        close_handle = kernel32.CloseHandle
        close_handle.argtypes = [wintypes.HANDLE]
        close_handle.restype = wintypes.BOOL

        handle = open_process(0x0001, False, pid)
        if handle:
            try:
                terminate_process(handle, 1)
            finally:
                close_handle(handle)
    else:
        with contextlib.suppress(ProcessLookupError, PermissionError, OSError):
            os.kill(pid, signal.SIGKILL)


async def _wait_until_dead(pid: int, timeout: float = 1.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not _is_pid_alive(pid):
            return True
        await asyncio.sleep(0.02)
    return not _is_pid_alive(pid)


# ---------------------------------------------------------------------------
# PathGuard tests
# ---------------------------------------------------------------------------


def test_path_guard_normal_and_blocked_paths(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "src").mkdir()
    (workspace / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
    (workspace / ".codex").mkdir()
    (workspace / ".codex" / "config.toml").write_text("model = 'test'\n", encoding="utf-8")
    (workspace / ".git").mkdir()
    (workspace / ".git" / "config").write_text("[core]\n", encoding="utf-8")
    (workspace / ".env").write_text("SECRET=1\n", encoding="utf-8")
    (workspace / "nested").mkdir()
    (workspace / "nested" / ".env.local").write_text("SECRET=2\n", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("outside", encoding="utf-8")

    guard = PathGuard(workspace)

    # Normal read & write inside workspace.
    assert guard.resolve_checked("src/app.py", write=False) == Path(
        os.path.realpath(workspace / "src" / "app.py")
    )
    assert guard.resolve_checked("src/new_file.py", write=True) == Path(
        os.path.realpath(workspace / "src" / "new_file.py")
    )

    # Empty path rejected.
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("   ")

    # Traversal outside workspace rejected.
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("../outside.txt", write=False)
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("../outside.txt", write=True)

    # UNC paths rejected.
    for unc in (
        r"\\server\share\file.txt",
        "//server/share/file.txt",
        r"\\?\UNC\server\share\file.txt",
    ):
        with pytest.raises(PathSecurityError):
            guard.resolve_checked(unc, write=False)

    # .env and .env.* denied for both read and write.
    for env_path in (".env", "nested/.env.local", ".ENV"):
        with pytest.raises(PathSecurityError):
            guard.resolve_checked(env_path, write=False)
        with pytest.raises(PathSecurityError):
            guard.resolve_checked(env_path, write=True)

    # .git denied for both read and write.
    with pytest.raises(PathSecurityError):
        guard.resolve_checked(".git/config", write=False)
    with pytest.raises(PathSecurityError):
        guard.resolve_checked(".git/config", write=True)

    # Read-only protected dirs (.codex, .agents, .aws) allowed for read, blocked for write.
    assert guard.resolve_checked(".codex/config.toml", write=False).name == "config.toml"
    for ro_path in (".codex/config.toml", ".agents/plan.md", ".aws/credentials"):
        with pytest.raises(PathSecurityError):
            guard.resolve_checked(ro_path, write=True)


def test_path_guard_blocks_symlink_escape(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("SECRET_OUTSIDE", encoding="utf-8")

    link_path = workspace / "escape_link.txt"
    try:
        os.symlink(outside, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS/privileges do not permit symlink creation: {exc}")

    guard = PathGuard(workspace)
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("escape_link.txt", write=False)
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("escape_link.txt", write=True)


def test_path_guard_blocks_hardlink_writes(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside_target.txt"
    outside.write_text("ORIGINAL", encoding="utf-8")

    hardlink = workspace / "hardlink.txt"
    try:
        os.link(outside, hardlink)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"OS/filesystem does not permit hardlink creation: {exc}")

    guard = PathGuard(workspace)
    # Reading an existing hardlinked path is checked for containment; writing MUST be rejected.
    with pytest.raises(PathSecurityError):
        guard.resolve_checked("hardlink.txt", write=True)


# ---------------------------------------------------------------------------
# build_sanitized_env tests
# ---------------------------------------------------------------------------


def test_build_sanitized_env_strips_secrets_and_respects_includes() -> None:
    raw_env = {
        "PATH": "/usr/bin",
        "HOME": "/home/tester",
        "OPENAI_API_KEY": "sk-secret",
        "DB_SECRET": "super-secret",
        "GITHUB_TOKEN": "ghp-token",
        "AWS_ACCESS_KEY_ID": "AKIA123",
        "AWS_REGION": "us-east-1",
        "ALLOWED_API_KEY": "explicitly-allowed",
    }
    policy = ShellEnvironmentPolicy(
        exclude_globs=["AWS_*"],
        include_vars=["ALLOWED_API_KEY"],
    )

    sanitized = build_sanitized_env(policy, base_env=raw_env)

    assert sanitized["PATH"] == "/usr/bin"
    assert sanitized["HOME"] == "/home/tester"
    assert sanitized["ALLOWED_API_KEY"] == "explicitly-allowed"
    assert "OPENAI_API_KEY" not in sanitized
    assert "DB_SECRET" not in sanitized
    assert "GITHUB_TOKEN" not in sanitized
    assert "AWS_ACCESS_KEY_ID" not in sanitized
    assert "AWS_REGION" not in sanitized

    # When ignore_default_excludes=True, default substrings are preserved unless matched by glob.
    permissive = ShellEnvironmentPolicy(ignore_default_excludes=True, exclude_globs=["AWS_*"])
    sanitized_permissive = build_sanitized_env(permissive, base_env=raw_env)
    assert sanitized_permissive["OPENAI_API_KEY"] == "sk-secret"
    assert "AWS_REGION" not in sanitized_permissive


# ---------------------------------------------------------------------------
# PolicyApprovalGate tests
# ---------------------------------------------------------------------------


async def test_policy_approval_gate_behaviors() -> None:
    calls: list[str] = []

    async def _accept_requester(**kwargs: Any) -> ApprovalDecision:
        calls.append(str(kwargs["kind"]))
        return ApprovalDecision.ACCEPT

    # NEVER always auto-approves without invoking requester.
    never_gate = PolicyApprovalGate(policy=ApprovalPolicy.NEVER, requester=_accept_requester)
    decision_never = await never_gate.request_approval(
        thread_id="t1",
        turn_id="u1",
        item_id="i1",
        kind="run_command",
        summary="Run ls",
        details={},
    )
    assert decision_never == ApprovalDecision.ACCEPT
    assert calls == []

    # Missing requester fails closed with CANCEL.
    no_requester_gate = PolicyApprovalGate(policy=ApprovalPolicy.ON_REQUEST, requester=None)
    decision_closed = await no_requester_gate.request_approval(
        thread_id="t1",
        turn_id="u1",
        item_id="i1",
        kind="run_command",
        summary="Run ls",
        details={},
    )
    assert decision_closed == ApprovalDecision.CANCEL

    # ON_REQUEST invokes requester and caches ACCEPT_FOR_SESSION per kind.
    session_calls: list[str] = []

    async def _session_requester(**kwargs: Any) -> ApprovalDecision:
        kind = str(kwargs["kind"])
        session_calls.append(kind)
        if kind == "write_file":
            return ApprovalDecision.ACCEPT_FOR_SESSION
        return ApprovalDecision.ACCEPT

    gate = PolicyApprovalGate(policy=ApprovalPolicy.ON_REQUEST, requester=_session_requester)
    d1 = await gate.request_approval(
        thread_id="t1",
        turn_id="u1",
        item_id="i1",
        kind="write_file",
        summary="Write a.txt",
        details={},
    )
    assert d1 == ApprovalDecision.ACCEPT_FOR_SESSION
    assert session_calls == ["write_file"]

    # Subsequent call with same kind is auto-accepted without calling requester again.
    d2 = await gate.request_approval(
        thread_id="t1",
        turn_id="u1",
        item_id="i2",
        kind="write_file",
        summary="Write b.txt",
        details={},
    )
    assert d2 == ApprovalDecision.ACCEPT
    assert session_calls == ["write_file"]

    # Different kind still prompts requester.
    d3 = await gate.request_approval(
        thread_id="t1",
        turn_id="u1",
        item_id="i3",
        kind="run_command",
        summary="Run echo",
        details={},
    )
    assert d3 == ApprovalDecision.ACCEPT
    assert session_calls == ["write_file", "run_command"]


# ---------------------------------------------------------------------------
# Process-tree kill & bounded output DoD tests
# ---------------------------------------------------------------------------


async def test_run_command_bounded_kills_grandchild_on_cancel(tmp_path: Path) -> None:
    """Measurable DoD test: 0 orphaned grandchild processes after task cancellation."""
    script = tmp_path / "spawn_grandchild.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(f'GRANDCHILD_PID={child.pid}', flush=True)\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    grandchild_pid: int | None = None
    pid_ready = asyncio.Event()
    accumulated = ""

    async def _on_stdout(chunk: str) -> None:
        nonlocal accumulated, grandchild_pid
        accumulated += chunk
        for line in accumulated.splitlines():
            if line.startswith("GRANDCHILD_PID="):
                grandchild_pid = int(line.split("=", 1)[1].strip())
                pid_ready.set()

    cmd = f'"{sys.executable}" "{script}"'
    task = asyncio.create_task(
        run_command_bounded(
            cmd,
            cwd=tmp_path,
            timeout_seconds=30.0,
            on_stdout=_on_stdout,
        )
    )

    try:
        await asyncio.wait_for(pid_ready.wait(), timeout=10.0)
        assert grandchild_pid is not None
        assert _is_pid_alive(grandchild_pid)

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert await _wait_until_dead(grandchild_pid, timeout=2.0), (
            f"Orphaned grandchild process {grandchild_pid} is still alive after cancellation!"
        )
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        if grandchild_pid is not None and _is_pid_alive(grandchild_pid):
            _force_kill_pid_best_effort(grandchild_pid)


async def test_run_command_bounded_kills_grandchild_on_timeout(tmp_path: Path) -> None:
    """Process tree including grandchildren is killed when timeout expires."""
    script = tmp_path / "spawn_grandchild_timeout.py"
    script.write_text(
        "import subprocess, sys, time\n"
        "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        "print(f'GRANDCHILD_PID={child.pid}', flush=True)\n"
        "time.sleep(60)\n",
        encoding="utf-8",
    )

    grandchild_pid: int | None = None
    accumulated = ""

    async def _on_stdout(chunk: str) -> None:
        nonlocal accumulated, grandchild_pid
        accumulated += chunk
        for line in accumulated.splitlines():
            if line.startswith("GRANDCHILD_PID="):
                grandchild_pid = int(line.split("=", 1)[1].strip())

    cmd = f'"{sys.executable}" "{script}"'
    try:
        res = await run_command_bounded(
            cmd,
            cwd=tmp_path,
            timeout_seconds=1.2,
            on_stdout=_on_stdout,
        )
        assert res.timed_out is True
        assert grandchild_pid is not None
        assert await _wait_until_dead(grandchild_pid, timeout=2.0), (
            f"Orphaned grandchild process {grandchild_pid} is still alive after timeout!"
        )
    finally:
        if grandchild_pid is not None and _is_pid_alive(grandchild_pid):
            _force_kill_pid_best_effort(grandchild_pid)


async def test_run_command_bounded_large_binary_stdout(tmp_path: Path) -> None:
    """Measurable DoD test: bounded memory and binary-safe UTF-8 decoding on ~5 MiB stdout."""
    emitter = tmp_path / "emit_big.py"
    emitter.write_text(
        "import sys\n"
        "sys.stdout.buffer.write(b'HEADER:' + b'\\x00\\xff\\xfe' + b'\\n')\n"
        "block = (b'A' * 65530) + b'\\x00\\xff\\xfe\\n'\n"
        "for _ in range(80):\n"
        "    sys.stdout.buffer.write(block)\n"
        "sys.stdout.buffer.flush()\n",
        encoding="utf-8",
    )

    streamed_chars = 0

    async def _on_stdout(chunk: str) -> None:
        nonlocal streamed_chars
        streamed_chars += len(chunk)

    cmd = f'"{sys.executable}" "{emitter}"'
    res = await run_command_bounded(
        cmd,
        cwd=tmp_path,
        timeout_seconds=15.0,
        max_output_bytes=32_768,
        on_stdout=_on_stdout,
    )

    assert res.exit_code == 0
    assert res.timed_out is False
    assert res.stdout_truncated is True
    assert isinstance(res.stdout, str)
    assert len(res.stdout) < 40_000
    assert res.stdout.endswith("\n...[output truncated]")
    assert "HEADER:" in res.stdout
    assert "\ufffd" in res.stdout  # invalid UTF-8 bytes replaced safely
    assert streamed_chars <= 32_768


# ---------------------------------------------------------------------------
# Built-in tools & ToolRegistry tests
# ---------------------------------------------------------------------------


async def test_builtin_read_list_grep_tools(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    (workspace / ".git").mkdir()
    (workspace / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (workspace / ".env").write_text("NEEDLE_SECRET=123\n", encoding="utf-8")
    (workspace / "alpha.txt").write_text("hello world\nneedle_one\n", encoding="utf-8")
    (workspace / "sub").mkdir()
    (workspace / "sub" / "beta.py").write_text(
        "def func_42():\n    return 'needle_two'\n",
        encoding="utf-8",
    )
    (workspace / "sub" / "binary.bin").write_bytes(b"\x00\x01\x02needle_binary\xff")

    # 1. ReadFileTool
    read_tool = ReadFileTool()
    assert read_tool.is_mutating is False
    read_ok = await read_tool.execute({"path": "alpha.txt"}, cwd=workspace)
    assert not read_ok.is_error
    assert "needle_one" in read_ok.output

    # 2. ListDirTool
    list_tool = ListDirTool()
    assert list_tool.is_mutating is False
    list_ok = await list_tool.execute({"path": "."}, cwd=workspace)
    assert not list_ok.is_error
    assert ".git" not in list_ok.output
    assert "sub/" in list_ok.output
    assert "alpha.txt" in list_ok.output

    list_capped = await list_tool.execute({"path": ".", "max_entries": 1}, cwd=workspace)
    assert not list_capped.is_error
    assert list_capped.metadata["truncated"] is True
    assert list_capped.metadata["count"] == 1

    list_escape = await list_tool.execute({"path": ".."}, cwd=workspace)
    assert list_escape.is_error

    # 3. GrepSearchTool (literal + regex + skips .git/.env/binary + max_matches)
    grep_tool = GrepSearchTool()
    assert grep_tool.is_mutating is False
    grep_literal = await grep_tool.execute({"pattern": "needle"}, cwd=workspace)
    assert not grep_literal.is_error
    assert "alpha.txt:2:needle_one" in grep_literal.output
    assert "sub/beta.py:2:" in grep_literal.output
    assert "NEEDLE_SECRET" not in grep_literal.output
    assert "needle_binary" not in grep_literal.output

    grep_regex = await grep_tool.execute(
        {"pattern": r"func_\d+", "regex": True},
        cwd=workspace,
    )
    assert not grep_regex.is_error
    assert "sub/beta.py:1:def func_42():" in grep_regex.output

    grep_capped = await grep_tool.execute({"pattern": "needle", "max_matches": 1}, cwd=workspace)
    assert not grep_capped.is_error
    assert grep_capped.metadata["matches"] == 1
    assert grep_capped.metadata["truncated"] is True


async def test_builtin_write_and_apply_patch_tools(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    # 4. WriteFileTool
    write_tool = WriteFileTool()
    assert write_tool.is_mutating is True

    create_res = await write_tool.execute(
        {"path": "pkg/module.py", "content": "value = 1\nvalue = 1\n"},
        cwd=workspace,
    )
    assert not create_res.is_error
    assert create_res.metadata["kind"] == "create"
    assert create_res.metadata["path"] == "pkg/module.py"
    assert "+value = 1" in create_res.metadata["diff"]
    assert (workspace / "pkg" / "module.py").read_text(encoding="utf-8") == "value = 1\nvalue = 1\n"

    # Protected paths blocked on write.
    blocked_codex = await write_tool.execute(
        {"path": ".codex/config.toml", "content": "evil = true\n"},
        cwd=workspace,
    )
    assert blocked_codex.is_error
    blocked_env = await write_tool.execute(
        {"path": ".env", "content": "KEY=1\n"},
        cwd=workspace,
    )
    assert blocked_env.is_error

    # Update existing file returns unified diff.
    update_res = await write_tool.execute(
        {"path": "pkg/module.py", "content": "foo = 'a'\nfoo = 'a'\nbar = 'b'\n"},
        cwd=workspace,
    )
    assert not update_res.is_error
    assert update_res.metadata["kind"] == "update"
    assert "-value = 1" in update_res.metadata["diff"]
    assert "+bar = 'b'" in update_res.metadata["diff"]

    # 5. ApplyPatchTool
    patch_tool = ApplyPatchTool()
    assert patch_tool.is_mutating is True

    # Missing old_text fails cleanly.
    not_found = await patch_tool.execute(
        {"path": "pkg/module.py", "old_text": "nonexistent", "new_text": "x"},
        cwd=workspace,
    )
    assert not_found.is_error

    # Ambiguous old_text with replace_all=False fails cleanly.
    ambiguous = await patch_tool.execute(
        {"path": "pkg/module.py", "old_text": "foo = 'a'", "new_text": "foo = 'z'"},
        cwd=workspace,
    )
    assert ambiguous.is_error

    # replace_all=True succeeds and returns diff.
    patch_all = await patch_tool.execute(
        {
            "path": "pkg/module.py",
            "old_text": "foo = 'a'",
            "new_text": "foo = 'z'",
            "replace_all": True,
        },
        cwd=workspace,
    )
    assert not patch_all.is_error
    assert patch_all.metadata["replacements"] == 2
    assert "-foo = 'a'" in patch_all.metadata["diff"]
    assert "+foo = 'z'" in patch_all.metadata["diff"]

    # Unique single replacement succeeds.
    patch_one = await patch_tool.execute(
        {"path": "pkg/module.py", "old_text": "bar = 'b'", "new_text": "bar = 'c'"},
        cwd=workspace,
    )
    assert not patch_one.is_error
    assert patch_one.metadata["replacements"] == 1
    assert "bar = 'c'" in (workspace / "pkg" / "module.py").read_text(encoding="utf-8")


async def test_builtin_run_command_tool_and_registry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    sub = workspace / "sub"
    sub.mkdir(parents=True)

    monkeypatch.setenv("OPENAI_API_KEY", "sk-must-not-leak")
    monkeypatch.setenv("SAFE_VISIBLE_VAR", "visible-value")

    config = CodexConfig(max_command_output_bytes=16_384)
    cmd_tool = RunCommandTool(config=config)
    assert cmd_tool.is_mutating is True

    script = (
        "import os; "
        "print('CWD=' + os.getcwd()); "
        "print('SAFE=' + os.environ.get('SAFE_VISIBLE_VAR', '')); "
        "print('LEAK=' + os.environ.get('OPENAI_API_KEY', 'STRIPPED'))"
    )
    res = await cmd_tool.execute(
        {"command": f'"{sys.executable}" -c "{script}"', "cwd": "sub"},
        cwd=workspace,
    )
    assert not res.is_error
    assert res.metadata["exit_code"] == 0
    assert res.metadata["timed_out"] is False
    assert res.metadata["stdout_truncated"] is False
    assert res.metadata["stderr_truncated"] is False
    assert "SAFE=visible-value" in res.metadata["stdout"]
    assert "LEAK=STRIPPED" in res.metadata["stdout"]
    assert os.path.normcase(os.path.realpath(sub)) in os.path.normcase(res.metadata["stdout"])

    # Escaping cwd rejected.
    escape_res = await cmd_tool.execute(
        {"command": "echo hi", "cwd": ".."},
        cwd=workspace,
    )
    assert escape_res.is_error

    # ToolRegistry.default() registers all 6 built-in tools and reports mutability accurately.
    registry = ToolRegistry.default(config=config)
    names = {schema["name"] for schema in registry.list_schemas()}
    assert names == {
        "read_file",
        "list_dir",
        "grep_search",
        "write_file",
        "apply_patch",
        "run_command",
    }
    assert registry.is_mutating("read_file") is False
    assert registry.is_mutating("list_dir") is False
    assert registry.is_mutating("grep_search") is False
    assert registry.is_mutating("write_file") is True
    assert registry.is_mutating("apply_patch") is True
    assert registry.is_mutating("run_command") is True
    assert registry.is_mutating("unknown_future_tool") is True
