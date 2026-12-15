"""Stage 4 Block D tests: cross-platform safe PTY backend & JSON-RPC terminal/* API."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

from codex_protocol import RpcNotification, RpcRequest
from codex_server import CodexAppServer, PtyManager

_INTERACTIVE_PY_SCRIPT = (
    "import os, sys\n"
    "print('READY', flush=True)\n"
    "for line in sys.stdin:\n"
    "    cmd = line.strip()\n"
    "    if cmd == 'ENV':\n"
    "        print('HAS_OPENAI_API_KEY=' + str('OPENAI_API_KEY' in os.environ), flush=True)\n"
    "        print('HAS_MY_SECRET=' + str('MY_SECRET' in os.environ), flush=True)\n"
    "        print('HAS_AUTH_TOKEN=' + str('AUTH_TOKEN' in os.environ), flush=True)\n"
    "        print('HAS_SAFE_VAR=' + str('CODEX_SAFE_TEST_VAR' in os.environ), flush=True)\n"
    "    elif cmd == 'QUIT':\n"
    "        print('BYE', flush=True)\n"
    "        break\n"
    "    else:\n"
    "        print('ECHO:' + cmd, flush=True)\n"
)


async def _wait_for_substring(
    reader: Callable[[], Awaitable[str]],
    expected: str,
    *,
    timeout: float = 5.0,
) -> str:
    deadline = asyncio.get_running_loop().time() + timeout
    last_output = ""
    while asyncio.get_running_loop().time() < deadline:
        last_output = await reader()
        if expected in last_output:
            return last_output
        await asyncio.sleep(0.03)
    raise AssertionError(f"Timed out waiting for {expected!r} in output:\n{last_output!r}")


@pytest.mark.asyncio
async def test_pty_manager_interactive_env_sanitization_resize_and_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret-do-not-leak")
    monkeypatch.setenv("MY_SECRET", "top-secret-value")
    monkeypatch.setenv("AUTH_TOKEN", "tok-secret-value")
    monkeypatch.setenv("CODEX_SAFE_TEST_VAR", "visible-value")

    streamed: list[tuple[str, str]] = []

    async def _on_output(session_id: str, data: str) -> None:
        streamed.append((session_id, data))

    manager = PtyManager()
    try:
        sid = await manager.start(
            cwd=tmp_path,
            command=[sys.executable, "-u", "-c", _INTERACTIVE_PY_SCRIPT],
            cols=90,
            rows=30,
            on_output=_on_output,
        )

        sessions = manager.list_sessions()
        assert len(sessions) == 1
        assert sessions[0]["session_id"] == sid
        assert sessions[0]["cols"] == 90
        assert sessions[0]["rows"] == 30

        await _wait_for_substring(lambda: manager.read_buffer(sid), "READY")

        await manager.write(sid, "hello-pty\n")
        await _wait_for_substring(lambda: manager.read_buffer(sid), "ECHO:hello-pty")

        await manager.write(sid, "ENV\n")
        output = await _wait_for_substring(lambda: manager.read_buffer(sid), "HAS_SAFE_VAR=")
        assert "HAS_OPENAI_API_KEY=False" in output
        assert "HAS_MY_SECRET=False" in output
        assert "HAS_AUTH_TOKEN=False" in output
        assert "HAS_SAFE_VAR=True" in output
        assert "sk-secret-do-not-leak" not in output
        assert "top-secret-value" not in output

        assert any(event_sid == sid and "ECHO:hello-pty" in chunk for event_sid, chunk in streamed)

        assert await manager.resize(sid, 120, 40) is True
        assert await manager.resize("pty_nonexistent", 80, 24) is False
        updated = manager.list_sessions()
        assert updated[0]["cols"] == 120
        assert updated[0]["rows"] == 40

        assert await manager.close(sid) is True
        assert await manager.close(sid) is False
        assert manager.list_sessions() == []

        # Start another session and ensure close_all() empties list_sessions().
        sid2 = await manager.start(
            cwd=tmp_path,
            command=[sys.executable, "-u", "-c", _INTERACTIVE_PY_SCRIPT],
        )
        await _wait_for_substring(lambda: manager.read_buffer(sid2), "READY")
        assert len(manager.list_sessions()) == 1

        await manager.close_all()
        assert manager.list_sessions() == []
    finally:
        await manager.close_all()


@pytest.mark.asyncio
async def test_pty_manager_default_shell_and_bounded_ring_buffer(tmp_path: Path) -> None:
    # Verify bounded ring buffer caps runaway output strictly at max_buffer_bytes.
    max_bytes = 512
    manager = PtyManager(max_buffer_bytes=max_bytes)
    try:
        flood_script = "print('A' * 2048 + 'END_MARKER', flush=True)"
        sid = await manager.start(
            cwd=tmp_path,
            command=[sys.executable, "-u", "-c", flood_script],
        )
        buf = await _wait_for_substring(lambda: manager.read_buffer(sid), "END_MARKER")
        assert len(buf.encode("utf-8")) <= max_bytes
        assert "END_MARKER" in buf
        await manager.close(sid)

        # Verify default platform shell launches and executes interactive input.
        shell_sid = await manager.start(cwd=tmp_path)
        newline = "\r\n" if sys.platform == "win32" else "\n"
        await manager.write(shell_sid, f"echo SHELL_OK_STAGE4{newline}")
        shell_out = await _wait_for_substring(
            lambda: manager.read_buffer(shell_sid),
            "SHELL_OK_STAGE4",
        )
        assert "SHELL_OK_STAGE4" in shell_out
    finally:
        await manager.close_all()
        assert manager.list_sessions() == []


@pytest.mark.asyncio
async def test_app_server_terminal_json_rpc_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "sk-server-secret")
    monkeypatch.setenv("MY_SECRET", "server-secret-value")

    notifications: list[RpcNotification] = []

    async def _sink(notification: RpcNotification) -> None:
        notifications.append(notification)

    server = CodexAppServer(notification_sink=_sink)
    try:
        init_resp = await server.handle_request(
            RpcRequest(
                id="c_1",
                method="initialize",
                params={"client_info": {"name": "test-client", "version": "0.1.0"}},
            )
        )
        assert not init_resp.is_error
        assert init_resp.result["capabilities"]["supports_pty"] is True

        start_resp = await server.handle_request(
            RpcRequest(
                id="c_2",
                method="terminal/start",
                params={
                    "cwd": str(tmp_path),
                    "command": [sys.executable, "-u", "-c", _INTERACTIVE_PY_SCRIPT],
                    "cols": 100,
                    "rows": 32,
                },
            )
        )
        assert not start_resp.is_error
        session_id = start_resp.result["session_id"]
        assert isinstance(session_id, str)
        assert start_resp.result["cols"] == 100
        assert start_resp.result["rows"] == 32

        async def _rpc_read() -> str:
            resp = await server.handle_request(
                RpcRequest(
                    id="c_read",
                    method="terminal/read",
                    params={"session_id": session_id},
                )
            )
            assert not resp.is_error
            return str(resp.result["output"])

        await _wait_for_substring(_rpc_read, "READY")

        list_resp = await server.handle_request(
            RpcRequest(id="c_3", method="terminal/list", params={})
        )
        assert not list_resp.is_error
        assert len(list_resp.result["sessions"]) == 1
        assert list_resp.result["sessions"][0]["session_id"] == session_id

        input_resp = await server.handle_request(
            RpcRequest(
                id="c_4",
                method="terminal/input",
                params={"session_id": session_id, "data": "rpc-ping\nENV\n"},
            )
        )
        assert not input_resp.is_error
        assert input_resp.result == {"ok": True}

        output = await _wait_for_substring(_rpc_read, "HAS_MY_SECRET=")
        assert "ECHO:rpc-ping" in output
        assert "HAS_OPENAI_API_KEY=False" in output
        assert "HAS_MY_SECRET=False" in output

        # Verify streamed terminal/output notifications reached the sink.
        terminal_notes = [n for n in notifications if n.method == "terminal/output"]
        assert terminal_notes
        combined_stream = "".join(
            str(n.params["data"])
            for n in terminal_notes
            if n.params.get("session_id") == session_id
        )
        assert "ECHO:rpc-ping" in combined_stream

        resize_resp = await server.handle_request(
            RpcRequest(
                id="c_5",
                method="terminal/resize",
                params={"session_id": session_id, "cols": 132, "rows": 45},
            )
        )
        assert not resize_resp.is_error
        assert resize_resp.result == {"resized": True}

        close_resp = await server.handle_request(
            RpcRequest(
                id="c_6",
                method="terminal/close",
                params={"session_id": session_id},
            )
        )
        assert not close_resp.is_error
        assert close_resp.result == {"closed": True}

        list_after = await server.handle_request(
            RpcRequest(id="c_7", method="terminal/list", params={})
        )
        assert not list_after.is_error
        assert list_after.result == {"sessions": []}

        # Verify server.shutdown() cleans up any still-running terminal sessions.
        start_resp2 = await server.handle_request(
            RpcRequest(
                id="c_8",
                method="terminal/start",
                params={
                    "cwd": str(tmp_path),
                    "command": [sys.executable, "-u", "-c", _INTERACTIVE_PY_SCRIPT],
                },
            )
        )
        assert not start_resp2.is_error
        assert len(server.pty_manager.list_sessions()) == 1

        await server.shutdown()
        assert server.pty_manager.list_sessions() == []
    finally:
        await server.shutdown()
