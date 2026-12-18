"""Stage 5 Block B unit tests: MCP client (STDIO, HTTP, allow/deny, approvals, truncation)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import pytest

from codex_core.mcp_client import (
    McpClientManager,
    McpError,
    McpServerConfig,
    McpToolAdapter,
)
from codex_core.tools import ToolRegistry

_STDIO_MCP_SERVER_SCRIPT = """\
import json
import os
import sys

TOOLS = [
    {
        "name": "echo",
        "description": "Echo input text back.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
        },
    },
    {
        "name": "big_output",
        "description": "Return a large payload.",
        "inputSchema": {
            "type": "object",
            "properties": {"size": {"type": "integer"}},
        },
    },
    {
        "name": "danger",
        "description": "Dangerous operation that should be blocked.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "hidden",
        "description": "Not in enabled_tools.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "env_check",
        "description": "Inspect explicit and sanitized env vars.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


def send(obj):
    sys.stdout.write(json.dumps(obj) + "\\n")
    sys.stdout.flush()


for raw_line in sys.stdin:
    line = raw_line.strip()
    if not line:
        continue
    req = json.loads(line)
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-stdio-mcp", "version": "1.0.0"},
            },
        })
    elif method == "notifications/initialized":
        continue
    elif method == "tools/list":
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"tools": TOOLS},
        })
    elif method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        if name == "echo":
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": f"echo:{args.get('text', '')}"}],
                    "isError": False,
                },
            })
        elif name == "big_output":
            size = int(args.get("size", 200))
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": "A" * size}],
                    "isError": False,
                },
            })
        elif name == "env_check":
            payload = {
                "explicit": os.environ.get("MCP_CUSTOM_VAR", ""),
                "secret_leaked": "MCP_TEST_SECRET_TOKEN" in os.environ,
            }
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(payload)}],
                    "isError": False,
                },
            })
        else:
            send({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Unknown tool: {name}"},
            })
    elif req_id is not None:
        send({
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Unknown method: {method}"},
        })
"""


def test_is_tool_allowed_precedence() -> None:
    manager = McpClientManager()

    open_cfg = McpServerConfig(name="srv")
    assert manager.is_tool_allowed(open_cfg, "anything") is True

    allow_cfg = McpServerConfig(name="srv", enabled_tools=["a", "b"])
    assert manager.is_tool_allowed(allow_cfg, "a") is True
    assert manager.is_tool_allowed(allow_cfg, "c") is False

    deny_wins_cfg = McpServerConfig(
        name="srv",
        enabled_tools=["a", "b"],
        disabled_tools=["b"],
    )
    assert manager.is_tool_allowed(deny_wins_cfg, "a") is True
    assert manager.is_tool_allowed(deny_wins_cfg, "b") is False
    assert manager.is_tool_allowed(deny_wins_cfg, "c") is False


async def test_stdio_mcp_full_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    script = tmp_path / "stdio_mcp_server.py"
    script.write_text(_STDIO_MCP_SERVER_SCRIPT, encoding="utf-8")

    # Inject a secret variable into the host process env to verify build_sanitized_env strips it.
    monkeypatch.setenv("MCP_TEST_SECRET_TOKEN", "top-secret-value")

    cfg = McpServerConfig(
        name="demo",
        transport="stdio",
        command=sys.executable,
        args=["-u", str(script)],
        env={"MCP_CUSTOM_VAR": "hello-env"},
        enabled_tools=["echo", "big_output", "danger", "env_check"],
        disabled_tools=["danger"],  # disabled_tools must win over enabled_tools
        default_approval_mode="prompt",
        tool_approval_modes={
            "echo": "auto",
            "big_output": "approve",
        },
        output_token_limit=20,  # 20 * 4 = 80 chars max before truncation
        timeout_seconds=10.0,
    )

    manager = McpClientManager()
    try:
        connected_tools = await manager.connect(cfg)
        connected_names = [t.name for t in connected_tools]
        assert connected_names == ["echo", "big_output", "env_check"]

        # Verify live list_tools respects enabled_tools + disabled_tools
        listed = await manager.list_tools("demo")
        assert [t.name for t in listed] == ["echo", "big_output", "env_check"]

        listed_all = await manager.list_tools()
        assert len(listed_all) == 3

        # Verify approval_mode_for overrides and defaults
        assert manager.approval_mode_for("demo", "echo") == "auto"
        assert manager.approval_mode_for("demo", "big_output") == "approve"
        assert manager.approval_mode_for("demo", "env_check") == "prompt"
        assert manager.approval_mode_for("unknown_server", "x") == "prompt"

        # Verify normal call_tool
        echo_res = await manager.call_tool("demo", "echo", {"text": "world"})
        assert echo_res.is_error is False
        assert echo_res.output == "echo:world"
        assert echo_res.metadata["truncated"] is False

        # Verify output_token_limit truncation (20 * 4 = 80 chars + marker)
        big_res = await manager.call_tool("demo", "big_output", {"size": 200})
        assert big_res.is_error is False
        assert big_res.output == ("A" * 80) + "\n...[mcp output truncated]"
        assert big_res.metadata["truncated"] is True

        # Verify sanitized env merged with explicit cfg.env
        env_res = await manager.call_tool("demo", "env_check", {})
        assert env_res.is_error is False
        env_data = json.loads(env_res.output)
        assert env_data["explicit"] == "hello-env"
        assert env_data["secret_leaked"] is False
        assert os.environ.get("MCP_TEST_SECRET_TOKEN") == "top-secret-value"

        # Verify disallowed tools cannot be called directly
        with pytest.raises(McpError, match="not allowed"):
            await manager.call_tool("demo", "danger", {})
        with pytest.raises(McpError, match="not allowed"):
            await manager.call_tool("demo", "hidden", {})

        # Verify as_tools() produces codex_core.interfaces.Tool adapters with namespacing & mutating
        adapters = manager.as_tools()
        assert len(adapters) == 3
        assert all(isinstance(a, McpToolAdapter) for a in adapters)

        by_name = {a.name: a for a in adapters}
        assert set(by_name) == {
            "mcp__demo__echo",
            "mcp__demo__big_output",
            "mcp__demo__env_check",
        }
        # approval_mode == "auto" still defaults mutating unless read_only is explicitly set
        assert by_name["mcp__demo__echo"].is_mutating is True
        assert by_name["mcp__demo__big_output"].is_mutating is True  # approval_mode == "approve"
        assert by_name["mcp__demo__env_check"].is_mutating is True  # approval_mode == "prompt"

        # Explicit read_only=True marks an MCP tool adapter as non-mutating
        ro_echo = McpToolAdapter(
            manager=manager,
            tool_info=listed[0].model_copy(update={"read_only": True}),
        )
        assert ro_echo.is_mutating is False

        # Register in ToolRegistry and invoke via Tool.execute()
        registry = ToolRegistry()
        for adapter in adapters:
            registry.register(adapter)
        assert registry.is_mutating("mcp__demo__echo") is True
        assert registry.is_mutating("mcp__demo__big_output") is True

        adapted_res = await by_name["mcp__demo__echo"].execute(
            {"text": "via-adapter"}, cwd=tmp_path
        )
        assert adapted_res.is_error is False
        assert adapted_res.output == "echo:via-adapter"
    finally:
        await manager.close_all()

    # After close_all, calling the server must fail cleanly
    with pytest.raises(McpError, match="not connected"):
        await manager.call_tool("demo", "echo", {"text": "after-close"})


async def _start_ephemeral_http_mcp_server() -> tuple[
    asyncio.Server,
    str,
    list[dict[str, Any]],
]:
    """Start an ephemeral local Streamable HTTP MCP server on ``127.0.0.1:0``."""
    session_id = "sess-stage5-xyz"
    recorded_requests: list[dict[str, Any]] = []

    async def handle_client(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            header_bytes = await reader.readuntil(b"\r\n\r\n")
            header_text = header_bytes.decode("iso-8859-1")
            header_lines = header_text.split("\r\n")
            headers: dict[str, str] = {}
            for line in header_lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            content_length = int(headers.get("content-length", "0"))
            body_bytes = await reader.readexactly(content_length) if content_length > 0 else b""
            payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
            method = payload.get("method")
            req_id = payload.get("id")
            params = payload.get("params") or {}

            recorded_requests.append(
                {
                    "method": method,
                    "session_id": headers.get("mcp-session-id"),
                    "auth": headers.get("authorization"),
                    "accept": headers.get("accept"),
                }
            )

            status_line = "HTTP/1.1 200 OK"
            resp_content_type = "application/json"
            resp_body = b""

            if method == "initialize":
                resp_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": "2024-11-05",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "fake-http-mcp", "version": "1.0.0"},
                        },
                    }
                ).encode("utf-8")
            elif method == "notifications/initialized":
                status_line = "HTTP/1.1 202 Accepted"
                resp_body = b""
            elif method == "tools/list":
                resp_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "tools": [
                                {
                                    "name": "ping",
                                    "description": "Ping over JSON HTTP.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"msg": {"type": "string"}},
                                    },
                                },
                                {
                                    "name": "stream_calc",
                                    "description": "Respond over SSE stream.",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {
                                            "a": {"type": "integer"},
                                            "b": {"type": "integer"},
                                        },
                                    },
                                },
                            ]
                        },
                    }
                ).encode("utf-8")
            elif method == "tools/call":
                tool_name = params.get("name")
                tool_args = params.get("arguments") or {}
                if tool_name == "ping":
                    resp_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [
                                    {"type": "text", "text": f"pong:{tool_args.get('msg', '')}"}
                                ],
                                "isError": False,
                            },
                        }
                    ).encode("utf-8")
                elif tool_name == "stream_calc":
                    resp_content_type = "text/event-stream"
                    total = int(tool_args.get("a", 0)) + int(tool_args.get("b", 0))
                    progress_event = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "method": "notifications/progress",
                            "params": {"pct": 50},
                        }
                    )
                    final_event = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "content": [{"type": "text", "text": f"sum={total}"}],
                                "isError": False,
                            },
                        }
                    )
                    sse_payload = (
                        f"event: message\ndata: {progress_event}\n\n"
                        f"event: message\ndata: {final_event}\n\n"
                    )
                    resp_body = sse_payload.encode("utf-8")
                else:
                    resp_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
                        }
                    ).encode("utf-8")
            else:
                resp_body = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown method: {method}"},
                    }
                ).encode("utf-8")

            raw_response = (
                f"{status_line}\r\n"
                f"Content-Type: {resp_content_type}\r\n"
                f"Content-Length: {len(resp_body)}\r\n"
                f"Mcp-Session-Id: {session_id}\r\n"
                f"Connection: close\r\n"
                f"\r\n"
            ).encode("iso-8859-1") + resp_body

            writer.write(raw_response)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    sock = server.sockets[0]
    host, port = sock.getsockname()[:2]
    return server, f"http://{host}:{port}/mcp", recorded_requests


async def test_streamable_http_mcp_roundtrip_and_session_header(tmp_path: Path) -> None:
    server, url, recorded = await _start_ephemeral_http_mcp_server()
    manager = McpClientManager()

    cfg = McpServerConfig(
        name="remote",
        transport="http",
        url=url,
        headers={"Authorization": "Bearer test-token"},
        default_approval_mode="prompt",
        tool_approval_modes={"ping": "auto"},
        timeout_seconds=10.0,
    )

    try:
        tools = await manager.connect(cfg)
        assert [t.name for t in tools] == ["ping", "stream_calc"]

        # Standard application/json tools/call
        ping_res = await manager.call_tool("remote", "ping", {"msg": "hello"})
        assert ping_res.is_error is False
        assert ping_res.output == "pong:hello"

        # Streamable HTTP SSE (text/event-stream) tools/call
        calc_res = await manager.call_tool("remote", "stream_calc", {"a": 19, "b": 23})
        assert calc_res.is_error is False
        assert calc_res.output == "sum=42"

        # Adapter check (approval_mode == "auto" still defaults mutating without read_only)
        adapters = {a.name: a for a in manager.as_tools()}
        assert adapters["mcp__remote__ping"].is_mutating is True
        assert adapters["mcp__remote__stream_calc"].is_mutating is True
        via_adapter = await adapters["mcp__remote__stream_calc"].execute(
            {"a": 2, "b": 3}, cwd=tmp_path
        )
        assert via_adapter.output == "sum=5"

        # Verify handshake sequence and Mcp-Session-Id propagation
        methods = [r["method"] for r in recorded]
        assert methods[:4] == [
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call",
        ]
        assert recorded[0]["session_id"] is None
        for req in recorded[1:]:
            assert req["session_id"] == "sess-stage5-xyz"
            assert req["auth"] == "Bearer test-token"
            assert "text/event-stream" in str(req["accept"])
    finally:
        await manager.close_all()
        server.close()
        await server.wait_closed()

    with pytest.raises(McpError, match="not connected"):
        await manager.list_tools("remote")
