"""MCP (Model Context Protocol) client for STDIO and Streamable HTTP transports."""

from __future__ import annotations

import asyncio
import contextlib
import json
from collections import deque
from pathlib import Path
from typing import Any, Literal, Protocol

import httpx
from pydantic import BaseModel, Field

from codex_core.interfaces import ToolResult
from codex_core.process import subprocess_no_window_kwargs
from codex_core.security import build_sanitized_env
from codex_protocol import ShellEnvironmentPolicy

McpApprovalMode = Literal["auto", "prompt", "approve"]

_MCP_PROTOCOL_VERSION = "2024-11-05"
_CLIENT_NAME = "codex-py"
_CLIENT_VERSION = "0.1.0"
_STDIO_STREAM_LIMIT_BYTES = 16 * 1024 * 1024  # 16 MiB per JSON-RPC line
_MAX_STDERR_LINES = 50
_TRUNCATION_MARKER = "\n...[mcp output truncated]"


class McpError(RuntimeError):
    """Raised on MCP transport, protocol, or policy enforcement errors."""


class McpServerConfig(BaseModel):
    """Configuration for connecting to an MCP server over STDIO or Streamable HTTP."""

    name: str
    transport: Literal["stdio", "http"] = "stdio"
    command: str | None = None
    args: list[str] = Field(default_factory=list)
    env: dict[str, str] = Field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    enabled_tools: list[str] = Field(default_factory=list)
    disabled_tools: list[str] = Field(default_factory=list)
    default_approval_mode: McpApprovalMode = "prompt"
    tool_approval_modes: dict[str, McpApprovalMode] = Field(default_factory=dict)
    read_only: bool = False
    read_only_tools: list[str] = Field(default_factory=list)
    output_token_limit: int = 8000
    timeout_seconds: float = 30.0
    required: bool = False


class McpToolInfo(BaseModel):
    """Metadata describing a discovered MCP tool."""

    server: str
    name: str
    description: str = ""
    input_schema: dict[str, Any] = Field(default_factory=dict)
    approval_mode: McpApprovalMode = "prompt"
    annotations: dict[str, Any] = Field(default_factory=dict)
    read_only: bool | None = None


def is_mcp_tool_read_only(tool_info: McpToolInfo) -> bool:
    """Return True only when an MCP tool is explicitly declared read-only.

    Unknown MCP tools default to mutating (returns False). ``approval_mode`` governs
    approval prompting only and never implies read-only safety.
    """
    annotations = tool_info.annotations if isinstance(tool_info.annotations, dict) else {}
    if annotations.get("destructiveHint") is True:
        return False
    if tool_info.read_only is not None:
        return bool(tool_info.read_only)
    return annotations.get("readOnlyHint") is True


class _McpConnection(Protocol):
    """Internal transport contract implemented by STDIO and HTTP MCP connections."""

    async def connect(self) -> dict[str, Any]: ...

    async def request(
        self,
        method: str,
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]: ...

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None: ...

    async def close(self) -> None: ...


def _jsonrpc_ids_match(actual: Any, expected: Any) -> bool:
    """Return True only when ``actual`` matches ``expected`` in both exact type and value."""
    return type(actual) is type(expected) and bool(actual == expected)


def _extract_jsonrpc_result(
    payload: dict[str, Any],
    *,
    server_name: str,
    method: str,
    expected_id: int | str | None = None,
) -> dict[str, Any]:
    """Validate a strict JSON-RPC 2.0 response envelope and return its ``result`` mapping."""
    if payload.get("jsonrpc") != "2.0":
        raise McpError(
            f"Invalid JSON-RPC response from MCP server '{server_name}' on '{method}': "
            "missing or unsupported 'jsonrpc' version (expected '2.0')."
        )

    if expected_id is not None and (
        "id" not in payload or not _jsonrpc_ids_match(payload.get("id"), expected_id)
    ):
        raise McpError(
            f"Mismatched JSON-RPC response id from MCP server '{server_name}' on '{method}': "
            f"expected {expected_id!r}, got {payload.get('id')!r}."
        )

    if "method" in payload:
        raise McpError(
            f"Invalid JSON-RPC response from MCP server '{server_name}' on '{method}': "
            "received request/notification payload instead of response."
        )

    has_error = "error" in payload and payload["error"] is not None
    has_non_null_result = "result" in payload and payload["result"] is not None
    if has_error and has_non_null_result:
        raise McpError(
            f"Invalid JSON-RPC response from MCP server '{server_name}' on '{method}': "
            "response contains both 'result' and 'error'."
        )

    if has_error:
        err = payload["error"]
        if isinstance(err, dict):
            code = err.get("code", "unknown")
            message = err.get("message", "Unknown MCP error")
            raise McpError(f"MCP server '{server_name}' error on '{method}' ({code}): {message}")
        raise McpError(f"MCP server '{server_name}' error on '{method}': {err}")

    if "result" not in payload:
        raise McpError(
            f"Invalid JSON-RPC response from MCP server '{server_name}' on '{method}': "
            "missing 'result' field."
        )

    result = payload.get("result")
    if result is None:
        return {}
    if isinstance(result, dict):
        return result
    return {"value": result}


def _parse_sse_jsonrpc(
    body: str,
    *,
    expected_id: int | str,
    server_name: str,
) -> dict[str, Any]:
    """Extract the matching JSON-RPC 2.0 response from a ``text/event-stream`` body.

    Ignores notifications, malformed payloads, non-2.0 envelopes, and responses whose
    ``id`` does not strictly match ``expected_id``.
    """
    data_lines: list[str] = []

    def _flush() -> dict[str, Any] | None:
        if not data_lines:
            return None
        raw = "\n".join(data_lines).strip()
        data_lines.clear()
        if not raw or raw == "[DONE]":
            return None
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            return None
        if not isinstance(parsed, dict):
            return None
        if parsed.get("jsonrpc") != "2.0":
            return None
        if "id" not in parsed or not _jsonrpc_ids_match(parsed.get("id"), expected_id):
            return None
        has_error = "error" in parsed and parsed["error"] is not None
        if "method" in parsed or ("result" not in parsed and not has_error):
            return None
        return parsed

    for line in body.splitlines():
        if line == "":
            matched = _flush()
            if matched is not None:
                return matched
            continue
        if line.startswith(":"):
            continue
        if line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)

    matched = _flush()
    if matched is not None:
        return matched
    raise McpError(
        f"No matching JSON-RPC 2.0 response for id {expected_id!r} found in SSE stream "
        f"from '{server_name}'."
    )


def _extract_content_text(result: dict[str, Any]) -> str:
    """Extract text content blocks from an MCP ``tools/call`` result payload."""
    content = result.get("content")
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else str(content)

    parts: list[str] = []
    for block in content:
        if isinstance(block, str):
            parts.append(block)
            continue
        if not isinstance(block, dict):
            parts.append(str(block))
            continue

        block_type = block.get("type")
        text_val = block.get("text")
        if isinstance(text_val, str):
            parts.append(text_val)
        elif block_type == "resource" and isinstance(block.get("resource"), dict):
            resource = block["resource"]
            res_text = resource.get("text")
            if isinstance(res_text, str):
                parts.append(res_text)
            else:
                parts.append(json.dumps(resource, sort_keys=True, default=str))
        else:
            parts.append(json.dumps(block, sort_keys=True, default=str))

    return "\n".join(parts)


class _StdioMcpConnection:
    """STDIO JSON-RPC 2.0 MCP connection backed by an async child subprocess."""

    def __init__(
        self,
        cfg: McpServerConfig,
        *,
        shell_env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        self._cfg = cfg
        self._shell_env_policy = shell_env_policy or ShellEnvironmentPolicy()
        self._process: asyncio.subprocess.Process | None = None
        self._reader_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_tail: deque[str] = deque(maxlen=_MAX_STDERR_LINES)
        self._pending: dict[int, asyncio.Future[dict[str, Any]]] = {}
        self._write_lock = asyncio.Lock()
        self._next_id = 0
        self._closed = False

    async def connect(self) -> dict[str, Any]:
        """Spawn the MCP server subprocess and perform the MCP initialize handshake."""
        if not self._cfg.command or not self._cfg.command.strip():
            raise McpError(f"MCP STDIO server '{self._cfg.name}' requires a non-empty 'command'.")

        env = build_sanitized_env(self._shell_env_policy)
        env.update(self._cfg.env)

        try:
            self._process = await asyncio.create_subprocess_exec(
                self._cfg.command,
                *self._cfg.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
                limit=_STDIO_STREAM_LIMIT_BYTES,
                **subprocess_no_window_kwargs(),
            )
        except OSError as exc:
            raise McpError(
                f"Failed to start MCP STDIO server '{self._cfg.name}' ({self._cfg.command}): {exc}"
            ) from exc

        self._closed = False
        self._reader_task = asyncio.create_task(
            self._read_stdout_loop(),
            name=f"mcp-stdio-stdout-{self._cfg.name}",
        )
        self._stderr_task = asyncio.create_task(
            self._read_stderr_loop(),
            name=f"mcp-stdio-stderr-{self._cfg.name}",
        )

        try:
            init_result = await self.request(
                "initialize",
                {
                    "protocolVersion": _MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": _CLIENT_NAME, "version": _CLIENT_VERSION},
                },
            )
            await self.notify("notifications/initialized", {})
            return init_result
        except Exception:
            await self.close()
            raise

    async def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a JSON-RPC 2.0 request and await the matching response."""
        if self._closed or self._process is None or self._process.stdin is None:
            raise McpError(f"MCP STDIO server '{self._cfg.name}' is not connected.")

        self._next_id += 1
        req_id = self._next_id
        loop = asyncio.get_running_loop()
        future: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending[req_id] = future

        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": {} if params is None else params,
        }

        try:
            await self._write_json_line(message)
            response = await asyncio.wait_for(future, timeout=self._cfg.timeout_seconds)
        except TimeoutError as exc:
            self._pending.pop(req_id, None)
            raise McpError(
                f"MCP STDIO server '{self._cfg.name}' timed out waiting for '{method}' "
                f"after {self._cfg.timeout_seconds:g}s."
            ) from exc
        except Exception:
            self._pending.pop(req_id, None)
            raise

        return _extract_jsonrpc_result(
            response,
            server_name=self._cfg.name,
            method=method,
            expected_id=req_id,
        )

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC 2.0 notification (no response expected)."""
        if self._closed or self._process is None or self._process.stdin is None:
            raise McpError(f"MCP STDIO server '{self._cfg.name}' is not connected.")

        message: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": {} if params is None else params,
        }
        await self._write_json_line(message)

    async def _write_json_line(self, payload: dict[str, Any]) -> None:
        if self._process is None or self._process.stdin is None:
            raise McpError(f"MCP STDIO server '{self._cfg.name}' stdin is unavailable.")

        encoded = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
        async with self._write_lock:
            try:
                self._process.stdin.write(encoded)
                await self._process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                raise McpError(
                    f"Failed writing to MCP STDIO server '{self._cfg.name}': {exc}"
                ) from exc

    async def _read_stdout_loop(self) -> None:
        assert self._process is not None
        stdout = self._process.stdout
        if stdout is None:
            self._fail_all_pending("MCP STDIO stdout stream unavailable.")
            return

        try:
            while True:
                raw_line = await stdout.readline()
                if not raw_line:
                    break
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue
                if msg.get("jsonrpc") != "2.0":
                    continue
                msg_id = msg.get("id")
                has_error = "error" in msg and msg["error"] is not None
                if (
                    type(msg_id) is int
                    and msg_id in self._pending
                    and "method" not in msg
                    and ("result" in msg or has_error)
                ):
                    future = self._pending.pop(msg_id)
                    if not future.done():
                        future.set_result(msg)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._fail_all_pending(f"Reader error on '{self._cfg.name}': {exc}")
        finally:
            if self._pending:
                stderr_hint = self._format_stderr_hint()
                self._fail_all_pending(
                    f"MCP STDIO server '{self._cfg.name}' closed stdout unexpectedly.{stderr_hint}"
                )

    async def _read_stderr_loop(self) -> None:
        assert self._process is not None
        stderr = self._process.stderr
        if stderr is None:
            return
        try:
            while True:
                raw_line = await stderr.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").rstrip()
                if line:
                    self._stderr_tail.append(line)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    def _format_stderr_hint(self) -> str:
        if not self._stderr_tail:
            return ""
        tail = " | ".join(list(self._stderr_tail)[-5:])
        return f" stderr: {tail}"

    def _fail_all_pending(self, reason: str) -> None:
        pending = list(self._pending.values())
        self._pending.clear()
        for future in pending:
            if not future.done():
                future.set_exception(McpError(reason))

    async def close(self) -> None:
        """Close stdin, terminate the subprocess cleanly, and cancel background tasks."""
        if self._closed:
            return
        self._closed = True
        self._fail_all_pending(f"MCP STDIO server '{self._cfg.name}' connection closed.")

        proc = self._process
        self._process = None

        if proc is not None:
            if proc.stdin is not None and not proc.stdin.is_closing():
                with contextlib.suppress(OSError):
                    proc.stdin.close()

            if proc.returncode is None:
                try:
                    await asyncio.wait_for(proc.wait(), timeout=2.0)
                except TimeoutError:
                    with contextlib.suppress(ProcessLookupError, OSError):
                        proc.terminate()
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except TimeoutError:
                        with contextlib.suppress(ProcessLookupError, OSError):
                            proc.kill()
                        with contextlib.suppress(OSError):
                            await proc.wait()

        for task in (self._reader_task, self._stderr_task):
            if task is not None and not task.done():
                task.cancel()
            if task is not None:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task

        self._reader_task = None
        self._stderr_task = None


class _HttpMcpConnection:
    """Streamable HTTP JSON-RPC 2.0 MCP connection using ``httpx.AsyncClient``."""

    def __init__(self, cfg: McpServerConfig) -> None:
        self._cfg = cfg
        self._client: httpx.AsyncClient | None = None
        self._session_id: str | None = None
        self._next_id = 0
        self._closed = False

    @property
    def session_id(self) -> str | None:
        """Return the ``Mcp-Session-Id`` assigned by the remote server, if any."""
        return self._session_id

    def _build_headers(self) -> dict[str, str]:
        headers = dict(self._cfg.headers)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = "application/json, text/event-stream"
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        return headers

    async def connect(self) -> dict[str, Any]:
        """Initialize the HTTP client and execute the MCP initialize handshake."""
        if not self._cfg.url or not self._cfg.url.strip():
            raise McpError(f"MCP HTTP server '{self._cfg.name}' requires a non-empty 'url'.")

        self._closed = False
        self._client = httpx.AsyncClient(timeout=self._cfg.timeout_seconds)
        try:
            init_result = await self.request(
                "initialize",
                {
                    "protocolVersion": _MCP_PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": _CLIENT_NAME, "version": _CLIENT_VERSION},
                },
            )
            await self.notify("notifications/initialized", {})
            return init_result
        except Exception:
            await self.close()
            raise

    async def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """POST a JSON-RPC 2.0 request and decode a JSON or SSE response."""
        if self._closed or self._client is None or not self._cfg.url:
            raise McpError(f"MCP HTTP server '{self._cfg.name}' is not connected.")

        self._next_id += 1
        req_id = self._next_id
        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": {} if params is None else params,
        }

        try:
            response = await self._client.post(
                self._cfg.url,
                json=payload,
                headers=self._build_headers(),
            )
        except httpx.HTTPError as exc:
            raise McpError(
                f"HTTP error talking to MCP server '{self._cfg.name}' on '{method}': {exc}"
            ) from exc

        session_hdr = response.headers.get("mcp-session-id")
        if session_hdr:
            self._session_id = session_hdr

        if response.status_code >= 400:
            body_preview = response.text[:300]
            raise McpError(
                f"MCP HTTP server '{self._cfg.name}' returned HTTP {response.status_code} "
                f"on '{method}': {body_preview}"
            )

        content_type = response.headers.get("content-type", "").lower()
        if "text/event-stream" in content_type:
            rpc_payload = _parse_sse_jsonrpc(
                response.text,
                expected_id=req_id,
                server_name=self._cfg.name,
            )
        else:
            try:
                parsed = response.json()
            except ValueError as exc:
                raise McpError(
                    f"Invalid JSON response from MCP HTTP server '{self._cfg.name}' "
                    f"on '{method}': {exc}"
                ) from exc
            if not isinstance(parsed, dict):
                raise McpError(
                    f"Expected JSON object from MCP HTTP server '{self._cfg.name}' on '{method}'."
                )
            rpc_payload = parsed

        return _extract_jsonrpc_result(
            rpc_payload,
            server_name=self._cfg.name,
            method=method,
            expected_id=req_id,
        )

    async def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """POST a JSON-RPC 2.0 notification (accepting 200/202/204 responses)."""
        if self._closed or self._client is None or not self._cfg.url:
            raise McpError(f"MCP HTTP server '{self._cfg.name}' is not connected.")

        payload: dict[str, Any] = {
            "jsonrpc": "2.0",
            "method": method,
            "params": {} if params is None else params,
        }

        try:
            response = await self._client.post(
                self._cfg.url,
                json=payload,
                headers=self._build_headers(),
            )
        except httpx.HTTPError as exc:
            raise McpError(
                f"HTTP error sending MCP notification '{method}' to '{self._cfg.name}': {exc}"
            ) from exc

        session_hdr = response.headers.get("mcp-session-id")
        if session_hdr:
            self._session_id = session_hdr

        if response.status_code >= 400:
            body_preview = response.text[:300]
            raise McpError(
                f"MCP HTTP server '{self._cfg.name}' returned HTTP {response.status_code} "
                f"on notification '{method}': {body_preview}"
            )

    async def close(self) -> None:
        """Close the underlying ``httpx.AsyncClient``."""
        if self._closed:
            return
        self._closed = True
        client = self._client
        self._client = None
        if client is not None:
            await client.aclose()


class McpToolAdapter:
    """Adapts a discovered MCP tool to the ``codex_core.interfaces.Tool`` protocol."""

    def __init__(self, manager: McpClientManager, tool_info: McpToolInfo) -> None:
        self._manager = manager
        self._info = tool_info
        self.name: str = f"mcp__{tool_info.server}__{tool_info.name}"
        self.description: str = tool_info.description
        self.server_name: str = tool_info.server
        self.mcp_tool_name: str = tool_info.name
        self.approval_mode: McpApprovalMode = tool_info.approval_mode
        self.is_mutating: bool = not is_mcp_tool_read_only(tool_info)

    def json_schema(self) -> dict[str, Any]:
        """Return the JSON schema describing this tool's input parameters."""
        if self._info.input_schema:
            return dict(self._info.input_schema)
        return {"type": "object", "properties": {}}

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        """Invoke the remote MCP tool via ``McpClientManager``."""
        _ = cwd
        try:
            return await self._manager.call_tool(
                self._info.server,
                self._info.name,
                arguments,
            )
        except McpError as exc:
            return ToolResult(
                output=f"MCP tool error: {exc}",
                is_error=True,
                metadata={
                    "server": self._info.server,
                    "tool": self._info.name,
                    "approval_mode": self.approval_mode,
                },
            )


class McpClientManager:
    """Manages multiple MCP server connections, policy filtering, and tool invocation."""

    def __init__(
        self,
        *,
        shell_env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        self._shell_env_policy = shell_env_policy or ShellEnvironmentPolicy()
        self._configs: dict[str, McpServerConfig] = {}
        self._connections: dict[str, _McpConnection] = {}
        self._tools: dict[str, list[McpToolInfo]] = {}

    async def __aenter__(self) -> McpClientManager:
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close_all()

    def is_tool_allowed(self, cfg: McpServerConfig, tool_name: str) -> bool:
        """Return whether ``tool_name`` is permitted by ``cfg`` allow/deny lists.

        ``disabled_tools`` always wins over ``enabled_tools``. When ``enabled_tools`` is
        non-empty, the tool must appear in ``enabled_tools`` to be allowed.
        """
        if tool_name in cfg.disabled_tools:
            return False
        return not (cfg.enabled_tools and tool_name not in cfg.enabled_tools)

    def approval_mode_for(self, server_name: str, tool_name: str) -> McpApprovalMode:
        """Resolve the effective ``McpApprovalMode`` for ``tool_name`` on ``server_name``."""
        cfg = self._configs.get(server_name)
        if cfg is None:
            return "prompt"
        return cfg.tool_approval_modes.get(tool_name, cfg.default_approval_mode)

    async def connect(self, cfg: McpServerConfig) -> list[McpToolInfo]:
        """Connect to an MCP server, perform handshake, and return its allowed tools."""
        if cfg.name in self._connections:
            old_conn = self._connections.pop(cfg.name)
            self._configs.pop(cfg.name, None)
            self._tools.pop(cfg.name, None)
            await old_conn.close()

        conn: _McpConnection
        if cfg.transport == "stdio":
            conn = _StdioMcpConnection(cfg, shell_env_policy=self._shell_env_policy)
        elif cfg.transport == "http":
            conn = _HttpMcpConnection(cfg)
        else:
            raise McpError(f"Unsupported MCP transport '{cfg.transport}' for server '{cfg.name}'.")

        await conn.connect()
        self._configs[cfg.name] = cfg
        self._connections[cfg.name] = conn

        try:
            tools = await self._discover_tools(cfg.name)
        except Exception:
            self._connections.pop(cfg.name, None)
            self._configs.pop(cfg.name, None)
            self._tools.pop(cfg.name, None)
            await conn.close()
            raise

        self._tools[cfg.name] = tools
        return list(tools)

    async def _discover_tools(self, server_name: str) -> list[McpToolInfo]:
        cfg = self._configs[server_name]
        conn = self._connections[server_name]

        discovered: list[McpToolInfo] = []
        cursor: str | None = None
        seen_cursors: set[str] = set()

        while True:
            params: dict[str, Any] = {"cursor": cursor} if cursor is not None else {}
            result = await conn.request("tools/list", params)
            raw_tools = result.get("tools", [])
            if isinstance(raw_tools, list):
                for entry in raw_tools:
                    if not isinstance(entry, dict):
                        continue
                    raw_name = entry.get("name")
                    if not isinstance(raw_name, str) or not raw_name:
                        continue
                    if not self.is_tool_allowed(cfg, raw_name):
                        continue

                    raw_desc = entry.get("description")
                    description = raw_desc if isinstance(raw_desc, str) else ""
                    raw_schema = entry.get("inputSchema")
                    input_schema = (
                        dict(raw_schema)
                        if isinstance(raw_schema, dict)
                        else {"type": "object", "properties": {}}
                    )
                    raw_annotations = entry.get("annotations")
                    annotations = dict(raw_annotations) if isinstance(raw_annotations, dict) else {}
                    explicit_read_only: bool | None = (
                        True if (cfg.read_only or raw_name in cfg.read_only_tools) else None
                    )
                    approval_mode = self.approval_mode_for(server_name, raw_name)
                    discovered.append(
                        McpToolInfo(
                            server=server_name,
                            name=raw_name,
                            description=description,
                            input_schema=input_schema,
                            approval_mode=approval_mode,
                            annotations=annotations,
                            read_only=explicit_read_only,
                        )
                    )

            next_cursor = result.get("nextCursor")
            if isinstance(next_cursor, str) and next_cursor and next_cursor not in seen_cursors:
                seen_cursors.add(next_cursor)
                cursor = next_cursor
            else:
                break

        return discovered

    async def list_tools(self, server_name: str | None = None) -> list[McpToolInfo]:
        """List allowed MCP tools for one server or across all connected servers."""
        if server_name is not None:
            if server_name not in self._connections:
                raise McpError(f"MCP server '{server_name}' is not connected.")
            tools = await self._discover_tools(server_name)
            self._tools[server_name] = tools
            return list(tools)

        all_tools: list[McpToolInfo] = []
        for name in list(self._connections):
            tools = await self._discover_tools(name)
            self._tools[name] = tools
            all_tools.extend(tools)
        return all_tools

    async def call_tool(
        self,
        server_name: str,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> ToolResult:
        """Invoke an allowed MCP tool, enforcing allow/deny policy and output token truncation."""
        conn = self._connections.get(server_name)
        cfg = self._configs.get(server_name)
        if conn is None or cfg is None:
            raise McpError(f"MCP server '{server_name}' is not connected.")

        if not self.is_tool_allowed(cfg, tool_name):
            raise McpError(
                f"MCP tool '{tool_name}' on server '{server_name}' is not allowed by configuration."
            )

        result = await conn.request(
            "tools/call",
            {"name": tool_name, "arguments": arguments},
        )
        output = _extract_content_text(result)
        is_error = bool(result.get("isError", False))

        max_chars = max(0, cfg.output_token_limit) * 4
        truncated = False
        if len(output) > max_chars:
            output = output[:max_chars] + _TRUNCATION_MARKER
            truncated = True

        return ToolResult(
            output=output,
            is_error=is_error,
            metadata={
                "server": server_name,
                "tool": tool_name,
                "truncated": truncated,
                "approval_mode": self.approval_mode_for(server_name, tool_name),
            },
        )

    def as_tools(self) -> list[McpToolAdapter]:
        """Adapt all discovered allowed MCP tools to ``codex_core.interfaces.Tool`` instances."""
        adapters: list[McpToolAdapter] = []
        for tools in self._tools.values():
            for info in tools:
                adapters.append(McpToolAdapter(manager=self, tool_info=info))
        return adapters

    async def close_all(self) -> None:
        """Close all active MCP connections and clear cached server state."""
        connections = list(self._connections.values())
        self._connections.clear()
        self._configs.clear()
        self._tools.clear()

        for conn in connections:
            with contextlib.suppress(Exception):
                await conn.close()
