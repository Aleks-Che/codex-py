"""Stage 1 E2E Definition-of-Done tests over local mock SSE HTTP servers."""

from __future__ import annotations

import asyncio
import contextlib
import itertools
import json
import os
import shutil
import sys
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from types import TracebackType
from typing import Any

import pytest
from pydantic import TypeAdapter

from codex_core import load_config
from codex_protocol import (
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    ClientInfo,
    CommandExecutionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    InitializeParams,
    ItemCompletedEvent,
    ItemStatus,
    ProtocolEvent,
    ReasoningItem,
    RpcNotification,
    RpcRequest,
    ServerRequestResolvedEvent,
    TextInput,
    ThreadStartedEvent,
    ThreadStartParams,
    TurnCompletedEvent,
    TurnStartParams,
    TurnStatus,
)
from codex_sdk import AsyncCodex, InProcessTransport
from codex_server import CodexAppServer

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


def _chat_sse_frame(payload: dict[str, Any]) -> str:
    return f"data: {json.dumps(payload)}\n\n"


def _responses_sse_frame(event_name: str, payload: dict[str, Any]) -> str:
    return f"event: {event_name}\ndata: {json.dumps(payload)}\n\n"


@dataclass(slots=True)
class _RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: dict[str, Any]


class _MockSSEServer:
    """Minimal local HTTP/1.1 SSE mock server bound to an ephemeral localhost port."""

    def __init__(self, handler: Callable[[_RecordedRequest], list[str]]) -> None:
        self._handler = handler
        self._server: asyncio.Server | None = None
        self.port: int = 0
        self.requests: list[_RecordedRequest] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    async def __aenter__(self) -> _MockSSEServer:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sockets = self._server.sockets
        assert sockets, "Expected mock HTTP server to bind at least one socket"
        self.port = int(sockets[0].getsockname()[1])
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _read_chunked_body(self, reader: asyncio.StreamReader) -> bytes:
        chunks: list[bytes] = []
        while True:
            size_line = await reader.readline()
            if not size_line:
                break
            size_token = size_line.decode("ascii", errors="replace").split(";", 1)[0].strip()
            chunk_size = int(size_token, 16)
            if chunk_size == 0:
                await reader.readline()
                break
            chunks.append(await reader.readexactly(chunk_size))
            await reader.readexactly(2)  # trailing CRLF
        return b"".join(chunks)

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            request_line_raw = await reader.readline()
            if not request_line_raw:
                return
            request_line = request_line_raw.decode("ascii", errors="replace").strip()
            parts = request_line.split(" ", 2)
            if len(parts) < 2:
                return
            method, path = parts[0], parts[1]

            headers: dict[str, str] = {}
            while True:
                header_raw = await reader.readline()
                if not header_raw or header_raw in {b"\r\n", b"\n"}:
                    break
                header_line = header_raw.decode("latin-1").strip()
                if ":" in header_line:
                    key, value = header_line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()

            raw_body = b""
            if headers.get("transfer-encoding", "").lower() == "chunked":
                raw_body = await self._read_chunked_body(reader)
            else:
                content_length = int(headers.get("content-length", "0"))
                if content_length > 0:
                    raw_body = await reader.readexactly(content_length)

            body: dict[str, Any] = {}
            if raw_body:
                parsed = json.loads(raw_body.decode("utf-8"))
                if isinstance(parsed, dict):
                    body = parsed

            recorded = _RecordedRequest(method=method, path=path, headers=headers, body=body)
            self.requests.append(recorded)

            sse_frames = self._handler(recorded)
            payload = "".join(sse_frames).encode("utf-8")
            response_head = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream; charset=utf-8\r\n"
                "Cache-Control: no-cache\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii")
            writer.write(response_head + payload)
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(Exception):
                await writer.wait_closed()


async def test_e2e_local_openai_compatible_stdio_exec(tmp_path: Path) -> None:
    """E2E Test 1: Local Ollama-compatible SSE -> real CLI stdio exec -> tools + rollout."""
    codex_home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    call_count = 0

    def _ollama_handler(req: _RecordedRequest) -> list[str]:
        nonlocal call_count
        call_count += 1
        assert req.method == "POST"
        assert req.path == "/v1/chat/completions"

        if call_count == 1:
            write_args_part1 = '{"path": "hello.txt", '
            write_args_part2 = '"content": "hello from local model\\n"}'
            return [
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_write_1",
                                            "type": "function",
                                            "function": {
                                                "name": "write_file",
                                                "arguments": write_args_part1,
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "function": {"arguments": write_args_part2},
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-1",
                        "object": "chat.completion.chunk",
                        "choices": [],
                        "usage": {"prompt_tokens": 50, "completion_tokens": 15, "total_tokens": 65},
                    }
                ),
                "data: [DONE]\n\n",
            ]

        if call_count == 2:
            cmd_args = json.dumps({"command": "python -c \"print('verified_ok')\""})
            return [
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-2",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_cmd_2",
                                            "type": "function",
                                            "function": {
                                                "name": "run_command",
                                                "arguments": cmd_args,
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-2",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-2",
                        "object": "chat.completion.chunk",
                        "choices": [],
                        "usage": {
                            "prompt_tokens": 80,
                            "completion_tokens": 20,
                            "total_tokens": 100,
                        },
                    }
                ),
                "data: [DONE]\n\n",
            ]

        return [
            _chat_sse_frame(
                {
                    "id": "chatcmpl-3",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": "Done! File written "},
                            "finish_reason": None,
                        }
                    ],
                }
            ),
            _chat_sse_frame(
                {
                    "id": "chatcmpl-3",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "and command verified."},
                            "finish_reason": None,
                        }
                    ],
                }
            ),
            _chat_sse_frame(
                {
                    "id": "chatcmpl-3",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
            ),
            _chat_sse_frame(
                {
                    "id": "chatcmpl-3",
                    "object": "chat.completion.chunk",
                    "choices": [],
                    "usage": {"prompt_tokens": 120, "completion_tokens": 12, "total_tokens": 132},
                }
            ),
            "data: [DONE]\n\n",
        ]

    async with _MockSSEServer(_ollama_handler) as mock_server:
        env = dict(os.environ)
        env["CODEX_PY_HOME"] = str(codex_home)
        env["PYTHONUTF8"] = "1"

        cmd = [
            *_codex_cli_command(),
            "exec",
            "--json",
            "--provider",
            "ollama",
            "--model",
            "local-qwen",
            "--approve-all",
            "--transport",
            "stdio",
            "--cwd",
            str(workspace),
            "-c",
            f'model_providers.ollama.base_url="{mock_server.base_url}"',
            "Create hello.txt and verify",
        ]

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            env=env,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=30.0)
        finally:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()

    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    assert proc.returncode == 0, f"CLI failed (rc={proc.returncode}): stderr={stderr_text}"
    assert len(mock_server.requests) == 3
    assert all(req.body.get("model") == "local-qwen" for req in mock_server.requests)

    hello_path = workspace / "hello.txt"
    assert hello_path.is_file()
    assert hello_path.read_text(encoding="utf-8") == "hello from local model\n"

    stdout_lines = [line for line in stdout_text.splitlines() if line.strip()]
    assert stdout_lines, "Expected JSONL ProtocolEvents on stdout"
    events = [_EVENT_ADAPTER.validate_json(line) for line in stdout_lines]
    _assert_strictly_monotonic_seq(events)

    assert isinstance(events[0], ThreadStartedEvent)
    thread_id = events[0].thread.id

    approval_reqs = [ev for ev in events if isinstance(ev, ApprovalRequestedEvent)]
    assert len(approval_reqs) >= 2
    assert {ev.kind for ev in approval_reqs} >= {"fileChange", "commandExecution"}

    resolved_accepts = [
        ev
        for ev in events
        if isinstance(ev, ServerRequestResolvedEvent) and ev.decision == ApprovalDecision.ACCEPT
    ]
    assert len(resolved_accepts) >= 2

    file_change_items = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, FileChangeItem)
    ]
    assert len(file_change_items) == 1
    assert file_change_items[0].status == ItemStatus.COMPLETED
    assert any(change.path == "hello.txt" for change in file_change_items[0].changes)

    cmd_items = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, CommandExecutionItem)
    ]
    assert len(cmd_items) == 1
    assert cmd_items[0].exit_code == 0
    assert "verified_ok" in cmd_items[0].stdout

    turn_completed = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(turn_completed) == 1
    assert turn_completed[0].status == TurnStatus.COMPLETED
    assert turn_completed[0].final_response == "Done! File written and command verified."

    rollout_file = codex_home / "sessions" / f"{thread_id}.jsonl"
    assert rollout_file.is_file()
    rollout_lines = [
        line for line in rollout_file.read_text(encoding="utf-8").splitlines() if line.strip()
    ]
    rollout_events = [_EVENT_ADAPTER.validate_json(line) for line in rollout_lines]
    _assert_strictly_monotonic_seq(rollout_events)
    assert isinstance(rollout_events[0], ThreadStartedEvent)
    assert rollout_events[0].thread.id == thread_id
    assert [ev.type for ev in rollout_events] == [ev.type for ev in events]
    assert [ev.seq for ev in rollout_events] == [ev.seq for ev in events]


async def test_e2e_openai_responses_api_inprocess(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E2E Test 2: OpenAI Responses API SSE -> reasoning, read_file, cached_input_tokens == 42."""
    codex_home = tmp_path / "home"
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    info_content = "Responses API Marker: OMEGA-42\n"
    (workspace / "info.txt").write_text(info_content, encoding="utf-8")

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home))

    call_count = 0

    def _responses_handler(req: _RecordedRequest) -> list[str]:
        nonlocal call_count
        call_count += 1
        assert req.method == "POST"
        assert req.path == "/v1/responses"
        assert req.headers.get("authorization") == "Bearer test-key"

        if call_count == 1:
            return [
                _responses_sse_frame(
                    "response.reasoning_summary_text.delta",
                    {
                        "type": "response.reasoning_summary_text.delta",
                        "delta": "Reading info.txt to retrieve the marker.",
                    },
                ),
                _responses_sse_frame(
                    "response.output_item.done",
                    {
                        "type": "response.output_item.done",
                        "item": {
                            "type": "function_call",
                            "call_id": "call_read_info",
                            "name": "read_file",
                            "arguments": json.dumps({"path": "info.txt"}),
                        },
                    },
                ),
                _responses_sse_frame(
                    "response.completed",
                    {
                        "type": "response.completed",
                        "response": {
                            "id": "resp_1",
                            "status": "completed",
                            "usage": {
                                "input_tokens": 60,
                                "output_tokens": 15,
                                "input_tokens_details": {"cached_tokens": 0},
                                "output_tokens_details": {"reasoning_tokens": 8},
                            },
                        },
                    },
                ),
            ]

        input_items = req.body.get("input", [])
        assert isinstance(input_items, list)
        assert any(
            isinstance(item, dict)
            and item.get("type") == "function_call_output"
            and "OMEGA-42" in str(item.get("output", ""))
            for item in input_items
        ), f"Expected read_file output in Responses API input, got: {input_items}"

        return [
            _responses_sse_frame(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "delta": "The marker in info.txt is ",
                },
            ),
            _responses_sse_frame(
                "response.output_text.delta",
                {
                    "type": "response.output_text.delta",
                    "delta": "OMEGA-42.",
                },
            ),
            _responses_sse_frame(
                "response.completed",
                {
                    "type": "response.completed",
                    "response": {
                        "id": "resp_2",
                        "status": "completed",
                        "usage": {
                            "input_tokens": 90,
                            "output_tokens": 12,
                            "input_tokens_details": {"cached_tokens": 42},
                            "output_tokens_details": {"reasoning_tokens": 0},
                        },
                    },
                },
            ),
        ]

    async with _MockSSEServer(_responses_handler) as mock_server:
        loaded = load_config(
            cwd=workspace,
            home=codex_home,
            cli_overrides={"model_providers.openai.base_url": mock_server.base_url},
        )
        server = CodexAppServer(config=loaded.config)
        transport = InProcessTransport(server)

        events: list[ProtocolEvent] = []
        async with AsyncCodex(transport, client_name="e2e-responses") as client:
            thread = await client.thread_start(
                cwd=str(workspace),
                provider="openai",
                model="gpt-5-codex",
                approval_policy=ApprovalPolicy.ON_REQUEST,
            )
            handle = await client.turn_start(thread.id, "Read info.txt and summarize")
            async for event in handle.stream():
                events.append(event)

    assert len(mock_server.requests) == 2
    _assert_strictly_monotonic_seq(events)

    reasoning_items = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, ReasoningItem)
    ]
    assert len(reasoning_items) >= 1
    assert any("info.txt" in item.summary for item in reasoning_items)

    fn_outputs = [
        ev.item
        for ev in events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, FunctionCallOutputItem)
    ]
    assert len(fn_outputs) == 1
    assert fn_outputs[0].tool_name == "read_file"
    assert "OMEGA-42" in fn_outputs[0].output

    completed = [ev for ev in events if isinstance(ev, TurnCompletedEvent)]
    assert len(completed) == 1
    assert completed[0].status == TurnStatus.COMPLETED
    assert completed[0].final_response == "The marker in info.txt is OMEGA-42."
    assert completed[0].usage.cached_input_tokens == 42


async def test_e2e_approval_decline_and_fail_closed_disconnect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """E2E Test 3: Part A approval decline; Part B fail-closed client disconnect over stdio."""
    # --- Part A: Approval decline ---
    codex_home_a = tmp_path / "home_decline"
    workspace_a = tmp_path / "ws_decline"
    workspace_a.mkdir()
    monkeypatch.setenv("CODEX_PY_HOME", str(codex_home_a))

    decline_calls = 0

    def _decline_handler(req: _RecordedRequest) -> list[str]:
        nonlocal decline_calls
        decline_calls += 1
        assert req.path == "/v1/chat/completions"

        if decline_calls == 1:
            args = json.dumps({"path": "should_not_exist.txt", "content": "must not be written\n"})
            return [
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-dec-1",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_decline_1",
                                            "type": "function",
                                            "function": {"name": "write_file", "arguments": args},
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-dec-1",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    }
                ),
                "data: [DONE]\n\n",
            ]

        return [
            _chat_sse_frame(
                {
                    "id": "chatcmpl-dec-2",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {
                                "role": "assistant",
                                "content": "Understood; write_file was declined.",
                            },
                            "finish_reason": None,
                        }
                    ],
                }
            ),
            _chat_sse_frame(
                {
                    "id": "chatcmpl-dec-2",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
            ),
            "data: [DONE]\n\n",
        ]

    requested_approvals: list[ApprovalRequestedEvent] = []
    all_events_a: list[ProtocolEvent] = []

    async def _decline_approval(event: ApprovalRequestedEvent) -> ApprovalDecision:
        requested_approvals.append(event)
        return ApprovalDecision.DECLINE

    async def _record_event_a(event: ProtocolEvent) -> None:
        all_events_a.append(event)

    async with _MockSSEServer(_decline_handler) as mock_server_a:
        loaded_a = load_config(
            cwd=workspace_a,
            home=codex_home_a,
            cli_overrides={"model_providers.ollama.base_url": mock_server_a.base_url},
        )
        server_a = CodexAppServer(config=loaded_a.config)
        transport_a = InProcessTransport(server_a)

        async with AsyncCodex(
            transport_a,
            client_name="e2e-decline",
            on_event=_record_event_a,
            approval_handler=_decline_approval,
        ) as client:
            thread = await client.thread_start(
                cwd=str(workspace_a),
                provider="ollama",
                model="local-qwen",
                approval_policy=ApprovalPolicy.ON_REQUEST,
            )
            handle = await client.turn_start(thread.id, "Write should_not_exist.txt")
            await handle.wait()

    assert len(requested_approvals) == 1
    assert not (workspace_a / "should_not_exist.txt").exists()
    declined_items = [
        ev.item
        for ev in all_events_a
        if isinstance(ev, ItemCompletedEvent) and ev.item.status == ItemStatus.DECLINED
    ]
    assert len(declined_items) >= 1
    assert any(
        isinstance(ev, ServerRequestResolvedEvent) and ev.decision == ApprovalDecision.DECLINE
        for ev in all_events_a
    )

    # --- Part B: Fail-closed client disconnect over raw stdio pipes ---
    codex_home_b = tmp_path / "home_disconnect"
    workspace_b = tmp_path / "ws_disconnect"
    workspace_b.mkdir()
    marker_file = workspace_b / "disconnect_marker.txt"

    disconnect_calls = 0

    def _disconnect_handler(req: _RecordedRequest) -> list[str]:
        nonlocal disconnect_calls
        disconnect_calls += 1
        assert req.path == "/v1/chat/completions"

        if disconnect_calls == 1:
            cmd_args = json.dumps(
                {"command": "python -c \"open('disconnect_marker.txt', 'w').write('created')\""}
            )
            return [
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-disc-1",
                        "object": "chat.completion.chunk",
                        "choices": [
                            {
                                "index": 0,
                                "delta": {
                                    "role": "assistant",
                                    "tool_calls": [
                                        {
                                            "index": 0,
                                            "id": "call_disc_1",
                                            "type": "function",
                                            "function": {
                                                "name": "run_command",
                                                "arguments": cmd_args,
                                            },
                                        }
                                    ],
                                },
                                "finish_reason": None,
                            }
                        ],
                    }
                ),
                _chat_sse_frame(
                    {
                        "id": "chatcmpl-disc-1",
                        "object": "chat.completion.chunk",
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    }
                ),
                "data: [DONE]\n\n",
            ]

        return [
            _chat_sse_frame(
                {
                    "id": "chatcmpl-disc-2",
                    "object": "chat.completion.chunk",
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"role": "assistant", "content": "done"},
                            "finish_reason": "stop",
                        }
                    ],
                }
            ),
            "data: [DONE]\n\n",
        ]

    async with _MockSSEServer(_disconnect_handler) as mock_server_b:
        env_b = dict(os.environ)
        env_b["PYTHONUTF8"] = "1"
        env_b["CODEX_PY_HOME"] = str(codex_home_b)
        env_b["CODEX_PY_CWD"] = str(workspace_b)
        env_b["CODEX_PY_CONFIG_OVERRIDES"] = json.dumps(
            {"model_providers.ollama.base_url": mock_server_b.base_url}
        )

        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-m",
            "codex_server",
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env_b,
        )
        assert proc.stdin is not None
        assert proc.stdout is not None

        async def _send_json(model_json: str) -> None:
            assert proc.stdin is not None
            proc.stdin.write((model_json + "\n").encode("utf-8"))
            await proc.stdin.drain()

        async def _read_json(timeout: float = 10.0) -> dict[str, Any]:
            assert proc.stdout is not None
            raw = await asyncio.wait_for(proc.stdout.readline(), timeout=timeout)
            assert raw, "Unexpected EOF from codex_server stdout"
            parsed = json.loads(raw.decode("utf-8"))
            assert isinstance(parsed, dict)
            return parsed

        async def _wait_for_response(req_id: str) -> dict[str, Any]:
            while True:
                msg = await _read_json()
                if msg.get("id") == req_id and "method" not in msg:
                    assert msg.get("error") is None, f"RPC error for {req_id}: {msg}"
                    return msg

        try:
            await _send_json(
                RpcRequest(
                    id="c_1",
                    method="initialize",
                    params=InitializeParams(
                        client_info=ClientInfo(name="e2e-disconnect", version="0.1.0")
                    ).model_dump(mode="json"),
                ).model_dump_json()
            )
            await _wait_for_response("c_1")

            await _send_json(RpcNotification(method="initialized").model_dump_json())

            await _send_json(
                RpcRequest(
                    id="c_2",
                    method="thread/start",
                    params=ThreadStartParams(
                        cwd=str(workspace_b),
                        provider="ollama",
                        model="local-qwen",
                        approval_policy=ApprovalPolicy.ON_REQUEST,
                    ).model_dump(mode="json"),
                ).model_dump_json()
            )
            thread_resp = await _wait_for_response("c_2")
            thread_id = str(thread_resp["result"]["thread"]["id"])

            await _send_json(
                RpcRequest(
                    id="c_3",
                    method="turn/start",
                    params=TurnStartParams(
                        thread_id=thread_id,
                        input=[TextInput(text="Run command to create disconnect_marker.txt")],
                    ).model_dump(mode="json"),
                ).model_dump_json()
            )

            approval_rpc: dict[str, Any] | None = None
            while approval_rpc is None:
                msg = await _read_json()
                if msg.get("method") == "item/approval/request":
                    approval_rpc = msg

            assert approval_rpc["id"] == "s_1"
            assert approval_rpc["method"] == "item/approval/request"

            # Immediately close stdin WITHOUT sending an approval response!
            proc.stdin.close()
            with contextlib.suppress(Exception):
                await proc.stdin.wait_closed()

            returncode = await asyncio.wait_for(proc.wait(), timeout=5.0)
            assert returncode == 0, f"Expected clean fail-closed exit (rc=0), got {returncode}"
        finally:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError):
                    proc.kill()
                with contextlib.suppress(Exception):
                    await proc.wait()

    assert not marker_file.exists(), "disconnect_marker.txt must NEVER be created on disconnect"
