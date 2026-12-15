"""Unit tests for LLM providers (OpenAI-compatible and OpenAI Responses API)."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from keyring.errors import KeyringError

from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelChunk
from codex_core.providers import (
    OpenAICompatibleProvider,
    OpenAIResponsesProvider,
    ProviderError,
    _iter_sse_events,
    create_provider,
    resolve_api_key,
)
from codex_protocol import (
    CodexConfig,
    ModelProviderConfig,
    ProviderCapabilities,
    TokenUsage,
    WireApi,
)


def _sse_data(payload: dict[str, Any] | str, *, event: str | None = None, sep: str = "\n") -> bytes:
    lines: list[str] = []
    if event is not None:
        lines.append(f"event: {event}")
    data_str = payload if isinstance(payload, str) else json.dumps(payload)
    for part in data_str.splitlines() or [""]:
        lines.append(f"data: {part}")
    return (sep.join(lines) + sep + sep).encode("utf-8")


class _MidStreamFailByteStream(httpx.AsyncByteStream):
    """Async byte stream that yields initial SSE bytes and then fails with a transport error."""

    def __init__(self, initial_bytes: bytes, exc: Exception) -> None:
        self._initial_bytes = initial_bytes
        self._exc = exc

    async def __aiter__(self) -> AsyncIterator[bytes]:
        yield self._initial_bytes
        raise self._exc


@pytest.mark.asyncio
async def test_iter_sse_events_handles_crlf_and_multiline_data() -> None:
    raw = (
        b": keepalive\r\n"
        b"event: message\r\n"
        b"data: line1\r\n"
        b"data: line2\r\n\r\n"
        b"data: single\n\n"
    )
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=raw, request=request)
    )
    async with (
        httpx.AsyncClient(transport=transport) as client,
        client.stream("GET", "https://example.test/sse") as response,
    ):
        events = [ev async for ev in _iter_sse_events(response)]

    assert events == [("message", "line1\nline2"), (None, "single")]


def test_resolve_api_key_local_and_keyring_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    ollama_cfg = CodexConfig().model_providers["ollama"]
    monkeypatch.delenv(ollama_cfg.api_key_env, raising=False)
    assert resolve_api_key(ollama_cfg) is None

    openai_cfg = CodexConfig().model_providers["openai"]
    monkeypatch.delenv(openai_cfg.api_key_env, raising=False)

    monkeypatch.setattr(
        "codex_core.providers.keyring.get_password",
        lambda service, name: "sk-from-keyring",
    )
    assert resolve_api_key(openai_cfg) == "sk-from-keyring"

    def _raise_keyring_error(service: str, name: str) -> str | None:
        raise KeyringError("locked")

    monkeypatch.setattr("codex_core.providers.keyring.get_password", _raise_keyring_error)
    with pytest.raises(ProviderError, match="Missing API key"):
        resolve_api_key(openai_cfg)

    monkeypatch.setenv(openai_cfg.api_key_env, "sk-from-env")
    assert resolve_api_key(openai_cfg) == "sk-from-env"


@pytest.mark.asyncio
async def test_openai_compatible_provider_streams_text_reasoning_tools_and_usage(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = ModelProviderConfig(
        name="Ollama (local)",
        base_url="http://127.0.0.1:11434/v1/",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="OLLAMA_API_KEY",
        require_api_key=False,
        capabilities=ProviderCapabilities(streaming_tools=True, usage=True, reasoning=False),
    )
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)

    captured_request: dict[str, Any] = {}

    sse_body = b"".join(
        [
            _sse_data({"choices": [{"delta": {"reasoning_content": "Thinking "}}]}),
            _sse_data({"choices": [{"delta": {"reasoning_content": "carefully."}}]}),
            _sse_data({"choices": [{"delta": {"content": "Let me read "}}]}),
            _sse_data({"choices": [{"delta": {"content": "that file."}}]}),
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_local_1",
                                        "type": "function",
                                        "function": {"name": "read_file", "arguments": '{"pa'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "function": {"arguments": 'th": "README.md"}'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 1,
                                        "id": "call_local_2",
                                        "type": "function",
                                        "function": {
                                            "name": "broken_args",
                                            "arguments": "{not-json",
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_data({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}),
            _sse_data(
                {
                    "choices": [],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 45,
                        "prompt_tokens_details": {"cached_tokens": 30},
                    },
                }
            ),
            _sse_data("[DONE]"),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        captured_request["url"] = str(request.url)
        captured_request["headers"] = dict(request.headers)
        captured_request["json"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, content=sse_body, request=request)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(cfg, http_client=client, retry_base_delay=0.0)
        tools = [
            {
                "type": "function",
                "name": "read_file",
                "description": "Read a workspace file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ]
        chunks = [
            chunk
            async for chunk in provider.stream(
                model="qwen2.5-coder:14b",
                messages=[{"role": "user", "content": "Read README.md"}],
                tools=tools,
            )
        ]

    assert captured_request["url"] == "http://127.0.0.1:11434/v1/chat/completions"
    assert "authorization" not in {k.lower() for k in captured_request["headers"]}
    sent_payload = captured_request["json"]
    assert sent_payload["model"] == "qwen2.5-coder:14b"
    assert sent_payload["stream"] is True
    assert sent_payload["stream_options"] == {"include_usage": True}
    assert sent_payload["tools"] == [
        {
            "type": "function",
            "function": {
                "name": "read_file",
                "description": "Read a workspace file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
        }
    ]

    assert "".join(c.reasoning_delta for c in chunks) == "Thinking carefully."
    assert "".join(c.text_delta for c in chunks) == "Let me read that file."

    final_chunk = chunks[-1]
    assert final_chunk.finish_reason == "tool_calls"
    assert final_chunk.tool_calls == [
        {"id": "call_local_1", "name": "read_file", "arguments": {"path": "README.md"}},
        {"id": "call_local_2", "name": "broken_args", "arguments": {"_raw": "{not-json"}},
    ]
    assert final_chunk.usage == TokenUsage(
        input_tokens=120,
        cached_input_tokens=30,
        output_tokens=45,
        reasoning_tokens=0,
    )


@pytest.mark.asyncio
async def test_openai_responses_provider_streams_deltas_tools_and_cached_usage() -> None:
    cfg = CodexConfig().model_providers["openai"]
    captured_request: dict[str, Any] = {}

    sse_body = b"".join(
        [
            _sse_data(
                {"type": "response.reasoning_summary_text.delta", "delta": "Inspecting repo..."},
                event="response.reasoning_summary_text.delta",
            ),
            _sse_data(
                {"type": "response.output_text.delta", "delta": "Hello "},
                event="response.output_text.delta",
            ),
            _sse_data(
                {"type": "response.output_text.delta", "delta": "world!"},
                event="response.output_text.delta",
            ),
            _sse_data(
                {
                    "type": "response.output_item.done",
                    "item": {
                        "type": "function_call",
                        "call_id": "call_resp_1",
                        "name": "read_file",
                        "arguments": '{"path": "pyproject.toml"}',
                    },
                },
                event="response.output_item.done",
            ),
            _sse_data(
                {
                    "type": "response.completed",
                    "response": {
                        "id": "resp_123",
                        "status": "completed",
                        "usage": {
                            "input_tokens": 500,
                            "output_tokens": 80,
                            "input_tokens_details": {"cached_tokens": 320},
                            "output_tokens_details": {"reasoning_tokens": 25},
                        },
                    },
                },
                event="response.completed",
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        captured_request["url"] = str(request.url)
        captured_request["headers"] = dict(request.headers)
        captured_request["json"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, content=sse_body, request=request)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAIResponsesProvider(
            cfg,
            api_key="sk-test-key",
            http_client=client,
            retry_base_delay=0.0,
        )
        tools = [
            {
                "type": "function",
                "name": "read_file",
                "description": "Read a file",
                "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
            }
        ]
        chunks = [
            chunk
            async for chunk in provider.stream(
                model="gpt-5-codex",
                messages=[{"role": "user", "content": "Check pyproject.toml"}],
                tools=tools,
                reasoning_effort="high",
            )
        ]

    assert captured_request["url"] == "https://api.openai.com/v1/responses"
    assert captured_request["headers"]["authorization"] == "Bearer sk-test-key"
    sent_payload = captured_request["json"]
    assert sent_payload["model"] == "gpt-5-codex"
    assert sent_payload["stream"] is True
    assert sent_payload["reasoning"] == {"effort": "high"}
    assert sent_payload["input"] == [{"role": "user", "content": "Check pyproject.toml"}]
    assert sent_payload["tools"] == [
        {
            "type": "function",
            "name": "read_file",
            "description": "Read a file",
            "parameters": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
    ]

    assert "".join(c.reasoning_delta for c in chunks) == "Inspecting repo..."
    assert "".join(c.text_delta for c in chunks) == "Hello world!"

    final_chunk = chunks[-1]
    assert final_chunk.finish_reason == "tool_calls"
    assert final_chunk.tool_calls == [
        {"id": "call_resp_1", "name": "read_file", "arguments": {"path": "pyproject.toml"}}
    ]
    assert final_chunk.usage == TokenUsage(
        input_tokens=500,
        cached_input_tokens=320,
        output_tokens=80,
        reasoning_tokens=25,
    )


@pytest.mark.asyncio
async def test_pre_stream_retry_on_http_503_succeeds_on_second_attempt() -> None:
    cfg = CodexConfig().model_providers["ollama"]
    attempts = 0

    success_body = b"".join(
        [
            _sse_data({"choices": [{"delta": {"content": "Recovered!"}}]}),
            _sse_data({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
            _sse_data("[DONE]"),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            return httpx.Response(503, text="Service temporarily unavailable", request=request)
        return httpx.Response(200, content=success_body, request=request)

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(
            cfg,
            http_client=client,
            max_retries=2,
            retry_base_delay=0.001,
        )
        chunks = [
            chunk
            async for chunk in provider.stream(
                model="qwen2.5-coder:14b",
                messages=[{"role": "user", "content": "hi"}],
            )
        ]

    assert attempts == 2
    assert "".join(c.text_delta for c in chunks) == "Recovered!"
    assert chunks[-1].finish_reason == "stop"


@pytest.mark.asyncio
async def test_no_retry_on_mid_stream_transport_error() -> None:
    cfg = CodexConfig().model_providers["ollama"]
    attempts = 0

    first_sse = _sse_data({"choices": [{"delta": {"content": "Partial"}}]})

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        stream = _MidStreamFailByteStream(
            first_sse,
            httpx.ReadError("connection reset mid-stream", request=request),
        )
        return httpx.Response(200, stream=stream, request=request)

    transport = httpx.MockTransport(handler)
    received: list[ModelChunk] = []

    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(
            cfg,
            http_client=client,
            max_retries=2,
            retry_base_delay=0.001,
        )
        with pytest.raises(ProviderError, match="Mid-stream error") as exc_info:
            async for chunk in provider.stream(
                model="qwen2.5-coder:14b",
                messages=[{"role": "user", "content": "hi"}],
            ):
                received.append(chunk)

    assert attempts == 1
    assert len(received) == 1
    assert received[0].text_delta == "Partial"
    assert exc_info.value.retryable is False


@pytest.mark.asyncio
async def test_no_retry_on_responses_mid_stream_failed_event() -> None:
    cfg = CodexConfig().model_providers["openai"]
    attempts = 0

    sse_body = b"".join(
        [
            _sse_data(
                {"type": "response.output_text.delta", "delta": "Before failure"},
                event="response.output_text.delta",
            ),
            _sse_data(
                {
                    "type": "response.failed",
                    "response": {"error": {"message": "Upstream model failure"}},
                },
                event="response.failed",
            ),
        ]
    )

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        return httpx.Response(200, content=sse_body, request=request)

    transport = httpx.MockTransport(handler)
    received: list[ModelChunk] = []

    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAIResponsesProvider(
            cfg,
            api_key="sk-test",
            http_client=client,
            max_retries=2,
            retry_base_delay=0.001,
        )
        with pytest.raises(ProviderError, match="Upstream model failure") as exc_info:
            async for chunk in provider.stream(
                model="gpt-5-codex",
                messages=[{"role": "user", "content": "hi"}],
            ):
                received.append(chunk)

    assert attempts == 1
    assert [c.text_delta for c in received] == ["Before failure"]
    assert exc_info.value.retryable is False


def test_create_provider_factory() -> None:
    config = CodexConfig()

    fake = create_provider("fake", config)
    assert isinstance(fake, FakeModelProvider)
    assert fake.name == "fake"

    ollama = create_provider("ollama", config)
    assert isinstance(ollama, OpenAICompatibleProvider)
    assert ollama.name == "Ollama (local)"

    lmstudio = create_provider("lmstudio", config)
    assert isinstance(lmstudio, OpenAICompatibleProvider)
    assert lmstudio.name == "LM Studio (local)"

    openai = create_provider("openai", config)
    assert isinstance(openai, OpenAIResponsesProvider)
    assert openai.name == "OpenAI"

    with pytest.raises(ValueError, match="Unknown model provider"):
        create_provider("nonexistent", config)


@pytest.mark.asyncio
async def test_pre_stream_retry_on_connect_error_and_no_retry_on_400() -> None:
    cfg = CodexConfig().model_providers["ollama"]
    attempts = 0

    success_body = b"".join(
        [
            _sse_data({"choices": [{"delta": {"content": "Connected"}}]}),
            _sse_data({"choices": [{"delta": {}, "finish_reason": "stop"}]}),
            _sse_data("[DONE]"),
        ]
    )

    def connect_retry_handler(request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, content=success_body, request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(connect_retry_handler)) as client:
        provider = OpenAICompatibleProvider(
            cfg,
            http_client=client,
            max_retries=2,
            retry_base_delay=0.001,
        )
        chunks = [
            chunk
            async for chunk in provider.stream(
                model="qwen2.5-coder:14b",
                messages=[{"role": "user", "content": "ping"}],
            )
        ]

    assert attempts == 2
    assert "".join(c.text_delta for c in chunks) == "Connected"

    bad_req_attempts = 0

    def bad_req_handler(request: httpx.Request) -> httpx.Response:
        nonlocal bad_req_attempts
        bad_req_attempts += 1
        return httpx.Response(400, text="invalid request", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(bad_req_handler)) as client:
        provider = OpenAICompatibleProvider(
            cfg,
            http_client=client,
            max_retries=2,
            retry_base_delay=0.001,
        )
        with pytest.raises(ProviderError, match="HTTP 400") as exc_info:
            async for _chunk in provider.stream(
                model="qwen2.5-coder:14b",
                messages=[{"role": "user", "content": "bad"}],
            ):
                pass

    assert bad_req_attempts == 1
    assert exc_info.value.status_code == 400
    assert exc_info.value.retryable is False


def test_sanitize_tool_call_pairs_fixes_orphans_and_interrupted_calls() -> None:
    from codex_core.providers import _format_chat_messages

    broken_messages: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "step 1"},
        # Orphaned tool result without preceding assistant.tool_calls (JSONL replay / compaction)
        {
            "role": "tool",
            "tool_call_id": "call_orphan_1",
            "name": "read_file",
            "content": "file contents",
        },
        # Interrupted assistant tool call without matching tool result before next user message
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "call_interrupted_2", "name": "run_command", "arguments": {}}],
        },
        {"role": "user", "content": "продолжай"},
    ]

    repaired = _format_chat_messages(broken_messages)

    # Verify strict OpenAI/MiniMax pairing invariant across the entire message list
    pending: set[str] = set()
    for msg in repaired:
        role = msg["role"]
        if role == "tool":
            assert msg["tool_call_id"] in pending
            pending.remove(msg["tool_call_id"])
        else:
            assert pending == set(), f"Unanswered tool calls before {role}: {pending}"
            if role == "assistant" and msg.get("tool_calls"):
                for tc in msg["tool_calls"]:
                    pending.add(tc["id"])
    assert pending == set()


@pytest.mark.asyncio
async def test_engine_restart_replay_pairs_tool_calls_before_continue(tmp_path: Any) -> None:
    from codex_core import CodexEngine, FakeModelProvider, JsonlRolloutStore
    from codex_protocol import TextInput, TurnStatus

    (tmp_path / "notes.txt").write_text("hello", encoding="utf-8")
    sessions_dir = tmp_path / "sessions"

    # Session 1: runs a tool call (`read_file`) and persists JSONL rollout
    engine1 = CodexEngine(
        provider=FakeModelProvider(),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
    )
    thread = await engine1.start_thread(cwd=str(tmp_path), provider="fake", model="m1")
    t1 = await engine1.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="Read notes.txt")],
    )
    assert t1.status == TurnStatus.COMPLETED

    # Session 2 (fresh restart from JSONL): sends "продолжай" and captures exact messages sent
    captured_messages: list[list[dict[str, Any]]] = []

    class _InspectingProvider(FakeModelProvider):
        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> Any:
            captured_messages.append(list(messages))
            yield ModelChunk(text_delta="Continuing cleanly!", finish_reason="stop")

    engine2 = CodexEngine(
        provider=_InspectingProvider(),
        store=JsonlRolloutStore(sessions_dir=sessions_dir),
    )
    t2 = await engine2.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="продолжай")],
    )
    assert t2.status == TurnStatus.COMPLETED
    assert len(captured_messages) == 1

    # Every `role: tool` in replayed history MUST be preceded by matching `assistant.tool_calls`
    pending: set[str] = set()
    tool_count = 0
    for msg in captured_messages[0]:
        if msg["role"] == "tool":
            tool_count += 1
            assert msg["tool_call_id"] in pending
            pending.remove(msg["tool_call_id"])
        else:
            assert pending == set()
            if msg["role"] == "assistant" and msg.get("tool_calls"):
                for tc in msg["tool_calls"]:
                    pending.add(tc["id"])
    assert tool_count >= 1
    assert pending == set()
