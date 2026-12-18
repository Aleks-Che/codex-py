"""Regression tests for Wave 1 review fixes: R1, R10, R11, H3-MCP, and HTTP/SSE MCP validation."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest

from codex_core.compaction import (
    ContextCompactor,
    build_compaction_snapshot_messages,
    restore_messages_from_compaction,
)
from codex_core.failover import (
    FailoverEvent,
    FailoverModelProvider,
    is_failover_eligible_error,
    is_semantic_chunk,
)
from codex_core.interfaces import ModelChunk, ModelProvider
from codex_core.mcp_client import (
    McpClientManager,
    McpError,
    McpServerConfig,
    McpToolAdapter,
    McpToolInfo,
    _HttpMcpConnection,
    _parse_sse_jsonrpc,
    is_mcp_tool_read_only,
)
from codex_core.providers import (
    OpenAICompatibleProvider,
    OpenAIResponsesProvider,
    ProviderStreamIncompleteError,
    StreamIdleTimeoutError,
)
from codex_protocol import (
    CodexConfig,
    ContextCompactionItem,
    ModelProviderConfig,
    ModelQueueEntry,
    ProviderCapabilities,
    TokenUsage,
    WireApi,
)


def _sse_data(payload: dict[str, Any] | str, *, event: str | None = None) -> bytes:
    lines: list[str] = []
    if event is not None:
        lines.append(f"event: {event}")
    data_str = payload if isinstance(payload, str) else json.dumps(payload)
    for part in data_str.splitlines() or [""]:
        lines.append(f"data: {part}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


# ---------------------------------------------------------------------------
# R1: Premature EOF & response.incomplete in streaming providers
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r1_chat_completions_premature_eof_after_text_raises_incomplete_error() -> None:
    cfg = ModelProviderConfig(
        name="MockChat",
        base_url="https://mock.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
    )
    sse_body = b"".join(
        [
            _sse_data({"choices": [{"delta": {"content": "Partial "}}]}),
            _sse_data({"choices": [{"delta": {"content": "answer"}}]}),
            # Premature EOF: neither finish_reason nor [DONE]
        ]
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_body, request=request)
    )
    received: list[ModelChunk] = []
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError) as exc_info:
            async for chunk in provider.stream(
                model="test-model",
                messages=[{"role": "user", "content": "hi"}],
            ):
                received.append(chunk)

    assert "".join(c.text_delta for c in received) == "Partial answer"
    assert exc_info.value.partial_text == "Partial answer"
    assert exc_info.value.reason == "premature_eof"
    assert exc_info.value.retryable is True


@pytest.mark.asyncio
async def test_r1_chat_completions_premature_eof_never_finalizes_partial_tool_call() -> None:
    cfg = ModelProviderConfig(
        name="MockChat",
        base_url="https://mock.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
    )
    sse_body = b"".join(
        [
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_partial_1",
                                        "type": "function",
                                        "function": {
                                            "name": "write_file",
                                            "arguments": '{"path": "a.txt", "content": "trun',
                                        },
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            # Premature EOF without finish_reason or [DONE]
        ]
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_body, request=request)
    )
    received: list[ModelChunk] = []
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError) as exc_info:
            async for chunk in provider.stream(
                model="test-model",
                messages=[{"role": "user", "content": "write file"}],
            ):
                received.append(chunk)

    assert exc_info.value.retryable is True
    assert len(received) == 1
    assert received[0].is_heartbeat is True
    assert all(not c.tool_calls for c in received)


@pytest.mark.asyncio
async def test_r1_chat_completions_done_without_finish_reason_rejects_partial_tool_calls() -> None:
    cfg = ModelProviderConfig(
        name="MockChat",
        base_url="https://mock.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
    )
    sse_body = b"".join(
        [
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {"name": "run_command", "arguments": '{"cmd":'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_data("[DONE]"),
        ]
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_body, request=request)
    )
    received: list[ModelChunk] = []
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError) as exc_info:
            async for chunk in provider.stream(
                model="test-model",
                messages=[{"role": "user", "content": "run"}],
            ):
                received.append(chunk)

    assert exc_info.value.reason == "incomplete_tool_calls"
    assert all(not c.tool_calls for c in received)


@pytest.mark.asyncio
async def test_r1_chat_completions_valid_streams_succeed_and_mark_heartbeats() -> None:
    cfg = ModelProviderConfig(
        name="MockChat",
        base_url="https://mock.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
    )
    sse_body = b"".join(
        [
            _sse_data(
                {
                    "choices": [
                        {
                            "delta": {
                                "tool_calls": [
                                    {
                                        "index": 0,
                                        "id": "call_ok",
                                        "type": "function",
                                        "function": {"name": "read_file", "arguments": '{"path":'},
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
                                        "function": {"arguments": '"README.md"}'},
                                    }
                                ]
                            }
                        }
                    ]
                }
            ),
            _sse_data({"choices": [{"delta": {}, "finish_reason": "tool_calls"}]}),
            _sse_data("[DONE]"),
        ]
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_body, request=request)
    )
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAICompatibleProvider(cfg, http_client=client, max_retries=0)
        chunks = [
            chunk
            async for chunk in provider.stream(
                model="test-model",
                messages=[{"role": "user", "content": "read"}],
            )
        ]

    assert chunks[0].is_heartbeat is True
    assert chunks[1].is_heartbeat is True
    assert chunks[-1].is_heartbeat is False
    assert chunks[-1].finish_reason == "tool_calls"
    assert chunks[-1].tool_calls == [
        {"id": "call_ok", "name": "read_file", "arguments": {"path": "README.md"}}
    ]


@pytest.mark.asyncio
async def test_r1_responses_api_response_incomplete_event_raises_structured_error() -> None:
    cfg = ModelProviderConfig(
        name="MockResponses",
        base_url="https://mock.local/v1",
        wire_api=WireApi.RESPONSES,
        require_api_key=False,
    )
    sse_body = b"".join(
        [
            _sse_data(
                {"type": "response.output_text.delta", "delta": "Cut off mid-"},
                event="response.output_text.delta",
            ),
            _sse_data(
                {
                    "type": "response.incomplete",
                    "response": {
                        "id": "resp_inc",
                        "status": "incomplete",
                        "incomplete_details": {"reason": "max_output_tokens"},
                    },
                },
                event="response.incomplete",
            ),
        ]
    )

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_body, request=request)
    )
    received: list[ModelChunk] = []
    async with httpx.AsyncClient(transport=transport) as client:
        provider = OpenAIResponsesProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError, match="max_output_tokens") as exc_info:
            async for chunk in provider.stream(
                model="gpt-5-codex",
                messages=[{"role": "user", "content": "explain"}],
            ):
                received.append(chunk)

    assert "".join(c.text_delta for c in received) == "Cut off mid-"
    assert exc_info.value.partial_text == "Cut off mid-"
    assert exc_info.value.reason == "max_output_tokens"
    assert exc_info.value.retryable is False


@pytest.mark.asyncio
async def test_r1_responses_api_premature_eof_after_text_or_tool_raises_incomplete_error() -> None:
    cfg = ModelProviderConfig(
        name="MockResponses",
        base_url="https://mock.local/v1",
        wire_api=WireApi.RESPONSES,
        require_api_key=False,
    )
    sse_text_eof = _sse_data(
        {"type": "response.output_text.delta", "delta": "Truncated output"},
        event="response.output_text.delta",
    )
    sse_tool_eof = b"".join(
        [
            _sse_data(
                {"type": "response.function_call_arguments.delta", "delta": '{"path":'},
                event="response.function_call_arguments.delta",
            ),
            _sse_data(
                {
                    "type": "response.output_item.done",
                    "item": {
                        "type": "function_call",
                        "call_id": "call_orphan",
                        "name": "write_file",
                        "arguments": '{"path": "x.txt"}',
                    },
                },
                event="response.output_item.done",
            ),
            # No response.completed event!
        ]
    )

    # 1. Text EOF without response.completed
    transport_text = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_text_eof, request=request)
    )
    async with httpx.AsyncClient(transport=transport_text) as client:
        provider = OpenAIResponsesProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError) as exc_text:
            async for _ in provider.stream(
                model="gpt-5-codex",
                messages=[{"role": "user", "content": "hi"}],
            ):
                pass
    assert exc_text.value.partial_text == "Truncated output"
    assert exc_text.value.reason == "premature_eof"
    assert exc_text.value.retryable is True

    # 2. Tool item without response.completed must NOT yield tool calls
    transport_tool = httpx.MockTransport(
        lambda request: httpx.Response(200, content=sse_tool_eof, request=request)
    )
    tool_chunks: list[ModelChunk] = []
    async with httpx.AsyncClient(transport=transport_tool) as client:
        provider = OpenAIResponsesProvider(cfg, http_client=client, max_retries=0)
        with pytest.raises(ProviderStreamIncompleteError) as exc_tool:
            async for chunk in provider.stream(
                model="gpt-5-codex",
                messages=[{"role": "user", "content": "write"}],
            ):
                tool_chunks.append(chunk)
    assert exc_tool.value.reason == "premature_eof"
    assert exc_tool.value.retryable is True
    assert len(tool_chunks) == 1
    assert tool_chunks[0].is_heartbeat is True
    assert all(not c.tool_calls for c in tool_chunks)


# ---------------------------------------------------------------------------
# R11: Heartbeat chunks do not block failover
# ---------------------------------------------------------------------------


class _ManualClock:
    def __init__(self, now: float = 100.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now


class _CustomProvider:
    def __init__(self, name: str, fn: Any) -> None:
        self.name = name
        self.capabilities = ProviderCapabilities()
        self._fn = fn
        self.call_count = 0

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        self.call_count += 1
        async for chunk in self._fn(model, messages, tools, reasoning_effort):
            yield chunk


def test_r11_is_semantic_chunk_distinguishes_heartbeats() -> None:
    assert is_semantic_chunk(ModelChunk(is_heartbeat=True)) is False
    assert is_semantic_chunk(ModelChunk()) is False
    assert is_semantic_chunk(ModelChunk(text_delta="hi")) is True
    assert is_semantic_chunk(ModelChunk(reasoning_delta="hmm")) is True
    assert is_semantic_chunk(ModelChunk(tool_calls=[{"id": "1", "name": "f"}])) is True
    assert is_semantic_chunk(ModelChunk(usage=TokenUsage(input_tokens=1))) is True
    assert is_semantic_chunk(ModelChunk(finish_reason="stop")) is True


@pytest.mark.asyncio
async def test_r11_heartbeat_only_stall_allows_failover_and_applies_cooldown() -> None:
    clock = _ManualClock(500.0)
    events: list[FailoverEvent] = []

    async def primary_heartbeats_then_stall(
        *_args: Any,
    ) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(is_heartbeat=True)
        yield ModelChunk(is_heartbeat=True)
        raise StreamIdleTimeoutError(30.0, "primary")

    async def backup_succeeds(*_args: Any) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Recovered by backup")
        yield ModelChunk(finish_reason="stop")

    p0 = _CustomProvider("primary", primary_heartbeats_then_stall)
    p1 = _CustomProvider("backup", backup_succeeds)
    providers: dict[str, ModelProvider] = {"primary": p0, "backup": p1}

    failover = FailoverModelProvider(
        [
            ModelQueueEntry(provider="primary", model="m-primary", cooldown_seconds=120),
            ModelQueueEntry(provider="backup", model="m-backup", cooldown_seconds=120),
        ],
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=events.append,
        clock=clock,
    )

    chunks = [
        c
        async for c in failover.stream(
            model="m-primary",
            messages=[{"role": "user", "content": "hi"}],
        )
    ]

    assert "".join(c.text_delta for c in chunks) == "Recovered by backup"
    assert p0.call_count == 1
    assert p1.call_count == 1
    assert failover.active_provider_name == "backup"
    assert len(events) == 1
    assert events[0].from_provider == "primary"
    assert events[0].to_provider == "backup"
    assert events[0].cooldown_seconds == 120

    # Primary must now be in cooldown, so the next request routes directly to backup.
    chunks_2 = [
        c
        async for c in failover.stream(
            model="m-primary",
            messages=[{"role": "user", "content": "next"}],
        )
    ]
    assert "".join(c.text_delta for c in chunks_2) == "Recovered by backup"
    assert p0.call_count == 1
    assert p1.call_count == 2


@pytest.mark.asyncio
async def test_r11_real_text_then_error_does_not_failover_mid_answer() -> None:
    events: list[FailoverEvent] = []

    async def primary_partial_text_then_stall(
        *_args: Any,
    ) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(is_heartbeat=True)
        yield ModelChunk(text_delta="Already visible ")
        raise StreamIdleTimeoutError(30.0, "primary")

    async def backup_should_not_run(*_args: Any) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Should never run")
        yield ModelChunk(finish_reason="stop")

    p0 = _CustomProvider("primary", primary_partial_text_then_stall)
    p1 = _CustomProvider("backup", backup_should_not_run)
    providers: dict[str, ModelProvider] = {"primary": p0, "backup": p1}

    failover = FailoverModelProvider(
        [
            ModelQueueEntry(provider="primary", model="m-primary", cooldown_seconds=60),
            ModelQueueEntry(provider="backup", model="m-backup", cooldown_seconds=60),
        ],
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=events.append,
    )

    seen: list[str] = []
    with pytest.raises(StreamIdleTimeoutError):
        async for chunk in failover.stream(
            model="m-primary",
            messages=[{"role": "user", "content": "hi"}],
        ):
            if chunk.text_delta:
                seen.append(chunk.text_delta)

    assert seen == ["Already visible "]
    assert p0.call_count == 1
    assert p1.call_count == 0
    assert events == []


def test_r11_incomplete_stream_failover_eligibility() -> None:
    retryable_eof = ProviderStreamIncompleteError(
        "premature eof",
        reason="premature_eof",
        retryable=True,
    )
    non_retryable = ProviderStreamIncompleteError(
        "max_output_tokens",
        reason="max_output_tokens",
        retryable=False,
    )
    assert is_failover_eligible_error(retryable_eof) is True
    assert is_failover_eligible_error(non_retryable) is False


# ---------------------------------------------------------------------------
# R10: Deterministic compaction snapshot messages & exact replay restoration
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_r10_llm_compaction_snapshot_round_trip_matches_live_messages() -> None:
    async def summary_stream(*_args: Any) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="- Progress: module refactored\n- Next: add tests")
        yield ModelChunk(finish_reason="stop")

    provider = _CustomProvider("summarizer", summary_stream)
    compactor = ContextCompactor()

    history: list[dict[str, Any]] = [
        {"role": "system", "content": "You are a coding assistant."},
        {"role": "user", "content": "Refactor module A."},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "read_file", "arguments": '{"path": "a.py"}'},
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call_1",
            "name": "read_file",
            "content": "def foo(): return 1",
        },
        {"role": "assistant", "content": "Refactored module A."},
        {"role": "user", "content": "Now write unit tests for module A."},
    ]

    live_messages, item = await compactor.compact(
        history,
        keep_recent=2,
        provider=provider,
        model="gpt-5-codex",
    )

    # Live LLM compaction keeps system prompt, retained user messages, and user-role summary.
    assert [m["role"] for m in live_messages] == ["system", "user", "user", "user"]
    assert item.snapshot_messages == live_messages

    # Full Pydantic JSON round-trip (as stored in JSONL rollout) must stay byte-identical.
    reloaded_item = ContextCompactionItem.model_validate_json(item.model_dump_json())
    assert reloaded_item.snapshot_messages == live_messages

    restored = restore_messages_from_compaction(reloaded_item, prior_messages=history)
    assert restored == live_messages
    assert json.dumps(restored, sort_keys=True) == json.dumps(live_messages, sort_keys=True)


@pytest.mark.asyncio
async def test_r10_deterministic_fallback_compaction_preserves_tool_pairing_on_replay() -> None:
    compactor = ContextCompactor()
    history: list[dict[str, Any]] = [
        {"role": "system", "content": "Base instructions"},
        {"role": "user", "content": "Step 1"},
        {"role": "assistant", "content": "Done 1"},
        {"role": "user", "content": "Step 2"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "call_pair_1",
                    "type": "function",
                    "function": {"name": "read_file", "arguments": '{"path": "x.py"}'},
                }
            ],
        },
        {
            "role": "tool",
            "tool_call_id": "call_pair_1",
            "name": "read_file",
            "content": "print('ok')",
        },
        {"role": "assistant", "content": "Read x.py cleanly."},
    ]

    live_messages, item = await compactor.compact(history, keep_recent=2)
    restored = restore_messages_from_compaction(item, prior_messages=history)

    assert restored == live_messages
    # Verify assistant.tool_calls precedes tool result in both live & restored messages.
    roles = [m["role"] for m in restored]
    assert roles == ["system", "system", "assistant", "tool", "assistant"]
    assert restored[2]["tool_calls"][0]["id"] == "call_pair_1"
    assert restored[3]["tool_call_id"] == "call_pair_1"

    # Also test legacy ContextCompactionItem without snapshot_messages (backward compatibility).
    legacy_item = ContextCompactionItem(
        summary="Legacy summary",
        tokens_before=100,
        tokens_after=20,
    )
    legacy_restored = restore_messages_from_compaction(
        legacy_item,
        prior_messages=history,
        keep_recent=2,
    )
    assert [m["role"] for m in legacy_restored] == [
        "system",
        "system",
        "assistant",
        "tool",
        "assistant",
    ]
    assert build_compaction_snapshot_messages(live_messages) == live_messages


# ---------------------------------------------------------------------------
# H3-MCP: Decouple approval_mode from is_mutating
# ---------------------------------------------------------------------------


def test_h3_mcp_tool_adapter_decouples_approval_mode_from_mutability() -> None:
    manager = McpClientManager()

    # Unknown tool with approval_mode="auto" MUST remain mutating!
    auto_unknown = McpToolInfo(
        server="db",
        name="delete_row",
        description="Delete a record",
        approval_mode="auto",
    )
    adapter_auto_unknown = McpToolAdapter(manager, auto_unknown)
    assert adapter_auto_unknown.approval_mode == "auto"
    assert adapter_auto_unknown.is_mutating is True
    assert is_mcp_tool_read_only(auto_unknown) is False

    # Tool with explicit MCP readOnlyHint=True is non-mutating.
    read_only_hint = McpToolInfo(
        server="db",
        name="select_rows",
        approval_mode="prompt",
        annotations={"readOnlyHint": True},
    )
    adapter_ro = McpToolAdapter(manager, read_only_hint)
    assert adapter_ro.approval_mode == "prompt"
    assert adapter_ro.is_mutating is False
    assert is_mcp_tool_read_only(read_only_hint) is True

    # Contradictory readOnlyHint=True + destructiveHint=True MUST fail closed (mutating).
    contradictory = McpToolInfo(
        server="db",
        name="drop_table",
        approval_mode="auto",
        annotations={"readOnlyHint": True, "destructiveHint": True},
    )
    assert McpToolAdapter(manager, contradictory).is_mutating is True

    # Non-boolean truthy string readOnlyHint="true" MUST NOT bypass mutability check.
    non_bool_hint = McpToolInfo(
        server="db",
        name="weird_tool",
        approval_mode="auto",
        annotations={"readOnlyHint": "true"},
    )
    assert McpToolAdapter(manager, non_bool_hint).is_mutating is True

    # Explicit read_only=True config flag marks tool non-mutating (unless destructiveHint=True).
    explicit_ro = McpToolInfo(
        server="docs",
        name="search_docs",
        approval_mode="auto",
        read_only=True,
    )
    assert McpToolAdapter(manager, explicit_ro).is_mutating is False


# ---------------------------------------------------------------------------
# Med-HTTP-MCP: Strict JSON-RPC 2.0 & exact response ID validation
# ---------------------------------------------------------------------------


def test_med_sse_mcp_rejects_mismatched_id_and_missing_jsonrpc_version() -> None:
    # 1. SSE stream with wrong ID only MUST be rejected (no fallback!)
    sse_wrong_id = (
        'event: message\n'
        'data: {"jsonrpc": "2.0", "id": 99, "result": {"ok": true}}\n\n'
    )
    with pytest.raises(McpError, match=r"No matching JSON-RPC 2\.0 response"):
        _parse_sse_jsonrpc(sse_wrong_id, expected_id=1, server_name="srv")

    # 2. Type mismatch ("1" vs 1, True vs 1) MUST be rejected!
    sse_type_mismatch = (
        'data: {"jsonrpc": "2.0", "id": "1", "result": {"ok": true}}\n\n'
        'data: {"jsonrpc": "2.0", "id": true, "result": {"ok": true}}\n\n'
    )
    with pytest.raises(McpError, match=r"No matching JSON-RPC 2\.0 response"):
        _parse_sse_jsonrpc(sse_type_mismatch, expected_id=1, server_name="srv")

    # 3. Missing or wrong jsonrpc version MUST be rejected!
    sse_no_version = (
        'data: {"id": 1, "result": {"ok": true}}\n\n'
        'data: {"jsonrpc": "1.0", "id": 1, "result": {"ok": true}}\n\n'
    )
    with pytest.raises(McpError, match=r"No matching JSON-RPC 2\.0 response"):
        _parse_sse_jsonrpc(sse_no_version, expected_id=1, server_name="srv")

    # 4. Ignores foreign/invalid/request frames and accepts exact matching JSON-RPC 2.0 response.
    sse_mixed = (
        'data: {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"pct": 50}}\n\n'
        'data: {"jsonrpc": "2.0", "id": 999, "result": {"wrong": true}}\n\n'
        'data: {"jsonrpc": "2.0", "id": 2, "method": "sampling/createMessage", "params": {}}\n\n'
        'data: {"id": 2, "result": {"missing_version": true}}\n\n'
        'data: {"jsonrpc": "2.0", "id": 2, "result": {"matched": "yes"}}\n\n'
    )
    matched = _parse_sse_jsonrpc(sse_mixed, expected_id=2, server_name="srv")
    assert matched == {"jsonrpc": "2.0", "id": 2, "result": {"matched": "yes"}}


@pytest.mark.asyncio
async def test_med_http_mcp_connection_enforces_jsonrpc_version_and_id_matching() -> None:
    responses_queue: list[httpx.Response] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert responses_queue
        return responses_queue.pop(0)

    cfg = McpServerConfig(name="http-strict", transport="http", url="https://mcp.local/rpc")
    conn = _HttpMcpConnection(cfg)
    conn._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        # Request 1 -> mismatched response ID (999 != 1)
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"jsonrpc": "2.0", "id": 999, "result": {"tools": []}},
            )
        )
        with pytest.raises(McpError, match="Mismatched JSON-RPC response id"):
            await conn.request("tools/list", {})

        # Request 2 -> missing jsonrpc: "2.0"
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"id": 2, "result": {"tools": []}},
            )
        )
        with pytest.raises(McpError, match="jsonrpc"):
            await conn.request("tools/list", {})

        # Request 3 -> type mismatch ("3" != 3)
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"jsonrpc": "2.0", "id": "3", "result": {"tools": []}},
            )
        )
        with pytest.raises(McpError, match="Mismatched JSON-RPC response id"):
            await conn.request("tools/list", {})

        # Request 4 -> SSE with only mismatched ID must fail
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                text='data: {"jsonrpc": "2.0", "id": 400, "result": {"ok": true}}\n\n',
            )
        )
        with pytest.raises(McpError, match=r"No matching JSON-RPC 2\.0 response"):
            await conn.request("tools/call", {"name": "ping", "arguments": {}})

        # Request 5 -> valid matching direct JSON succeeds
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "application/json"},
                json={"jsonrpc": "2.0", "id": 5, "result": {"tools": [{"name": "ok"}]}},
            )
        )
        res = await conn.request("tools/list", {})
        assert res == {"tools": [{"name": "ok"}]}

        # Request 6 -> valid matching SSE succeeds even with foreign frames ahead of it
        sse_ok_payload = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }
        )
        responses_queue.append(
            httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                text=(
                    'data: {"jsonrpc": "2.0", "id": 999, '
                    '"error": {"code": -1, "message": "x"}}\n\n'
                    f"data: {sse_ok_payload}\n\n"
                ),
            )
        )
        res_sse = await conn.request("tools/call", {"name": "ping", "arguments": {}})
        assert res_sse == {"content": [{"type": "text", "text": "ok"}]}
    finally:
        await conn.close()


@pytest.mark.asyncio
async def test_r1_r11_real_chat_provider_tool_heartbeat_eof_triggers_failover() -> None:
    """End-to-end R1+R11: tool-call heartbeats + premature EOF fail over cleanly to backup."""
    primary_cfg = ModelProviderConfig(
        name="primary-chat",
        base_url="https://primary.local/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        require_api_key=False,
    )
    truncated_tool_sse = _sse_data(
        {
            "choices": [
                {
                    "delta": {
                        "tool_calls": [
                            {
                                "index": 0,
                                "id": "call_trunc",
                                "type": "function",
                                "function": {"name": "read_file", "arguments": '{"path":'},
                            }
                        ]
                    }
                }
            ]
        }
    )

    async def backup_stream(*_args: Any) -> AsyncIterator[ModelChunk]:
        yield ModelChunk(text_delta="Backup succeeded")
        yield ModelChunk(finish_reason="stop")

    events: list[FailoverEvent] = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, content=truncated_tool_sse, request=request)
        )
    ) as client:
        primary = OpenAICompatibleProvider(primary_cfg, http_client=client, max_retries=0)
        backup = _CustomProvider("backup", backup_stream)
        providers: dict[str, ModelProvider] = {"primary": primary, "backup": backup}
        failover = FailoverModelProvider(
            [
                ModelQueueEntry(provider="primary", model="m1", cooldown_seconds=60),
                ModelQueueEntry(provider="backup", model="m2", cooldown_seconds=60),
            ],
            config=CodexConfig(),
            provider_factory=lambda name, _cfg: providers[name],
            on_failover=events.append,
        )
        chunks = [
            c
            async for c in failover.stream(
                model="m1",
                messages=[{"role": "user", "content": "read file"}],
            )
        ]

    assert "".join(c.text_delta for c in chunks) == "Backup succeeded"
    assert len(events) == 1
    assert events[0].from_provider == "primary"
    assert events[0].to_provider == "backup"
    assert backup.call_count == 1
