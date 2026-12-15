"""Unit tests for FailoverModelProvider and priority model failover queue."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from typing import Any

import httpx
import pytest

from codex_core.failover import (
    FailoverEvent,
    FailoverModelProvider,
    build_effective_queue,
    is_failover_eligible_error,
)
from codex_core.interfaces import ModelChunk, ModelProvider
from codex_core.providers import ProviderError, StreamIdleTimeoutError
from codex_protocol import CodexConfig, ModelQueueEntry, ProviderCapabilities, ReasoningEffort

StreamBehavior = Callable[
    [str, list[dict[str, Any]], list[dict[str, Any]] | None, str | None],
    AsyncIterator[ModelChunk],
]


class _ScriptedProvider:
    """Test double implementing ``ModelProvider`` with programmable stream behaviors."""

    def __init__(
        self,
        name: str,
        behaviors: list[StreamBehavior],
        *,
        capabilities: ProviderCapabilities | None = None,
    ) -> None:
        self.name = name
        self._behaviors = list(behaviors)
        self.capabilities = capabilities or ProviderCapabilities(reasoning=True, images=True)
        self.calls: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        call_index = len(self.calls)
        self.calls.append(
            {
                "model": model,
                "messages": messages,
                "tools": tools,
                "reasoning_effort": reasoning_effort,
            }
        )
        behavior = self._behaviors[min(call_index, len(self._behaviors) - 1)]
        async for chunk in behavior(model, messages, tools, reasoning_effort):
            yield chunk


def _ok_stream(*texts: str) -> StreamBehavior:
    async def _gen(
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        reasoning_effort: str | None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        for text in texts:
            yield ModelChunk(text_delta=text)
        yield ModelChunk(finish_reason="stop")

    return _gen


def _error_stream(
    exc: BaseException,
    *,
    pre_chunks: list[ModelChunk] | None = None,
) -> StreamBehavior:
    async def _gen(
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        reasoning_effort: str | None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        for chunk in pre_chunks or []:
            yield chunk
        raise exc

    return _gen


async def _collect_text(
    provider: ModelProvider,
    *,
    model: str = "fallback-arg",
    messages: list[dict[str, Any]] | None = None,
    reasoning_effort: str | None = None,
) -> str:
    parts: list[str] = []
    async for chunk in provider.stream(
        model=model,
        messages=messages or [{"role": "user", "content": "hello"}],
        reasoning_effort=reasoning_effort,
    ):
        parts.append(chunk.text_delta)
    return "".join(parts)


class _ManualClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


# --- is_failover_eligible_error ---


@pytest.mark.parametrize(
    "exc",
    [
        ProviderError("HTTP 401: invalid_api_key", status_code=401),
        ProviderError("HTTP 402: insufficient_balance_error", status_code=402),
        ProviderError("HTTP 429: too many requests", status_code=429),
        ProviderError("HTTP 502: bad gateway", status_code=502),
        ProviderError("HTTP 503: service unavailable", status_code=503),
        ProviderError("HTTP 504: gateway timeout", status_code=504),
        ProviderError("HTTP 529: overloaded", status_code=529),
        ProviderError("Missing API key for provider 'openai' (env: OPENAI_API_KEY)"),
        ProviderError("HTTP 400: insufficient balance for request", status_code=400),
        ProviderError("HTTP 400: account quota exceeded", status_code=400),
        StreamIdleTimeoutError(120.0, "openai"),
        httpx.ReadTimeout("timed out"),
        httpx.ConnectError("connection refused"),
        RuntimeError("Usage limit reached for current subscription"),
        RuntimeError("Upstream capacity overloaded"),
        RuntimeError("Billing credit exhausted"),
    ],
)
def test_is_failover_eligible_error_true(exc: BaseException) -> None:
    assert is_failover_eligible_error(exc) is True


@pytest.mark.parametrize(
    "exc",
    [
        ProviderError("HTTP 400: bad_request: invalid JSON schema", status_code=400),
        ProviderError("HTTP 404: model not found", status_code=404),
        ValueError("Invalid payload structure"),
        asyncio.CancelledError(),
    ],
)
def test_is_failover_eligible_error_false(exc: BaseException) -> None:
    assert is_failover_eligible_error(exc) is False


# --- FailoverModelProvider ---


def test_constructor_rejects_empty_or_all_disabled_entries() -> None:
    cfg = CodexConfig()
    with pytest.raises(ValueError, match="at least one enabled"):
        FailoverModelProvider([], config=cfg)

    with pytest.raises(ValueError, match="at least one enabled"):
        FailoverModelProvider(
            [ModelQueueEntry(provider="p0", model="m0", enabled=False)],
            config=cfg,
        )


async def test_priority_order_uses_entry_zero_when_healthy() -> None:
    p0 = _ScriptedProvider(
        "primary",
        [_ok_stream("from ", "primary")],
        capabilities=ProviderCapabilities(reasoning=True, images=True),
    )
    p1 = _ScriptedProvider("secondary", [_ok_stream("from secondary")])
    providers = {"primary": p0, "secondary": p1}

    entries = [
        ModelQueueEntry(
            provider="primary",
            model="model-a",
            reasoning_effort=ReasoningEffort.HIGH,
            cooldown_seconds=60,
        ),
        ModelQueueEntry(provider="secondary", model="model-b", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
    )

    text = await _collect_text(failover, reasoning_effort="low")
    assert text == "from primary"
    assert len(p0.calls) == 1
    assert p0.calls[0]["model"] == "model-a"
    assert p0.calls[0]["reasoning_effort"] == "high"
    assert len(p1.calls) == 0
    assert failover.active_provider_name == "primary"
    assert failover.active_model_name == "model-a"
    assert failover.name == "primary"
    assert failover.capabilities.images is True
    assert failover.failover_history == []


async def test_http_402_switches_to_entry_1_and_respects_cooldown() -> None:
    clock = _ManualClock(1000.0)
    events: list[FailoverEvent] = []

    async def on_failover(event: FailoverEvent) -> None:
        events.append(event)

    p0 = _ScriptedProvider(
        "p0",
        [_error_stream(ProviderError("HTTP 402: insufficient_balance_error", status_code=402))],
    )
    p1 = _ScriptedProvider("p1", [_ok_stream("from p1 call 1"), _ok_stream("from p1 call 2")])
    providers = {"p0": p0, "p1": p1}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=120),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=120),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=on_failover,
        clock=clock,
    )

    # First call fails on p0 (402) and seamlessly streams from p1
    first_out = await _collect_text(failover, reasoning_effort="medium")
    assert first_out == "from p1 call 1"
    assert len(p0.calls) == 1
    assert len(p1.calls) == 1
    assert p1.calls[0]["model"] == "m1"
    assert p1.calls[0]["reasoning_effort"] == "medium"
    assert failover.active_provider_name == "p1"
    assert failover.active_model_name == "m1"
    assert len(events) == 1
    assert events[0] == FailoverEvent(
        from_provider="p0",
        from_model="m0",
        to_provider="p1",
        to_model="m1",
        reason="HTTP 402: insufficient_balance_error",
        cooldown_seconds=120,
    )
    assert failover.failover_history == events

    # Subsequent call during cooldown goes directly to p1 without retrying p0
    clock.advance(60.0)
    second_out = await _collect_text(failover)
    assert second_out == "from p1 call 2"
    assert len(p0.calls) == 1
    assert len(p1.calls) == 2
    assert len(events) == 1


async def test_cooldown_expiration_returns_to_highest_priority_entry() -> None:
    clock = _ManualClock(500.0)
    p0 = _ScriptedProvider(
        "p0",
        [
            _error_stream(
                ProviderError("HTTP 429: rate limit", status_code=429, retry_after_seconds=90.0)
            ),
            _ok_stream("recovered p0"),
        ],
    )
    p1 = _ScriptedProvider("p1", [_ok_stream("fallback p1")])
    providers = {"p0": p0, "p1": p1}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=30),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=30),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        clock=clock,
    )

    # First call hits 429 with retry_after_seconds=90 (> cooldown_seconds=30)
    assert await _collect_text(failover) == "fallback p1"
    assert failover.failover_history[0].cooldown_seconds == 90

    # At +50s (past entry.cooldown_seconds=30, before retry_after=90), p0 is still in cooldown
    clock.advance(50.0)
    assert await _collect_text(failover) == "fallback p1"
    assert len(p0.calls) == 1

    # At +90s total, cooldown has expired -> automatically returns to highest-priority p0!
    clock.advance(40.0)
    assert await _collect_text(failover) == "recovered p0"
    assert len(p0.calls) == 2
    assert failover.active_provider_name == "p0"
    assert failover.active_model_name == "m0"


async def test_http_429_multi_hop_failover_entry_0_to_1_to_2() -> None:
    events: list[FailoverEvent] = []
    p0 = _ScriptedProvider("p0", [_error_stream(ProviderError("HTTP 429 p0", status_code=429))])
    p1 = _ScriptedProvider("p1", [_error_stream(ProviderError("HTTP 429 p1", status_code=429))])
    p2 = _ScriptedProvider("p2", [_ok_stream("from p2")])
    providers = {"p0": p0, "p1": p1, "p2": p2}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=60),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=60),
        ModelQueueEntry(provider="p2", model="m2", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=events.append,  # sync callback
    )

    out = await _collect_text(failover)
    assert out == "from p2"
    assert len(p0.calls) == 1
    assert len(p1.calls) == 1
    assert len(p2.calls) == 1
    assert failover.active_provider_name == "p2"
    assert failover.active_model_name == "m2"
    assert [(e.from_provider, e.to_provider) for e in events] == [("p0", "p1"), ("p1", "p2")]


async def test_non_failover_400_raises_immediately_without_switching() -> None:
    events: list[FailoverEvent] = []
    p0 = _ScriptedProvider(
        "p0",
        [
            _error_stream(
                ProviderError("HTTP 400: bad_request: invalid tool schema", status_code=400)
            )
        ],
    )
    p1 = _ScriptedProvider("p1", [_ok_stream("should not run")])
    providers = {"p0": p0, "p1": p1}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=60),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=events.append,
    )

    with pytest.raises(ProviderError, match="bad_request") as exc_info:
        await _collect_text(failover)

    assert exc_info.value.status_code == 400
    assert len(p0.calls) == 1
    assert len(p1.calls) == 0
    assert events == []
    assert failover.active_provider_name == "p0"


async def test_mid_stream_failure_after_chunks_does_not_fail_over() -> None:
    events: list[FailoverEvent] = []
    p0 = _ScriptedProvider(
        "p0",
        [
            _error_stream(
                ProviderError("HTTP 429: mid-stream limit", status_code=429),
                pre_chunks=[ModelChunk(text_delta="partial ")],
            )
        ],
    )
    p1 = _ScriptedProvider("p1", [_ok_stream("duplicate output")])
    providers = {"p0": p0, "p1": p1}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=60),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        on_failover=events.append,
    )

    yielded: list[str] = []
    with pytest.raises(ProviderError, match="mid-stream limit"):
        async for chunk in failover.stream(
            model="m0",
            messages=[{"role": "user", "content": "hi"}],
        ):
            yielded.append(chunk.text_delta)

    assert yielded == ["partial "]
    assert len(p0.calls) == 1
    assert len(p1.calls) == 0
    assert events == []


async def test_all_providers_exhausted_raises_clear_summary_and_earliest_cooldown_retry() -> None:
    clock = _ManualClock(100.0)
    p0 = _ScriptedProvider(
        "p0",
        [_error_stream(ProviderError("HTTP 402 p0 empty", status_code=402))],
    )
    p1 = _ScriptedProvider(
        "p1",
        [_error_stream(ProviderError("HTTP 429 p1 limited", status_code=429))],
    )
    providers = {"p0": p0, "p1": p1}

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=300),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(
        entries,
        config=CodexConfig(),
        provider_factory=lambda name, _cfg: providers[name],
        clock=clock,
    )

    with pytest.raises(ProviderError) as exc_info:
        await _collect_text(failover)

    err_msg = str(exc_info.value)
    assert "p0/m0" in err_msg
    assert "p1/m1" in err_msg
    assert "HTTP 402 p0 empty" in err_msg
    assert "HTTP 429 p1 limited" in err_msg

    # Both entries are now in cooldown (p0 until 400.0, p1 until 160.0).
    # Next call should select earliest cooldown expiry (p1) for one final attempt.
    clock.advance(10.0)
    with pytest.raises(ProviderError) as exc_info_2:
        await _collect_text(failover)

    assert len(p0.calls) == 1
    assert len(p1.calls) == 2
    assert "p1/m1" in str(exc_info_2.value)
    assert "p0/m0" in str(exc_info_2.value)


async def test_factory_missing_api_key_fails_over_and_capabilities_is_safe() -> None:
    p1 = _ScriptedProvider("p1", [_ok_stream("ok from p1")])

    def factory(name: str, _cfg: CodexConfig) -> ModelProvider:
        if name == "p0":
            raise ProviderError("Missing API key for provider 'p0' (env: P0_KEY)")
        return p1

    entries = [
        ModelQueueEntry(provider="p0", model="m0", cooldown_seconds=60),
        ModelQueueEntry(provider="p1", model="m1", cooldown_seconds=60),
    ]
    failover = FailoverModelProvider(entries, config=CodexConfig(), provider_factory=factory)

    # Capabilities falls back safely when active provider factory fails
    assert isinstance(failover.capabilities, ProviderCapabilities)

    # Streaming fails over seamlessly from missing-key p0 to p1
    assert await _collect_text(failover) == "ok from p1"
    assert failover.active_provider_name == "p1"


# --- build_effective_queue ---


def test_build_effective_queue_prepends_primary_deduplicates_and_skips_disabled() -> None:
    fallback = [
        ModelQueueEntry(provider="disabled_p", model="disabled_m", enabled=False),
        ModelQueueEntry(provider="openrouter", model="claude-sonnet", cooldown_seconds=120),
        ModelQueueEntry(provider="openai", model="gpt-5", cooldown_seconds=90),
        ModelQueueEntry(provider="openrouter", model="claude-sonnet", cooldown_seconds=30),
        ModelQueueEntry(provider="ollama", model="qwen3", enabled=True, cooldown_seconds=45),
    ]

    queue = build_effective_queue(
        primary_provider="openai",
        primary_model="gpt-5",
        primary_effort=ReasoningEffort.HIGH,
        fallback_queue=fallback,
    )

    assert [(e.provider, e.model) for e in queue] == [
        ("openai", "gpt-5"),
        ("openrouter", "claude-sonnet"),
        ("ollama", "qwen3"),
    ]
    assert queue[0].reasoning_effort is ReasoningEffort.HIGH
    assert queue[1].cooldown_seconds == 120
    assert queue[2].cooldown_seconds == 45


def test_build_effective_queue_preserves_first_entry_when_already_primary() -> None:
    fallback = [
        ModelQueueEntry(
            provider="openai",
            model="gpt-5",
            reasoning_effort=None,
            cooldown_seconds=75,
        ),
        ModelQueueEntry(provider="anthropic", model="claude-opus", cooldown_seconds=60),
    ]

    queue = build_effective_queue(
        primary_provider="openai",
        primary_model="gpt-5",
        primary_effort=ReasoningEffort.MEDIUM,
        fallback_queue=fallback,
    )

    assert [(e.provider, e.model) for e in queue] == [
        ("openai", "gpt-5"),
        ("anthropic", "claude-opus"),
    ]
    assert queue[0].cooldown_seconds == 75
    assert queue[0].reasoning_effort is ReasoningEffort.MEDIUM
