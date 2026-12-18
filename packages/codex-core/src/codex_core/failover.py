"""Priority failover ModelProvider with cooldown tracking and seamless queue advancement."""

from __future__ import annotations

import inspect
import math
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from dataclasses import dataclass
from typing import Any

import httpx

from codex_core.interfaces import ModelChunk, ModelProvider
from codex_core.providers import (
    ProviderError,
    ProviderStreamIncompleteError,
    StreamIdleTimeoutError,
    create_provider,
)
from codex_protocol import CodexConfig, ModelQueueEntry, ProviderCapabilities, ReasoningEffort

_FAILOVER_STATUS_CODES: frozenset[int] = frozenset({401, 402, 429, 502, 503, 504, 529})

_FAILOVER_MESSAGE_MARKERS: tuple[str, ...] = (
    "insufficient_balance",
    "insufficient balance",
    "quota",
    "rate_limit",
    "rate limit",
    "limit exceeded",
    "usage limit",
    "credit",
    "billing",
    "subscription",
    "overloaded",
    "too many requests",
    "capacity",
    "missing api key",
    "402",
    "429",
    "529",
)

_FAILOVER_400_QUOTA_MARKERS: tuple[str, ...] = (
    "insufficient_balance",
    "insufficient balance",
    "quota",
    "credit",
    "billing",
    "balance",
)


def is_semantic_chunk(chunk: ModelChunk) -> bool:
    """Return True when ``chunk`` carries real semantic model output rather than a heartbeat."""
    if chunk.is_heartbeat:
        return False
    return bool(
        chunk.text_delta
        or chunk.reasoning_delta
        or chunk.tool_calls
        or chunk.usage is not None
        or chunk.finish_reason is not None
    )


def is_failover_eligible_error(exc: BaseException) -> bool:
    """Return True when ``exc`` warrants advancing to the next provider/model in the queue.

    Eligible errors include billing/quota exhaustion, rate limits, auth/missing-key errors,
    upstream unavailability, stream idle timeouts, retryable incomplete streams, and
    transport/timeout failures. Deterministic client payload errors (HTTP 400) do not trigger
    failover unless the error message explicitly indicates quota, balance, billing, or credit
    exhaustion.
    """
    if not isinstance(exc, Exception):
        return False

    if isinstance(exc, (StreamIdleTimeoutError, httpx.TimeoutException, httpx.TransportError)):
        return True

    if isinstance(exc, ProviderStreamIncompleteError) and exc.retryable:
        return True

    msg = str(exc).lower()

    if isinstance(exc, ProviderError):
        if exc.status_code in _FAILOVER_STATUS_CODES:
            return True
        if exc.status_code == 400:
            return any(marker in msg for marker in _FAILOVER_400_QUOTA_MARKERS)
        if exc.__cause__ is not None and isinstance(
            exc.__cause__, (httpx.TimeoutException, httpx.TransportError)
        ):
            return True

    return any(marker in msg for marker in _FAILOVER_MESSAGE_MARKERS)


@dataclass(slots=True)
class FailoverEvent:
    """Record emitted whenever ``FailoverModelProvider`` switches to a fallback target."""

    from_provider: str
    from_model: str
    to_provider: str
    to_model: str
    reason: str
    cooldown_seconds: int


def build_effective_queue(
    primary_provider: str,
    primary_model: str,
    primary_effort: ReasoningEffort | None,
    fallback_queue: Sequence[ModelQueueEntry],
) -> list[ModelQueueEntry]:
    """Build a deduplicated, priority-ordered list of enabled model queue entries.

    Prepends ``(primary_provider, primary_model, primary_effort)`` when not already the
    first enabled entry, filters out ``enabled=False`` entries, and deduplicates by
    ``(provider, model)`` while preserving priority order.
    """
    enabled_fallbacks = [entry for entry in fallback_queue if entry.enabled]
    result: list[ModelQueueEntry] = []
    seen: set[tuple[str, str]] = set()

    clean_provider = primary_provider.strip()
    clean_model = primary_model.strip()
    if clean_provider and clean_model:
        primary_key = (clean_provider, clean_model)
        if (
            enabled_fallbacks
            and enabled_fallbacks[0].provider == clean_provider
            and enabled_fallbacks[0].model == clean_model
        ):
            first = enabled_fallbacks[0]
            if first.reasoning_effort is None and primary_effort is not None:
                first = first.model_copy(update={"reasoning_effort": primary_effort})
            result.append(first)
            seen.add(primary_key)
        else:
            result.append(
                ModelQueueEntry(
                    provider=clean_provider,
                    model=clean_model,
                    reasoning_effort=primary_effort,
                    enabled=True,
                )
            )
            seen.add(primary_key)

    for entry in enabled_fallbacks:
        key = (entry.provider, entry.model)
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)

    return result


class FailoverModelProvider(ModelProvider):
    """Priority-ordered ``ModelProvider`` wrapper with per-entry cooldowns and failover."""

    def __init__(
        self,
        entries: Sequence[ModelQueueEntry],
        *,
        config: CodexConfig,
        provider_factory: Callable[[str, CodexConfig], ModelProvider] = create_provider,
        on_failover: Callable[[FailoverEvent], Awaitable[None] | None] | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        enabled = [entry for entry in entries if entry.enabled]
        if not enabled:
            raise ValueError("FailoverModelProvider requires at least one enabled ModelQueueEntry")

        self._entries: list[ModelQueueEntry] = enabled
        self._config = config
        self._provider_factory = provider_factory
        self._on_failover = on_failover
        self._clock = clock
        self._cooldown_until: dict[int, float] = {}
        self._active_index: int = 0
        self.name: str = self._entries[0].provider
        self._providers: dict[str, ModelProvider] = {}
        self.failover_history: list[FailoverEvent] = []

    @property
    def active_entry(self) -> ModelQueueEntry:
        """Return the currently active ``ModelQueueEntry``."""
        return self._entries[self._active_index]

    @property
    def active_provider_name(self) -> str:
        """Return the provider ID of the currently active entry."""
        return self.active_entry.provider

    @property
    def active_model_name(self) -> str:
        """Return the model ID of the currently active entry."""
        return self.active_entry.model

    @property
    def capabilities(self) -> ProviderCapabilities:
        """Delegate capability lookup to the active provider, falling back safely on error."""
        provider_name = self.active_provider_name
        try:
            provider = self._get_provider(provider_name)
        except Exception:
            provider_cfg = self._config.model_providers.get(provider_name)
            if provider_cfg is not None:
                return provider_cfg.capabilities
            return ProviderCapabilities()

        caps = getattr(provider, "capabilities", None)
        if isinstance(caps, ProviderCapabilities):
            return caps

        provider_cfg = self._config.model_providers.get(provider_name)
        if provider_cfg is not None:
            return provider_cfg.capabilities
        return ProviderCapabilities()

    def _set_active_index(self, index: int) -> None:
        self._active_index = index
        self.name = self._entries[index].provider

    def _get_provider(self, provider_name: str) -> ModelProvider:
        cached = self._providers.get(provider_name)
        if cached is not None:
            return cached
        provider = self._provider_factory(provider_name, self._config)
        self._providers[provider_name] = provider
        return provider

    def _purge_expired_cooldowns(self, now: float) -> None:
        expired = [idx for idx, until in self._cooldown_until.items() if until <= now]
        for idx in expired:
            del self._cooldown_until[idx]

    def _candidate_indices(self, now: float) -> list[int]:
        self._purge_expired_cooldowns(now)
        available = [idx for idx in range(len(self._entries)) if idx not in self._cooldown_until]
        if available:
            return available
        # All entries are currently in cooldown; select the one with the earliest expiry
        # for one final attempt before failing.
        earliest = min(
            range(len(self._entries)),
            key=lambda idx: (self._cooldown_until.get(idx, 0.0), idx),
        )
        return [earliest]

    def _compute_cooldown_seconds(self, entry: ModelQueueEntry, exc: BaseException) -> int:
        retry_after = (
            exc.retry_after_seconds
            if isinstance(exc, ProviderError) and exc.retry_after_seconds is not None
            else 0.0
        )
        return math.ceil(max(float(entry.cooldown_seconds), float(retry_after)))

    async def _emit_failover(self, event: FailoverEvent) -> None:
        self.failover_history.append(event)
        if self._on_failover is None:
            return
        result = self._on_failover(event)
        if inspect.isawaitable(result):
            await result

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        now = self._clock()
        candidates = self._candidate_indices(now)
        failures: list[str] = []

        for pos, idx in enumerate(candidates):
            entry = self._entries[idx]
            self._set_active_index(idx)
            target_model = entry.model or model
            target_effort = (
                entry.reasoning_effort.value
                if entry.reasoning_effort is not None
                else reasoning_effort
            )

            emitted_output = False
            try:
                provider = self._get_provider(entry.provider)
                async for chunk in provider.stream(
                    model=target_model,
                    messages=messages,
                    tools=tools,
                    reasoning_effort=target_effort,
                ):
                    if is_semantic_chunk(chunk):
                        emitted_output = True
                    yield chunk
                # Stream completed cleanly; clear any residual cooldown for this entry.
                self._cooldown_until.pop(idx, None)
                return
            except Exception as exc:
                # Never silently fail over after semantic output has already been yielded.
                # Heartbeat-only chunks do not count as emitted output and remain failover-eligible.
                if emitted_output or not is_failover_eligible_error(exc):
                    raise

                cooldown_seconds = self._compute_cooldown_seconds(entry, exc)
                self._cooldown_until[idx] = self._clock() + cooldown_seconds
                reason = str(exc).strip() or type(exc).__name__
                failures.append(f"{entry.provider}/{target_model}: {reason}")

                if pos + 1 < len(candidates):
                    next_idx = candidates[pos + 1]
                    next_entry = self._entries[next_idx]
                    self._set_active_index(next_idx)
                    event = FailoverEvent(
                        from_provider=entry.provider,
                        from_model=target_model,
                        to_provider=next_entry.provider,
                        to_model=next_entry.model,
                        reason=reason,
                        cooldown_seconds=cooldown_seconds,
                    )
                    await self._emit_failover(event)

        skipped_cooldown: list[str] = []
        check_now = self._clock()
        attempted_set = set(candidates)
        for idx, entry in enumerate(self._entries):
            if idx not in attempted_set:
                remaining = max(0, math.ceil(self._cooldown_until.get(idx, 0.0) - check_now))
                skipped_cooldown.append(
                    f"{entry.provider}/{entry.model} (in cooldown for {remaining}s)"
                )

        summary_parts = [f"All failover model providers failed ({len(failures)} attempted):"]
        summary_parts.append("; ".join(failures))
        if skipped_cooldown:
            summary_parts.append(f"Skipped in cooldown: {', '.join(skipped_cooldown)}")

        raise ProviderError(" ".join(summary_parts), retryable=False)
