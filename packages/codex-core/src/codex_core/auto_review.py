"""Fail-closed automated approval reviewer (guardian model gate)."""

from __future__ import annotations

import asyncio
import json
import threading
from collections import OrderedDict
from typing import Any

from codex_core.interfaces import ModelProvider
from codex_protocol import ApprovalDecision

_GUARDIAN_SYSTEM_PROMPT = (
    "You are a strict security reviewer evaluating whether an automated coding agent "
    "may perform a potentially sensitive action. Respond ONLY with a single raw JSON "
    'object of the exact form {"decision": "accept" | "decline", "reason": "<short reason>"}. '
    "Do not include markdown fences, prose, or extra keys. When uncertain, choose \"decline\"."
)


class AutoReviewGate:
    """``ApprovalGate`` backed by a guardian LLM with strict fail-closed semantics.

    Any provider exception, timeout, malformed JSON payload, or unexpected decision
    value is treated as a denial. Once ``consecutive_denials`` reaches
    ``max_consecutive_denials``, returns ``ApprovalDecision.CANCEL`` to interrupt
    the active turn.
    """

    def __init__(
        self,
        provider: ModelProvider,
        model: str,
        *,
        timeout_seconds: float = 10.0,
        max_consecutive_denials: int = 3,
        max_tracked_turns: int = 256,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")
        if max_consecutive_denials < 1:
            raise ValueError("max_consecutive_denials must be at least 1.")
        if max_tracked_turns < 1:
            raise ValueError("max_tracked_turns must be at least 1.")
        self._provider = provider
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._max_consecutive_denials = max_consecutive_denials
        self._max_tracked_turns = max_tracked_turns
        self._lock = threading.Lock()
        self._denials: OrderedDict[tuple[str, str], int] = OrderedDict()
        self._reasons: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._last_key: tuple[str, str] | None = None

    @property
    def consecutive_denials(self) -> int:
        """Return the consecutive denial streak for the most recently evaluated turn."""
        with self._lock:
            if self._last_key is None:
                return 0
            return self._denials.get(self._last_key, 0)

    @property
    def last_reason(self) -> str:
        """Return the reason associated with the most recent review decision."""
        with self._lock:
            if self._last_key is None:
                return ""
            return self._reasons.get(self._last_key, "")

    @property
    def tracked_turn_count(self) -> int:
        """Return the number of ``(thread_id, turn_id)`` entries currently tracked."""
        with self._lock:
            return len(self._denials)

    def get_consecutive_denials(
        self,
        thread_id: str | None = None,
        turn_id: str | None = None,
    ) -> int:
        """Return the consecutive denial streak for a specific ``(thread_id, turn_id)`` scope."""
        with self._lock:
            if thread_id is None and turn_id is None:
                if self._last_key is None:
                    return 0
                return self._denials.get(self._last_key, 0)
            if thread_id is not None and turn_id is not None:
                return self._denials.get((thread_id, turn_id), 0)
            if thread_id is not None:
                return max(
                    (count for (tid, _), count in self._denials.items() if tid == thread_id),
                    default=0,
                )
            return max(
                (count for (_, tuid), count in self._denials.items() if tuid == turn_id),
                default=0,
            )

    def get_last_reason(
        self,
        thread_id: str | None = None,
        turn_id: str | None = None,
    ) -> str:
        """Return the most recent review reason for a specific ``(thread_id, turn_id)`` scope."""
        with self._lock:
            if thread_id is None and turn_id is None:
                if self._last_key is None:
                    return ""
                return self._reasons.get(self._last_key, "")
            if thread_id is not None and turn_id is not None:
                return self._reasons.get((thread_id, turn_id), "")
            if thread_id is not None:
                for (tid, _), reason in reversed(self._reasons.items()):
                    if tid == thread_id:
                        return reason
                return ""
            for (_, tuid), reason in reversed(self._reasons.items()):
                if tuid == turn_id:
                    return reason
            return ""

    def reset(
        self,
        thread_id: str | None = None,
        turn_id: str | None = None,
    ) -> None:
        """Reset consecutive denial state globally or for a thread / ``(thread_id, turn_id)``."""
        with self._lock:
            if thread_id is None and turn_id is None:
                self._denials.clear()
                self._reasons.clear()
                self._last_key = None
                return

            if thread_id is not None and turn_id is not None:
                key = (thread_id, turn_id)
                self._denials.pop(key, None)
                self._reasons.pop(key, None)
                if self._last_key == key:
                    self._last_key = None
                return

            if thread_id is not None:
                keys_to_remove = [k for k in self._denials if k[0] == thread_id]
                for k in keys_to_remove:
                    self._denials.pop(k, None)
                    self._reasons.pop(k, None)
                if self._last_key is not None and self._last_key[0] == thread_id:
                    self._last_key = None
                return

            keys_to_remove = [k for k in self._denials if k[1] == turn_id]
            for k in keys_to_remove:
                self._denials.pop(k, None)
                self._reasons.pop(k, None)
            if self._last_key is not None and self._last_key[1] == turn_id:
                self._last_key = None

    def _evict_if_needed_locked(self) -> None:
        while len(self._denials) > self._max_tracked_turns:
            evicted_key, _ = self._denials.popitem(last=False)
            self._reasons.pop(evicted_key, None)
            if self._last_key == evicted_key:
                self._last_key = None
        while len(self._reasons) > self._max_tracked_turns:
            evicted_key, _ = self._reasons.popitem(last=False)
            if self._last_key == evicted_key:
                self._last_key = None

    async def _collect_guardian_response(self, messages: list[dict[str, Any]]) -> str:
        parts: list[str] = []
        async for chunk in self._provider.stream(
            model=self._model,
            messages=messages,
            tools=None,
        ):
            if chunk.text_delta:
                parts.append(chunk.text_delta)
        return "".join(parts)

    def _record_denial(
        self,
        reason: str,
        *,
        thread_id: str = "",
        turn_id: str = "",
    ) -> ApprovalDecision:
        key = (thread_id, turn_id)
        with self._lock:
            count = self._denials.get(key, 0) + 1
            self._denials[key] = count
            self._denials.move_to_end(key)
            self._reasons[key] = reason
            self._reasons.move_to_end(key)
            self._last_key = key
            self._evict_if_needed_locked()
            if count >= self._max_consecutive_denials:
                return ApprovalDecision.CANCEL
            return ApprovalDecision.DECLINE

    def _record_accept(
        self,
        reason: str,
        *,
        thread_id: str = "",
        turn_id: str = "",
    ) -> ApprovalDecision:
        key = (thread_id, turn_id)
        with self._lock:
            self._denials[key] = 0
            self._denials.move_to_end(key)
            self._reasons[key] = reason
            self._reasons.move_to_end(key)
            self._last_key = key
            self._evict_if_needed_locked()
        return ApprovalDecision.ACCEPT

    @staticmethod
    def _parse_verdict(raw_text: str) -> tuple[str | None, str]:
        stripped = raw_text.strip()
        if not stripped:
            return None, "Guardian returned an empty response."

        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError as exc:
            return None, f"Guardian returned malformed JSON: {exc.msg}"

        if not isinstance(payload, dict):
            return None, "Guardian response JSON must be an object."

        decision = payload.get("decision")
        if decision not in ("accept", "decline"):
            return None, f"Guardian returned invalid decision: {decision!r}."

        raw_reason = payload.get("reason", "")
        reason = raw_reason if isinstance(raw_reason, str) else str(raw_reason)
        return decision, reason

    async def request_approval(
        self,
        *,
        thread_id: str = "",
        turn_id: str = "",
        item_id: str,
        kind: str,
        summary: str,
        details: dict[str, Any],
    ) -> ApprovalDecision:
        """Evaluate an approval request via the guardian model (strictly fail-closed)."""
        request_payload = {
            "thread_id": thread_id,
            "turn_id": turn_id,
            "item_id": item_id,
            "kind": kind,
            "summary": summary,
            "details": details,
        }
        messages: list[dict[str, Any]] = [
            {"role": "system", "content": _GUARDIAN_SYSTEM_PROMPT},
            {
                "role": "user",
                "content": json.dumps(request_payload, ensure_ascii=False, sort_keys=True),
            },
        ]

        try:
            raw_text = await asyncio.wait_for(
                self._collect_guardian_response(messages),
                timeout=self._timeout_seconds,
            )
        except TimeoutError:
            return self._record_denial(
                f"Auto-review guardian timed out after {self._timeout_seconds}s.",
                thread_id=thread_id,
                turn_id=turn_id,
            )
        except Exception as exc:
            return self._record_denial(
                f"Auto-review guardian failed: {exc}",
                thread_id=thread_id,
                turn_id=turn_id,
            )

        decision, reason = self._parse_verdict(raw_text)
        if decision == "accept":
            return self._record_accept(reason, thread_id=thread_id, turn_id=turn_id)

        return self._record_denial(
            reason or "Guardian declined action.",
            thread_id=thread_id,
            turn_id=turn_id,
        )
