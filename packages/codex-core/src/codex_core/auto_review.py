"""Fail-closed automated approval reviewer (guardian model gate)."""

from __future__ import annotations

import asyncio
import json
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
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive.")
        if max_consecutive_denials < 1:
            raise ValueError("max_consecutive_denials must be at least 1.")
        self._provider = provider
        self._model = model
        self._timeout_seconds = timeout_seconds
        self._max_consecutive_denials = max_consecutive_denials
        self._consecutive_denials = 0
        self._last_reason = ""

    @property
    def consecutive_denials(self) -> int:
        """Return the current streak of consecutive denials."""
        return self._consecutive_denials

    @property
    def last_reason(self) -> str:
        """Return the reason associated with the most recent review decision."""
        return self._last_reason

    def reset(self) -> None:
        """Reset consecutive denial state (e.g., at the start of a new turn)."""
        self._consecutive_denials = 0
        self._last_reason = ""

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

    def _record_denial(self, reason: str) -> ApprovalDecision:
        self._consecutive_denials += 1
        self._last_reason = reason
        if self._consecutive_denials >= self._max_consecutive_denials:
            return ApprovalDecision.CANCEL
        return ApprovalDecision.DECLINE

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
        thread_id: str,
        turn_id: str,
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
                f"Auto-review guardian timed out after {self._timeout_seconds}s."
            )
        except Exception as exc:
            return self._record_denial(f"Auto-review guardian failed: {exc}")

        decision, reason = self._parse_verdict(raw_text)
        if decision == "accept":
            self._consecutive_denials = 0
            self._last_reason = reason
            return ApprovalDecision.ACCEPT

        return self._record_denial(reason or "Guardian declined action.")
