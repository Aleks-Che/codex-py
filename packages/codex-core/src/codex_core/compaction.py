"""Codex-style head/tail tool truncation, hybrid token accounting, and LLM context compaction."""

from __future__ import annotations

import copy
import json
from typing import TYPE_CHECKING, Any

from codex_protocol import CodexConfig, ContextCompactionItem, ItemStatus

if TYPE_CHECKING:
    from codex_core.interfaces import ModelProvider

APPROX_BYTES_PER_TOKEN = 4
DEFAULT_MAX_TOOL_OUTPUT_TOKENS = 10_000
COMPACT_USER_MESSAGE_MAX_TOKENS = 20_000

_MAX_SNIPPET_CHARS = 160
_MAX_SUMMARY_ENTRIES = 12
_PER_MESSAGE_OVERHEAD_TOKENS = 4
_MAX_WORKFLOW_CONTEXT_TOKENS = 2_000
_ACTIVE_WORKFLOW_TAG_OPEN = "<active-workflow-state>"
_ACTIVE_WORKFLOW_TAG_CLOSE = "</active-workflow-state>"

_COMPACTION_HANDOFF_PROMPT = (
    "You are performing a CONTEXT CHECKPOINT COMPACTION. "
    "Create a structured handoff summary for another coding assistant that will immediately "
    "resume this task without seeing the earlier tool calls.\n\n"
    "Include concise, concrete bullet sections for:\n"
    "1. Current progress and key architectural/implementation decisions made\n"
    "2. Files created or modified (exact relative paths and purpose)\n"
    "3. Important constraints, errors encountered, or user preferences\n"
    "4. What remains to be done (clear concrete next steps)\n"
    "5. Any critical symbols, commands, or test results needed to continue cleanly\n\n"
    "Be thorough on facts and file paths, concise in wording."
)

_COMPACTION_SUMMARY_PREFIX = (
    "Another assistant session started working on this task and produced the following "
    "context checkpoint summary. Use it along with the preserved user messages to continue "
    "seamlessly without redoing completed work:\n\n"
)


def _normalize_workflow_context(workflow_context: str | None) -> str | None:
    """Normalize optional MOIM workflow context, capping only excessively large inputs."""
    if not isinstance(workflow_context, str):
        return None
    cleaned = workflow_context.strip()
    if not cleaned:
        return None
    if estimate_tokens(cleaned) > _MAX_WORKFLOW_CONTEXT_TOKENS:
        cleaned, _ = truncate_middle_out(cleaned, max_tokens=_MAX_WORKFLOW_CONTEXT_TOKENS)
    return cleaned


def _format_active_workflow_block(workflow_context: str) -> str:
    """Wrap normalized workflow context in an ``<active-workflow-state>`` anchor block."""
    if (
        workflow_context.startswith(_ACTIVE_WORKFLOW_TAG_OPEN)
        and workflow_context.endswith(_ACTIVE_WORKFLOW_TAG_CLOSE)
    ):
        return workflow_context
    return f"{_ACTIVE_WORKFLOW_TAG_OPEN}\n{workflow_context}\n{_ACTIVE_WORKFLOW_TAG_CLOSE}"


def _build_compaction_handoff_prompt(workflow_context: str | None = None) -> str:
    """Build the LLM compaction handoff prompt, anchoring active workflow state when present."""
    if not workflow_context:
        return _COMPACTION_HANDOFF_PROMPT
    block = _format_active_workflow_block(workflow_context)
    return (
        f"{_COMPACTION_HANDOFF_PROMPT}\n\n"
        "ACTIVE LONG-HORIZON WORKFLOW STATE (MOIM — MUST PRESERVE):\n"
        "You MUST preserve the active goal, remaining milestones, acceptance criteria, "
        "and latest review findings verbatim in the handoff summary so execution can "
        "continue seamlessly without losing track of the plan.\n\n"
        f"{block}"
    )


def estimate_tokens(text: str) -> int:
    """Estimate token count for ``text`` using Codex's 4-bytes-per-token heuristic."""
    if not text:
        return 0
    byte_len = len(text.encode("utf-8"))
    return max(1, (byte_len + APPROX_BYTES_PER_TOKEN - 1) // APPROX_BYTES_PER_TOKEN)


def _utf8_prefix(raw: bytes, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    if len(raw) <= max_bytes:
        return raw.decode("utf-8", errors="replace")
    end = max_bytes
    while end > 0 and (raw[end] & 0xC0) == 0x80:
        end -= 1
    return raw[:end].decode("utf-8", errors="replace")


def _utf8_suffix(raw: bytes, max_bytes: int) -> str:
    if max_bytes <= 0:
        return ""
    if len(raw) <= max_bytes:
        return raw.decode("utf-8", errors="replace")
    start = len(raw) - max_bytes
    while start < len(raw) and (raw[start] & 0xC0) == 0x80:
        start += 1
    return raw[start:].decode("utf-8", errors="replace")


def truncate_middle_out(
    text: str,
    *,
    max_tokens: int = DEFAULT_MAX_TOOL_OUTPUT_TOKENS,
) -> tuple[str, bool]:
    """Truncate ``text`` using Codex's 50/50 head+tail (middle-out) policy on UTF-8 boundaries.

    Preserves both the beginning (headers, imports, initial errors) and the end (final stack
    trace, test summary, exit status) of long tool outputs.
    """
    if max_tokens <= 0:
        return ("", bool(text))
    raw = text.encode("utf-8")
    max_bytes = max_tokens * APPROX_BYTES_PER_TOKEN
    if len(raw) <= max_bytes:
        return (text, False)

    orig_tokens = (len(raw) + APPROX_BYTES_PER_TOKEN - 1) // APPROX_BYTES_PER_TOKEN
    total_lines = text.count("\n") + 1
    left_budget = max_bytes // 2
    right_budget = max_bytes - left_budget

    head = _utf8_prefix(raw, left_budget)
    tail = _utf8_suffix(raw, right_budget)
    removed_bytes = max(0, len(raw) - len(head.encode("utf-8")) - len(tail.encode("utf-8")))
    removed_tokens = max(
        1, (removed_bytes + APPROX_BYTES_PER_TOKEN - 1) // APPROX_BYTES_PER_TOKEN
    )

    truncated = (
        f"Warning: truncated output (original ~{orig_tokens} tokens, {total_lines} lines)\n\n"
        f"{head}\n\n"
        f"...[{removed_tokens} tokens truncated]...\n\n"
        f"{tail}"
    )
    return (truncated, True)


def _message_text(message: dict[str, Any]) -> str:
    parts: list[str] = []
    content = message.get("content", "")
    if isinstance(content, str):
        if content:
            parts.append(content)
    elif isinstance(content, list):
        for entry in content:
            if isinstance(entry, str):
                parts.append(entry)
            elif isinstance(entry, dict):
                text_val = entry.get("text")
                if isinstance(text_val, str):
                    parts.append(text_val)
                else:
                    parts.append(json.dumps(entry, sort_keys=True, default=str))
            else:
                parts.append(str(entry))
    elif content is not None:
        parts.append(str(content))

    tool_calls = message.get("tool_calls")
    if tool_calls:
        parts.append(json.dumps(tool_calls, sort_keys=True, default=str))

    name = message.get("name")
    if isinstance(name, str) and name:
        parts.append(name)

    return "\n".join(parts)


def estimate_messages_tokens(messages: list[dict[str, Any]]) -> int:
    """Estimate total prompt token count across a list of chat messages."""
    total = 0
    for message in messages:
        text = _message_text(message)
        total += _PER_MESSAGE_OVERHEAD_TOKENS + (estimate_tokens(text) if text else 1)
    return total


def _collapse_snippet(text: str, max_chars: int = _MAX_SNIPPET_CHARS) -> str:
    collapsed = " ".join(text.split())
    if len(collapsed) <= max_chars:
        return collapsed
    return collapsed[: max_chars - 3].rstrip() + "..."


def _summarize_older_messages(older: list[dict[str, Any]]) -> str:
    header = f"[Context compaction summary of {len(older)} earlier messages]"
    lines = [header]

    if len(older) <= _MAX_SUMMARY_ENTRIES:
        selected = older
        omitted = 0
    else:
        head_count = _MAX_SUMMARY_ENTRIES // 2
        tail_count = _MAX_SUMMARY_ENTRIES - head_count
        selected = [*older[:head_count], *older[-tail_count:]]
        omitted = len(older) - len(selected)

    inserted_omission = False
    head_limit = _MAX_SUMMARY_ENTRIES // 2
    for idx, msg in enumerate(selected):
        if omitted > 0 and not inserted_omission and idx == head_limit:
            lines.append(f"- ... ({omitted} intermediate messages omitted) ...")
            inserted_omission = True
        role = str(msg.get("role", "unknown"))
        name = msg.get("name")
        label = f"{role}({name})" if isinstance(name, str) and name else role
        snippet = _collapse_snippet(_message_text(msg))
        lines.append(f"- {label}: {snippet}" if snippet else f"- {label}: (empty)")

    return "\n".join(lines)


def _align_recent_slice(body: list[dict[str, Any]], keep_recent: int) -> tuple[
    list[dict[str, Any]], list[dict[str, Any]]
]:
    """Split ``body`` into ``(older, recent)`` without ever stranding a ``tool`` result."""
    if keep_recent <= 0:
        return body, []
    cut = max(0, len(body) - keep_recent)
    # Never start `recent` on an orphaned `tool` message whose assistant.tool_calls is in `older`
    while cut > 0 and body[cut].get("role") == "tool":
        cut -= 1
    # If walking back pulled everything into `recent`, instead advance past orphaned tool results
    if cut == 0 and len(body) > keep_recent:
        cut = len(body) - keep_recent
        while cut < len(body) and body[cut].get("role") == "tool":
            cut += 1
    return body[:cut], body[cut:]


def _collect_retained_user_messages(
    body: list[dict[str, Any]],
    *,
    max_tokens: int = COMPACT_USER_MESSAGE_MAX_TOKENS,
) -> list[dict[str, Any]]:
    """Collect real user messages newest-first up to ``max_tokens`` (matching official Codex)."""
    kept_rev: list[dict[str, Any]] = []
    remaining = max_tokens
    for msg in reversed(body):
        if msg.get("role") != "user":
            continue
        content = _message_text(msg).strip()
        if not content or content.startswith(_COMPACTION_SUMMARY_PREFIX[:40]):
            continue
        tok = estimate_tokens(content)
        if tok <= remaining:
            kept_rev.append({"role": "user", "content": content})
            remaining -= tok
        elif remaining >= 256:
            trimmed, _ = truncate_middle_out(content, max_tokens=remaining)
            kept_rev.append({"role": "user", "content": trimmed})
            break
        else:
            break
    kept_rev.reverse()
    return kept_rev


def _drop_oldest_group(body: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Drop the oldest message (and any immediately paired tool results) for overflow retry."""
    if not body:
        return []
    start = 1
    if body[0].get("role") == "assistant" and body[0].get("tool_calls"):
        while start < len(body) and body[start].get("role") == "tool":
            start += 1
    return body[start:]


def _clone_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _clone_json_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clone_json_value(item) for item in value]
    return str(value)


def build_compaction_snapshot_messages(
    messages: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Produce a deterministic, JSON-serializable snapshot of post-compaction messages.

    Preserves exact message ordering, roles, content, and tool call / tool output pairings so
    replay reconstructs the exact prompt context produced by live compaction.
    """
    snapshot: list[dict[str, Any]] = []
    for msg in messages:
        cloned = _clone_json_value(dict(msg))
        if isinstance(cloned, dict):
            snapshot.append(cloned)
    return snapshot


def _build_compaction_item(
    *,
    summary: str,
    tokens_before: int,
    tokens_after: int,
    snapshot_messages: list[dict[str, Any]],
) -> ContextCompactionItem:
    return ContextCompactionItem(
        summary=summary,
        tokens_before=tokens_before,
        tokens_after=tokens_after,
        snapshot_messages=build_compaction_snapshot_messages(snapshot_messages),
        status=ItemStatus.COMPLETED,
    )


def restore_messages_from_compaction(
    item: ContextCompactionItem,
    prior_messages: list[dict[str, Any]] | None = None,
    *,
    keep_recent: int = 4,
) -> list[dict[str, Any]]:
    """Restore conversation messages from a persisted ``ContextCompactionItem``.

    When ``item.snapshot_messages`` is present, restores the exact post-compaction messages
    (preserving roles, content, and tool pairings identically to live compaction). For legacy
    rollouts without ``snapshot_messages``, falls back to deterministic aligned-tail replay.
    """
    if item.snapshot_messages is not None:
        return build_compaction_snapshot_messages(item.snapshot_messages)

    base = list(prior_messages or [])
    has_system = bool(base) and base[0].get("role") == "system"
    system_messages = [copy.deepcopy(base[0])] if has_system else []
    body = [copy.deepcopy(m) for m in (base[1:] if has_system else base)]
    _older, recent = _align_recent_slice(body, max(0, keep_recent))
    summary_msg: dict[str, Any] = {"role": "system", "content": item.summary}
    return build_compaction_snapshot_messages([*system_messages, summary_msg, *recent])


def is_context_overflow_error(exc: BaseException) -> bool:
    """Return True if an exception message indicates model context window overflow."""
    msg = str(exc).lower()
    needles = (
        "context_length_exceeded",
        "context length",
        "maximum context",
        "too many tokens",
        "prompt is too long",
        "input is too long",
        "exceeds the context window",
        "token limit",
    )
    return any(n in msg for n in needles)


class ContextCompactor:
    """Hybrid token threshold checker and LLM-assisted (with deterministic fallback) compactor."""

    def estimate_effective_tokens(
        self,
        messages: list[dict[str, Any]],
        *,
        last_reported_input_tokens: int | None = None,
        messages_since_report: list[dict[str, Any]] | None = None,
    ) -> int:
        """Compute hybrid token count anchored on server usage when available."""
        if last_reported_input_tokens is not None and last_reported_input_tokens > 0:
            delta = (
                estimate_messages_tokens(messages_since_report)
                if messages_since_report
                else 0
            )
            return last_reported_input_tokens + delta
        return estimate_messages_tokens(messages)

    def should_compact(
        self,
        messages: list[dict[str, Any]],
        config: CodexConfig,
        *,
        provider_id: str | None = None,
        model_id: str | None = None,
        last_reported_input_tokens: int | None = None,
        messages_since_report: list[dict[str, Any]] | None = None,
    ) -> bool:
        """Return ``True`` when effective tokens meet/exceed the compaction threshold."""
        if len(messages) <= 4:
            return False
        window = config.effective_context_window(provider_id, model_id)
        threshold = int(window * config.compact_threshold_ratio)
        effective = self.estimate_effective_tokens(
            messages,
            last_reported_input_tokens=last_reported_input_tokens,
            messages_since_report=messages_since_report,
        )
        return effective >= threshold

    async def _summarize_with_llm(
        self,
        system_messages: list[dict[str, Any]],
        body: list[dict[str, Any]],
        *,
        provider: ModelProvider,
        model: str,
        workflow_context: str | None = None,
    ) -> str | None:
        """Ask the active LLM for a structured Codex handoff summary, trimming front on overflow."""
        working_body = list(body)
        handoff_prompt = _build_compaction_handoff_prompt(workflow_context)
        for _attempt in range(4):
            if not working_body:
                return None
            request_msgs: list[dict[str, Any]] = [
                *system_messages,
                *working_body,
                {"role": "user", "content": handoff_prompt},
            ]
            chunks: list[str] = []
            try:
                async for chunk in provider.stream(model=model, messages=request_msgs, tools=[]):
                    if chunk.text_delta:
                        chunks.append(chunk.text_delta)
                summary = "".join(chunks).strip()
                if summary:
                    return summary
                return None
            except Exception as exc:
                if is_context_overflow_error(exc) and len(working_body) > 2:
                    # Trim oldest 25% of messages (preserving tool pairs) and retry
                    trim_count = max(1, len(working_body) // 4)
                    for _ in range(trim_count):
                        if len(working_body) <= 2:
                            break
                        working_body = _drop_oldest_group(working_body)
                    continue
                return None
        return None

    async def compact(
        self,
        messages: list[dict[str, Any]],
        *,
        keep_recent: int = 4,
        provider: ModelProvider | None = None,
        model: str | None = None,
        workflow_context: str | None = None,
    ) -> tuple[list[dict[str, Any]], ContextCompactionItem]:
        """Compact history via LLM handoff summary (with deterministic fallback).

        When ``workflow_context`` (MOIM long-horizon state) is provided, it is anchored into
        both the LLM compaction prompt and the resulting compacted handoff message so
        compaction never erases the active plan, milestones, or review findings.
        """
        tokens_before = estimate_messages_tokens(messages)
        if not messages:
            item = _build_compaction_item(
                summary="No messages to compact.",
                tokens_before=tokens_before,
                tokens_after=tokens_before,
                snapshot_messages=[],
            )
            return [], item

        cleaned_workflow = _normalize_workflow_context(workflow_context)
        workflow_block = (
            _format_active_workflow_block(cleaned_workflow)
            if cleaned_workflow is not None
            else None
        )

        has_system = messages[0].get("role") == "system"
        system_messages = [copy.deepcopy(messages[0])] if has_system else []
        body = [copy.deepcopy(m) for m in (messages[1:] if has_system else messages)]

        resolved_keep = max(0, keep_recent)
        if len(body) <= resolved_keep and provider is None:
            preserved = build_compaction_snapshot_messages([*system_messages, *body])
            tokens_after = estimate_messages_tokens(preserved)
            item = _build_compaction_item(
                summary="Conversation history within recent window; nothing compacted.",
                tokens_before=tokens_before,
                tokens_after=tokens_after,
                snapshot_messages=preserved,
            )
            return preserved, item

        # Official Codex path: ask the LLM for a structured checkpoint handoff summary,
        # retain original system prompt + real user messages (newest-first <= 20k tokens) + summary.
        if provider is not None and model:
            llm_summary = await self._summarize_with_llm(
                system_messages,
                body,
                provider=provider,
                model=model,
                workflow_context=cleaned_workflow,
            )
            if llm_summary:
                effective_summary = llm_summary
                if (
                    workflow_block is not None
                    and cleaned_workflow is not None
                    and cleaned_workflow not in effective_summary
                ):
                    effective_summary = f"{effective_summary}\n\n{workflow_block}"

                retained_users = _collect_retained_user_messages(body)
                summary_msg: dict[str, Any] = {
                    "role": "user",
                    "content": f"{_COMPACTION_SUMMARY_PREFIX}{effective_summary}",
                }
                new_messages = build_compaction_snapshot_messages(
                    [*system_messages, *retained_users, summary_msg]
                )
                tokens_after = estimate_messages_tokens(new_messages)
                compaction_item = _build_compaction_item(
                    summary=effective_summary,
                    tokens_before=tokens_before,
                    tokens_after=tokens_after,
                    snapshot_messages=new_messages,
                )
                return new_messages, compaction_item

        # Deterministic fallback: align cut so we never strand an orphaned `tool` message
        older, recent = _align_recent_slice(body, resolved_keep)
        if not older:
            preserved = build_compaction_snapshot_messages([*system_messages, *body])
            tokens_after = estimate_messages_tokens(preserved)
            item = _build_compaction_item(
                summary="Conversation history within recent window; nothing compacted.",
                tokens_before=tokens_before,
                tokens_after=tokens_after,
                snapshot_messages=preserved,
            )
            return preserved, item

        summary_text = _summarize_older_messages(older)
        if workflow_block is not None:
            summary_text = f"{summary_text}\n\n{workflow_block}"
        summary_message: dict[str, Any] = {
            "role": "system",
            "content": summary_text,
        }
        new_messages = build_compaction_snapshot_messages(
            [*system_messages, summary_message, *recent]
        )
        tokens_after = estimate_messages_tokens(new_messages)

        compaction_item = _build_compaction_item(
            summary=summary_text,
            tokens_before=tokens_before,
            tokens_after=tokens_after,
            snapshot_messages=new_messages,
        )
        return new_messages, compaction_item
