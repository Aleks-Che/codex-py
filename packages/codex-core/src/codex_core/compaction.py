"""Deterministic token estimation and conversation context compaction."""

from __future__ import annotations

import json
from typing import Any

from codex_protocol import CodexConfig, ContextCompactionItem, ItemStatus

_MAX_SNIPPET_CHARS = 100
_MAX_SUMMARY_ENTRIES = 8
_PER_MESSAGE_OVERHEAD_TOKENS = 4


def estimate_tokens(text: str) -> int:
    """Estimate token count for ``text`` using a ~4-chars-per-token heuristic."""
    return max(1, len(text) // 4)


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


class ContextCompactor:
    """Threshold checker and deterministic compactor for thread message histories."""

    def should_compact(
        self,
        messages: list[dict[str, Any]],
        config: CodexConfig,
        *,
        provider_id: str | None = None,
    ) -> bool:
        """Return ``True`` when message tokens meet/exceed the configured compaction threshold."""
        if len(messages) <= 4:
            return False
        window = config.effective_context_window(provider_id)
        threshold = int(window * config.compact_threshold_ratio)
        return estimate_messages_tokens(messages) >= threshold

    async def compact(
        self,
        messages: list[dict[str, Any]],
        *,
        keep_recent: int = 4,
    ) -> tuple[list[dict[str, Any]], ContextCompactionItem]:
        """Compact older messages while preserving the system prompt and last ``keep_recent``."""
        tokens_before = estimate_messages_tokens(messages)
        if not messages:
            item = ContextCompactionItem(
                summary="No messages to compact.",
                tokens_before=tokens_before,
                tokens_after=tokens_before,
                status=ItemStatus.COMPLETED,
            )
            return [], item

        has_system = messages[0].get("role") == "system"
        system_messages = [dict(messages[0])] if has_system else []
        body = [dict(m) for m in (messages[1:] if has_system else messages)]

        resolved_keep = max(0, keep_recent)
        if len(body) <= resolved_keep:
            preserved = [*system_messages, *body]
            tokens_after = estimate_messages_tokens(preserved)
            item = ContextCompactionItem(
                summary="Conversation history within recent window; nothing compacted.",
                tokens_before=tokens_before,
                tokens_after=tokens_after,
                status=ItemStatus.COMPLETED,
            )
            return preserved, item

        older = body[:-resolved_keep] if resolved_keep > 0 else body
        recent = body[-resolved_keep:] if resolved_keep > 0 else []

        summary_text = _summarize_older_messages(older)
        summary_message: dict[str, Any] = {
            "role": "system",
            "content": summary_text,
        }
        new_messages = [*system_messages, summary_message, *recent]
        tokens_after = estimate_messages_tokens(new_messages)

        compaction_item = ContextCompactionItem(
            summary=summary_text,
            tokens_before=tokens_before,
            tokens_after=tokens_after,
            status=ItemStatus.COMPLETED,
        )
        return new_messages, compaction_item
