"""Deterministic fake ModelProvider for Walking Skeleton and offline tests."""

from __future__ import annotations

import asyncio
import re
from collections.abc import AsyncIterator
from typing import Any

from codex_core.interfaces import ModelChunk
from codex_protocol import TokenUsage

_READ_FILE_PATTERN = re.compile(r"\bread\s+([^\s\"']+)", re.IGNORECASE)


def _extract_message_text(message: dict[str, Any]) -> str:
    content = message.get("content", "")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for entry in content:
            if isinstance(entry, str):
                parts.append(entry)
            elif isinstance(entry, dict) and isinstance(entry.get("text"), str):
                parts.append(entry["text"])
        return "\n".join(parts)
    return str(content)


def _split_into_chunks(text: str, parts: int = 3) -> list[str]:
    if not text:
        return [""]
    count = min(parts, max(1, len(text)))
    chunk_size = max(1, len(text) // count)
    chunks: list[str] = []
    offset = 0
    for index in range(count):
        if index == count - 1:
            chunks.append(text[offset:])
        else:
            chunks.append(text[offset : offset + chunk_size])
            offset += chunk_size
    return [chunk for chunk in chunks if chunk]


class FakeModelProvider:
    """Deterministic ``ModelProvider`` for tests and offline Walking Skeleton runs."""

    name: str = "fake"

    def __init__(
        self,
        chunk_delay_seconds: float = 0.0,
        scripted_responses: list[list[ModelChunk]] | None = None,
    ) -> None:
        self.chunk_delay_seconds = chunk_delay_seconds
        self._scripted_responses: list[list[ModelChunk]] | None = (
            [list(response) for response in scripted_responses]
            if scripted_responses is not None
            else None
        )
        self._script_index = 0

    async def _maybe_delay(self) -> None:
        if self.chunk_delay_seconds > 0:
            await asyncio.sleep(self.chunk_delay_seconds)

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort

        if self._scripted_responses is not None:
            if self._script_index < len(self._scripted_responses):
                scripted = self._scripted_responses[self._script_index]
                self._script_index += 1
                for chunk in scripted:
                    await self._maybe_delay()
                    yield chunk
                return
            await self._maybe_delay()
            yield ModelChunk(finish_reason="stop")
            return

        last_message = messages[-1] if messages else {}
        role = str(last_message.get("role", ""))
        content = _extract_message_text(last_message)

        if role == "tool":
            summary = f"Read file result: {content[:200]}"
            for part in _split_into_chunks(summary, parts=3):
                await self._maybe_delay()
                yield ModelChunk(text_delta=part)
            await self._maybe_delay()
            yield ModelChunk(
                usage=TokenUsage(input_tokens=20, output_tokens=15),
                finish_reason="stop",
            )
            return

        match = _READ_FILE_PATTERN.search(content)
        if match is not None:
            matched_path = match.group(1)
            await self._maybe_delay()
            yield ModelChunk(
                tool_calls=[
                    {
                        "id": "call_fake_1",
                        "name": "read_file",
                        "arguments": {"path": matched_path},
                    }
                ],
                finish_reason="tool_calls",
            )
            return

        reply = f"Fake response to: {content}"
        for part in _split_into_chunks(reply, parts=3):
            await self._maybe_delay()
            yield ModelChunk(text_delta=part)
        await self._maybe_delay()
        yield ModelChunk(
            usage=TokenUsage(input_tokens=10, output_tokens=8),
            finish_reason="stop",
        )
