"""Core architectural abstractions for codex-core (implemented in Phase 1)."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from codex_protocol import (
    ApprovalDecision,
    ProtocolEvent,
    Thread,
    TokenUsage,
    Turn,
)


@dataclass(slots=True)
class ModelChunk:
    """Single streamed chunk returned by a ModelProvider."""

    text_delta: str = ""
    reasoning_delta: str = ""
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    usage: TokenUsage | None = None
    finish_reason: str | None = None
    is_heartbeat: bool = False


class ModelProvider(Protocol):
    """Abstraction over OpenAI Responses API and OpenAI-compatible endpoints."""

    name: str

    def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]: ...


@dataclass(slots=True)
class ToolResult:
    """Structured output returned by a built-in or MCP tool."""

    output: str
    is_error: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)


class Tool(Protocol):
    """Interface for built-in and dynamic agent tools."""

    name: str
    description: str

    def json_schema(self) -> dict[str, Any]: ...

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult: ...


class ApprovalGate(Protocol):
    """Evaluates whether an action requires approval and awaits a decision."""

    async def request_approval(
        self,
        *,
        thread_id: str,
        turn_id: str,
        item_id: str,
        kind: str,
        summary: str,
        details: dict[str, Any],
    ) -> ApprovalDecision: ...


class SessionStore(Protocol):
    """Persistent storage contract (SQLite index + JSONL rollouts)."""

    async def save_thread(self, thread: Thread) -> None: ...

    async def get_thread(self, thread_id: str) -> Thread | None: ...

    async def list_threads(self, *, include_archived: bool = False) -> list[Thread]: ...

    async def append_event(self, thread_id: str, event: ProtocolEvent) -> None: ...

    async def save_turn(self, turn: Turn) -> None: ...
