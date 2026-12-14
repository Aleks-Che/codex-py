"""Built-in agent tools and tool registry for codex-core."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from codex_core.interfaces import Tool, ToolResult

_DEFAULT_MAX_BYTES = 65_536


def _is_forbidden_relative_path(relative_path: Path) -> bool:
    """Reject access to sensitive `.git` metadata or `.env` files inside the workspace."""
    for part in relative_path.parts:
        lowered = part.lower()
        if lowered == ".git" or lowered == ".env" or lowered.startswith(".env."):
            return True
    return False


def _read_file_bytes_sync(target: Path, max_bytes: int) -> tuple[bytes, bool]:
    with target.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    if truncated:
        data = data[:max_bytes]
    return data, truncated


class ReadFileTool:
    """Safely reads UTF-8 text files inside the workspace root."""

    name: str = "read_file"
    description: str = "Read UTF-8 text content of a file inside the workspace."

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to the file to read (must stay inside workspace).",
                },
                "max_bytes": {
                    "type": "integer",
                    "description": "Maximum number of bytes to read.",
                    "default": _DEFAULT_MAX_BYTES,
                    "minimum": 1,
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        raw_path = arguments.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            return ToolResult(
                output="Invalid argument 'path': expected a non-empty string.",
                is_error=True,
            )

        raw_max_bytes = arguments.get("max_bytes", _DEFAULT_MAX_BYTES)
        if (
            isinstance(raw_max_bytes, bool)
            or not isinstance(raw_max_bytes, int)
            or raw_max_bytes <= 0
        ):
            return ToolResult(
                output="Invalid argument 'max_bytes': expected a positive integer.",
                is_error=True,
            )

        root = cwd.resolve(strict=False)
        target = (cwd / raw_path).resolve(strict=False)

        if not target.is_relative_to(root):
            return ToolResult(
                output=f"Access denied: path '{raw_path}' escapes workspace root.",
                is_error=True,
            )

        relative = target.relative_to(root)
        if _is_forbidden_relative_path(relative):
            return ToolResult(
                output=f"Access denied: reading '{raw_path}' is not permitted.",
                is_error=True,
            )

        if not target.exists():
            return ToolResult(output=f"File not found: {raw_path}", is_error=True)

        if not target.is_file():
            return ToolResult(output=f"Path is not a file: {raw_path}", is_error=True)

        try:
            raw_bytes, truncated = await asyncio.to_thread(
                _read_file_bytes_sync, target, raw_max_bytes
            )
        except OSError as exc:
            return ToolResult(output=f"Failed to read '{raw_path}': {exc}", is_error=True)

        text = raw_bytes.decode("utf-8", errors="replace")
        if truncated:
            text += f"\n...[truncated at {raw_max_bytes} bytes]"

        return ToolResult(
            output=text,
            is_error=False,
            metadata={
                "path": relative.as_posix(),
                "bytes_read": len(raw_bytes),
                "truncated": truncated,
            },
        )


class ToolRegistry:
    """Registry of built-in and dynamically registered agent tools."""

    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> None:
        """Register (or replace) a tool by its unique name."""
        self._tools[tool.name] = tool

    def get(self, name: str) -> Tool | None:
        """Look up a registered tool by name."""
        return self._tools.get(name)

    def list_schemas(self) -> list[dict[str, Any]]:
        """Return JSON schemas for all registered tools."""
        return [
            {
                "type": "function",
                "name": tool.name,
                "description": tool.description,
                "parameters": tool.json_schema(),
            }
            for tool in self._tools.values()
        ]

    @classmethod
    def default(cls) -> ToolRegistry:
        """Build a registry pre-populated with default built-in tools."""
        registry = cls()
        registry.register(ReadFileTool())
        return registry
