"""Async agent execution engine for codex-core."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import hashlib
import inspect
import json
import os
import platform
import sys
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal
from uuid import uuid4

if TYPE_CHECKING:
    from codex_core.subagents import SubagentManager
    from codex_core.workflow import LongHorizonRunner

from codex_core.checkpoints import CheckpointManager, RestoreResult
from codex_core.compaction import (
    DEFAULT_MAX_TOOL_OUTPUT_TOKENS,
    ContextCompactor,
    is_context_overflow_error,
    restore_messages_from_compaction,
    truncate_middle_out,
)
from codex_core.config_loader import load_config
from codex_core.execpolicy import ExecPolicyEngine
from codex_core.failover import (
    FailoverEvent,
    FailoverModelProvider,
    build_effective_queue,
)
from codex_core.fake_provider import FakeModelProvider
from codex_core.instructions import load_agents_instructions
from codex_core.interfaces import ApprovalGate, ModelChunk, ModelProvider, ToolResult
from codex_core.memories import redact_text
from codex_core.paths import resolve_chat_storage_root
from codex_core.providers import (
    ProviderError,
    StreamIdleTimeoutError,
    create_provider,
    is_retryable_stream_error,
)
from codex_core.rollout import JsonlRolloutStore, PruneReport
from codex_core.sandbox import SandboxUnavailableError, execute_sandboxed_command
from codex_core.security import build_sanitized_env
from codex_core.skills import (
    build_skills_index_prompt,
    discover_skills,
    load_skill_body,
    match_skills,
)
from codex_core.sqlite_index import SqliteThreadIndex, extract_body_text, extract_event_text
from codex_core.tools import ToolRegistry
from codex_core.visual_qa import CaptureVisualQATool, VisualQARunner
from codex_core.web_search import (
    WEB_SEARCH_SKILL_NAME,
    WEB_SEARCH_TOOL_NAME,
    WEB_SEARCH_TOOL_NAMES,
    WebSearchTool,
    format_web_search_detail,
    infer_web_search_action,
)
from codex_core.workflow_store import (
    RecordEvidenceTool,
    UpdatePlanTool,
    UpdateProgressTool,
    WorkflowStore,
)
from codex_protocol import (
    DEFAULT_SYSTEM_PROMPT,
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    CodexConfig,
    CollabToolCallItem,
    CommandExecutionItem,
    ContextCompactionItem,
    ErrorEvent,
    ExecDecision,
    ExternalMessage,
    FileChangeEntry,
    FileChangeItem,
    FunctionCallOutputItem,
    ImageInput,
    InputItem,
    ItemCompletedEvent,
    ItemDeltaEvent,
    ItemStartedEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    LocalImageInput,
    McpToolCallItem,
    MentionInput,
    ModelQueueEntry,
    PermissionProfile,
    PlanItem,
    ProtocolEvent,
    ReasoningEffort,
    ReasoningItem,
    SkillInput,
    TextInput,
    Thread,
    ThreadStartedEvent,
    TokenUsage,
    ToolExecutionStatus,
    Turn,
    TurnCompletedEvent,
    TurnFailedEvent,
    TurnStartedEvent,
    TurnStatus,
    UserMessageItem,
    WebSearchActionType,
    WebSearchItem,
    WorkflowConfig,
    WorkMode,
)

EventCallback = Callable[[ProtocolEvent], Awaitable[None]]
ProviderFactory = Callable[[str, CodexConfig], ModelProvider]
ToolThreadItem = (
    CommandExecutionItem
    | FileChangeItem
    | CollabToolCallItem
    | WebSearchItem
    | FunctionCallOutputItem
)

_CURRENT_THREAD_ID: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "codex_current_thread_id",
    default=None,
)
_CURRENT_WORK_MODE: contextvars.ContextVar[WorkMode | None] = contextvars.ContextVar(
    "codex_current_work_mode",
    default=None,
)
_SUBAGENT_COLLAB_TOOLS: frozenset[str] = frozenset(
    {"spawn_agent", "wait_agent", "send_input", "close_agent", "list_agents"}
)

_DEFAULT_MAX_TURN_ITERATIONS = 64
_DECLINED_TOOL_OUTPUT = "Tool execution declined by approval policy."
_PLAN_MODE_INSTRUCTION = (
    "You are in strict read-only PLAN MODE. Inspect the codebase and output a "
    "structured markdown plan without modifying files or running shell commands."
)
_REVIEW_MODE_INSTRUCTION = (
    "You are in strict read-only REVIEW MODE. Inspect the codebase and evaluate "
    "the implementation objectively without modifying files or running mutating commands."
)
_READ_ONLY_WORK_MODES: frozenset[WorkMode] = frozenset({WorkMode.PLAN, WorkMode.REVIEW})
_TERMINAL_TOOL_STATUSES: frozenset[ToolExecutionStatus] = frozenset(
    {
        ToolExecutionStatus.COMPLETED,
        ToolExecutionStatus.FAILED,
        ToolExecutionStatus.DECLINED,
        ToolExecutionStatus.UNKNOWN,
    }
)
_RECOVERABLE_CRASH_STATUSES: frozenset[ToolExecutionStatus] = frozenset(
    {
        ToolExecutionStatus.RUNNING,
        ToolExecutionStatus.AWAITING_APPROVAL,
    }
)


def _utcnow() -> datetime:
    return datetime.now(UTC)


def _normalize_workspace_key(cwd: str | Path) -> str:
    """Return an OS-normalized canonical key for per-workspace locking."""
    return os.path.normcase(os.path.realpath(cwd))


_CODEX_AGENT_GUIDANCE = DEFAULT_SYSTEM_PROMPT


def _runtime_environment_summary() -> str:
    os_name = platform.system() or sys.platform
    shell_hint = "cmd.exe / PowerShell (Windows)" if sys.platform == "win32" else "POSIX sh"
    return f"OS: {os_name} ({platform.machine() or 'unknown'}) | Shell: {shell_hint}"


def _build_system_prompt(
    cwd: str,
    instructions: str,
    *,
    system_prompt: str | None = None,
) -> str:
    """Assemble the initial system prompt with custom/default base, workspace, OS, and AGENTS.md."""
    prompt_body = (
        system_prompt.strip()
        if isinstance(system_prompt, str) and system_prompt.strip()
        else DEFAULT_SYSTEM_PROMPT
    )
    base = (
        f"{prompt_body}\n\n"
        f"Workspace: {cwd}\n"
        f"Environment: {_runtime_environment_summary()}"
    )
    stripped = instructions.strip()
    if stripped:
        return f"{base}\n\n{stripped}"
    return base


def _normalize_file_change_kind(
    raw_kind: Any,
) -> Literal["create", "modify", "delete", "rename"]:
    if raw_kind == "create":
        return "create"
    if raw_kind == "delete":
        return "delete"
    if raw_kind == "rename":
        return "rename"
    return "modify"


def _render_inputs(inputs: list[InputItem]) -> str:
    parts: list[str] = []
    for item in inputs:
        if isinstance(item, TextInput):
            parts.append(item.text)
        elif isinstance(item, MentionInput):
            parts.append(f"@{item.kind}:{item.target}")
        elif isinstance(item, SkillInput):
            suffix = f" {item.arguments}" if item.arguments else ""
            parts.append(f"${item.name}{suffix}")
        elif isinstance(item, ExternalMessage):
            parts.append(f"[{item.tool_name}] {item.content}")
        elif isinstance(item, LocalImageInput):
            parts.append(f"[localImage:{item.path}]")
        elif isinstance(item, ImageInput):
            parts.append(f"[image:{item.url}]")
    return "\n".join(parts)


def _parse_tool_arguments(raw_arguments: Any) -> tuple[dict[str, Any], str | None]:
    if isinstance(raw_arguments, dict):
        return raw_arguments, None
    if isinstance(raw_arguments, str):
        if not raw_arguments.strip():
            return {}, None
        try:
            parsed = json.loads(raw_arguments)
        except json.JSONDecodeError as exc:
            return {}, f"Invalid JSON tool arguments: {exc}"
        if not isinstance(parsed, dict):
            return {}, "Invalid tool arguments: expected a JSON object."
        return parsed, None
    return {}, "Invalid tool arguments: expected an object or JSON string."


def _extract_tool_call_fields(
    tool_call: dict[str, Any],
) -> tuple[str, str, dict[str, Any], str | None]:
    tool_call_id = str(tool_call.get("id") or f"call_{uuid4().hex[:12]}")
    tool_name = str(tool_call.get("name", ""))
    fn_obj = tool_call.get("function")
    if not tool_name and isinstance(fn_obj, dict):
        tool_name = str(fn_obj.get("name", ""))
        raw_args: Any = fn_obj.get("arguments", {})
    else:
        raw_args = tool_call.get("arguments", {})
    arguments, parse_error = _parse_tool_arguments(raw_args)
    return tool_call_id, tool_name, arguments, parse_error


def _build_tool_item(
    *,
    tool_call_id: str,
    tool_name: str,
    arguments: dict[str, Any],
    cwd: str,
) -> tuple[ToolThreadItem, str, str]:
    """Create the typed ``ThreadItem``, approval kind, and human summary for a tool call."""
    if tool_name == "run_command":
        command_val = arguments.get("command", "")
        command_str = command_val if isinstance(command_val, str) else str(command_val)
        raw_cmd_cwd = arguments.get("cwd")
        if isinstance(raw_cmd_cwd, str) and raw_cmd_cwd.strip():
            cmd_path = Path(raw_cmd_cwd)
            effective_cwd = str(cmd_path) if cmd_path.is_absolute() else str(Path(cwd) / cmd_path)
        else:
            effective_cwd = cwd
        item: ToolThreadItem = CommandExecutionItem(
            tool_call_id=tool_call_id,
            command=command_str,
            cwd=effective_cwd,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        summary = f"Run command: {command_str}" if command_str else "Run command"
        return item, "commandExecution", summary

    if tool_name in {"write_file", "apply_patch"}:
        raw_path = arguments.get("path")
        path_str = raw_path if isinstance(raw_path, str) and raw_path.strip() else ""
        initial_changes = [FileChangeEntry(path=path_str, kind="modify")] if path_str else []
        item = FileChangeItem(
            tool_call_id=tool_call_id,
            changes=initial_changes,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        action = "Write file" if tool_name == "write_file" else "Apply patch"
        summary = f"{action}: {path_str}" if path_str else action
        return item, "fileChange", summary

    if tool_name in _SUBAGENT_COLLAB_TOOLS:
        raw_child = arguments.get("child_thread_id")
        child_id = raw_child if isinstance(raw_child, str) and raw_child.strip() else None
        if tool_name == "spawn_agent":
            raw_role = arguments.get("role")
            agent_role = (
                raw_role.strip() if isinstance(raw_role, str) and raw_role.strip() else "default"
            )
            raw_prompt = arguments.get("prompt")
            prompt_str = raw_prompt if isinstance(raw_prompt, str) else ""
            summary = f"Spawn subagent ({agent_role})"
        elif tool_name == "send_input":
            agent_role = "send_input"
            raw_msg = arguments.get("message")
            prompt_str = raw_msg if isinstance(raw_msg, str) else ""
            summary = f"Send input to subagent {child_id or ''}".strip()
        elif tool_name == "wait_agent":
            agent_role = "wait_agent"
            targets = arguments.get("targets")
            if isinstance(targets, list) and targets:
                prompt_str = f"Waiting for {', '.join(str(t) for t in targets)}"
            elif child_id:
                prompt_str = f"Waiting for {child_id}"
            else:
                prompt_str = ""
            summary = "Wait for subagent(s)"
        elif tool_name == "close_agent":
            agent_role = "close_agent"
            prompt_str = f"Closing {child_id}" if child_id else ""
            summary = f"Close subagent {child_id or ''}".strip()
        else:
            agent_role = "list_agents"
            prompt_str = ""
            summary = "List subagents"

        item = CollabToolCallItem(
            tool_call_id=tool_call_id,
            agent_role=agent_role,
            child_thread_id=child_id,
            prompt=prompt_str,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        return item, "mcpToolCall", summary

    if tool_name == WEB_SEARCH_TOOL_NAME:
        ws_action = infer_web_search_action(arguments)
        raw_query = arguments.get("query")
        query_str = raw_query.strip() if isinstance(raw_query, str) else ""
        raw_queries = arguments.get("queries")
        queries_list = (
            [str(q).strip() for q in raw_queries if isinstance(q, str) and q.strip()]
            if isinstance(raw_queries, list)
            else []
        )
        raw_url = arguments.get("url")
        url_str = raw_url.strip() if isinstance(raw_url, str) and raw_url.strip() else None
        raw_pattern = arguments.get("pattern")
        pattern_str = (
            raw_pattern.strip() if isinstance(raw_pattern, str) and raw_pattern.strip() else None
        )
        detail = format_web_search_detail(
            action=ws_action,
            query=query_str,
            queries=queries_list,
            url=url_str,
            pattern=pattern_str,
        )
        item = WebSearchItem(
            tool_call_id=tool_call_id,
            execution_status=ToolExecutionStatus.PLANNED,
            action=ws_action,
            query=detail,
            queries=queries_list,
            url=url_str,
            pattern=pattern_str,
            status=ItemStatus.IN_PROGRESS,
        )
        summary = f"Web search: {detail}" if detail else "Web search"
        return item, "mcpToolCall", summary

    if tool_name == "read_file":
        raw_path = arguments.get("path")
        path_str = raw_path if isinstance(raw_path, str) and raw_path.strip() else ""
        raw_start = arguments.get("start_line")
        raw_end = arguments.get("end_line")
        start_line = (
            raw_start
            if isinstance(raw_start, int) and not isinstance(raw_start, bool) and raw_start > 0
            else None
        )
        end_line = (
            raw_end
            if isinstance(raw_end, int) and not isinstance(raw_end, bool) and raw_end > 0
            else None
        )
        item = FunctionCallOutputItem(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            output="",
            file_path=path_str or None,
            start_line=start_line,
            end_line=end_line,
            status=ItemStatus.IN_PROGRESS,
        )
        return item, "mcpToolCall", f"Read file: {path_str or tool_name}"

    item = FunctionCallOutputItem(
        tool_call_id=tool_call_id,
        tool_name=tool_name,
        output="",
        status=ItemStatus.IN_PROGRESS,
    )
    return item, "mcpToolCall", f"Execute tool: {tool_name}"


def _set_execution_status(item: ToolThreadItem, status: ToolExecutionStatus) -> None:
    if isinstance(
        item,
        CommandExecutionItem | FileChangeItem | CollabToolCallItem | WebSearchItem,
    ):
        item.execution_status = status


def _populate_completed_tool_item(
    item: ToolThreadItem,
    result: ToolResult,
    arguments: dict[str, Any],
    *,
    item_status: ItemStatus,
    exec_status: ToolExecutionStatus,
) -> None:
    item.status = item_status
    item.error = result.output if result.is_error else None
    _set_execution_status(item, exec_status)

    if isinstance(item, CommandExecutionItem):
        meta = result.metadata
        item.stdout = str(meta.get("stdout", ""))
        if "stderr" in meta:
            item.stderr = str(meta["stderr"])
        elif result.is_error:
            item.stderr = result.output
        raw_exit = meta.get("exit_code")
        if isinstance(raw_exit, int) and not isinstance(raw_exit, bool):
            item.exit_code = raw_exit
        else:
            item.exit_code = None
        item.stdout_truncated = bool(meta.get("stdout_truncated", False))
        item.stderr_truncated = bool(meta.get("stderr_truncated", False))
    elif isinstance(item, FileChangeItem):
        meta = result.metadata
        meta_path = meta.get("path")
        fallback_path = arguments.get("path")
        resolved_path = (
            meta_path
            if isinstance(meta_path, str) and meta_path
            else (fallback_path if isinstance(fallback_path, str) and fallback_path else "")
        )
        if resolved_path:
            item.changes = [
                FileChangeEntry(
                    path=resolved_path,
                    kind=_normalize_file_change_kind(meta.get("kind")),
                    diff=str(meta.get("diff", "")),
                )
            ]
    elif isinstance(item, CollabToolCallItem):
        meta = result.metadata
        raw_child = meta.get("child_thread_id")
        if isinstance(raw_child, str) and raw_child.strip():
            item.child_thread_id = raw_child.strip()
        item.result = result.output
    elif isinstance(item, WebSearchItem):
        meta = result.metadata
        raw_action = meta.get("action")
        if isinstance(raw_action, str):
            with contextlib.suppress(ValueError):
                item.action = WebSearchActionType(raw_action)
        raw_q = meta.get("query")
        if isinstance(raw_q, str) and raw_q.strip():
            item.query = raw_q.strip()
        raw_qs = meta.get("queries")
        if isinstance(raw_qs, list):
            item.queries = [str(q) for q in raw_qs if isinstance(q, str) and q.strip()]
        raw_u = meta.get("url")
        if isinstance(raw_u, str) and raw_u.strip():
            item.url = raw_u.strip()
        raw_pat = meta.get("pattern")
        if isinstance(raw_pat, str) and raw_pat.strip():
            item.pattern = raw_pat.strip()
        raw_results = meta.get("results")
        if isinstance(raw_results, list):
            item.results = [r for r in raw_results if isinstance(r, dict)]
        item.output = result.output
    elif isinstance(item, FunctionCallOutputItem):
        item.output = result.output
        if item.tool_name == "read_file":
            meta_path = result.metadata.get("path")
            if isinstance(meta_path, str) and meta_path.strip():
                item.file_path = meta_path.strip()
    else:
        item.output = result.output


def _format_replayed_command_output(item: CommandExecutionItem) -> str:
    lines = [f"exit_code: {item.exit_code}"]
    if item.stdout:
        lines.append(f"stdout:\n{item.stdout}")
    if item.stderr:
        lines.append(f"stderr:\n{item.stderr}")
    return "\n".join(lines)


def _format_replayed_file_change_output(item: FileChangeItem) -> str:
    if not item.changes:
        return "File change completed."
    return "\n".join(f"{entry.kind}: {entry.path}" for entry in item.changes)


def _extract_item_tool_call_id(item: Any) -> str | None:
    if isinstance(
        item,
        CommandExecutionItem
        | FileChangeItem
        | FunctionCallOutputItem
        | McpToolCallItem
        | CollabToolCallItem
        | WebSearchItem,
    ):
        return item.tool_call_id
    return None


def _extract_item_tool_name(item: Any) -> str:
    if isinstance(item, CommandExecutionItem):
        return "run_command"
    if isinstance(item, FileChangeItem):
        return "write_file"
    if isinstance(item, FunctionCallOutputItem):
        return item.tool_name
    if isinstance(item, McpToolCallItem):
        return item.tool
    if isinstance(item, WebSearchItem):
        return WEB_SEARCH_TOOL_NAME
    if isinstance(item, CollabToolCallItem):
        if item.agent_role in {"wait_agent", "send_input", "close_agent", "list_agents"}:
            return item.agent_role
        return "spawn_agent"
    return "unknown_tool"


def _map_item_status_to_exec_status(status: ItemStatus) -> ToolExecutionStatus:
    if status == ItemStatus.COMPLETED:
        return ToolExecutionStatus.COMPLETED
    if status == ItemStatus.FAILED:
        return ToolExecutionStatus.FAILED
    if status == ItemStatus.DECLINED:
        return ToolExecutionStatus.DECLINED
    if status == ItemStatus.UNKNOWN:
        return ToolExecutionStatus.UNKNOWN
    return ToolExecutionStatus.RUNNING


def _unknown_tool_notice(tool_call_id: str, tool_name: str) -> str:
    return (
        f"[CRASH RECOVERY NOTICE] Tool call '{tool_call_id}' ({tool_name}) was interrupted "
        "before completion and its execution outcome is UNKNOWN. Do NOT silently re-execute "
        "this tool call; verify external state or ask the user first."
    )


def _inject_system_instruction(
    messages: list[dict[str, Any]],
    instruction: str,
) -> list[dict[str, Any]]:
    instruction_msg: dict[str, Any] = {
        "role": "system",
        "content": instruction,
    }
    if messages and messages[0].get("role") == "system":
        return [messages[0], instruction_msg, *messages[1:]]
    return [instruction_msg, *messages]


def _inject_output_schema_instruction(
    messages: list[dict[str, Any]],
    output_schema: dict[str, Any],
) -> list[dict[str, Any]]:
    schema_json = json.dumps(output_schema, sort_keys=True)
    return _inject_system_instruction(
        messages,
        (
            "You MUST respond ONLY with valid JSON conforming to the following JSON Schema "
            f"(no markdown code fences or extra text):\n{schema_json}"
        ),
    )


def _validate_output_schema(final_response: str, output_schema: dict[str, Any]) -> None:
    raw = final_response.strip()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"Final response is not valid JSON required by output_schema: {exc}"
        ) from exc

    expected_type = output_schema.get("type")
    if expected_type == "object":
        if not isinstance(parsed, dict):
            raise ValueError("Final JSON response does not match output_schema type 'object'")
        required = output_schema.get("required")
        if isinstance(required, list):
            missing = [key for key in required if isinstance(key, str) and key not in parsed]
            if missing:
                raise ValueError(
                    f"Final JSON response missing required output_schema fields: "
                    f"{', '.join(missing)}"
                )
    elif expected_type == "array" and not isinstance(parsed, list):
        raise ValueError("Final JSON response does not match output_schema type 'array'")


_CONTINUATION_PHRASES: frozenset[str] = frozenset(
    {
        "continue",
        "go",
        "go on",
        "keep going",
        "resume",
        "proceed",
        "next",
        "more",
        "ok",
        "okay",
        "yes",
        "yep",
        "do it",
        "продолжай",
        "продолжи",
        "продолжить",
        "продолжаем",
        "дальше",
        "далее",
        "давай",
        "давай дальше",
        "поехали",
        "ок",
        "окей",
        "хорошо",
        "ладно",
        "да",
    }
)


def _normalize_prompt_key(text: str) -> str:
    return " ".join(text.strip().lower().split())


def _is_continuation_text(text: str) -> bool:
    cleaned = _normalize_prompt_key(text).strip(".!?,;…\"'")
    return cleaned in _CONTINUATION_PHRASES


def _is_empty_resume_inputs(inputs: list[InputItem], rendered_text: str) -> bool:
    return not inputs or (
        not rendered_text.strip() and all(isinstance(inp, TextInput) for inp in inputs)
    )


async def _return_existing_turn(turn: Turn) -> Turn:
    return turn


async def _iter_with_idle_timeout(
    stream: AsyncIterator[ModelChunk],
    *,
    idle_timeout_seconds: float,
    provider_name: str,
) -> AsyncIterator[ModelChunk]:
    """Yield chunks from ``stream``, aborting with ``StreamIdleTimeoutError`` if silent too long.

    Mirrors official Codex ``process_sse_with_treatment`` (``codex-api/src/sse/responses.rs``):
    every chunk read resets the idle deadline, so healthy long-running turns never time out while
    a stalled/half-open stream is detected promptly.
    """
    iterator = aiter(stream)
    try:
        while True:
            try:
                chunk = await asyncio.wait_for(
                    anext(iterator),
                    timeout=idle_timeout_seconds,
                )
            except StopAsyncIteration:
                return
            except TimeoutError as exc:
                raise StreamIdleTimeoutError(idle_timeout_seconds, provider_name) from exc
            yield chunk
    finally:
        aclose = getattr(iterator, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(aclose(), timeout=2.0)


class CodexEngine:
    """Core async turn execution loop with durable JSONL event emission."""

    def __init__(
        self,
        provider: ModelProvider | None = None,
        store: JsonlRolloutStore | None = None,
        tools: ToolRegistry | None = None,
        config: CodexConfig | None = None,
        approval_gate: ApprovalGate | None = None,
        provider_factory: Callable[[str, CodexConfig], ModelProvider] | None = None,
        index: SqliteThreadIndex | None = None,
        execpolicy: ExecPolicyEngine | None = None,
        enable_subagents: bool = True,
        stream_retry_base_delay: float = 1.0,
        workflow_store: WorkflowStore | None = None,
        checkpoint_manager: CheckpointManager | None = None,
        visual_qa: VisualQARunner | None = None,
    ) -> None:
        self._explicit_provider: ModelProvider | None = provider
        self._has_custom_provider_factory: bool = provider_factory is not None
        self._provider_factory: ProviderFactory = provider_factory or create_provider
        self._explicit_store: bool = store is not None
        self._explicit_index: bool = index is not None
        self._explicit_workflow_store: bool = workflow_store is not None
        self._explicit_config: CodexConfig | None = config
        self._config: CodexConfig = config if config is not None else CodexConfig()

        storage_root = resolve_chat_storage_root(self._config)
        self._store: JsonlRolloutStore = (
            store
            if store is not None
            else JsonlRolloutStore(sessions_dir=storage_root / "sessions")
        )
        self._index: SqliteThreadIndex | None = (
            index
            if index is not None
            else (
                SqliteThreadIndex(db_path=storage_root / "state.sqlite")
                if store is None
                else None
            )
        )
        self._compactor: ContextCompactor = ContextCompactor()
        self._tools: ToolRegistry = (
            tools
            if tools is not None
            else ToolRegistry.default(
                config=self._config,
                config_provider=self._current_effective_config,
            )
        )
        self._approval_gate: ApprovalGate | None = approval_gate
        self._execpolicy: ExecPolicyEngine | None = execpolicy
        self._stream_retry_base_delay: float = max(0.0, float(stream_retry_base_delay))

        sessions_dir = getattr(store, "sessions_dir", None) if store is not None else None
        if workflow_store is not None:
            self._workflow_store: WorkflowStore = workflow_store
        elif isinstance(sessions_dir, Path):
            self._workflow_store = WorkflowStore(sessions_dir.parent / "workflows")
        else:
            self._workflow_store = WorkflowStore(storage_root / "workflows")

        self._checkpoint_manager: CheckpointManager | None = checkpoint_manager
        self._checkpoints_root: Path | None = (
            sessions_dir.parent / "checkpoints" if isinstance(sessions_dir, Path) else None
        )
        self._workspace_checkpoint_managers: dict[str, CheckpointManager] = {}

        self._visual_qa: VisualQARunner = (
            visual_qa
            if visual_qa is not None
            else VisualQARunner(
                self._workflow_store.root_dir,
                config=self._config,
                config_provider=self._current_effective_config,
            )
        )

        self._seq: dict[str, int] = {}
        self._active_turns: dict[tuple[str, str], asyncio.Task[Turn]] = {}
        self._active_turn_meta: dict[
            tuple[str, str], tuple[Thread, Turn, EventCallback | None]
        ] = {}
        self._interrupt_pending_turns: set[tuple[str, str]] = set()
        self._turn_event_subscribers: dict[tuple[str, str], list[EventCallback]] = {}
        self._pending_steers: dict[tuple[str, str], list[list[InputItem]]] = {}
        self._idempotency: dict[tuple[str, str], Turn] = {}
        self._thread_turn_start_locks: dict[str, asyncio.Lock] = {}
        self._pending_turn_threads: dict[str, int] = {}
        self._thread_messages: dict[str, list[dict[str, Any]]] = {}
        self._thread_last_usage: dict[str, tuple[int, int]] = {}
        self._thread_body_parts: dict[str, list[str]] = {}
        self._thread_open_task_id: dict[str, str] = {}
        self._thread_last_task_id: dict[str, str] = {}
        self._thread_open_task_prompt: dict[str, str] = {}
        self._thread_task_state_loaded: set[str] = set()

        self._thread_configs: dict[str, CodexConfig] = {}
        self._thread_attachment_read_roots: dict[str, list[str]] = {}
        self._thread_instructions: dict[str, str] = {}
        self._thread_providers: dict[str, ModelProvider] = {}
        self._thread_approval_policies: dict[str, ApprovalPolicy] = {}
        self._workspace_locks: dict[str, asyncio.Lock] = {}
        self._thread_emit_locks: dict[str, asyncio.Lock] = {}
        self._subagent_depths: dict[str, int] = {}
        self._subagents: SubagentManager | None = None
        self._workflow_runner: LongHorizonRunner | None = None
        self._global_event_listener: EventCallback | None = None

        for workflow_tool in (
            UpdatePlanTool(self._workflow_store, _CURRENT_THREAD_ID.get),
            UpdateProgressTool(self._workflow_store, _CURRENT_THREAD_ID.get),
            RecordEvidenceTool(self._workflow_store, _CURRENT_THREAD_ID.get),
            CaptureVisualQATool(self._visual_qa, _CURRENT_THREAD_ID.get),
        ):
            if self._tools.get(workflow_tool.name) is None:
                self._tools.register(workflow_tool)

        if self._tools.get(WEB_SEARCH_TOOL_NAME) is None:
            self._tools.register(WebSearchTool())

        if enable_subagents:
            from codex_core.subagents import (
                CloseAgentTool,
                ListAgentsTool,
                SendInputTool,
                SpawnAgentTool,
                SubagentManager,
                WaitAgentTool,
            )

            self._subagents = SubagentManager(self, max_concurrent=None)
            for subagent_tool in (
                SpawnAgentTool(
                    self._subagents,
                    _CURRENT_THREAD_ID.get,
                    parent_work_mode_getter=self._get_current_work_mode,
                ),
                WaitAgentTool(self._subagents, _CURRENT_THREAD_ID.get),
                SendInputTool(
                    self._subagents,
                    _CURRENT_THREAD_ID.get,
                    parent_work_mode_getter=self._get_current_work_mode,
                ),
                CloseAgentTool(self._subagents, _CURRENT_THREAD_ID.get),
                ListAgentsTool(self._subagents, _CURRENT_THREAD_ID.get),
            ):
                if self._tools.get(subagent_tool.name) is None:
                    self._tools.register(subagent_tool)

    @property
    def workflow_store(self) -> WorkflowStore:
        """Return the durable file-backed workflow store for long-horizon tasks."""
        return self._workflow_store

    @property
    def workflow_runner(self) -> LongHorizonRunner:
        """Return the lazily created ``LongHorizonRunner`` for ``WorkMode.WORKFLOW``."""
        if self._workflow_runner is None:
            from codex_core.workflow import LongHorizonRunner

            self._workflow_runner = LongHorizonRunner(self, store=self._workflow_store)
        return self._workflow_runner

    @property
    def checkpoint_manager(self) -> CheckpointManager | None:
        """Return the explicitly configured ``CheckpointManager``, if provided."""
        return self._checkpoint_manager

    @property
    def visual_qa(self) -> VisualQARunner:
        """Return the visual/E2E QA runner backing ``capture_visual_qa``."""
        return self._visual_qa

    @property
    def subagents(self) -> SubagentManager | None:
        """Return the engine's built-in ``SubagentManager``, if enabled."""
        return self._subagents

    @property
    def provider(self) -> ModelProvider | None:
        return self._explicit_provider

    @property
    def store(self) -> JsonlRolloutStore:
        return self._store

    @property
    def index(self) -> SqliteThreadIndex | None:
        return self._index

    @property
    def tools(self) -> ToolRegistry:
        return self._tools

    @property
    def config(self) -> CodexConfig:
        if self._explicit_config is not None:
            return self._explicit_config
        return load_config().config

    def update_config(self, config: CodexConfig) -> None:
        """Update active configuration, sync tools/visual QA, and invalidate cached providers."""
        prev_policy = self._config.approval_policy
        copied = config.model_copy(deep=True)
        self._explicit_config = copied
        self._config = copied
        for thread_id in list(self._thread_configs):
            self._thread_configs[thread_id] = copied.model_copy(deep=True)
        if copied.approval_policy != prev_policy:
            for thread_id, cur_policy in list(self._thread_approval_policies.items()):
                if cur_policy == prev_policy:
                    self._thread_approval_policies[thread_id] = copied.approval_policy
        self._thread_providers.clear()
        self._tools.update_config(copied)
        self._visual_qa.update_config(copied)

        if not self._explicit_store:
            new_root = resolve_chat_storage_root(copied)
            current_root = self._store.sessions_dir.parent
            if new_root != current_root:
                self._store = JsonlRolloutStore(sessions_dir=new_root / "sessions")
                if not self._explicit_index and self._index is not None:
                    self._index = SqliteThreadIndex(db_path=new_root / "state.sqlite")
                if not self._explicit_workflow_store:
                    self._workflow_store = WorkflowStore(new_root / "workflows")
                    self._workflow_runner = None
                self._seq.clear()
                self._thread_messages.clear()
                self._thread_body_parts.clear()
                self._thread_task_state_loaded.clear()
                self._thread_open_task_id.clear()
                self._thread_last_task_id.clear()
                self._thread_open_task_prompt.clear()

    def update_permission_roots(
        self,
        *,
        sandbox_extra_readable_roots: list[str],
        sandbox_extra_writable_roots: list[str],
        permissions: dict[str, PermissionProfile] | None = None,
        updated_profile_name: str | None = None,
    ) -> None:
        """Update only permission roots/profiles without overriding per-thread security modes.

        Preserves ``self._explicit_config`` (leaving it ``None`` when unset so per-CWD
        config loading continues working), retains each cached thread's own
        ``sandbox_mode``, ``default_permissions``, ``execution_trust_mode``, ``model``,
        ``provider``, and preserves thread-private permission profiles (such as
        ``__codex_subagent_readonly__``) across unrelated grants/revokes.
        """
        readable = list(sandbox_extra_readable_roots)
        writable = list(sandbox_extra_writable_roots)
        target_profile = (
            updated_profile_name.strip()
            if isinstance(updated_profile_name, str) and updated_profile_name.strip()
            else None
        )

        def _apply_roots(cfg: CodexConfig) -> CodexConfig:
            update: dict[str, Any] = {
                "sandbox_extra_readable_roots": list(readable),
                "sandbox_extra_writable_roots": list(writable),
            }
            if permissions is not None:
                if target_profile is not None:
                    next_permissions = {
                        name: prof.model_copy(deep=True)
                        for name, prof in cfg.permissions.items()
                    }
                    if target_profile in permissions:
                        next_permissions[target_profile] = permissions[target_profile].model_copy(
                            deep=True
                        )
                    else:
                        next_permissions.pop(target_profile, None)
                    update["permissions"] = next_permissions
                else:
                    next_permissions = {
                        name: prof.model_copy(deep=True)
                        for name, prof in permissions.items()
                    }
                    for name, prof in cfg.permissions.items():
                        if name not in next_permissions and (
                            name.startswith("__codex_")
                            or (
                                cfg.default_permissions is not None
                                and name == cfg.default_permissions
                            )
                        ):
                            next_permissions[name] = prof.model_copy(deep=True)
                    update["permissions"] = next_permissions
            return cfg.model_copy(update=update, deep=True)

        self._config = _apply_roots(self._config)
        if self._explicit_config is not None:
            self._explicit_config = _apply_roots(self._explicit_config)
        for thread_id, thread_cfg in list(self._thread_configs.items()):
            self._thread_configs[thread_id] = _apply_roots(thread_cfg)
        self._tools.update_config(self._config)
        self._visual_qa.update_config(self._config)

    def _current_effective_config(self) -> CodexConfig:
        """Resolve the active thread config if inside a turn, otherwise the engine config."""
        current_tid = _CURRENT_THREAD_ID.get()
        if current_tid is not None:
            thread_cfg = self._thread_configs.get(current_tid)
            if thread_cfg is not None:
                return thread_cfg
        return self._config

    def _get_current_work_mode(self) -> WorkMode | None:
        """Resolve the active ``WorkMode`` for the currently executing thread."""
        mode = _CURRENT_WORK_MODE.get()
        if mode is not None:
            return mode
        current_tid = _CURRENT_THREAD_ID.get()
        if current_tid is None:
            return None
        fallback_mode: WorkMode | None = None
        for key, meta in self._active_turn_meta.items():
            if key[0] != current_tid:
                continue
            turn_mode = meta[1].mode
            if turn_mode in _READ_ONLY_WORK_MODES:
                return turn_mode
            fallback_mode = turn_mode
        return fallback_mode

    @property
    def approval_gate(self) -> ApprovalGate | None:
        return self._approval_gate

    def set_approval_gate(self, approval_gate: ApprovalGate | None) -> None:
        """Attach or replace the engine's ``ApprovalGate``."""
        self._approval_gate = approval_gate

    async def shutdown_workflows(self, *, timeout: float = 5.0) -> None:
        """Cancel and await any active background workflow tasks without creating a runner."""
        if self._workflow_runner is not None:
            await self._workflow_runner.shutdown(timeout=timeout)

    async def _save_thread_and_sync_seq(self, thread: Thread) -> None:
        """Persist thread metadata and sync ``_seq`` with any durable metadata event."""
        await self._store.save_thread(thread)
        self._seq[thread.id] = max(self._seq.get(thread.id, 0), thread.last_seq)

    @property
    def execpolicy(self) -> ExecPolicyEngine | None:
        return self._execpolicy

    def set_global_event_listener(self, listener: EventCallback | None) -> None:
        """Attach an optional fallback event listener for background/subagent threads."""
        self._global_event_listener = listener

    async def notify_global_listener(self, event: ProtocolEvent) -> None:
        """Forward an external/lifecycle event to the global listener, if attached."""
        if self._global_event_listener is not None:
            await self._global_event_listener(event)

    def _next_seq(self, thread_id: str) -> int:
        current = self._seq.get(thread_id, 0) + 1
        self._seq[thread_id] = current
        return current

    def _get_workspace_lock(self, cwd: str) -> asyncio.Lock:
        norm_cwd = _normalize_workspace_key(cwd)
        lock = self._workspace_locks.get(norm_cwd)
        if lock is None:
            lock = asyncio.Lock()
            self._workspace_locks[norm_cwd] = lock
        return lock

    def _load_thread_config_for_cwd(self, cwd: str) -> CodexConfig:
        if self._explicit_config is not None:
            return self._explicit_config.model_copy(deep=True)
        return load_config(cwd=Path(cwd)).config

    def _load_instructions_for_cwd(self, cwd: str, cfg: CodexConfig) -> str:
        if cfg.project_root_markers != [".git"]:
            loaded = load_agents_instructions(
                cwd=Path(cwd),
                root_markers=cfg.project_root_markers,
                max_bytes=cfg.project_doc_max_bytes,
            )
        else:
            loaded = load_agents_instructions(
                cwd=Path(cwd),
                max_bytes=cfg.project_doc_max_bytes,
            )
        return loaded.text

    def _resolve_thread_config(self, thread: Thread) -> CodexConfig:
        cfg = self._thread_configs.get(thread.id)
        if cfg is None:
            cfg = self._load_thread_config_for_cwd(thread.cwd)
            self._thread_configs[thread.id] = cfg
        return cfg

    def _apply_attachment_read_grants(
        self,
        thread: Thread,
        cfg: CodexConfig,
        inputs: Sequence[InputItem],
    ) -> CodexConfig:
        """Grant read-only access to exact files explicitly attached by the user."""
        granted = self._thread_attachment_read_roots.setdefault(thread.id, [])
        for item in inputs:
            if (
                not isinstance(item, MentionInput)
                or item.kind != "file"
                or not item.target.strip()
            ):
                continue
            candidate = Path(item.target).expanduser()
            if not candidate.is_absolute():
                candidate = Path(thread.cwd) / candidate
            try:
                resolved = Path(os.path.realpath(candidate))
                if not resolved.is_file():
                    continue
            except OSError:
                continue
            resolved_str = str(resolved)
            if all(
                os.path.normcase(existing) != os.path.normcase(resolved_str)
                for existing in granted
            ):
                granted.append(resolved_str)

        if not granted:
            return cfg
        readable = list(cfg.sandbox_extra_readable_roots)
        for root in granted:
            if all(
                os.path.normcase(existing) != os.path.normcase(root) for existing in readable
            ):
                readable.append(root)
        if readable == cfg.sandbox_extra_readable_roots:
            return cfg
        updated = cfg.model_copy(
            update={"sandbox_extra_readable_roots": readable},
            deep=True,
        )
        self._thread_configs[thread.id] = updated
        return updated

    def _resolve_thread_instructions(self, thread: Thread, cfg: CodexConfig) -> str:
        instructions = self._thread_instructions.get(thread.id)
        if instructions is None:
            instructions = self._load_instructions_for_cwd(thread.cwd, cfg)
            self._thread_instructions[thread.id] = instructions
        return instructions

    def _resolve_thread_approval_policy(self, thread: Thread, cfg: CodexConfig) -> ApprovalPolicy:
        policy = self._thread_approval_policies.get(thread.id)
        if policy is None:
            policy = cfg.approval_policy
            self._thread_approval_policies[thread.id] = policy
        return policy

    def resolve_provider_for_queue(
        self,
        thread: Thread,
        cfg: CodexConfig,
        *,
        primary_provider: str,
        primary_model: str,
        primary_effort: ReasoningEffort | None = None,
        queue: Sequence[ModelQueueEntry] | None = None,
        on_event: EventCallback | None = None,
        turn_id: str | None = None,
        on_failover: Callable[[FailoverEvent], Awaitable[None] | None] | None = None,
    ) -> tuple[ModelProvider, str, ReasoningEffort | None]:
        """Resolve a single or failover ``ModelProvider`` for a prioritized model queue."""
        if self._explicit_provider is not None and not self._has_custom_provider_factory:
            return self._explicit_provider, primary_model, primary_effort

        fallback_queue = queue if queue is not None else cfg.model_failover_queue
        effective = build_effective_queue(
            primary_provider,
            primary_model,
            primary_effort,
            fallback_queue,
        )

        if len(effective) > 1:
            async def _on_failover(ev: FailoverEvent) -> None:
                await self._emit(
                    thread,
                    ErrorEvent(
                        code="model_failover",
                        thread_id=thread.id,
                        turn_id=turn_id,
                        recoverable=True,
                        message=(
                            f"Failover: {ev.from_provider}/{ev.from_model} -> "
                            f"{ev.to_provider}/{ev.to_model} ({ev.reason})"
                        ),
                    ),
                    on_event=on_event,
                )
                if on_failover is not None:
                    res = on_failover(ev)
                    if inspect.isawaitable(res):
                        await res

            failover_provider = FailoverModelProvider(
                effective,
                config=cfg,
                provider_factory=self._provider_factory,
                on_failover=_on_failover,
            )
            return (
                failover_provider,
                failover_provider.active_model_name,
                failover_provider.active_entry.reasoning_effort,
            )

        target_provider = effective[0].provider if effective else primary_provider
        target_model = effective[0].model if effective else primary_model
        target_effort = effective[0].reasoning_effort if effective else primary_effort

        if target_provider == thread.provider:
            cached = self._thread_providers.get(thread.id)
            if cached is None or isinstance(cached, FailoverModelProvider):
                cached = self._provider_factory(target_provider, cfg)
                self._thread_providers[thread.id] = cached
            return cached, target_model, target_effort

        return self._provider_factory(target_provider, cfg), target_model, target_effort

    def _resolve_thread_provider(
        self,
        thread: Thread,
        cfg: CodexConfig,
        *,
        on_event: EventCallback | None = None,
    ) -> ModelProvider:
        provider, _model, _effort = self.resolve_provider_for_queue(
            thread,
            cfg,
            primary_provider=thread.provider,
            primary_model=thread.model,
            primary_effort=thread.reasoning_effort,
            on_event=on_event,
        )
        return provider

    def _load_moim_context(self, thread_id: str) -> str:
        """Load compaction-safe ``<workflow-context>`` for ``thread_id``, if any exists."""
        try:
            return self._workflow_store.build_moim_context(thread_id)
        except (OSError, ValueError):
            return ""

    def _resolve_checkpoint_manager(self, cwd: str | Path) -> CheckpointManager:
        if self._checkpoint_manager is not None:
            cp_root = getattr(self._checkpoint_manager, "workspace_root", None)
            if cp_root is None or _normalize_workspace_key(cp_root) == _normalize_workspace_key(
                cwd
            ):
                return self._checkpoint_manager

        norm_cwd = _normalize_workspace_key(cwd)
        cached = self._workspace_checkpoint_managers.get(norm_cwd)
        if cached is not None:
            return cached

        ws_path = Path(cwd).resolve()
        storage_dir: Path | None = None
        if self._checkpoints_root is not None:
            ws_key = hashlib.sha256(str(ws_path).encode("utf-8")).hexdigest()[:16]
            storage_dir = self._checkpoints_root / ws_key
        manager = CheckpointManager(ws_path, storage_dir=storage_dir)
        self._workspace_checkpoint_managers[norm_cwd] = manager
        return manager

    async def create_checkpoint(self, thread_id: str, *, label: str = "") -> str | None:
        """Create a filesystem workspace checkpoint for ``thread_id`` safely."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")
        cwd_path = Path(thread.cwd)
        if not cwd_path.is_dir():
            return None
        try:
            manager = self._resolve_checkpoint_manager(cwd_path)
            record = await asyncio.to_thread(manager.create_checkpoint, label)
            return record.id
        except (OSError, ValueError):
            return None

    async def restore_checkpoint(
        self,
        thread_id: str,
        checkpoint_id: str,
        *,
        force: bool = False,
    ) -> RestoreResult:
        """Restore workspace files for ``thread_id`` to ``checkpoint_id``."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")
        workspace_lock = self._get_workspace_lock(thread.cwd)
        async with workspace_lock:
            manager = self._resolve_checkpoint_manager(thread.cwd)
            return await asyncio.to_thread(
                manager.restore_checkpoint,
                checkpoint_id,
                force=force,
            )

    def _record_event_body_text(self, thread_id: str, event: ProtocolEvent) -> None:
        chunk = redact_text(extract_event_text(event).strip())
        if not chunk:
            return
        parts = self._thread_body_parts.setdefault(thread_id, [])
        if not parts or parts[-1] != chunk:
            parts.append(chunk)

    async def _sync_index(self, thread: Thread, *, body_text: str | None = None) -> None:
        if self._index is None or thread.ephemeral:
            return
        if body_text is not None:
            resolved_body = redact_text(body_text)
        elif thread.id in self._thread_body_parts:
            resolved_body = redact_text("\n".join(self._thread_body_parts[thread.id]))
        else:
            events = await self._store.read_events(thread.id, after_seq=0)
            resolved_body = redact_text(extract_body_text(events))
            self._thread_body_parts[thread.id] = [resolved_body] if resolved_body else []
        await self._index.upsert_thread(thread, body_text=resolved_body)

    async def _emit(
        self,
        thread: Thread,
        event: ProtocolEvent,
        *,
        fsync: bool = False,
        on_event: EventCallback | None = None,
    ) -> ProtocolEvent:
        emit_lock = self._thread_emit_locks.setdefault(thread.id, asyncio.Lock())
        async with emit_lock:
            seq = self._next_seq(thread.id)
            stamped = event.model_copy(update={"seq": seq})
            thread.last_seq = seq
            thread.updated_at = stamped.timestamp
            self._record_event_body_text(thread.id, stamped)
            if not thread.ephemeral:
                await self._store.append_event(thread.id, stamped, fsync=fsync)
            await self._save_thread_and_sync_seq(thread)
            if (
                not thread.ephemeral
                and self._index is not None
                and (
                    fsync
                    or isinstance(
                        stamped,
                        ThreadStartedEvent
                        | TurnCompletedEvent
                        | TurnFailedEvent
                        | ItemCompletedEvent,
                    )
                )
            ):
                await self._sync_index(thread)
            if on_event is not None:
                await on_event(stamped)
            elif not thread.ephemeral and self._global_event_listener is not None:
                await self._global_event_listener(stamped)
            return stamped

    async def emit_thread_event(
        self,
        thread_id: str,
        event: ProtocolEvent,
        *,
        fsync: bool = True,
        on_event: EventCallback | None = None,
    ) -> ProtocolEvent:
        """Assign monotonic ``seq``, persist to rollout, and emit an external thread event."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            if on_event is not None:
                await on_event(event)
            return event
        return await self._emit(thread, event, fsync=fsync, on_event=on_event)

    async def start_thread(
        self,
        *,
        cwd: str,
        model: str | None = None,
        provider: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        title: str = "New thread",
        worktree_path: str | None = None,
        parent_thread_id: str | None = None,
        subagent_role: str | None = None,
        ephemeral: bool = False,
        approval_policy: ApprovalPolicy | None = None,
        on_event: EventCallback | None = None,
    ) -> Thread:
        """Create a new thread, persist ``ThreadStartedEvent(seq=1)``, and return it."""
        effective_cwd = worktree_path or cwd
        cfg = self._load_thread_config_for_cwd(effective_cwd)
        instructions = self._load_instructions_for_cwd(effective_cwd, cfg)

        resolved_provider = provider or (
            self._explicit_provider.name
            if self._explicit_provider is not None
            else cfg.model_provider
        )
        resolved_model = model or cfg.model
        resolved_approval_policy = (
            approval_policy if approval_policy is not None else cfg.approval_policy
        )

        thread = Thread(
            cwd=effective_cwd,
            model=resolved_model,
            provider=resolved_provider,
            reasoning_effort=reasoning_effort,
            title=title,
            worktree_path=worktree_path,
            parent_thread_id=parent_thread_id,
            subagent_role=subagent_role,
            ephemeral=ephemeral,
            last_seq=1,
        )
        self._seq[thread.id] = 1
        self._thread_configs[thread.id] = cfg
        self._thread_instructions[thread.id] = instructions
        self._thread_approval_policies[thread.id] = resolved_approval_policy
        if self._explicit_provider is not None:
            self._thread_providers[thread.id] = self._explicit_provider
        self._thread_messages[thread.id] = [
            {
                "role": "system",
                "content": _build_system_prompt(
                    effective_cwd,
                    instructions,
                    system_prompt=cfg.effective_system_prompt(),
                ),
            }
        ]
        self._thread_body_parts[thread.id] = []

        event = ThreadStartedEvent(seq=1, thread=thread.model_copy(deep=True))
        if not ephemeral:
            await self._store.append_event(thread.id, event, fsync=True)
        await self._save_thread_and_sync_seq(thread)
        if not ephemeral:
            await self._sync_index(thread, body_text="")
        if on_event is not None:
            await on_event(event)
        elif not ephemeral and self._global_event_listener is not None:
            await self._global_event_listener(event)
        return thread

    async def get_thread(self, thread_id: str) -> Thread | None:
        """Fetch thread metadata from the backing rollout store."""
        return await self._store.get_thread(thread_id)

    async def list_threads(
        self,
        *,
        include_archived: bool = False,
        query: str | None = None,
        limit: int = 50,
    ) -> list[Thread]:
        """List threads from the SQLite FTS5 index when configured, or fall back to rollouts."""
        if self._index is not None:
            return await self._index.list_threads(
                include_archived=include_archived,
                query=query,
                limit=limit,
            )

        threads = await self._store.list_threads(include_archived=include_archived)
        cleaned_query = query.strip().lower() if query is not None else ""
        if cleaned_query:
            filtered: list[Thread] = []
            for thread in threads:
                if (
                    cleaned_query in thread.title.lower()
                    or cleaned_query in thread.cwd.lower()
                ):
                    filtered.append(thread)
                    continue
                events = await self._store.read_events(thread.id, after_seq=0)
                if cleaned_query in extract_body_text(events).lower():
                    filtered.append(thread)
            threads = filtered
        return threads[: max(1, limit)]

    async def read_events(
        self,
        thread_id: str,
        *,
        after_seq: int = 0,
    ) -> list[ProtocolEvent]:
        """Read persisted events for ``thread_id`` strictly after ``after_seq``."""
        return await self._store.read_events(thread_id, after_seq=after_seq)

    async def recover_thread(
        self,
        thread_id: str,
        *,
        on_event: EventCallback | None = None,
    ) -> tuple[Thread, list[str]]:
        """Scan rollout events for crash-interrupted tool calls and mark them ``UNKNOWN``."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        events = await self._store.read_events(thread_id, after_seq=0)
        max_ev_seq = max((ev.seq for ev in events), default=0)
        self._seq[thread_id] = max(self._seq.get(thread_id, 0), thread.last_seq, max_ev_seq)
        thread.last_seq = self._seq[thread_id]

        # Track tool_call_id -> (item_id, turn_id, last_execution_status)
        tool_states: dict[str, tuple[str, str, ToolExecutionStatus]] = {}
        completed_item_tool_call_ids: set[str] = set()
        for ev in events:
            if isinstance(ev, ItemStartedEvent):
                tc_id = _extract_item_tool_call_id(ev.item)
                if tc_id is not None:
                    if isinstance(
                        ev.item,
                        CommandExecutionItem
                        | FileChangeItem
                        | McpToolCallItem
                        | CollabToolCallItem
                        | WebSearchItem,
                    ):
                        init_status = ev.item.execution_status
                    else:
                        init_status = ToolExecutionStatus.PLANNED
                    tool_states[tc_id] = (ev.item.id, ev.turn_id, init_status)
            elif isinstance(ev, ItemStatusChangedEvent):
                tool_states[ev.tool_call_id] = (ev.item_id, ev.turn_id, ev.execution_status)
            elif isinstance(ev, ItemCompletedEvent):
                tc_id = _extract_item_tool_call_id(ev.item)
                if tc_id is not None:
                    completed_item_tool_call_ids.add(tc_id)
                    if isinstance(
                        ev.item,
                        CommandExecutionItem
                        | FileChangeItem
                        | McpToolCallItem
                        | CollabToolCallItem
                        | WebSearchItem,
                    ):
                        completed_exec = ev.item.execution_status
                        if completed_exec not in _TERMINAL_TOOL_STATUSES:
                            completed_exec = _map_item_status_to_exec_status(ev.item.status)
                    else:
                        completed_exec = _map_item_status_to_exec_status(ev.item.status)
                    tool_states[tc_id] = (ev.item.id, ev.turn_id, completed_exec)

        unknown_tool_call_ids: list[str] = []
        for tool_call_id, (item_id, turn_id, last_status) in tool_states.items():
            has_completed_item = tool_call_id in completed_item_tool_call_ids
            if last_status == ToolExecutionStatus.UNKNOWN:
                unknown_tool_call_ids.append(tool_call_id)
            elif not has_completed_item and (
                last_status in _RECOVERABLE_CRASH_STATUSES
                or last_status in {ToolExecutionStatus.COMPLETED, ToolExecutionStatus.FAILED}
            ):
                await self._emit(
                    thread,
                    ItemStatusChangedEvent(
                        thread_id=thread.id,
                        turn_id=turn_id,
                        item_id=item_id,
                        tool_call_id=tool_call_id,
                        execution_status=ToolExecutionStatus.UNKNOWN,
                    ),
                    fsync=True,
                    on_event=on_event,
                )
                unknown_tool_call_ids.append(tool_call_id)

        # Rebuild in-memory message history so UNKNOWN tool notices are immediately injected.
        self._thread_messages.pop(thread_id, None)
        await self._ensure_thread_state(thread)
        return thread, unknown_tool_call_ids

    async def resume_thread(
        self,
        thread_id: str,
        *,
        include_events: bool = False,
        on_event: EventCallback | None = None,
    ) -> tuple[Thread, list[str], list[ProtocolEvent]]:
        """Recover a persisted thread (marking crashed tools ``UNKNOWN``) and load events."""
        thread, unknown_tool_call_ids = await self.recover_thread(thread_id, on_event=on_event)
        events = (
            await self._store.read_events(thread_id, after_seq=0) if include_events else []
        )
        return thread, unknown_tool_call_ids, events

    async def fork_thread(
        self,
        thread_id: str,
        *,
        up_to_seq: int | None = None,
        before_item_id: str | None = None,
        title: str | None = None,
        cwd: str | None = None,
        worktree_path: str | None = None,
        model: str | None = None,
        provider: str | None = None,
        subagent_role: str | None = None,
    ) -> Thread:
        """Fork completed history into a new thread (optionally into an isolated worktree)."""
        source = await self._store.get_thread(thread_id)
        if source is None:
            raise KeyError(f"Thread not found: {thread_id}")

        source_events = await self._store.read_events(thread_id, after_seq=0)
        resolved_up_to_seq = up_to_seq
        if resolved_up_to_seq is None and before_item_id is not None:
            for ev in source_events:
                if (
                    isinstance(ev, (ItemStartedEvent, ItemCompletedEvent))
                    and ev.item.id == before_item_id
                ):
                    resolved_up_to_seq = max(1, ev.seq - 1)
                    break
        if resolved_up_to_seq is not None:
            source_events = [ev for ev in source_events if ev.seq <= resolved_up_to_seq]

        # Track final execution status of every tool call in the copied prefix.
        tool_last_status: dict[str, ToolExecutionStatus] = {}
        for ev in source_events:
            if isinstance(ev, ItemStatusChangedEvent):
                tool_last_status[ev.tool_call_id] = ev.execution_status
            elif isinstance(ev, ItemCompletedEvent):
                tc_id = _extract_item_tool_call_id(ev.item)
                if tc_id is not None:
                    if isinstance(
                        ev.item,
                        CommandExecutionItem
                        | FileChangeItem
                        | McpToolCallItem
                        | CollabToolCallItem
                        | WebSearchItem,
                    ):
                        exec_status = ev.item.execution_status
                        if exec_status not in _TERMINAL_TOOL_STATUSES:
                            exec_status = _map_item_status_to_exec_status(ev.item.status)
                    else:
                        exec_status = _map_item_status_to_exec_status(ev.item.status)
                    tool_last_status[tc_id] = exec_status

        forked_title = title if title is not None else f"{source.title} (fork)"
        target_cwd = worktree_path or cwd or source.cwd
        target_worktree = worktree_path if worktree_path is not None else (
            None if cwd is not None else source.worktree_path
        )
        forked = Thread(
            title=forked_title,
            cwd=target_cwd,
            model=model or source.model,
            provider=provider or source.provider,
            reasoning_effort=source.reasoning_effort,
            worktree_path=target_worktree,
            parent_thread_id=source.id,
            subagent_role=subagent_role,
            last_seq=1,
            ephemeral=source.ephemeral,
        )

        forked_events: list[ProtocolEvent] = [
            ThreadStartedEvent(seq=1, thread=forked.model_copy(deep=True))
        ]
        next_seq = 2

        for ev in source_events:
            if isinstance(ev, TurnStartedEvent):
                forked_events.append(
                    TurnStartedEvent(
                        seq=next_seq,
                        timestamp=ev.timestamp,
                        thread_id=forked.id,
                        turn_id=ev.turn_id,
                        task_id=ev.task_id,
                        is_continuation=ev.is_continuation,
                        idempotency_key=ev.idempotency_key,
                    )
                )
                next_seq += 1
                continue
            if isinstance(ev, TurnCompletedEvent):
                forked_events.append(
                    TurnCompletedEvent(
                        seq=next_seq,
                        timestamp=ev.timestamp,
                        thread_id=forked.id,
                        turn_id=ev.turn_id,
                        status=ev.status,
                        final_response=ev.final_response,
                        usage=ev.usage.model_copy(deep=True),
                        duration_seconds=ev.duration_seconds,
                        tokens_per_second=ev.tokens_per_second,
                    )
                )
                next_seq += 1
                continue
            if isinstance(ev, TurnFailedEvent):
                forked_events.append(
                    TurnFailedEvent(
                        seq=next_seq,
                        timestamp=ev.timestamp,
                        thread_id=forked.id,
                        turn_id=ev.turn_id,
                        error=ev.error,
                    )
                )
                next_seq += 1
                continue
            if not isinstance(ev, ItemCompletedEvent):
                continue
            item = ev.item
            if isinstance(
                item,
                UserMessageItem
                | AgentMessageItem
                | ReasoningItem
                | ContextCompactionItem
                | PlanItem,
            ):
                if item.status != ItemStatus.COMPLETED:
                    continue
                forked_events.append(
                    ItemCompletedEvent(
                        seq=next_seq,
                        timestamp=ev.timestamp,
                        thread_id=forked.id,
                        turn_id=ev.turn_id,
                        item=item.model_copy(deep=True),
                    )
                )
                next_seq += 1
            elif isinstance(
                item,
                FunctionCallOutputItem | CommandExecutionItem | FileChangeItem | WebSearchItem,
            ):
                if item.status != ItemStatus.COMPLETED:
                    continue
                last_exec = tool_last_status.get(item.tool_call_id)
                if last_exec is not None and last_exec != ToolExecutionStatus.COMPLETED:
                    continue
                if (
                    isinstance(item, CommandExecutionItem | FileChangeItem | WebSearchItem)
                    and item.execution_status != ToolExecutionStatus.COMPLETED
                ):
                    continue
                forked_events.append(
                    ItemCompletedEvent(
                        seq=next_seq,
                        timestamp=ev.timestamp,
                        thread_id=forked.id,
                        turn_id=ev.turn_id,
                        item=item.model_copy(deep=True),
                    )
                )
                next_seq += 1

        forked.last_seq = forked_events[-1].seq
        forked.updated_at = forked_events[-1].timestamp
        self._seq[forked.id] = forked.last_seq

        if not forked.ephemeral:
            await self._store.replace_events(forked.id, forked_events)
        await self._save_thread_and_sync_seq(forked)

        body_text = extract_body_text(forked_events)
        self._thread_body_parts[forked.id] = [body_text] if body_text else []
        await self._sync_index(forked, body_text=body_text)
        return forked

    async def revert_thread(self, thread_id: str, *, to_seq: int) -> Thread:
        """Truncate thread rollout history to ``ev.seq <= to_seq`` (history-only revert)."""
        if to_seq < 1:
            raise ValueError("to_seq must be >= 1 to preserve ThreadStartedEvent")
        if self._has_active_turn_for_thread(thread_id):
            raise RuntimeError(f"Cannot revert thread '{thread_id}' while a turn is active")

        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        events = await self._store.read_events(thread_id, after_seq=0)
        kept = [ev for ev in events if ev.seq <= to_seq]
        if not kept or kept[0].seq != 1:
            raise ValueError(f"Cannot revert thread '{thread_id}' to seq {to_seq}: missing seq=1")

        if not thread.ephemeral:
            await self._store.replace_events(thread_id, kept)

        self._thread_messages.pop(thread_id, None)
        self._thread_open_task_id.pop(thread_id, None)
        self._thread_last_task_id.pop(thread_id, None)
        self._thread_open_task_prompt.pop(thread_id, None)
        self._thread_task_state_loaded.discard(thread_id)
        body_text = extract_body_text(kept)
        self._thread_body_parts[thread_id] = [body_text] if body_text else []

        thread.last_seq = kept[-1].seq
        thread.updated_at = _utcnow()
        self._seq[thread_id] = thread.last_seq
        await self._save_thread_and_sync_seq(thread)
        await self._sync_index(thread, body_text=body_text)
        return thread

    async def compact_thread(
        self,
        thread_id: str,
        *,
        on_event: EventCallback | None = None,
    ) -> ContextCompactionItem:
        """Compact conversation messages for ``thread_id`` and emit ``ContextCompactionItem``."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")

        messages, _cfg, _approval_policy = await self._ensure_thread_state(thread)
        moim_context = self._load_moim_context(thread_id)
        compact_kwargs: dict[str, Any] = {}
        if (
            moim_context
            and "workflow_context" in inspect.signature(self._compactor.compact).parameters
        ):
            compact_kwargs["workflow_context"] = moim_context
        new_messages, compaction_item = await self._compactor.compact(
            messages,
            **compact_kwargs,
        )
        self._thread_messages[thread_id] = new_messages

        compact_turn_id = f"compact_{uuid4().hex[:12]}"
        await self._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=compact_turn_id,
                item=compaction_item.model_copy(
                    update={"status": ItemStatus.IN_PROGRESS},
                    deep=True,
                ),
            ),
            on_event=on_event,
        )
        await self._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=compact_turn_id,
                item=compaction_item.model_copy(deep=True),
            ),
            fsync=True,
            on_event=on_event,
        )
        return compaction_item

    async def archive_thread(self, thread_id: str, *, archived: bool = True) -> Thread:
        """Archive or unarchive a thread in metadata store and SQLite index."""
        thread = await self._store.get_thread(thread_id)
        if thread is None:
            raise KeyError(f"Thread not found: {thread_id}")
        thread.archived = archived
        thread.updated_at = _utcnow()
        await self._save_thread_and_sync_seq(thread)
        await self._sync_index(thread)
        return thread

    def _evict_thread_state(self, thread_id: str) -> None:
        """Remove all per-thread in-memory caches for ``thread_id``."""
        self._seq.pop(thread_id, None)
        self._thread_messages.pop(thread_id, None)
        self._thread_last_usage.pop(thread_id, None)
        self._thread_open_task_id.pop(thread_id, None)
        self._thread_last_task_id.pop(thread_id, None)
        self._thread_open_task_prompt.pop(thread_id, None)
        self._thread_task_state_loaded.discard(thread_id)
        self._thread_body_parts.pop(thread_id, None)
        self._thread_configs.pop(thread_id, None)
        self._thread_attachment_read_roots.pop(thread_id, None)
        self._thread_instructions.pop(thread_id, None)
        self._thread_providers.pop(thread_id, None)
        self._thread_approval_policies.pop(thread_id, None)
        self._thread_emit_locks.pop(thread_id, None)
        start_lock = self._thread_turn_start_locks.get(thread_id)
        if start_lock is not None and not start_lock.locked():
            self._thread_turn_start_locks.pop(thread_id, None)
        self._subagent_depths.pop(thread_id, None)
        for idem_key in [k for k in self._idempotency if k[0] == thread_id]:
            self._idempotency.pop(idem_key, None)

    def _is_thread_protected_from_prune(self, thread_id: str) -> bool:
        """Return True if ``thread_id`` has a turn starting, running, or pending interruption."""
        if self._pending_turn_threads.get(thread_id, 0) > 0:
            return True
        for (tid, _turn_id), task in self._active_turns.items():
            if tid == thread_id and not task.done():
                return True
        return any(tid == thread_id for tid, _turn_id in self._interrupt_pending_turns)

    @contextlib.asynccontextmanager
    async def _acquire_prune_thread_guard(self, thread_id: str) -> AsyncIterator[bool]:
        """Acquire the per-thread turn-start lock and re-verify ``thread_id`` is safe to prune."""
        if self._is_thread_protected_from_prune(thread_id):
            yield False
            return
        existing_lock = self._thread_turn_start_locks.get(thread_id)
        if existing_lock is not None and existing_lock.locked():
            yield False
            return
        start_lock = self._thread_turn_start_locks.setdefault(thread_id, asyncio.Lock())
        async with start_lock:
            if self._is_thread_protected_from_prune(thread_id):
                yield False
                return
            yield True

    async def delete_thread(self, thread_id: str) -> bool:
        """Delete a thread from rollout store, SQLite index, and in-memory caches."""
        if self._is_thread_protected_from_prune(thread_id):
            raise RuntimeError(f"Cannot delete thread '{thread_id}' while a turn is active")

        deleted_store = await self._store.delete_thread(thread_id)
        deleted_index = (
            await self._index.delete_thread(thread_id) if self._index is not None else False
        )
        self._evict_thread_state(thread_id)
        return deleted_store or deleted_index

    async def prune_threads(
        self,
        *,
        retention_days: int | None = None,
        max_sessions: int | None = None,
        archived_only: bool | None = None,
        dry_run: bool = False,
    ) -> PruneReport:
        """Prune old or excess threads from rollouts, SQLite index, and engine memory."""
        if retention_days is None and max_sessions is None:
            effective_days = self._config.session_retention_days
            effective_max = self._config.max_retained_sessions
        else:
            effective_days = retention_days
            effective_max = max_sessions

        effective_archived_only = (
            self._config.retention_archived_only if archived_only is None else archived_only
        )
        active_ids = (
            {tid for (tid, _), task in self._active_turns.items() if not task.done()}
            | {tid for tid, _ in self._interrupt_pending_turns}
            | {tid for tid, count in self._pending_turn_threads.items() if count > 0}
        )

        report = await self._store.prune_sessions(
            retention_days=effective_days,
            max_sessions=effective_max,
            archived_only=effective_archived_only,
            active_thread_ids=active_ids,
            dry_run=dry_run,
            acquire_thread_guard=self._acquire_prune_thread_guard,
        )
        if not dry_run and report.pruned_thread_ids:
            if self._index is not None:
                await self._index.delete_threads(report.pruned_thread_ids)
            for thread_id in report.pruned_thread_ids:
                self._evict_thread_state(thread_id)
        return report

    async def apply_retention_policy_if_configured(self) -> PruneReport | None:
        """Apply configured session retention policy when opt-in limits are enabled."""
        if (
            self._config.session_retention_days is None
            and self._config.max_retained_sessions is None
        ):
            return None
        return await self.prune_threads(dry_run=False)

    async def rebuild_index(self) -> int:
        """Rebuild the SQLite FTS5 index completely from JSONL rollout files."""
        if self._index is None:
            return 0
        return await self._index.rebuild_from_rollouts(self._store)

    async def steer_turn(
        self,
        thread_id: str,
        expected_turn_id: str,
        inputs: list[InputItem],
    ) -> bool:
        """Queue steering input for an active turn, applied strictly at iteration boundaries."""
        key = (thread_id, expected_turn_id)
        task = self._active_turns.get(key)
        if task is None or task.done():
            return False
        self._pending_steers.setdefault(key, []).append(list(inputs))
        return True

    async def _ensure_thread_state(
        self, thread: Thread
    ) -> tuple[list[dict[str, Any]], CodexConfig, ApprovalPolicy]:
        cfg = self._resolve_thread_config(thread)
        instructions = self._resolve_thread_instructions(thread, cfg)
        approval_policy = self._resolve_thread_approval_policy(thread, cfg)

        if thread.id not in self._seq:
            self._seq[thread.id] = thread.last_seq

        messages = self._thread_messages.get(thread.id)
        if messages is None:
            messages = [
                {
                    "role": "system",
                    "content": _build_system_prompt(
                        thread.cwd,
                        instructions,
                        system_prompt=cfg.effective_system_prompt(),
                    ),
                }
            ]
            prior_events = await self._store.read_events(thread.id, after_seq=0)
            tool_names: dict[str, str] = {}
            tool_last_statuses: dict[str, ToolExecutionStatus] = {}
            completed_tool_call_ids: set[str] = set()
            for ev in prior_events:
                if ev.seq > self._seq[thread.id]:
                    self._seq[thread.id] = ev.seq
                if isinstance(ev, ItemStartedEvent):
                    tc_id = _extract_item_tool_call_id(ev.item)
                    if tc_id is not None:
                        tool_names[tc_id] = _extract_item_tool_name(ev.item)
                        if isinstance(
                            ev.item,
                            CommandExecutionItem
                            | FileChangeItem
                            | McpToolCallItem
                            | CollabToolCallItem
                            | WebSearchItem,
                        ):
                            tool_last_statuses[tc_id] = ev.item.execution_status
                        else:
                            tool_last_statuses[tc_id] = ToolExecutionStatus.PLANNED
                elif isinstance(ev, ItemStatusChangedEvent):
                    tool_last_statuses[ev.tool_call_id] = ev.execution_status
                elif isinstance(ev, ItemCompletedEvent):
                    tc_id = _extract_item_tool_call_id(ev.item)
                    if tc_id is not None:
                        tool_names[tc_id] = _extract_item_tool_name(ev.item)
                        completed_tool_call_ids.add(tc_id)
                        tool_last_statuses[tc_id] = _map_item_status_to_exec_status(ev.item.status)

            def _append_replayed_tool(
                target: list[dict[str, Any]],
                tool_call_id: str,
                tool_name: str,
                arguments: dict[str, Any],
                output: str,
            ) -> None:
                tc_entry = {
                    "id": tool_call_id,
                    "name": tool_name,
                    "arguments": arguments,
                }
                target.append(
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [tc_entry],
                    }
                )
                target.append(
                    {
                        "role": "tool",
                        "tool_call_id": tool_call_id,
                        "name": tool_name,
                        "content": output,
                    }
                )

            injected_unknown_ids: set[str] = set()
            for ev in prior_events:
                if isinstance(ev, ItemCompletedEvent):
                    item = ev.item
                    if isinstance(item, UserMessageItem):
                        messages.append({"role": "user", "content": _render_inputs(item.content)})
                    elif isinstance(item, AgentMessageItem):
                        messages.append({"role": "assistant", "content": item.text})
                    elif isinstance(item, ContextCompactionItem):
                        messages = restore_messages_from_compaction(
                            item,
                            prior_messages=messages,
                        )
                    elif isinstance(item, FunctionCallOutputItem):
                        _append_replayed_tool(
                            messages,
                            item.tool_call_id,
                            item.tool_name,
                            {},
                            item.output,
                        )
                    elif isinstance(item, CommandExecutionItem):
                        _append_replayed_tool(
                            messages,
                            item.tool_call_id,
                            "run_command",
                            {"command": item.command},
                            _format_replayed_command_output(item),
                        )
                    elif isinstance(item, FileChangeItem):
                        first_path = item.changes[0].path if item.changes else ""
                        _append_replayed_tool(
                            messages,
                            item.tool_call_id,
                            "write_file",
                            {"path": first_path} if first_path else {},
                            _format_replayed_file_change_output(item),
                        )
                    elif isinstance(item, CollabToolCallItem):
                        replayed_name = _extract_item_tool_name(item)
                        replayed_args: dict[str, Any] = {}
                        if replayed_name == "spawn_agent":
                            replayed_args = {"role": item.agent_role, "prompt": item.prompt}
                        elif item.child_thread_id:
                            replayed_args = {"child_thread_id": item.child_thread_id}
                        _append_replayed_tool(
                            messages,
                            item.tool_call_id,
                            replayed_name,
                            replayed_args,
                            item.result,
                        )
                    elif isinstance(item, WebSearchItem):
                        ws_args: dict[str, Any] = {"action": item.action.value}
                        if item.query:
                            ws_args["query"] = item.query
                        if item.url:
                            ws_args["url"] = item.url
                        if item.pattern:
                            ws_args["pattern"] = item.pattern
                        ws_content = item.output or (
                            json.dumps(item.results, ensure_ascii=False) if item.results else ""
                        )
                        _append_replayed_tool(
                            messages,
                            item.tool_call_id,
                            WEB_SEARCH_TOOL_NAME,
                            ws_args,
                            ws_content,
                        )
                elif (
                    isinstance(ev, ItemStatusChangedEvent)
                    and ev.execution_status == ToolExecutionStatus.UNKNOWN
                    and ev.tool_call_id not in completed_tool_call_ids
                    and ev.tool_call_id not in injected_unknown_ids
                ):
                    injected_unknown_ids.add(ev.tool_call_id)
                    tool_name = tool_names.get(ev.tool_call_id, "unknown_tool")
                    _append_replayed_tool(
                        messages,
                        ev.tool_call_id,
                        tool_name,
                        {},
                        _unknown_tool_notice(ev.tool_call_id, tool_name),
                    )
            for tc_id, last_status in tool_last_statuses.items():
                if (
                    tc_id not in completed_tool_call_ids
                    and tc_id not in injected_unknown_ids
                    and last_status
                    in (
                        _RECOVERABLE_CRASH_STATUSES
                        | {
                            ToolExecutionStatus.COMPLETED,
                            ToolExecutionStatus.FAILED,
                            ToolExecutionStatus.UNKNOWN,
                        }
                    )
                ):
                    injected_unknown_ids.add(tc_id)
                    tool_name = tool_names.get(tc_id, "unknown_tool")
                    _append_replayed_tool(
                        messages,
                        tc_id,
                        tool_name,
                        {},
                        _unknown_tool_notice(tc_id, tool_name),
                    )
            if not messages or messages[0].get("role") != "system":
                messages.insert(
                    0,
                    {
                        "role": "system",
                        "content": _build_system_prompt(
                            thread.cwd,
                            instructions,
                            system_prompt=cfg.effective_system_prompt(),
                        ),
                    },
                )
            self._thread_messages[thread.id] = messages
        elif not messages or messages[0].get("role") != "system":
            messages.insert(
                0,
                {
                    "role": "system",
                    "content": _build_system_prompt(
                        thread.cwd,
                        instructions,
                        system_prompt=cfg.effective_system_prompt(),
                    ),
                },
            )
        else:
            messages[0]["content"] = _build_system_prompt(
                thread.cwd,
                instructions,
                system_prompt=cfg.effective_system_prompt(),
            )
        return messages, cfg, approval_policy

    async def _ensure_open_task_state(self, thread_id: str) -> None:
        if thread_id in self._thread_task_state_loaded:
            return
        self._thread_task_state_loaded.add(thread_id)
        prior_events = await self._store.read_events(thread_id, after_seq=0)
        open_tid: str | None = None
        last_tid: str | None = None
        open_prompt: str | None = None
        current_turn_id: str | None = None
        current_turn_explicit = False
        current_turn_is_cont = False
        for ev in prior_events:
            if isinstance(ev, TurnStartedEvent):
                current_turn_id = ev.turn_id
                current_turn_explicit = ev.task_id is not None or ev.is_continuation
                if ev.task_id:
                    resolved = ev.task_id
                    current_turn_is_cont = ev.is_continuation or (
                        open_tid is not None and resolved == open_tid
                    )
                elif ev.is_continuation and (open_tid or last_tid):
                    resolved = open_tid or last_tid or ev.turn_id
                    current_turn_is_cont = True
                elif open_tid is not None:
                    resolved = open_tid
                    current_turn_is_cont = True
                else:
                    resolved = ev.turn_id
                    current_turn_is_cont = False
                open_tid = resolved
                last_tid = resolved
            elif (
                isinstance(ev, ItemCompletedEvent)
                and isinstance(ev.item, UserMessageItem)
                and ev.turn_id == current_turn_id
            ):
                norm = _normalize_prompt_key(_render_inputs(ev.item.content))
                if not current_turn_is_cont or open_prompt is None:
                    open_prompt = norm
                elif (
                    not current_turn_explicit
                    and not _is_continuation_text(norm)
                    and norm != open_prompt
                ):
                    open_tid = ev.turn_id
                    last_tid = ev.turn_id
                    open_prompt = norm
                    current_turn_is_cont = False
            elif isinstance(ev, TurnCompletedEvent) and ev.status == TurnStatus.COMPLETED:
                open_tid = None
                open_prompt = None
        if open_tid is not None:
            self._thread_open_task_id[thread_id] = open_tid
        if last_tid is not None:
            self._thread_last_task_id[thread_id] = last_tid
        if open_prompt is not None:
            self._thread_open_task_prompt[thread_id] = open_prompt

    def _has_active_turn_for_thread(self, thread_id: str) -> bool:
        stale_keys: list[tuple[str, str]] = []
        active = False
        for key, task in self._active_turns.items():
            tid, _turn_id = key
            if task.done():
                stale_keys.append(key)
            elif tid == thread_id:
                active = True
        for stale_key in stale_keys:
            self._active_turns.pop(stale_key, None)
            self._active_turn_meta.pop(stale_key, None)
            self._turn_event_subscribers.pop(stale_key, None)
            self._interrupt_pending_turns.discard(stale_key)
        return active

    def is_interrupt_pending(self, thread_id: str, turn_id: str = "") -> bool:
        """Return True if an active turn on ``thread_id`` has a pending interruption."""
        for key in list(self._interrupt_pending_turns):
            tid, existing_turn_id = key
            task = self._active_turns.get(key)
            if task is None or task.done():
                self._interrupt_pending_turns.discard(key)
                continue
            if tid == thread_id and (not turn_id or existing_turn_id == turn_id):
                return True
        return False

    async def start_turn_task(
        self,
        *,
        thread_id: str,
        inputs: list[InputItem],
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        approval_policy: ApprovalPolicy | None = None,
        idempotency_key: str | None = None,
        output_schema: dict[str, Any] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_id: str | None = None,
        phase: str | None = None,
        workflow_config: WorkflowConfig | None = None,
        on_event: EventCallback | None = None,
    ) -> tuple[Turn, asyncio.Task[Turn]]:
        """Start a turn in a background ``asyncio.Task`` and immediately return ``(turn, task)``."""
        self._pending_turn_threads[thread_id] = self._pending_turn_threads.get(thread_id, 0) + 1
        try:
            start_lock = self._thread_turn_start_locks.setdefault(thread_id, asyncio.Lock())
            async with start_lock:
                if idempotency_key is not None:
                    existing = self._idempotency.get((thread_id, idempotency_key))
                    if existing is None:
                        reconstruct_fn = getattr(self._store, "reconstruct_idempotency_map", None)
                        if callable(reconstruct_fn):
                            recovered_map = await reconstruct_fn(thread_id)
                            for rec_key, rec in recovered_map.items():
                                cached_key = (thread_id, rec_key)
                                if cached_key not in self._idempotency:
                                    self._idempotency[cached_key] = rec.to_turn()
                            existing = self._idempotency.get((thread_id, idempotency_key))
                    if existing is not None:
                        existing_key = (thread_id, existing.id)
                        active_task = self._active_turns.get(existing_key)
                        if active_task is not None and not active_task.done():
                            if on_event is not None:
                                subscribers = self._turn_event_subscribers.setdefault(
                                    existing_key, []
                                )
                                if on_event not in subscribers:
                                    subscribers.append(on_event)
                            return existing, active_task
                        return existing, asyncio.create_task(
                            _return_existing_turn(existing),
                            name=f"codex-turn-idempotent-{existing.id}",
                        )

                thread = await self._store.get_thread(thread_id)
                if thread is None:
                    raise KeyError(f"Thread not found: {thread_id}")

                if self._has_active_turn_for_thread(thread_id):
                    if self.is_interrupt_pending(thread_id):
                        raise RuntimeError(
                            f"Thread '{thread_id}' already has an active turn "
                            "(interruption pending)"
                        )
                    raise RuntimeError(f"Thread '{thread_id}' already has an active turn")

                thread_updated = False
                if provider is not None and provider != thread.provider:
                    thread.provider = provider
                    self._thread_providers.pop(thread_id, None)
                    thread_updated = True
                if model is not None and model != thread.model:
                    thread.model = model
                    thread_updated = True
                if reasoning_effort is not None and reasoning_effort != thread.reasoning_effort:
                    thread.reasoning_effort = reasoning_effort
                    thread_updated = True
                if thread_updated:
                    await self._save_thread_and_sync_seq(thread)
                    if not thread.ephemeral:
                        await self._sync_index(thread)

                if approval_policy is not None:
                    self._thread_approval_policies[thread_id] = approval_policy

                await self._ensure_open_task_state(thread_id)
                rendered_input = _render_inputs(inputs)
                is_empty_resume = _is_empty_resume_inputs(inputs, rendered_input)
                norm_input = _normalize_prompt_key(rendered_input)
                open_task_id = self._thread_open_task_id.get(thread_id)
                last_task_id = self._thread_last_task_id.get(thread_id)
                open_prompt = self._thread_open_task_prompt.get(thread_id)

                turn = Turn(
                    thread_id=thread_id,
                    workflow_id=workflow_id,
                    phase=phase,
                    idempotency_key=idempotency_key,
                    mode=mode,
                    status=TurnStatus.RUNNING,
                )
                if is_empty_resume and (open_task_id or last_task_id):
                    turn.task_id = open_task_id or last_task_id
                    turn.is_continuation = True
                elif open_task_id is not None and (
                    _is_continuation_text(rendered_input)
                    or (open_prompt is not None and norm_input == open_prompt)
                ):
                    turn.task_id = open_task_id
                    turn.is_continuation = True
                else:
                    turn.task_id = turn.id
                    turn.is_continuation = False
                    if norm_input:
                        self._thread_open_task_prompt[thread_id] = norm_input
                    else:
                        self._thread_open_task_prompt.pop(thread_id, None)

                self._thread_open_task_id[thread_id] = turn.task_id or turn.id
                self._thread_last_task_id[thread_id] = turn.task_id or turn.id

                if idempotency_key is not None:
                    self._idempotency[(thread_id, idempotency_key)] = turn

                await self._store.save_turn(turn)
                key = (thread_id, turn.id)
                turn_subscribers: list[EventCallback] = [on_event] if on_event is not None else []
                self._turn_event_subscribers[key] = turn_subscribers

                async def _dispatch_turn_event(ev: ProtocolEvent) -> None:
                    callbacks = list(self._turn_event_subscribers.get(key, ()))
                    if callbacks:
                        for cb in callbacks:
                            await cb(ev)
                    elif not thread.ephemeral and self._global_event_listener is not None:
                        await self._global_event_listener(ev)

                fanout_callback: EventCallback = _dispatch_turn_event
                self._active_turn_meta[key] = (thread, turn, fanout_callback)
                task = asyncio.create_task(
                    self._execute_turn(
                        thread=thread,
                        turn=turn,
                        inputs=list(inputs),
                        reasoning_effort=reasoning_effort,
                        approval_policy=approval_policy,
                        output_schema=output_schema,
                        goal_verify_command=goal_verify_command,
                        max_goal_rounds=max_goal_rounds,
                        workflow_config=workflow_config,
                        on_event=fanout_callback,
                    ),
                    name=f"codex-turn-{turn.id}",
                )
                self._active_turns[key] = task
                return turn, task
        finally:
            remaining = self._pending_turn_threads.get(thread_id, 0) - 1
            if remaining > 0:
                self._pending_turn_threads[thread_id] = remaining
            else:
                self._pending_turn_threads.pop(thread_id, None)

    async def run_turn(
        self,
        *,
        thread_id: str,
        inputs: list[InputItem],
        mode: WorkMode = WorkMode.DEFAULT,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        approval_policy: ApprovalPolicy | None = None,
        idempotency_key: str | None = None,
        output_schema: dict[str, Any] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_id: str | None = None,
        phase: str | None = None,
        workflow_config: WorkflowConfig | None = None,
        on_event: EventCallback | None = None,
    ) -> Turn:
        """Run a full turn to completion and return the resulting ``Turn``."""
        _turn, task = await self.start_turn_task(
            thread_id=thread_id,
            inputs=inputs,
            mode=mode,
            provider=provider,
            model=model,
            reasoning_effort=reasoning_effort,
            approval_policy=approval_policy,
            idempotency_key=idempotency_key,
            output_schema=output_schema,
            goal_verify_command=goal_verify_command,
            max_goal_rounds=max_goal_rounds,
            workflow_id=workflow_id,
            phase=phase,
            workflow_config=workflow_config,
            on_event=on_event,
        )
        return await task

    async def interrupt_turn(
        self,
        thread_id: str,
        turn_id: str = "",
        *,
        timeout: float = 5.0,
    ) -> bool:
        """Cancel an active turn task and wait for its ``INTERRUPTED`` completion event.

        If ``turn_id`` is empty or no longer matches, falls back to cancelling any active turn
        running on ``thread_id``. When cancellation cleanup exceeds ``timeout``, the active
        turn remains tracked as interruption-pending until the task actually terminates so
        overlapping turns and duplicate terminal events can never occur (returns ``False``).
        """
        key = (thread_id, turn_id)
        task = self._active_turns.get(key)
        if task is None or task.done():
            fallback_key: tuple[str, str] | None = None
            for cand_key, cand_task in list(self._active_turns.items()):
                if cand_key[0] == thread_id and not cand_task.done():
                    fallback_key = cand_key
                    task = cand_task
                    break
            if fallback_key is None or task is None:
                if (
                    self._workflow_runner is not None
                    and self._workflow_runner.is_running(thread_id)
                ):
                    await self._workflow_runner.pause(thread_id)
                    return True
                return False
            key = fallback_key

        meta = self._active_turn_meta.get(key)
        if self._subagents is not None:
            for agent in self._subagents.list_agents(parent_thread_id=thread_id):
                if agent.get("active"):
                    child_id = str(agent["child_thread_id"])
                    await self._subagents.close_agent(child_id)

        self._interrupt_pending_turns.add(key)
        task.cancel()
        timed_out = False
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=timeout)
        except asyncio.CancelledError:
            pass
        except TimeoutError:
            timed_out = True

        if not task.done():
            # Keep `_active_turns[key]` intact until the single turn-owner `finally:` block
            # cleans up after the cancelled task actually finishes.
            return False

        # Task is definitely done: clean up any residual tracking and emit terminal event ONLY
        # if the task was cancelled before `_execute_turn` ever ran.
        self._interrupt_pending_turns.discard(key)
        self._active_turns.pop(key, None)
        self._active_turn_meta.pop(key, None)
        self._pending_steers.pop(key, None)
        self._turn_event_subscribers.pop(key, None)

        if meta is not None:
            thread, turn, on_event = meta
            if not turn.status.is_terminal:
                turn.status = TurnStatus.INTERRUPTED
                turn.completed_at = _utcnow()
                await self._store.save_turn(turn)
                await self._emit(
                    thread,
                    TurnCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        status=TurnStatus.INTERRUPTED,
                        final_response="",
                        usage=turn.usage.model_copy(deep=True),
                    ),
                    fsync=True,
                    on_event=on_event,
                )
        return not timed_out

    async def _decline_tool_call(
        self,
        *,
        thread: Thread,
        turn: Turn,
        item: ToolThreadItem,
        tool_call_id: str,
        tool_name: str,
        message: str,
        on_event: EventCallback | None,
    ) -> tuple[ToolThreadItem, dict[str, Any]]:
        _set_execution_status(item, ToolExecutionStatus.DECLINED)
        item.status = ItemStatus.DECLINED
        item.error = message
        if isinstance(item, FunctionCallOutputItem | WebSearchItem):
            item.output = message
        elif isinstance(item, CommandExecutionItem):
            item.stderr = message
        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=ToolExecutionStatus.DECLINED,
            ),
            fsync=True,
            on_event=on_event,
        )
        await self._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )
        return item, {
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": tool_name,
            "content": message,
        }

    async def _execute_single_tool_call(
        self,
        *,
        thread: Thread,
        turn: Turn,
        tool_call: dict[str, Any],
        approval_policy: ApprovalPolicy,
        on_event: EventCallback | None,
        web_search_enabled: bool = True,
    ) -> tuple[ToolThreadItem, dict[str, Any]]:
        tool_call_id, tool_name, arguments, parse_error = _extract_tool_call_fields(tool_call)
        item, approval_kind, summary = _build_tool_item(
            tool_call_id=tool_call_id,
            tool_name=tool_name,
            arguments=arguments,
            cwd=thread.cwd,
        )

        await self._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        tool = self._tools.get(tool_name)
        is_mutating = self._tools.is_mutating(tool_name)

        if tool_name in WEB_SEARCH_TOOL_NAMES and not web_search_enabled:
            return await self._decline_tool_call(
                thread=thread,
                turn=turn,
                item=item,
                tool_call_id=tool_call_id,
                tool_name=tool_name,
                message=(
                    "Web search is disabled (enable the 'web-search' skill in Settings -> Skills)."
                ),
                on_event=on_event,
            )

        # Strict Plan/Review Mode enforcement: never approve or execute any mutating tool.
        if turn.mode in _READ_ONLY_WORK_MODES and is_mutating:
            mode_label = "Plan Mode" if turn.mode == WorkMode.PLAN else "Review Mode"
            return await self._decline_tool_call(
                thread=thread,
                turn=turn,
                item=item,
                tool_call_id=tool_call_id,
                tool_name=tool_name,
                message=f"Mutating tool '{tool_name}' is forbidden in {mode_label} (read-only).",
                on_event=on_event,
            )

        # Execpolicy enforcement: block FORBIDDEN shell commands and escalate PROMPT to approval.
        execpolicy_prompt_reason: str | None = None
        if (
            parse_error is None
            and tool_name == "run_command"
            and self._execpolicy is not None
        ):
            raw_command = arguments.get("command", "")
            command_str = raw_command if isinstance(raw_command, str) else str(raw_command)
            verdict = self._execpolicy.evaluate(command_str)
            if verdict.decision == ExecDecision.FORBIDDEN:
                reason = verdict.reason or "command matches a forbidden execpolicy rule"
                return await self._decline_tool_call(
                    thread=thread,
                    turn=turn,
                    item=item,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    message=f"Command blocked by execpolicy: {reason}",
                    on_event=on_event,
                )
            if verdict.decision == ExecDecision.PROMPT:
                execpolicy_prompt_reason = (
                    verdict.reason or "command requires explicit approval by execpolicy"
                )

        requires_approval = (
            parse_error is None
            and tool is not None
            and (
                (is_mutating and approval_policy != ApprovalPolicy.NEVER)
                or execpolicy_prompt_reason is not None
            )
        )

        if requires_approval:
            if self._approval_gate is None:
                if execpolicy_prompt_reason is not None:
                    missing_gate_msg = (
                        f"Command requires approval by execpolicy ({execpolicy_prompt_reason}), "
                        "but no approval gate is configured (fail-closed)."
                    )
                else:
                    missing_gate_msg = (
                        f"Mutating tool '{tool_name}' requires approval under policy "
                        f"'{approval_policy.value}', but no approval gate is configured "
                        "(fail-closed)."
                    )
                return await self._decline_tool_call(
                    thread=thread,
                    turn=turn,
                    item=item,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    message=missing_gate_msg,
                    on_event=on_event,
                )

            _set_execution_status(item, ToolExecutionStatus.AWAITING_APPROVAL)
            await self._emit(
                thread,
                ItemStatusChangedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item_id=item.id,
                    tool_call_id=tool_call_id,
                    execution_status=ToolExecutionStatus.AWAITING_APPROVAL,
                ),
                fsync=True,
                on_event=on_event,
            )

            effective_gate_policy = (
                ApprovalPolicy.ON_REQUEST
                if execpolicy_prompt_reason is not None
                else approval_policy
            )
            gate_details: dict[str, Any] = {
                "tool": tool_name,
                "arguments": arguments,
                "tool_call_id": tool_call_id,
                "approval_policy": effective_gate_policy.value,
            }
            if execpolicy_prompt_reason is not None:
                gate_details["execpolicy_prompt"] = True
                gate_details["execpolicy_reason"] = execpolicy_prompt_reason

            decision = await self._approval_gate.request_approval(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                kind=approval_kind,
                summary=summary,
                details=gate_details,
            )

            if decision == ApprovalDecision.CANCEL:
                _set_execution_status(item, ToolExecutionStatus.DECLINED)
                item.status = ItemStatus.DECLINED
                item.error = "Tool execution cancelled by approval gate"
                await self._emit(
                    thread,
                    ItemStatusChangedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item_id=item.id,
                        tool_call_id=tool_call_id,
                        execution_status=ToolExecutionStatus.DECLINED,
                    ),
                    fsync=True,
                    on_event=on_event,
                )
                turn.items.append(item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                raise asyncio.CancelledError("Tool execution cancelled by approval gate")

            if decision == ApprovalDecision.REDIRECT:
                return await self._decline_tool_call(
                    thread=thread,
                    turn=turn,
                    item=item,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    message=(
                        "Tool execution redirected by approval gate; the original operation "
                        "was not executed. Adjust your approach based on user guidance."
                    ),
                    on_event=on_event,
                )

            if decision not in (ApprovalDecision.ACCEPT, ApprovalDecision.ACCEPT_FOR_SESSION):
                return await self._decline_tool_call(
                    thread=thread,
                    turn=turn,
                    item=item,
                    tool_call_id=tool_call_id,
                    tool_name=tool_name,
                    message=_DECLINED_TOOL_OUTPUT,
                    on_event=on_event,
                )

        _set_execution_status(item, ToolExecutionStatus.RUNNING)
        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=ToolExecutionStatus.RUNNING,
            ),
            fsync=True,
            on_event=on_event,
        )

        if parse_error is not None:
            result = ToolResult(output=parse_error, is_error=True)
        elif tool is None:
            result = ToolResult(output=f"Unknown tool: {tool_name}", is_error=True)
        else:
            try:
                result = await tool.execute(arguments, cwd=Path(thread.cwd))
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                result = ToolResult(
                    output=f"Tool '{tool_name}' raised an error: {exc}",
                    is_error=True,
                )

        exec_status = (
            ToolExecutionStatus.FAILED if result.is_error else ToolExecutionStatus.COMPLETED
        )
        item_status = ItemStatus.FAILED if result.is_error else ItemStatus.COMPLETED

        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=item.id,
                tool_call_id=tool_call_id,
                execution_status=exec_status,
            ),
            fsync=True,
            on_event=on_event,
        )

        _populate_completed_tool_item(
            item,
            result,
            arguments,
            item_status=item_status,
            exec_status=exec_status,
        )
        await self._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        # Official Codex double-truncation safety net: full output is persisted in JSONL above,
        # while in-memory conversation history caps each tool output to 10k tokens (head+tail)
        # so a single verbose build/test cannot blow the context window.
        history_output, _ = truncate_middle_out(
            result.output,
            max_tokens=DEFAULT_MAX_TOOL_OUTPUT_TOKENS,
        )
        return item, {
            "role": "tool",
            "tool_call_id": tool_call_id,
            "name": tool_name,
            "content": history_output,
        }

    async def _drain_pending_steers(
        self,
        *,
        thread: Thread,
        turn: Turn,
        messages: list[dict[str, Any]],
        on_event: EventCallback | None,
    ) -> bool:
        key = (thread.id, turn.id)
        queued = self._pending_steers.pop(key, None)
        if not queued:
            return False
        for steer_inputs in queued:
            steer_item = UserMessageItem(content=list(steer_inputs), status=ItemStatus.IN_PROGRESS)
            await self._emit(
                thread,
                ItemStartedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item=steer_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )
            steer_item.status = ItemStatus.COMPLETED
            turn.items.append(steer_item)
            await self._emit(
                thread,
                ItemCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    item=steer_item.model_copy(deep=True),
                ),
                on_event=on_event,
            )
            messages.append({"role": "user", "content": _render_inputs(steer_inputs)})
        return True

    async def _run_goal_verification(
        self,
        *,
        thread: Thread,
        turn: Turn,
        cfg: CodexConfig,
        command: str,
        goal_round: int,
        on_event: EventCallback | None,
    ) -> tuple[bool, str]:
        """Run Goal Mode verification via ``execute_sandboxed_command`` and emit a command item."""
        verify_call_id = f"goal_verify_{goal_round}_{uuid4().hex[:8]}"
        verify_item = CommandExecutionItem(
            tool_call_id=verify_call_id,
            command=command,
            cwd=thread.cwd,
            status=ItemStatus.IN_PROGRESS,
            execution_status=ToolExecutionStatus.PLANNED,
        )
        await self._emit(
            thread,
            ItemStartedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=verify_item.model_copy(deep=True),
            ),
            on_event=on_event,
        )
        verify_item.execution_status = ToolExecutionStatus.RUNNING
        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=verify_item.id,
                tool_call_id=verify_call_id,
                execution_status=ToolExecutionStatus.RUNNING,
            ),
            fsync=True,
            on_event=on_event,
        )

        effective_cfg = (
            self._resolve_thread_config(thread) if thread.id in self._thread_configs else cfg
        )
        workspace_path = Path(thread.cwd)
        workspace_lock = self._get_workspace_lock(thread.cwd)
        sandbox_error: str | None = None
        cmd_result = None
        async with workspace_lock:
            env = build_sanitized_env(effective_cfg.shell_environment_policy)
            try:
                cmd_result = await execute_sandboxed_command(
                    command,
                    cwd=workspace_path,
                    config=effective_cfg,
                    workspace_root=workspace_path,
                    env=env,
                    max_output_bytes=effective_cfg.max_command_output_bytes,
                )
            except SandboxUnavailableError as exc:
                sandbox_error = f"Sandbox unavailable (fail-closed): {exc}"

        if sandbox_error is not None or cmd_result is None:
            passed = False
            exec_status = ToolExecutionStatus.FAILED
            item_status = ItemStatus.FAILED
            verify_item.stdout = ""
            verify_item.stderr = sandbox_error or "Sandbox unavailable (fail-closed)."
            verify_item.exit_code = None
            verify_item.stdout_truncated = False
            verify_item.stderr_truncated = False
        else:
            passed = not cmd_result.timed_out and cmd_result.exit_code == 0
            exec_status = ToolExecutionStatus.COMPLETED if passed else ToolExecutionStatus.FAILED
            item_status = ItemStatus.COMPLETED if passed else ItemStatus.FAILED
            verify_item.stdout = cmd_result.stdout
            verify_item.stderr = cmd_result.stderr
            verify_item.exit_code = cmd_result.exit_code
            verify_item.stdout_truncated = cmd_result.stdout_truncated
            verify_item.stderr_truncated = cmd_result.stderr_truncated

        verify_item.status = item_status
        verify_item.execution_status = exec_status

        await self._emit(
            thread,
            ItemStatusChangedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item_id=verify_item.id,
                tool_call_id=verify_call_id,
                execution_status=exec_status,
            ),
            fsync=True,
            on_event=on_event,
        )
        turn.items.append(verify_item)
        await self._emit(
            thread,
            ItemCompletedEvent(
                thread_id=thread.id,
                turn_id=turn.id,
                item=verify_item.model_copy(deep=True),
            ),
            on_event=on_event,
        )

        if sandbox_error is not None or cmd_result is None:
            return False, f"Command: {command}\nerror: {verify_item.stderr}"

        lines = [f"Command: {command}", f"exit_code: {cmd_result.exit_code}"]
        if cmd_result.timed_out:
            lines.append("timed_out: true")
        if cmd_result.stdout:
            lines.append(f"stdout:\n{cmd_result.stdout}")
        if cmd_result.stderr:
            lines.append(f"stderr:\n{cmd_result.stderr}")
        return passed, "\n".join(lines)

    async def _execute_turn(
        self,
        *,
        thread: Thread,
        turn: Turn,
        inputs: list[InputItem],
        reasoning_effort: ReasoningEffort | None = None,
        approval_policy: ApprovalPolicy | None = None,
        output_schema: dict[str, Any] | None = None,
        goal_verify_command: str | None = None,
        max_goal_rounds: int = 3,
        workflow_config: WorkflowConfig | None = None,
        on_event: EventCallback | None,
    ) -> Turn:
        key = (thread.id, turn.id)
        total_usage = TokenUsage()
        final_response = ""
        partial_text = ""
        turn_started_mono = time.monotonic()
        model_stream_seconds = 0.0
        estimated_output_chars = 0
        current_thread_token = _CURRENT_THREAD_ID.set(thread.id)
        current_work_mode_token = _CURRENT_WORK_MODE.set(turn.mode)

        def _compute_turn_metrics() -> tuple[float, float | None]:
            elapsed = round(max(0.0, time.monotonic() - turn_started_mono), 2)
            out_tokens = total_usage.output_tokens
            if out_tokens <= 0:
                out_tokens = max(
                    total_usage.reasoning_tokens,
                    estimated_output_chars // 4,
                )
            denom = model_stream_seconds if model_stream_seconds >= 0.05 else elapsed
            tps = round(out_tokens / denom, 1) if (out_tokens > 0 and denom >= 0.05) else None
            return elapsed, tps

        try:
            messages, cfg, thread_approval_policy = await self._ensure_thread_state(thread)
            cfg = self._apply_attachment_read_grants(thread, cfg, inputs)
            if approval_policy is not None:
                thread_approval_policy = approval_policy
                self._thread_approval_policies[thread.id] = approval_policy

            if turn.mode == WorkMode.WORKFLOW:
                await self._emit(
                    thread,
                    TurnStartedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        task_id=turn.task_id,
                        is_continuation=turn.is_continuation,
                        idempotency_key=turn.idempotency_key,
                    ),
                    fsync=True,
                    on_event=on_event,
                )

                rendered_wf_text = _render_inputs(inputs)
                if not _is_empty_resume_inputs(inputs, rendered_wf_text):
                    user_item = UserMessageItem(
                        content=list(inputs),
                        status=ItemStatus.IN_PROGRESS,
                    )
                    await self._emit(
                        thread,
                        ItemStartedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=user_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )
                    user_item.status = ItemStatus.COMPLETED
                    turn.items.append(user_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=user_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )
                    messages.append({"role": "user", "content": rendered_wf_text})

                final_response = await self.workflow_runner.run_from_turn(
                    thread=thread,
                    turn=turn,
                    inputs=inputs,
                    workflow_config=workflow_config,
                    on_event=on_event,
                )
                if final_response:
                    messages.append({"role": "assistant", "content": final_response})

                elapsed_seconds, avg_tps = _compute_turn_metrics()
                turn.usage = total_usage
                turn.duration_seconds = elapsed_seconds
                turn.tokens_per_second = avg_tps
                turn.status = TurnStatus.COMPLETED
                turn.completed_at = _utcnow()
                self._thread_open_task_id.pop(thread.id, None)
                self._thread_open_task_prompt.pop(thread.id, None)
                await self._store.save_turn(turn)
                await self._emit(
                    thread,
                    TurnCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        status=TurnStatus.COMPLETED,
                        final_response=final_response,
                        usage=total_usage.model_copy(deep=True),
                        duration_seconds=elapsed_seconds,
                        tokens_per_second=avg_tps,
                    ),
                    fsync=True,
                    on_event=on_event,
                )
                return turn

            provider, active_model, active_effort = self.resolve_provider_for_queue(
                thread,
                cfg,
                primary_provider=thread.provider,
                primary_model=thread.model,
                primary_effort=reasoning_effort or thread.reasoning_effort,
                on_event=on_event,
                turn_id=turn.id,
            )
            active_provider_name = (
                provider.active_provider_name
                if isinstance(provider, FailoverModelProvider)
                else thread.provider
            )

            if turn.mode == WorkMode.GOAL and cfg.workflow.auto_checkpoint:
                cp_id = await self.create_checkpoint(
                    thread.id,
                    label=f"{turn.mode.value}:{turn.id}",
                )
                if cp_id is not None:
                    turn.checkpoint_ref = cp_id
                    await self._store.save_turn(turn)

            await self._emit(
                thread,
                TurnStartedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    task_id=turn.task_id,
                    is_continuation=turn.is_continuation,
                    idempotency_key=turn.idempotency_key,
                ),
                fsync=True,
                on_event=on_event,
            )

            rendered_user_text = _render_inputs(inputs)
            is_resume_turn = _is_empty_resume_inputs(inputs, rendered_user_text)
            if not is_resume_turn:
                user_item = UserMessageItem(content=list(inputs), status=ItemStatus.IN_PROGRESS)
                await self._emit(
                    thread,
                    ItemStartedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=user_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                user_item.status = ItemStatus.COMPLETED
                turn.items.append(user_item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=user_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )

                messages.append({"role": "user", "content": rendered_user_text})
            else:
                last_role = str(messages[-1].get("role", "")) if messages else ""
                if last_role not in {"user", "tool"}:
                    messages.append(
                        {
                            "role": "user",
                            "content": "Continue from where you left off.",
                        }
                    )

            normalized_verify_cmd = (
                goal_verify_command.strip()
                if isinstance(goal_verify_command, str) and goal_verify_command.strip()
                else None
            )
            effective_max_goal_rounds = max(1, max_goal_rounds)
            goal_mode_active = turn.mode == WorkMode.GOAL and normalized_verify_cmd is not None
            goal_round = 0
            round_tool_calls = 0

            tool_schemas = self._tools.list_schemas()
            if turn.mode in _READ_ONLY_WORK_MODES:
                tool_schemas = [
                    schema
                    for schema in tool_schemas
                    if not self._tools.is_mutating(str(schema.get("name", "")))
                ]

            multi_agent_instruction: str | None = None
            if self._subagents is not None:
                from codex_core.subagents import (
                    SUBAGENT_TOOL_NAMES,
                    build_multi_agent_instructions,
                )

                max_sessions = cfg.effective_max_concurrent_sessions(thread.provider)
                max_subagents = self._subagents.effective_max_subagents(thread.provider, cfg)
                depth = self._subagents.get_depth(thread.id)
                max_depth = self._subagents.max_depth
                if max_subagents <= 0 or depth >= max_depth:
                    tool_schemas = [
                        schema
                        for schema in tool_schemas
                        if str(schema.get("name", "")) not in SUBAGENT_TOOL_NAMES
                    ]
                available_roles = self._subagents.resolve_roles(thread.cwd, cfg)
                multi_agent_instruction = build_multi_agent_instructions(
                    max_sessions=max_sessions,
                    max_subagents=max_subagents,
                    depth=depth,
                    max_depth=max_depth,
                    roles=available_roles,
                )

            skills_instruction: str | None = None
            try:
                enabled_skills = discover_skills(
                    cwd=Path(thread.cwd),
                    root_markers=cfg.project_root_markers,
                    include_builtins=True,
                    disabled_skills=cfg.disabled_skills,
                )
            except OSError:
                enabled_skills = []

            web_search_enabled = any(s.name == WEB_SEARCH_SKILL_NAME for s in enabled_skills)
            if not web_search_enabled:
                tool_schemas = [
                    schema
                    for schema in tool_schemas
                    if str(schema.get("name", "")) not in WEB_SEARCH_TOOL_NAMES
                ]

            if enabled_skills:
                skill_blocks: list[str] = []
                index_prompt = build_skills_index_prompt(enabled_skills)
                if index_prompt:
                    skill_blocks.append(index_prompt)

                rendered_prompt = _render_inputs(inputs)
                by_name = {s.name: s for s in enabled_skills}
                active_skill_list = [s for s in enabled_skills if s.always_apply]
                seen_skill_names = {s.name for s in active_skill_list}

                for inp in inputs:
                    if (
                        isinstance(inp, SkillInput)
                        and inp.name in by_name
                        and inp.name not in seen_skill_names
                    ):
                        active_skill_list.append(by_name[inp.name])
                        seen_skill_names.add(inp.name)

                for matched in match_skills(rendered_prompt, enabled_skills):
                    if matched.name not in seen_skill_names:
                        active_skill_list.append(matched)
                        seen_skill_names.add(matched.name)

                for active_skill in active_skill_list:
                    try:
                        loaded_skill = load_skill_body(active_skill)
                    except OSError:
                        continue
                    body_text = loaded_skill.body
                    if active_skill.name == "auto-commit":
                        commit_cfg = cfg.commit
                        extra_commit = (
                            f"\n\nConfigured commit preferences:\n"
                            f"- Language: {commit_cfg.language}\n"
                            f"- Style instructions: {commit_cfg.prompt}\n"
                        )
                        if commit_cfg.include_branch_name:
                            extra_commit += (
                                "- Include `[<branch>]` tag "
                                f"(summary={commit_cfg.branch_in_summary}, "
                                f"description={commit_cfg.branch_in_description}).\n"
                            )
                        body_text = f"{body_text}{extra_commit}".strip()
                    if body_text:
                        skill_blocks.append(
                            f'<active_skill name="{active_skill.name}">\n'
                            f"{body_text}\n"
                            "</active_skill>"
                        )

                if skill_blocks:
                    skills_instruction = "\n\n".join(skill_blocks)

            if cfg.unlimited_turn_iterations:
                max_iterations: int | None = None
            else:
                base_limit = max(1, cfg.max_turn_iterations or _DEFAULT_MAX_TURN_ITERATIONS)
                max_iterations = (
                    base_limit * effective_max_goal_rounds if goal_mode_active else base_limit
                )

            async def _run_compaction_step() -> None:
                # Use LLM handoff compaction for real providers; keep FakeModelProvider
                # deterministic so scripted unit-test responses are never consumed unexpectedly.
                llm_provider = None if isinstance(provider, FakeModelProvider) else provider
                moim_for_compact = self._load_moim_context(thread.id)
                compact_kwargs: dict[str, Any] = {
                    "provider": llm_provider,
                    "model": active_model if llm_provider is not None else None,
                }
                if (
                    moim_for_compact
                    and "workflow_context"
                    in inspect.signature(self._compactor.compact).parameters
                ):
                    compact_kwargs["workflow_context"] = moim_for_compact
                compacted_messages, compaction_item = await self._compactor.compact(
                    messages,
                    **compact_kwargs,
                )
                messages[:] = compacted_messages
                self._thread_last_usage.pop(thread.id, None)
                total_usage.context_tokens = compaction_item.tokens_after
                await self._emit(
                    thread,
                    ItemStartedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=compaction_item.model_copy(
                            update={"status": ItemStatus.IN_PROGRESS},
                            deep=True,
                        ),
                    ),
                    on_event=on_event,
                )
                turn.items.append(compaction_item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=compaction_item.model_copy(deep=True),
                    ),
                    fsync=True,
                    on_event=on_event,
                )

            iteration = 0
            hit_iteration_limit = False
            while True:
                if max_iterations is not None and iteration >= max_iterations:
                    hit_iteration_limit = True
                    break
                iteration += 1

                if isinstance(provider, FailoverModelProvider):
                    active_provider_name = provider.active_provider_name
                    active_model = provider.active_model_name
                    active_effort = (
                        provider.active_entry.reasoning_effort
                        if provider.active_entry.reasoning_effort is not None
                        else (reasoning_effort or thread.reasoning_effort)
                    )

                last_usage_entry = self._thread_last_usage.get(thread.id)
                last_reported_tokens = last_usage_entry[0] if last_usage_entry else None
                msgs_since_report = (
                    messages[last_usage_entry[1] :] if last_usage_entry else None
                )
                compacted_this_step = False
                if self._compactor.should_compact(
                    messages,
                    cfg,
                    provider_id=active_provider_name,
                    model_id=active_model,
                    last_reported_input_tokens=last_reported_tokens,
                    messages_since_report=msgs_since_report,
                ):
                    await _run_compaction_step()
                    compacted_this_step = True

                stream_idle_timeout = cfg.effective_stream_idle_timeout(active_provider_name)
                stream_max_retries = cfg.effective_stream_max_retries(active_provider_name)
                stream_retries = 0

                while True:
                    reasoning_item: ReasoningItem | None = None
                    reasoning_parts: list[str] = []
                    agent_item: AgentMessageItem | None = None
                    text_parts: list[str] = []
                    tool_calls: list[dict[str, Any]] = []
                    partial_text = ""

                    request_messages = list(messages)
                    if skills_instruction is not None:
                        request_messages = _inject_system_instruction(
                            request_messages, skills_instruction
                        )
                    if multi_agent_instruction is not None:
                        request_messages = _inject_system_instruction(
                            request_messages, multi_agent_instruction
                        )
                    moim_context = self._load_moim_context(thread.id)
                    if moim_context:
                        request_messages = _inject_system_instruction(
                            request_messages, moim_context
                        )
                    if turn.mode == WorkMode.PLAN:
                        request_messages = _inject_system_instruction(
                            request_messages, _PLAN_MODE_INSTRUCTION
                        )
                    elif turn.mode == WorkMode.REVIEW:
                        request_messages = _inject_system_instruction(
                            request_messages, _REVIEW_MODE_INSTRUCTION
                        )
                    if output_schema is not None:
                        request_messages = _inject_output_schema_instruction(
                            request_messages, output_schema
                        )

                    stream_started_mono = time.monotonic()
                    try:
                        effective_effort = cfg.effective_reasoning_effort(
                            active_provider_name,
                            active_model,
                            override=active_effort,
                        )
                        raw_stream = provider.stream(
                            model=active_model,
                            messages=request_messages,
                            tools=tool_schemas,
                            reasoning_effort=effective_effort,
                        )
                        guarded_stream = _iter_with_idle_timeout(
                            raw_stream,
                            idle_timeout_seconds=stream_idle_timeout,
                            provider_name=getattr(provider, "name", active_provider_name),
                        )

                        async for chunk in guarded_stream:
                            if chunk.reasoning_delta:
                                estimated_output_chars += len(chunk.reasoning_delta)
                                if reasoning_item is None:
                                    reasoning_item = ReasoningItem(
                                        summary="",
                                        status=ItemStatus.IN_PROGRESS,
                                    )
                                    await self._emit(
                                        thread,
                                        ItemStartedEvent(
                                            thread_id=thread.id,
                                            turn_id=turn.id,
                                            item=reasoning_item.model_copy(deep=True),
                                        ),
                                        on_event=on_event,
                                    )
                                reasoning_parts.append(chunk.reasoning_delta)
                                await self._emit(
                                    thread,
                                    ItemDeltaEvent(
                                        thread_id=thread.id,
                                        turn_id=turn.id,
                                        item_id=reasoning_item.id,
                                        field="summary",
                                        delta=chunk.reasoning_delta,
                                    ),
                                    on_event=on_event,
                                )

                            if chunk.text_delta:
                                estimated_output_chars += len(chunk.text_delta)
                                if reasoning_item is not None:
                                    reasoning_item.summary = "".join(reasoning_parts)
                                    reasoning_item.status = ItemStatus.COMPLETED
                                    turn.items.append(reasoning_item)
                                    await self._emit(
                                        thread,
                                        ItemCompletedEvent(
                                            thread_id=thread.id,
                                            turn_id=turn.id,
                                            item=reasoning_item.model_copy(deep=True),
                                        ),
                                        on_event=on_event,
                                    )
                                    reasoning_item = None
                                    reasoning_parts = []

                                if agent_item is None:
                                    agent_item = AgentMessageItem(
                                        text="",
                                        status=ItemStatus.IN_PROGRESS,
                                    )
                                    await self._emit(
                                        thread,
                                        ItemStartedEvent(
                                            thread_id=thread.id,
                                            turn_id=turn.id,
                                            item=agent_item.model_copy(deep=True),
                                        ),
                                        on_event=on_event,
                                    )
                                text_parts.append(chunk.text_delta)
                                partial_text = "".join(text_parts)
                                await self._emit(
                                    thread,
                                    ItemDeltaEvent(
                                        thread_id=thread.id,
                                        turn_id=turn.id,
                                        item_id=agent_item.id,
                                        field="text",
                                        delta=chunk.text_delta,
                                    ),
                                    on_event=on_event,
                                )

                            if chunk.tool_calls:
                                tool_calls.extend(chunk.tool_calls)
                                estimated_output_chars += len(
                                    json.dumps(chunk.tool_calls, default=str)
                                )

                            if chunk.usage is not None:
                                total_usage.input_tokens += chunk.usage.input_tokens
                                total_usage.cached_input_tokens += chunk.usage.cached_input_tokens
                                total_usage.output_tokens += chunk.usage.output_tokens
                                total_usage.reasoning_tokens += chunk.usage.reasoning_tokens
                                if chunk.usage.input_tokens > 0:
                                    total_usage.context_tokens = (
                                        chunk.usage.input_tokens + chunk.usage.output_tokens
                                    )
                                    self._thread_last_usage[thread.id] = (
                                        chunk.usage.input_tokens,
                                        len(messages),
                                    )
                        model_stream_seconds += max(0.0, time.monotonic() - stream_started_mono)
                        if isinstance(provider, FailoverModelProvider):
                            active_provider_name = provider.active_provider_name
                            active_model = provider.active_model_name
                            active_effort = (
                                provider.active_entry.reasoning_effort
                                if provider.active_entry.reasoning_effort is not None
                                else (reasoning_effort or thread.reasoning_effort)
                            )
                        break
                    except Exception as exc:
                        # Cleanly close any dangling IN_PROGRESS items before retry or failure
                        # so the durable JSONL rollout never contains unterminated items.
                        if reasoning_item is not None:
                            reasoning_item.summary = "".join(reasoning_parts)
                            reasoning_item.status = ItemStatus.FAILED
                            turn.items.append(reasoning_item)
                            await self._emit(
                                thread,
                                ItemCompletedEvent(
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    item=reasoning_item.model_copy(deep=True),
                                ),
                                on_event=on_event,
                            )
                            reasoning_item = None
                        if agent_item is not None:
                            agent_item.text = "".join(text_parts)
                            agent_item.status = ItemStatus.FAILED
                            turn.items.append(agent_item)
                            await self._emit(
                                thread,
                                ItemCompletedEvent(
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    item=agent_item.model_copy(deep=True),
                                ),
                                on_event=on_event,
                            )
                            agent_item = None

                        # Official Codex one-shot ContextWindowExceeded recovery
                        if (
                            not compacted_this_step
                            and not text_parts
                            and not tool_calls
                            and is_context_overflow_error(exc)
                            and len(messages) > 2
                        ):
                            await _run_compaction_step()
                            compacted_this_step = True
                            continue

                        # Official Codex stream stall / disconnect retry loop (responses_retry.rs)
                        if (
                            not tool_calls
                            and stream_retries < stream_max_retries
                            and is_retryable_stream_error(exc)
                        ):
                            stream_retries += 1
                            retry_after = (
                                exc.retry_after_seconds
                                if isinstance(exc, ProviderError)
                                and exc.retry_after_seconds is not None
                                else None
                            )
                            delay = (
                                retry_after
                                if retry_after is not None
                                else min(
                                    30.0,
                                    self._stream_retry_base_delay * (2 ** (stream_retries - 1)),
                                )
                            )
                            await self._emit(
                                thread,
                                ErrorEvent(
                                    code="stream_reconnecting",
                                    message=(
                                        f"Reconnecting... {stream_retries}/{stream_max_retries} "
                                        f"({exc})"
                                    ),
                                    thread_id=thread.id,
                                    turn_id=turn.id,
                                    recoverable=True,
                                ),
                                on_event=on_event,
                            )
                            if delay > 0.0:
                                await asyncio.sleep(delay)
                            continue
                        raise

                if reasoning_item is not None:
                    reasoning_item.summary = "".join(reasoning_parts)
                    reasoning_item.status = ItemStatus.COMPLETED
                    turn.items.append(reasoning_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=reasoning_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )

                iteration_text = "".join(text_parts)
                if agent_item is not None:
                    agent_item.text = iteration_text
                    agent_item.status = ItemStatus.COMPLETED
                    agent_item.phase = "commentary" if tool_calls else "final_answer"
                    turn.items.append(agent_item)
                    await self._emit(
                        thread,
                        ItemCompletedEvent(
                            thread_id=thread.id,
                            turn_id=turn.id,
                            item=agent_item.model_copy(deep=True),
                        ),
                        on_event=on_event,
                    )
                    final_response = iteration_text

                if tool_calls:
                    messages.append(
                        {
                            "role": "assistant",
                            "content": iteration_text,
                            "tool_calls": tool_calls,
                        }
                    )
                elif agent_item is not None:
                    messages.append({"role": "assistant", "content": iteration_text})

                if not tool_calls:
                    if await self._drain_pending_steers(
                        thread=thread,
                        turn=turn,
                        messages=messages,
                        on_event=on_event,
                    ):
                        continue
                    if goal_mode_active and normalized_verify_cmd is not None:
                        goal_round += 1
                        passed, verify_output = await self._run_goal_verification(
                            thread=thread,
                            turn=turn,
                            cfg=cfg,
                            command=normalized_verify_cmd,
                            goal_round=goal_round,
                            on_event=on_event,
                        )
                        if passed:
                            break
                        if goal_round > 1 and round_tool_calls == 0:
                            if goal_round < effective_max_goal_rounds:
                                anti_spin_note = (
                                    f"Goal verification still failed on retry round "
                                    f"{goal_round}/{effective_max_goal_rounds} after 0 tool calls; "
                                    "stopping retries (anti-spin guard)."
                                )
                                await self._emit(
                                    thread,
                                    ErrorEvent(
                                        code="goal_anti_spin",
                                        message=anti_spin_note,
                                        thread_id=thread.id,
                                        turn_id=turn.id,
                                        recoverable=True,
                                    ),
                                    on_event=on_event,
                                )
                                notice_item = AgentMessageItem(
                                    text=anti_spin_note,
                                    status=ItemStatus.IN_PROGRESS,
                                    phase="final_answer",
                                )
                                await self._emit(
                                    thread,
                                    ItemStartedEvent(
                                        thread_id=thread.id,
                                        turn_id=turn.id,
                                        item=notice_item.model_copy(deep=True),
                                    ),
                                    on_event=on_event,
                                )
                                notice_item.status = ItemStatus.COMPLETED
                                turn.items.append(notice_item)
                                await self._emit(
                                    thread,
                                    ItemCompletedEvent(
                                        thread_id=thread.id,
                                        turn_id=turn.id,
                                        item=notice_item.model_copy(deep=True),
                                    ),
                                    on_event=on_event,
                                )
                                messages.append({"role": "assistant", "content": anti_spin_note})
                                final_response = (
                                    f"{final_response}\n\n{anti_spin_note}".strip()
                                    if final_response
                                    else anti_spin_note
                                )
                            break
                        if goal_round < effective_max_goal_rounds:
                            round_tool_calls = 0
                            messages.append(
                                {
                                    "role": "user",
                                    "content": (
                                        f"[GOAL VERIFICATION FAILED "
                                        f"(round {goal_round}/{effective_max_goal_rounds})]\n"
                                        f"{verify_output}\n"
                                        "Please fix the issue and satisfy the goal verification."
                                    ),
                                }
                            )
                            continue
                    break

                round_tool_calls += len(tool_calls)
                all_read_only = all(
                    not self._tools.is_mutating(_extract_tool_call_fields(tc)[1])
                    for tc in tool_calls
                )
                if all_read_only:
                    batch_results = await asyncio.gather(
                        *(
                            self._execute_single_tool_call(
                                thread=thread,
                                turn=turn,
                                tool_call=tc,
                                approval_policy=thread_approval_policy,
                                on_event=on_event,
                                web_search_enabled=web_search_enabled,
                            )
                            for tc in tool_calls
                        )
                    )
                    for completed_item, tool_message in batch_results:
                        turn.items.append(completed_item)
                        messages.append(tool_message)
                else:
                    workspace_lock = self._get_workspace_lock(thread.cwd)
                    async with workspace_lock:
                        for tc in tool_calls:
                            completed_item, tool_message = await self._execute_single_tool_call(
                                thread=thread,
                                turn=turn,
                                tool_call=tc,
                                approval_policy=thread_approval_policy,
                                on_event=on_event,
                                web_search_enabled=web_search_enabled,
                            )
                            turn.items.append(completed_item)
                            messages.append(tool_message)

                await self._drain_pending_steers(
                    thread=thread,
                    turn=turn,
                    messages=messages,
                    on_event=on_event,
                )

            if hit_iteration_limit and max_iterations is not None:
                limit_notice = (
                    f"Reached the configured turn step limit ({max_iterations} steps). "
                    "You can increase this limit or enable 'Unlimited' in Settings -> "
                    "General Defaults, or send 'continue' to keep going."
                )
                notice_item = AgentMessageItem(
                    text=limit_notice,
                    status=ItemStatus.IN_PROGRESS,
                    phase="final_answer",
                )
                await self._emit(
                    thread,
                    ItemStartedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=notice_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                notice_item.status = ItemStatus.COMPLETED
                turn.items.append(notice_item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=notice_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                messages.append({"role": "assistant", "content": limit_notice})
                final_response = limit_notice

            if output_schema is not None:
                _validate_output_schema(final_response, output_schema)

            if turn.mode == WorkMode.PLAN and final_response.strip():
                plan_item = PlanItem(
                    markdown=final_response,
                    status=ItemStatus.IN_PROGRESS,
                )
                await self._emit(
                    thread,
                    ItemStartedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=plan_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )
                plan_item.status = ItemStatus.COMPLETED
                turn.items.append(plan_item)
                await self._emit(
                    thread,
                    ItemCompletedEvent(
                        thread_id=thread.id,
                        turn_id=turn.id,
                        item=plan_item.model_copy(deep=True),
                    ),
                    on_event=on_event,
                )

            elapsed_seconds, avg_tps = _compute_turn_metrics()
            turn.usage = total_usage
            turn.duration_seconds = elapsed_seconds
            turn.tokens_per_second = avg_tps
            turn.status = TurnStatus.COMPLETED
            turn.completed_at = _utcnow()
            if not hit_iteration_limit:
                self._thread_open_task_id.pop(thread.id, None)
                self._thread_open_task_prompt.pop(thread.id, None)
            await self._store.save_turn(turn)
            self._interrupt_pending_turns.discard(key)
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
            self._pending_steers.pop(key, None)
            await self._emit(
                thread,
                TurnCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    status=TurnStatus.COMPLETED,
                    final_response=final_response,
                    usage=total_usage.model_copy(deep=True),
                    duration_seconds=elapsed_seconds,
                    tokens_per_second=avg_tps,
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        except asyncio.CancelledError:
            elapsed_seconds, avg_tps = _compute_turn_metrics()
            turn.usage = total_usage
            turn.duration_seconds = elapsed_seconds
            turn.tokens_per_second = avg_tps
            turn.status = TurnStatus.INTERRUPTED
            turn.completed_at = _utcnow()
            interrupted_text = partial_text or final_response
            await self._store.save_turn(turn)
            self._interrupt_pending_turns.discard(key)
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
            self._pending_steers.pop(key, None)
            await self._emit(
                thread,
                TurnCompletedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    status=TurnStatus.INTERRUPTED,
                    final_response=interrupted_text,
                    usage=total_usage.model_copy(deep=True),
                    duration_seconds=elapsed_seconds,
                    tokens_per_second=avg_tps,
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        except Exception as exc:
            turn.usage = total_usage
            turn.status = TurnStatus.FAILED
            turn.error = str(exc)
            turn.completed_at = _utcnow()
            await self._store.save_turn(turn)
            self._interrupt_pending_turns.discard(key)
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
            self._pending_steers.pop(key, None)
            await self._emit(
                thread,
                TurnFailedEvent(
                    thread_id=thread.id,
                    turn_id=turn.id,
                    error=str(exc),
                ),
                fsync=True,
                on_event=on_event,
            )
            return turn

        finally:
            if turn.checkpoint_ref is not None:
                with contextlib.suppress(OSError, ValueError, FileNotFoundError):
                    cp_manager = self._resolve_checkpoint_manager(thread.cwd)
                    await asyncio.to_thread(cp_manager.record_agent_state, turn.checkpoint_ref)
            if self._approval_gate is not None:
                reset_fn = getattr(self._approval_gate, "reset", None)
                if callable(reset_fn):
                    try:
                        sig = inspect.signature(reset_fn)
                        if "thread_id" in sig.parameters and "turn_id" in sig.parameters:
                            reset_fn(thread.id, turn.id)
                    except (TypeError, ValueError):
                        pass
            _CURRENT_WORK_MODE.reset(current_work_mode_token)
            _CURRENT_THREAD_ID.reset(current_thread_token)
            self._interrupt_pending_turns.discard(key)
            self._active_turns.pop(key, None)
            self._active_turn_meta.pop(key, None)
            self._pending_steers.pop(key, None)
            self._turn_event_subscribers.pop(key, None)
