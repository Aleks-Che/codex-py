"""Subagent role discovery, strict parent security inheritance, manager, and tools."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import tomllib
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from codex_core.config_loader import _iter_dirs_from_root_to_cwd, find_project_root
from codex_core.engine import CodexEngine
from codex_core.interfaces import ToolResult
from codex_core.paths import get_codex_home
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    CodexConfig,
    ExecutionTrustMode,
    PlanItem,
    ReasoningEffort,
    SandboxMode,
    TextInput,
    ThreadStartedEvent,
    Turn,
    TurnCompletedEvent,
    TurnStatus,
    WorkMode,
)

logger = logging.getLogger(__name__)

FORBIDDEN_SUBAGENT_TOML_KEYS: frozenset[str] = frozenset(
    {
        "sandbox_mode",
        "approval_policy",
        "default_permissions",
        "execution_trust_mode",
        "model_provider",
        "mcp_servers",
        "model_providers",
        "openai_base_url",
        "permissions",
    }
)

_FORBIDDEN_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "default_permissions",
        "permissions",
        "mcp_servers",
        "model_providers",
        "openai_base_url",
        "approvals_reviewer",
        "client_disconnect_policy",
        "shell_environment_policy",
    }
)

_ALLOWED_OVERRIDE_KEYS: frozenset[str] = frozenset(
    {
        "sandbox_mode",
        "approval_policy",
        "execution_trust_mode",
        "model_provider",
        "model",
        "reasoning_effort",
        "model_reasoning_effort",
        "read_only",
    }
)

_SANDBOX_RANK: dict[SandboxMode, int] = {
    SandboxMode.READ_ONLY: 0,
    SandboxMode.WORKSPACE_WRITE: 1,
    SandboxMode.DANGER_FULL_ACCESS: 2,
}

_APPROVAL_RANK: dict[ApprovalPolicy, int] = {
    ApprovalPolicy.ON_REQUEST: 0,
    ApprovalPolicy.NEVER: 1,
}

_TRUST_MODE_RANK: dict[ExecutionTrustMode, int] = {
    ExecutionTrustMode.OS_SANDBOXED: 0,
    ExecutionTrustMode.TRUSTED_LOCAL_DEV: 1,
}


def _utcnow() -> datetime:
    return datetime.now(UTC)


class SubagentSecurityError(PermissionError):
    """Raised when a subagent attempts to escalate past its parent's security boundary."""


class SubagentRole(BaseModel):
    """Configuration schema for a built-in or TOML-defined subagent role."""

    name: str
    description: str
    developer_instructions: str
    model: str | None = None
    reasoning_effort: ReasoningEffort | None = None
    read_only: bool = False
    role_warnings: list[str] = Field(default_factory=list)


BUILTIN_SUBAGENT_ROLES: dict[str, SubagentRole] = {
    "default": SubagentRole(
        name="default",
        description="General-purpose subagent for delegated research, analysis, and tasks.",
        developer_instructions=(
            "You are a focused subagent assisting a parent agent. "
            "Complete the assigned task accurately and concisely, then report clear findings."
        ),
        read_only=False,
    ),
    "worker": SubagentRole(
        name="worker",
        description="Implementation worker subagent for targeted code changes and verification.",
        developer_instructions=(
            "You are an implementation worker subagent. Make minimal, well-tested changes "
            "scoped strictly to the delegated task and summarize modified files and verification."
        ),
        read_only=False,
    ),
    "explorer": SubagentRole(
        name="explorer",
        description="Read-only codebase explorer subagent for fast inspection and synthesis.",
        developer_instructions=(
            "You are a read-only codebase explorer subagent. Inspect files and search the "
            "workspace without modifying files or running mutating commands, and return "
            "concise factual findings with file references."
        ),
        read_only=True,
    ),
}


def _parse_role_toml(toml_path: Path) -> SubagentRole:
    """Parse one ``*.toml`` role definition while stripping forbidden escalation keys."""
    try:
        raw_text = toml_path.read_text(encoding="utf-8-sig")
        raw_data = tomllib.loads(raw_text)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Failed to parse subagent role TOML {toml_path}: {exc}") from exc

    role_warnings: list[str] = []
    for key in sorted(list(raw_data.keys())):
        if key in FORBIDDEN_SUBAGENT_TOML_KEYS:
            raw_data.pop(key, None)
            warning = f"Ignored forbidden escalation key '{key}' in subagent role {toml_path}"
            role_warnings.append(warning)
            logger.warning(warning)

    raw_name = raw_data.get("name")
    if isinstance(raw_name, str) and raw_name.strip():
        role_name = raw_name.strip()
    elif raw_name is None:
        role_name = toml_path.stem
    else:
        raise ValueError(f"Invalid 'name' in subagent role {toml_path}: expected string")

    raw_description = raw_data.get("description", "")
    if not isinstance(raw_description, str):
        raise ValueError(f"Invalid 'description' in subagent role {toml_path}: expected string")

    raw_instructions = raw_data.get("developer_instructions", "")
    if not isinstance(raw_instructions, str):
        raise ValueError(
            f"Invalid 'developer_instructions' in subagent role {toml_path}: expected string"
        )

    raw_model = raw_data.get("model")
    if raw_model is not None and (not isinstance(raw_model, str) or not raw_model.strip()):
        raise ValueError(f"Invalid 'model' in subagent role {toml_path}: expected non-empty string")
    model_val = raw_model.strip() if isinstance(raw_model, str) else None

    raw_effort = raw_data.get("reasoning_effort")
    effort_val: ReasoningEffort | None = None
    if raw_effort is not None:
        if not isinstance(raw_effort, str):
            raise ValueError(
                f"Invalid 'reasoning_effort' in subagent role {toml_path}: expected string"
            )
        try:
            effort_val = ReasoningEffort(raw_effort)
        except ValueError as exc:
            raise ValueError(
                f"Invalid 'reasoning_effort' in subagent role {toml_path}: {raw_effort!r}"
            ) from exc

    raw_read_only = raw_data.get("read_only", False)
    if not isinstance(raw_read_only, bool):
        raise ValueError(f"Invalid 'read_only' in subagent role {toml_path}: expected boolean")

    return SubagentRole(
        name=role_name,
        description=raw_description,
        developer_instructions=raw_instructions,
        model=model_val,
        reasoning_effort=effort_val,
        read_only=raw_read_only,
        role_warnings=role_warnings,
    )


def _overlay_roles_from_dir(roles: dict[str, SubagentRole], directory: Path) -> None:
    if not directory.is_dir():
        return
    for toml_path in sorted(directory.glob("*.toml"), key=lambda p: p.name.lower()):
        if not toml_path.is_file():
            continue
        parsed = _parse_role_toml(toml_path)
        roles[parsed.name] = parsed


def load_subagent_roles(
    *,
    cwd: Path,
    home: Path | None = None,
    trusted_project: bool = False,
    extra_dirs: Sequence[Path] = (),
) -> dict[str, SubagentRole]:
    """Load subagent roles from built-ins, user home, extra dirs, and trusted projects.

    Precedence (lowest -> highest):
      1. ``BUILTIN_SUBAGENT_ROLES``
      2. ``<home>/agents/*.toml``
      3. ``extra_dirs`` (in order)
      4. ``<project_root>/.codex/agents/*.toml`` (walked down to ``cwd``; ONLY if
         ``trusted_project=True``)

    Any forbidden security escalation key present in a role TOML file is stripped and
    recorded in ``role.role_warnings``.
    """
    roles: dict[str, SubagentRole] = {
        name: role.model_copy(deep=True) for name, role in BUILTIN_SUBAGENT_ROLES.items()
    }

    resolved_home = (home or get_codex_home()).resolve()
    _overlay_roles_from_dir(roles, resolved_home / "agents")

    for extra_dir in extra_dirs:
        _overlay_roles_from_dir(roles, Path(extra_dir).resolve())

    if trusted_project:
        resolved_cwd = cwd.resolve()
        project_root = find_project_root(resolved_cwd)
        for directory in _iter_dirs_from_root_to_cwd(project_root, resolved_cwd):
            _overlay_roles_from_dir(roles, directory / ".codex" / "agents")

    return roles


def _coerce_sandbox_mode(value: Any) -> SandboxMode:
    if isinstance(value, SandboxMode):
        return value
    if isinstance(value, str):
        try:
            return SandboxMode(value)
        except ValueError as exc:
            raise SubagentSecurityError(f"Invalid sandbox_mode override: {value!r}") from exc
    raise SubagentSecurityError(f"Invalid sandbox_mode override type: {type(value).__name__}")


def _coerce_approval_policy(value: Any) -> ApprovalPolicy:
    if isinstance(value, ApprovalPolicy):
        return value
    if isinstance(value, str):
        try:
            return ApprovalPolicy(value)
        except ValueError as exc:
            raise SubagentSecurityError(f"Invalid approval_policy override: {value!r}") from exc
    raise SubagentSecurityError(f"Invalid approval_policy override type: {type(value).__name__}")


def _coerce_trust_mode(value: Any) -> ExecutionTrustMode:
    if isinstance(value, ExecutionTrustMode):
        return value
    if isinstance(value, str):
        try:
            return ExecutionTrustMode(value)
        except ValueError as exc:
            raise SubagentSecurityError(
                f"Invalid execution_trust_mode override: {value!r}"
            ) from exc
    raise SubagentSecurityError(
        f"Invalid execution_trust_mode override type: {type(value).__name__}"
    )


def validate_child_security_inheritance(
    parent_cfg: CodexConfig,
    parent_policy: ApprovalPolicy,
    requested_overrides: dict[str, Any] | None = None,
) -> tuple[CodexConfig, ApprovalPolicy]:
    """Validate and apply non-escalating child overrides against parent security bounds.

    Raises ``SubagentSecurityError`` on any attempt to:
      - widen ``sandbox_mode`` (``read-only`` -> ``workspace-write`` / ``danger-full-access``,
        or ``workspace-write`` -> ``danger-full-access``)
      - widen ``approval_policy`` (``on-request`` -> ``never``)
      - widen ``execution_trust_mode`` (``os_sandboxed`` -> ``trusted_local_dev``)
      - switch ``model_provider``
      - override forbidden permission/provider/MCP security keys
    """
    child_cfg = parent_cfg.model_copy(deep=True)
    child_policy = parent_policy
    child_cfg.approval_policy = child_policy

    if not requested_overrides:
        return child_cfg, child_policy

    for key in requested_overrides:
        if key in _FORBIDDEN_OVERRIDE_KEYS:
            raise SubagentSecurityError(
                f"Subagent cannot override security-protected key '{key}'"
            )
        if key not in _ALLOWED_OVERRIDE_KEYS:
            raise SubagentSecurityError(
                f"Unsupported or forbidden subagent override key '{key}'"
            )

    if "sandbox_mode" in requested_overrides:
        requested_sandbox = _coerce_sandbox_mode(requested_overrides["sandbox_mode"])
        if _SANDBOX_RANK[requested_sandbox] > _SANDBOX_RANK[parent_cfg.sandbox_mode]:
            raise SubagentSecurityError(
                f"Subagent cannot widen sandbox_mode from '{parent_cfg.sandbox_mode.value}' "
                f"to '{requested_sandbox.value}'"
            )
        child_cfg.sandbox_mode = requested_sandbox

    if "approval_policy" in requested_overrides:
        requested_policy = _coerce_approval_policy(requested_overrides["approval_policy"])
        if _APPROVAL_RANK[requested_policy] > _APPROVAL_RANK[parent_policy]:
            raise SubagentSecurityError(
                f"Subagent cannot widen approval_policy from '{parent_policy.value}' "
                f"to '{requested_policy.value}'"
            )
        child_policy = requested_policy
        child_cfg.approval_policy = child_policy

    if "execution_trust_mode" in requested_overrides:
        requested_trust = _coerce_trust_mode(requested_overrides["execution_trust_mode"])
        if _TRUST_MODE_RANK[requested_trust] > _TRUST_MODE_RANK[parent_cfg.execution_trust_mode]:
            raise SubagentSecurityError(
                "Subagent cannot widen execution_trust_mode from "
                f"'{parent_cfg.execution_trust_mode.value}' to '{requested_trust.value}'"
            )
        child_cfg.execution_trust_mode = requested_trust

    if "model_provider" in requested_overrides:
        requested_provider = requested_overrides["model_provider"]
        if (
            not isinstance(requested_provider, str)
            or requested_provider != parent_cfg.model_provider
        ):
            raise SubagentSecurityError(
                f"Subagent cannot switch model_provider from '{parent_cfg.model_provider}' "
                f"to '{requested_provider}'"
            )

    if "read_only" in requested_overrides:
        raw_ro = requested_overrides["read_only"]
        if not isinstance(raw_ro, bool):
            raise SubagentSecurityError("Invalid 'read_only' override: expected boolean")
        if raw_ro:
            child_cfg.sandbox_mode = SandboxMode.READ_ONLY
        elif parent_cfg.sandbox_mode == SandboxMode.READ_ONLY:
            raise SubagentSecurityError(
                "Subagent cannot disable read_only under a read-only parent thread"
            )

    if "model" in requested_overrides:
        raw_model = requested_overrides["model"]
        if not isinstance(raw_model, str) or not raw_model.strip():
            raise ValueError("Invalid 'model' override: expected a non-empty string")
        child_cfg.model = raw_model.strip()

    for effort_key in ("reasoning_effort", "model_reasoning_effort"):
        if effort_key in requested_overrides:
            raw_effort = requested_overrides[effort_key]
            if isinstance(raw_effort, ReasoningEffort):
                child_cfg.model_reasoning_effort = raw_effort
            elif isinstance(raw_effort, str):
                child_cfg.model_reasoning_effort = ReasoningEffort(raw_effort)
            else:
                raise ValueError(f"Invalid '{effort_key}' override: expected ReasoningEffort")

    return child_cfg, child_policy


@dataclass(slots=True)
class SubagentResult:
    """Final outcome returned by ``SubagentManager.wait_agent``."""

    child_thread_id: str
    role: str
    status: TurnStatus
    final_response: str
    error: str | None = None


@dataclass(slots=True)
class _ManagedSubagent:
    child_thread_id: str
    parent_thread_id: str
    role: str
    turn_id: str
    task: asyncio.Task[Turn]
    read_only: bool
    title: str
    created_at: datetime = field(default_factory=_utcnow)


def _extract_turn_final_response(turn: Turn) -> str:
    for item in reversed(turn.items):
        if isinstance(item, AgentMessageItem):
            return item.text
    for item in reversed(turn.items):
        if isinstance(item, PlanItem):
            return item.markdown
    return ""


class SubagentManager:
    """Manages isolated child subagent threads with strict parent security inheritance."""

    def __init__(
        self,
        engine: CodexEngine,
        *,
        max_concurrent: int = 4,
        roles: dict[str, SubagentRole] | None = None,
    ) -> None:
        if max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        self._engine = engine
        self._max_concurrent = max_concurrent
        source_roles = roles if roles is not None else BUILTIN_SUBAGENT_ROLES
        self._roles: dict[str, SubagentRole] = {
            name: role.model_copy(deep=True) for name, role in source_roles.items()
        }
        self._agents: dict[str, _ManagedSubagent] = {}

    @property
    def max_concurrent(self) -> int:
        return self._max_concurrent

    @property
    def roles(self) -> dict[str, SubagentRole]:
        return {name: role.model_copy(deep=True) for name, role in self._roles.items()}

    async def spawn_agent(
        self,
        parent_thread_id: str,
        *,
        role: str = "default",
        prompt: str,
        title: str | None = None,
        requested_overrides: dict[str, Any] | None = None,
    ) -> str:
        """Spawn an isolated child thread and start its turn in the background."""
        role_spec = self._roles.get(role)
        if role_spec is None:
            raise KeyError(f"Unknown subagent role: {role!r}")

        parent_thread = await self._engine.get_thread(parent_thread_id)
        if parent_thread is None:
            raise KeyError(f"Parent thread not found: {parent_thread_id}")

        active_children = sum(
            1
            for entry in self._agents.values()
            if entry.parent_thread_id == parent_thread_id and not entry.task.done()
        )
        if active_children >= self._max_concurrent:
            raise RuntimeError(
                f"Maximum concurrent subagents ({self._max_concurrent}) reached "
                f"for parent thread '{parent_thread_id}'"
            )

        parent_cfg = self._engine._resolve_thread_config(parent_thread)
        parent_policy = self._engine._resolve_thread_approval_policy(parent_thread, parent_cfg)
        child_cfg, child_policy = validate_child_security_inheritance(
            parent_cfg,
            parent_policy,
            requested_overrides,
        )

        # Resolve model and reasoning effort without widening security boundaries.
        overrides = requested_overrides or {}
        if "model" in overrides:
            child_model = child_cfg.model
        elif role_spec.model is not None:
            child_model = role_spec.model
            child_cfg.model = child_model
        else:
            child_model = parent_thread.model
            child_cfg.model = child_model

        if (
            "reasoning_effort" not in overrides
            and "model_reasoning_effort" not in overrides
            and role_spec.reasoning_effort is not None
        ):
            child_cfg.model_reasoning_effort = role_spec.reasoning_effort

        effective_read_only = (
            role_spec.read_only
            or parent_cfg.sandbox_mode == SandboxMode.READ_ONLY
            or child_cfg.sandbox_mode == SandboxMode.READ_ONLY
        )
        if effective_read_only:
            child_cfg.sandbox_mode = SandboxMode.READ_ONLY
            turn_mode = WorkMode.PLAN
        else:
            turn_mode = WorkMode.DEFAULT

        prompt_preview = " ".join(prompt.split())[:48] or "subagent"
        resolved_title = title if title is not None else f"[{role_spec.name}] {prompt_preview}"

        child_thread = await self._engine.start_thread(
            cwd=parent_thread.cwd,
            model=child_model,
            provider=parent_thread.provider,
            title=resolved_title,
            ephemeral=parent_thread.ephemeral,
            approval_policy=child_policy,
        )
        child_thread.parent_thread_id = parent_thread_id
        if not child_thread.ephemeral:
            await self._engine.store.replace_events(
                child_thread.id,
                [ThreadStartedEvent(seq=1, thread=child_thread.model_copy(deep=True))],
            )
        await self._engine.store.save_thread(child_thread)
        if self._engine.index is not None and not child_thread.ephemeral:
            await self._engine.index.upsert_thread(child_thread, body_text="")

        self._engine._thread_configs[child_thread.id] = child_cfg
        self._engine._thread_approval_policies[child_thread.id] = child_policy
        if parent_thread_id in self._engine._thread_providers:
            self._engine._thread_providers[child_thread.id] = self._engine._thread_providers[
                parent_thread_id
            ]

        role_instructions = role_spec.developer_instructions.strip()
        if role_instructions:
            role_block = f"Subagent Role ({role_spec.name}):\n{role_instructions}"
            existing_messages = self._engine._thread_messages.get(child_thread.id)
            if existing_messages is not None:
                existing_messages.append({"role": "system", "content": role_block})
            existing_instr = self._engine._thread_instructions.get(child_thread.id, "")
            self._engine._thread_instructions[child_thread.id] = (
                f"{existing_instr}\n\n{role_block}" if existing_instr else role_block
            )

        turn, task = await self._engine.start_turn_task(
            thread_id=child_thread.id,
            inputs=[TextInput(text=prompt)],
            mode=turn_mode,
        )
        self._agents[child_thread.id] = _ManagedSubagent(
            child_thread_id=child_thread.id,
            parent_thread_id=parent_thread_id,
            role=role_spec.name,
            turn_id=turn.id,
            task=task,
            read_only=effective_read_only,
            title=resolved_title,
        )
        return child_thread.id

    async def wait_agent(
        self,
        child_thread_id: str,
        *,
        timeout_seconds: float = 60.0,
    ) -> SubagentResult:
        """Await a spawned subagent's turn completion up to ``timeout_seconds``."""
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be > 0")
        entry = self._agents.get(child_thread_id)
        if entry is None:
            raise KeyError(f"Subagent thread not found: {child_thread_id}")

        try:
            turn = await asyncio.wait_for(asyncio.shield(entry.task), timeout=timeout_seconds)
        except asyncio.CancelledError:
            return SubagentResult(
                child_thread_id=child_thread_id,
                role=entry.role,
                status=TurnStatus.INTERRUPTED,
                final_response="",
                error=None,
            )

        final_response = _extract_turn_final_response(turn)
        if not final_response:
            events = await self._engine.read_events(child_thread_id)
            for ev in reversed(events):
                if isinstance(ev, TurnCompletedEvent) and ev.turn_id == turn.id:
                    final_response = ev.final_response
                    break

        return SubagentResult(
            child_thread_id=child_thread_id,
            role=entry.role,
            status=turn.status,
            final_response=final_response,
            error=turn.error,
        )

    async def close_agent(self, child_thread_id: str) -> bool:
        """Interrupt an active subagent turn and remove it from the managed agent map."""
        entry = self._agents.pop(child_thread_id, None)
        if entry is None:
            return False

        if not entry.task.done():
            await self._engine.interrupt_turn(child_thread_id, entry.turn_id)
            with contextlib.suppress(asyncio.CancelledError):
                await entry.task
        return True

    def list_agents(self, parent_thread_id: str | None = None) -> list[dict[str, Any]]:
        """List managed subagents, optionally filtered by ``parent_thread_id``."""
        result: list[dict[str, Any]] = []
        for entry in self._agents.values():
            if parent_thread_id is not None and entry.parent_thread_id != parent_thread_id:
                continue
            active = not entry.task.done()
            if active:
                status_str = TurnStatus.RUNNING.value
            elif entry.task.cancelled():
                status_str = TurnStatus.INTERRUPTED.value
            elif entry.task.exception() is not None:
                status_str = TurnStatus.FAILED.value
            else:
                status_str = entry.task.result().status.value

            result.append(
                {
                    "child_thread_id": entry.child_thread_id,
                    "parent_thread_id": entry.parent_thread_id,
                    "role": entry.role,
                    "turn_id": entry.turn_id,
                    "title": entry.title,
                    "read_only": entry.read_only,
                    "active": active,
                    "status": status_str,
                }
            )
        return result


class SpawnAgentTool:
    """Built-in orchestrator tool for spawning a subagent under the current thread."""

    name: str = "spawn_agent"
    description: str = "Spawn an isolated subagent thread under the current parent thread."
    is_mutating: bool = False

    def __init__(
        self,
        manager: SubagentManager,
        parent_thread_id_getter: Callable[[], str | None],
    ) -> None:
        self._manager = manager
        self._parent_thread_id_getter = parent_thread_id_getter

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "description": "Subagent role name (e.g. 'default', 'worker', 'explorer').",
                    "default": "default",
                },
                "prompt": {
                    "type": "string",
                    "description": "Task instructions for the spawned subagent.",
                },
                "title": {
                    "type": "string",
                    "description": "Optional title for the child thread.",
                },
                "requested_overrides": {
                    "type": "object",
                    "description": "Optional non-escalating overrides for the child subagent.",
                },
            },
            "required": ["prompt"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        parent_thread_id = self._parent_thread_id_getter()
        if not isinstance(parent_thread_id, str) or not parent_thread_id.strip():
            return ToolResult(
                output="Cannot spawn subagent: no active parent thread ID.",
                is_error=True,
            )

        prompt = arguments.get("prompt")
        if not isinstance(prompt, str) or not prompt.strip():
            return ToolResult(
                output="Invalid argument 'prompt': expected a non-empty string.",
                is_error=True,
            )

        role = arguments.get("role", "default")
        if not isinstance(role, str) or not role.strip():
            return ToolResult(
                output="Invalid argument 'role': expected a non-empty string.",
                is_error=True,
            )

        raw_title = arguments.get("title")
        if raw_title is not None and not isinstance(raw_title, str):
            return ToolResult(
                output="Invalid argument 'title': expected a string.",
                is_error=True,
            )

        raw_overrides = arguments.get("requested_overrides")
        if raw_overrides is not None and not isinstance(raw_overrides, dict):
            return ToolResult(
                output="Invalid argument 'requested_overrides': expected an object.",
                is_error=True,
            )

        try:
            child_thread_id = await self._manager.spawn_agent(
                parent_thread_id,
                role=role.strip(),
                prompt=prompt,
                title=raw_title,
                requested_overrides=raw_overrides,
            )
        except (SubagentSecurityError, KeyError, RuntimeError, ValueError) as exc:
            return ToolResult(output=str(exc), is_error=True)

        payload = {
            "child_thread_id": child_thread_id,
            "parent_thread_id": parent_thread_id,
            "role": role.strip(),
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=False,
            metadata=payload,
        )


class WaitAgentTool:
    """Built-in orchestrator tool for awaiting a spawned subagent's result."""

    name: str = "wait_agent"
    description: str = "Wait for a spawned subagent to finish and return its final response."
    is_mutating: bool = False

    def __init__(self, manager: SubagentManager) -> None:
        self._manager = manager

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "child_thread_id": {
                    "type": "string",
                    "description": "Child thread ID returned by spawn_agent.",
                },
                "timeout_seconds": {
                    "type": "number",
                    "description": "Maximum seconds to wait for completion.",
                    "default": 60.0,
                    "exclusiveMinimum": 0,
                },
            },
            "required": ["child_thread_id"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        child_thread_id = arguments.get("child_thread_id")
        if not isinstance(child_thread_id, str) or not child_thread_id.strip():
            return ToolResult(
                output="Invalid argument 'child_thread_id': expected a non-empty string.",
                is_error=True,
            )

        raw_timeout = arguments.get("timeout_seconds", 60.0)
        if (
            isinstance(raw_timeout, bool)
            or not isinstance(raw_timeout, int | float)
            or raw_timeout <= 0
        ):
            return ToolResult(
                output="Invalid argument 'timeout_seconds': expected a positive number.",
                is_error=True,
            )

        try:
            result = await self._manager.wait_agent(
                child_thread_id.strip(),
                timeout_seconds=float(raw_timeout),
            )
        except (KeyError, TimeoutError, ValueError) as exc:
            return ToolResult(output=str(exc), is_error=True)

        payload: dict[str, Any] = {
            "child_thread_id": result.child_thread_id,
            "role": result.role,
            "status": result.status.value,
            "final_response": result.final_response,
            "error": result.error,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=result.status == TurnStatus.FAILED,
            metadata=payload,
        )


class CloseAgentTool:
    """Built-in orchestrator tool for interrupting and closing a spawned subagent."""

    name: str = "close_agent"
    description: str = "Interrupt an active subagent turn and remove it from the active pool."
    is_mutating: bool = False

    def __init__(self, manager: SubagentManager) -> None:
        self._manager = manager

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "child_thread_id": {
                    "type": "string",
                    "description": "Child thread ID of the subagent to close.",
                },
            },
            "required": ["child_thread_id"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        child_thread_id = arguments.get("child_thread_id")
        if not isinstance(child_thread_id, str) or not child_thread_id.strip():
            return ToolResult(
                output="Invalid argument 'child_thread_id': expected a non-empty string.",
                is_error=True,
            )

        closed = await self._manager.close_agent(child_thread_id.strip())
        payload = {
            "child_thread_id": child_thread_id.strip(),
            "closed": closed,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=not closed,
            metadata=payload,
        )
