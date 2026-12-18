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
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel, Field

from codex_core.config_loader import (
    _iter_dirs_from_root_to_cwd,
    find_project_root,
    is_project_trusted,
)
from codex_core.engine import _CURRENT_THREAD_ID, CodexEngine
from codex_core.interfaces import ToolResult
from codex_core.paths import get_codex_home
from codex_core.permissions import resolve_permission_profile
from codex_protocol import (
    AgentMessageItem,
    ApprovalPolicy,
    CodexConfig,
    ExecutionTrustMode,
    NetworkPolicy,
    PermissionProfile,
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

if TYPE_CHECKING:
    from codex_core.worktrees import WorktreeManager

logger = logging.getLogger(__name__)

SUBAGENT_TOOL_NAMES: frozenset[str] = frozenset(
    {"spawn_agent", "wait_agent", "send_input", "close_agent", "list_agents"}
)

DEFAULT_AGENT_MAX_DEPTH = 1
DEFAULT_WAIT_TIMEOUT_SECONDS = 60.0
MAX_WAIT_TIMEOUT_SECONDS = 600.0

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

_READ_ONLY_WORK_MODES: frozenset[WorkMode] = frozenset({WorkMode.PLAN, WorkMode.REVIEW})
_SUBAGENT_READONLY_PROFILE_NAME = "__codex_subagent_readonly__"


def _config_is_read_only(cfg: CodexConfig, workspace_root: Path) -> bool:
    """Return True when ``cfg`` is effectively read-only (sandbox_mode or empty writable_roots)."""
    if cfg.sandbox_mode == SandboxMode.READ_ONLY:
        return True
    try:
        profile = resolve_permission_profile(cfg, workspace_root=workspace_root)
    except ValueError:
        return True
    return len(profile.writable_roots) == 0


def _enforce_readonly_config(cfg: CodexConfig, workspace_root: Path) -> None:
    """Forcibly narrow ``cfg`` to strictly read-only while preserving parent path restrictions."""
    if cfg.default_permissions is not None and cfg.default_permissions != ":read-only":
        try:
            prev_profile = resolve_permission_profile(cfg, workspace_root=workspace_root)
            cfg.permissions[_SUBAGENT_READONLY_PROFILE_NAME] = PermissionProfile(
                name=_SUBAGENT_READONLY_PROFILE_NAME,
                extends=":read-only",
                description="Enforced read-only subagent permission profile.",
                writable_roots=[],
                read_only_paths=list(prev_profile.read_only_paths),
                denied_globs=list(prev_profile.denied_globs),
                network=NetworkPolicy(enabled=False),
            )
            cfg.default_permissions = _SUBAGENT_READONLY_PROFILE_NAME
        except ValueError:
            cfg.default_permissions = ":read-only"
    cfg.sandbox_mode = SandboxMode.READ_ONLY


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
        description=(
            "Implementation worker subagent for targeted code changes and verification "
            "(assign explicit disjoint file ownership when running multiple workers in parallel)."
        ),
        developer_instructions=(
            "You are an implementation worker subagent. You share the workspace filesystem with "
            "your parent agent and sibling workers — stay strictly within your assigned files, "
            "make minimal well-tested changes, and summarize modified files and verification."
        ),
        read_only=False,
    ),
    "explorer": SubagentRole(
        name="explorer",
        description="Read-only codebase explorer subagent for fast inspection and synthesis.",
        developer_instructions=(
            "You are a read-only codebase explorer subagent. Inspect files and search the "
            "workspace without modifying files or running mutating commands, and return "
            "concise factual findings with exact file paths and line numbers."
        ),
        read_only=True,
    ),
    "planner": SubagentRole(
        name="planner",
        description=(
            "Read-only specification and milestone planner subagent for concrete SPEC.md "
            "and PLAN.json design without editing project code."
        ),
        developer_instructions=(
            "You are a read-only specification and milestone planner subagent. "
            "Inspect the workspace without editing project code or running mutating commands. "
            "Produce a concrete SPEC.md and PLAN.json with ordered milestones, explicit file "
            "ownership, verifiable acceptance criteria, edge cases, and verification commands."
        ),
        read_only=True,
    ),
    "evaluator": SubagentRole(
        name="evaluator",
        description=(
            "Independent skeptical read-only QA verifier subagent that audits diffs, tests, "
            "and artifacts against acceptance criteria."
        ),
        developer_instructions=(
            "You are an independent, skeptical read-only QA evaluator subagent. "
            "Do not edit project code and never accept plausibility without concrete evidence. "
            "Verify actual diffs, file contents, test results, and artifacts against every "
            "acceptance criterion, and return a structured JSON verdict with "
            '{"verdict": "PASS" | "NEEDS_WORK" | "BLOCKED", "summary": "...", '
            '"evidence": [...], "findings": [...], "blocking_issues": [...]}.'
        ),
        read_only=True,
    ),
}


def format_roles_summary(roles: dict[str, SubagentRole]) -> str:
    """Format available subagent roles for prompt & tool descriptions (like codex-main)."""
    lines: list[str] = []
    for name in sorted(roles):
        spec = roles[name]
        extras: list[str] = []
        if spec.read_only:
            extras.append("read-only")
        if spec.model:
            extras.append(f"model={spec.model}")
        suffix = f" ({', '.join(extras)})" if extras else ""
        desc = spec.description.strip() or "Subagent role."
        lines.append(f"- `{name}`{suffix}: {desc}")
    return "\n".join(lines)


def build_multi_agent_instructions(
    *,
    max_sessions: int,
    max_subagents: int,
    depth: int,
    max_depth: int,
    roles: dict[str, SubagentRole],
) -> str:
    """Build official Codex-style ``<multi_agent_role>`` & ``<multi_agent_mode>`` instructions."""
    if depth >= max_depth:
        return (
            "<multi_agent_role>\n"
            "You are a focused subagent working on a delegated task for a parent agent.\n"
            "All agents share the same workspace filesystem and cwd; your file edits are "
            "immediately visible to the parent agent.\n"
            "Complete your assigned task directly and return a clear, concise final response. "
            "Do not attempt to spawn further subagents.\n"
            "</multi_agent_role>"
        )

    if max_subagents <= 0:
        return (
            "<multi_agent_role>\n"
            "There is 1 available concurrency slot for the current provider "
            "(0 concurrent subagents available). Solve tasks directly without spawning subagents.\n"
            "</multi_agent_role>"
        )

    roles_block = format_roles_summary(roles)
    return (
        "<multi_agent_role>\n"
        "You are the primary orchestrator agent. You can delegate bounded or parallel work to "
        "isolated subagents using `spawn_agent`, `wait_agent`, `send_input`, `list_agents`, and "
        "`close_agent`.\n"
        "All agents share the same workspace filesystem and cwd, so edits made by any agent are "
        "immediately visible to others.\n"
        f"There are {max_sessions} available concurrency slots for this provider, meaning up to "
        f"{max_sessions} agents can be active at once including you "
        f"(up to {max_subagents} concurrent subagent"
        f"{'s' if max_subagents != 1 else ''}).\n"
        "Completed or active subagents count against open slots until finished or closed; "
        "use `close_agent` to clean up unneeded subagents and free slots.\n\n"
        "Available subagent roles:\n"
        f"{roles_block}\n"
        "</multi_agent_role>\n\n"
        "<multi_agent_mode>\n"
        "When a task splits cleanly into independent pieces (e.g. exploring multiple modules in "
        "parallel with `explorer`, or implementing independent files/modules with `worker`), "
        "proactively spawn subagents if it saves time or improves quality. Give each `worker` "
        "explicit disjoint file ownership, keep critical-path blocking work local, wait for "
        "spawned subagents with `wait_agent` before giving your final answer, and do not "
        "duplicate work you delegated.\n"
        "</multi_agent_mode>"
    )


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
    *,
    parent_provider: str | None = None,
    parent_work_mode: WorkMode | None = None,
    parent_read_only: bool = False,
) -> tuple[CodexConfig, ApprovalPolicy]:
    """Validate and apply non-escalating child overrides against parent security bounds.

    Raises ``SubagentSecurityError`` on any attempt to:
      - widen ``sandbox_mode`` (``read-only`` -> ``workspace-write`` / ``danger-full-access``,
        or ``workspace-write`` -> ``danger-full-access``)
      - widen ``approval_policy`` (``on-request`` -> ``never``)
      - widen ``execution_trust_mode`` (``os_sandboxed`` -> ``trusted_local_dev``)
      - switch ``model_provider``
      - disable read-only under a read-only parent (including Plan/Review work modes)
      - override forbidden permission/provider/MCP security keys
    """
    child_cfg = parent_cfg.model_copy(deep=True)
    child_policy = parent_policy
    child_cfg.approval_policy = child_policy

    effective_parent_ro = (
        parent_read_only
        or parent_cfg.sandbox_mode == SandboxMode.READ_ONLY
        or parent_work_mode in _READ_ONLY_WORK_MODES
    )
    effective_parent_sandbox = (
        SandboxMode.READ_ONLY if effective_parent_ro else parent_cfg.sandbox_mode
    )
    effective_parent_provider = (
        parent_provider if parent_provider is not None else parent_cfg.model_provider
    )
    if effective_parent_ro:
        child_cfg.sandbox_mode = SandboxMode.READ_ONLY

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
        if _SANDBOX_RANK[requested_sandbox] > _SANDBOX_RANK[effective_parent_sandbox]:
            raise SubagentSecurityError(
                f"Subagent cannot widen sandbox_mode from '{effective_parent_sandbox.value}' "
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
            or requested_provider.strip() != effective_parent_provider
        ):
            raise SubagentSecurityError(
                f"Subagent cannot switch model_provider from '{effective_parent_provider}' "
                f"to '{requested_provider}'"
            )

    if "read_only" in requested_overrides:
        raw_ro = requested_overrides["read_only"]
        if not isinstance(raw_ro, bool):
            raise SubagentSecurityError("Invalid 'read_only' override: expected boolean")
        if raw_ro:
            child_cfg.sandbox_mode = SandboxMode.READ_ONLY
        elif effective_parent_ro:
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
    worktree_path: str | None = None


@dataclass(slots=True)
class _ManagedSubagent:
    child_thread_id: str
    parent_thread_id: str
    role: str
    turn_id: str
    task: asyncio.Task[Turn]
    read_only: bool
    title: str
    worktree_path: str | None = None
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
        max_concurrent: int | None = 4,
        max_depth: int = DEFAULT_AGENT_MAX_DEPTH,
        roles: dict[str, SubagentRole] | None = None,
        worktree_manager: WorktreeManager | None = None,
    ) -> None:
        if max_concurrent is not None and max_concurrent < 1:
            raise ValueError("max_concurrent must be >= 1")
        if max_depth < 1:
            raise ValueError("max_depth must be >= 1")
        self._engine = engine
        self._max_concurrent = max_concurrent
        self._max_depth = max_depth
        self._worktree_manager = worktree_manager
        self._explicit_roles: dict[str, SubagentRole] | None = (
            {name: role.model_copy(deep=True) for name, role in roles.items()}
            if roles is not None
            else None
        )
        source_roles = roles if roles is not None else BUILTIN_SUBAGENT_ROLES
        self._roles: dict[str, SubagentRole] = {
            name: role.model_copy(deep=True) for name, role in source_roles.items()
        }
        self._agents: dict[str, _ManagedSubagent] = {}

    @property
    def max_concurrent(self) -> int | None:
        return self._max_concurrent

    @property
    def max_depth(self) -> int:
        return self._max_depth

    @property
    def roles(self) -> dict[str, SubagentRole]:
        return {name: role.model_copy(deep=True) for name, role in self._roles.items()}

    def get_depth(self, thread_id: str) -> int:
        """Return subagent nesting depth for ``thread_id`` (0 for top-level user threads)."""
        return self._engine._subagent_depths.get(thread_id, 0)

    def effective_max_subagents(self, provider_id: str, cfg: CodexConfig) -> int:
        """Return the active concurrency cap for subagents under ``provider_id``."""
        if self._max_concurrent is not None:
            return self._max_concurrent
        return cfg.effective_max_subagents(provider_id)

    def resolve_roles(
        self,
        cwd: Path | str | None = None,
        cfg: CodexConfig | None = None,
    ) -> dict[str, SubagentRole]:
        """Resolve available roles (explicit overrides, or built-ins + home/trusted TOML)."""
        if self._explicit_roles is not None:
            return {name: role.model_copy(deep=True) for name, role in self._explicit_roles.items()}
        if cwd is None:
            return self.roles
        try:
            cwd_path = Path(cwd)
            effective_cfg = cfg if cfg is not None else self._engine.config
            trusted = is_project_trusted(cwd_path, effective_cfg)
            return load_subagent_roles(cwd=cwd_path, trusted_project=trusted)
        except Exception:
            logger.debug("Failed to load dynamic subagent roles for %s", cwd, exc_info=True)
            return self.roles

    def _resolve_active_work_mode(
        self,
        thread_id: str,
        explicit_mode: WorkMode | None = None,
    ) -> WorkMode | None:
        """Resolve the effective ``WorkMode`` for ``thread_id`` (fail-closed on read-only)."""
        if explicit_mode is not None:
            return explicit_mode
        active_meta = getattr(self._engine, "_active_turn_meta", None)
        if not isinstance(active_meta, dict):
            return None
        fallback_mode: WorkMode | None = None
        for key, meta in active_meta.items():
            if not isinstance(key, tuple) or not key or key[0] != thread_id:
                continue
            if not isinstance(meta, tuple) or len(meta) < 2:
                continue
            mode = getattr(meta[1], "mode", None)
            if isinstance(mode, WorkMode):
                if mode in _READ_ONLY_WORK_MODES:
                    return mode
                fallback_mode = mode
        return fallback_mode

    def _get_owned_agent(
        self,
        child_thread_id: str,
        *,
        caller_thread_id: str | None = None,
    ) -> _ManagedSubagent:
        """Return managed subagent iff it exists and belongs to ``caller_thread_id``.

        Unauthorized lookups raise the exact same generic ``KeyError`` as missing IDs so
        callers cannot probe or control subagents owned by other threads.
        """
        entry = self._agents.get(child_thread_id)
        if entry is None:
            raise KeyError(f"Subagent thread not found: {child_thread_id}")
        if caller_thread_id is not None and entry.parent_thread_id != caller_thread_id:
            raise KeyError(f"Subagent thread not found: {child_thread_id}")
        return entry

    @staticmethod
    def _serialize_agent_status(entry: _ManagedSubagent) -> dict[str, Any]:
        active = not entry.task.done()
        if active:
            status_str = TurnStatus.RUNNING.value
        elif entry.task.cancelled():
            status_str = TurnStatus.INTERRUPTED.value
        elif entry.task.exception() is not None:
            status_str = TurnStatus.FAILED.value
        else:
            status_str = entry.task.result().status.value

        return {
            "child_thread_id": entry.child_thread_id,
            "parent_thread_id": entry.parent_thread_id,
            "role": entry.role,
            "turn_id": entry.turn_id,
            "title": entry.title,
            "read_only": entry.read_only,
            "active": active,
            "status": status_str,
            "worktree_path": entry.worktree_path,
        }

    async def spawn_agent(
        self,
        parent_thread_id: str,
        *,
        role: str = "default",
        prompt: str,
        title: str | None = None,
        fork_context: bool = False,
        requested_overrides: dict[str, Any] | None = None,
        worktree: bool = False,
        provider: str | None = None,
        model: str | None = None,
        reasoning_effort: ReasoningEffort | None = None,
        parent_work_mode: WorkMode | None = None,
    ) -> str:
        """Spawn an isolated child thread and start its turn in the background."""
        parent_thread = await self._engine.get_thread(parent_thread_id)
        if parent_thread is None:
            raise KeyError(f"Parent thread not found: {parent_thread_id}")

        parent_depth = self.get_depth(parent_thread_id)
        if parent_depth >= self._max_depth:
            raise RuntimeError("Agent depth limit reached. Solve the task yourself.")

        parent_cfg = self._engine._resolve_thread_config(parent_thread)
        available_roles = self.resolve_roles(parent_thread.cwd, parent_cfg)
        role_spec = available_roles.get(role)
        if role_spec is None:
            raise KeyError(f"Unknown subagent role: {role!r}")

        limit = self.effective_max_subagents(parent_thread.provider, parent_cfg)
        if limit <= 0:
            raise RuntimeError(
                "Subagents are disabled: the current provider allows only 1 concurrent session."
            )

        active_children = sum(
            1
            for entry in self._agents.values()
            if entry.parent_thread_id == parent_thread_id and not entry.task.done()
        )
        if active_children >= limit:
            raise RuntimeError(
                f"Maximum concurrent subagents ({limit}) reached "
                f"for parent thread '{parent_thread_id}'"
            )

        parent_cwd_path = Path(parent_thread.cwd)
        effective_parent_work_mode = self._resolve_active_work_mode(
            parent_thread_id,
            parent_work_mode,
        )
        parent_is_read_only = (
            effective_parent_work_mode in _READ_ONLY_WORK_MODES
            or _config_is_read_only(parent_cfg, parent_cwd_path)
        )
        effective_parent_provider = parent_thread.provider

        parent_policy = self._engine._resolve_thread_approval_policy(parent_thread, parent_cfg)
        child_cfg, child_policy = validate_child_security_inheritance(
            parent_cfg,
            parent_policy,
            requested_overrides,
            parent_provider=effective_parent_provider,
            parent_work_mode=effective_parent_work_mode,
            parent_read_only=parent_is_read_only,
        )

        # Resolve provider, model, and reasoning effort without widening security boundaries.
        overrides = requested_overrides or {}
        if provider is not None:
            if not isinstance(provider, str) or not provider.strip():
                raise ValueError("Invalid 'provider' override: expected a non-empty string")
            stripped_provider = provider.strip()
            if stripped_provider != effective_parent_provider:
                raise SubagentSecurityError(
                    f"Subagent cannot switch model_provider from '{effective_parent_provider}' "
                    f"to '{stripped_provider}'"
                )
            child_provider = stripped_provider
        else:
            child_provider = effective_parent_provider
        child_cfg.model_provider = child_provider

        if model is not None:
            if not isinstance(model, str) or not model.strip():
                raise ValueError("Invalid 'model' override: expected a non-empty string")
            child_model = model.strip()
            child_cfg.model = child_model
        elif "model" in overrides:
            child_model = child_cfg.model
        elif role_spec.model is not None:
            child_model = role_spec.model
            child_cfg.model = child_model
        else:
            child_model = parent_thread.model
            child_cfg.model = child_model

        resolved_effort: ReasoningEffort | None = None
        if reasoning_effort is not None:
            resolved_effort = ReasoningEffort(reasoning_effort)
            child_cfg.model_reasoning_effort = resolved_effort
        elif "reasoning_effort" in overrides or "model_reasoning_effort" in overrides:
            resolved_effort = child_cfg.model_reasoning_effort
        elif role_spec.reasoning_effort is not None:
            resolved_effort = role_spec.reasoning_effort
            child_cfg.model_reasoning_effort = resolved_effort

        effective_read_only = (
            role_spec.read_only
            or parent_is_read_only
            or child_cfg.sandbox_mode == SandboxMode.READ_ONLY
            or _config_is_read_only(child_cfg, parent_cwd_path)
        )
        if effective_read_only:
            _enforce_readonly_config(child_cfg, parent_cwd_path)
            turn_mode = (
                WorkMode.REVIEW
                if effective_parent_work_mode == WorkMode.REVIEW
                else WorkMode.PLAN
            )
        else:
            turn_mode = WorkMode.DEFAULT

        child_cwd = parent_thread.cwd
        child_worktree_path: str | None = None
        worktree_warning: str | None = None
        wt_manager: WorktreeManager | None = None

        if worktree:
            try:
                from codex_core.worktrees import WorktreeManager

                wt_manager = self._worktree_manager or WorktreeManager()
                parent_cwd_path = Path(parent_thread.cwd)
                if await wt_manager.is_git_repo(parent_cwd_path):
                    wt_info = await wt_manager.create_worktree(parent_cwd_path)
                    child_worktree_path = str(wt_info.path)
                    child_cwd = child_worktree_path
                else:
                    worktree_warning = (
                        f"Requested isolated git worktree, but '{parent_thread.cwd}' is not a "
                        "git repository; falling back to shared parent workspace."
                    )
                    logger.warning(worktree_warning)
            except Exception as exc:
                worktree_warning = (
                    f"Requested isolated git worktree, but creation failed ({exc}); "
                    "falling back to shared parent workspace."
                )
                logger.warning(worktree_warning)

        prompt_preview = " ".join(prompt.split())[:48] or "subagent"
        resolved_title = title if title is not None else f"[{role_spec.name}] {prompt_preview}"

        if fork_context:
            child_thread = await self._engine.fork_thread(
                parent_thread_id,
                title=resolved_title,
                cwd=child_cwd if child_worktree_path is not None else None,
                worktree_path=child_worktree_path,
                model=child_model,
                provider=child_provider,
                subagent_role=role_spec.name,
            )
            child_thread.parent_thread_id = parent_thread_id
            child_thread.subagent_role = role_spec.name
            if resolved_effort is not None:
                child_thread.reasoning_effort = resolved_effort
            await self._engine.store.save_thread(child_thread)
            if not child_thread.ephemeral:
                await self._engine.notify_global_listener(
                    ThreadStartedEvent(seq=1, thread=child_thread.model_copy(deep=True))
                )
        else:
            child_thread = await self._engine.start_thread(
                cwd=child_cwd,
                model=child_model,
                provider=child_provider,
                reasoning_effort=resolved_effort,
                title=resolved_title,
                worktree_path=child_worktree_path,
                parent_thread_id=parent_thread_id,
                subagent_role=role_spec.name,
                ephemeral=parent_thread.ephemeral,
                approval_policy=child_policy,
            )

        if child_worktree_path is not None and wt_manager is not None:
            with contextlib.suppress(Exception):
                wt_manager.bind_thread(child_worktree_path, child_thread.id)

        self._engine._subagent_depths[child_thread.id] = parent_depth + 1
        self._engine._thread_configs[child_thread.id] = child_cfg
        self._engine._thread_approval_policies[child_thread.id] = child_policy
        if (
            child_provider == parent_thread.provider
            and parent_thread_id in self._engine._thread_providers
        ):
            self._engine._thread_providers[child_thread.id] = self._engine._thread_providers[
                parent_thread_id
            ]
        elif child_provider != parent_thread.provider and self._engine._explicit_provider is None:
            self._engine._thread_providers.pop(child_thread.id, None)

        extra_blocks: list[str] = []
        role_instructions = role_spec.developer_instructions.strip()
        if role_instructions:
            extra_blocks.append(f"Subagent Role ({role_spec.name}):\n{role_instructions}")
        if worktree_warning:
            extra_blocks.append(f"Subagent Worktree Notice:\n{worktree_warning}")

        if extra_blocks:
            combined_block = "\n\n".join(extra_blocks)
            existing_messages = self._engine._thread_messages.get(child_thread.id)
            if existing_messages is not None:
                existing_messages.append({"role": "system", "content": combined_block})
            existing_instr = self._engine._thread_instructions.get(child_thread.id, "")
            self._engine._thread_instructions[child_thread.id] = (
                f"{existing_instr}\n\n{combined_block}" if existing_instr else combined_block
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
            worktree_path=child_worktree_path,
        )
        return child_thread.id

    async def wait_agent(
        self,
        child_thread_id: str,
        *,
        timeout_seconds: float = DEFAULT_WAIT_TIMEOUT_SECONDS,
        caller_thread_id: str | None = None,
    ) -> SubagentResult:
        """Await a spawned subagent's turn completion up to ``timeout_seconds`` (max 600s)."""
        if timeout_seconds <= 0 or timeout_seconds > MAX_WAIT_TIMEOUT_SECONDS:
            raise ValueError(
                f"timeout_seconds must be in (0, {MAX_WAIT_TIMEOUT_SECONDS}]"
            )
        entry = self._get_owned_agent(child_thread_id, caller_thread_id=caller_thread_id)

        try:
            turn = await asyncio.wait_for(asyncio.shield(entry.task), timeout=timeout_seconds)
        except asyncio.CancelledError:
            return SubagentResult(
                child_thread_id=child_thread_id,
                role=entry.role,
                status=TurnStatus.INTERRUPTED,
                final_response="",
                error=None,
                worktree_path=entry.worktree_path,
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
            worktree_path=entry.worktree_path,
        )

    async def wait_agents(
        self,
        child_thread_ids: Sequence[str],
        *,
        timeout_seconds: float = DEFAULT_WAIT_TIMEOUT_SECONDS,
        caller_thread_id: str | None = None,
    ) -> list[SubagentResult]:
        """Await multiple spawned subagents concurrently up to ``timeout_seconds``."""
        if not child_thread_ids:
            raise ValueError("child_thread_ids must be non-empty")
        for cid in child_thread_ids:
            self._get_owned_agent(cid, caller_thread_id=caller_thread_id)
        return list(
            await asyncio.gather(
                *(
                    self.wait_agent(
                        cid,
                        timeout_seconds=timeout_seconds,
                        caller_thread_id=caller_thread_id,
                    )
                    for cid in child_thread_ids
                )
            )
        )

    async def send_input(
        self,
        child_thread_id: str,
        message: str,
        *,
        interrupt: bool = False,
        caller_thread_id: str | None = None,
        parent_work_mode: WorkMode | None = None,
    ) -> str:
        """Send follow-up instructions to a running or completed subagent."""
        entry = self._get_owned_agent(child_thread_id, caller_thread_id=caller_thread_id)

        effective_parent_work_mode = self._resolve_active_work_mode(
            entry.parent_thread_id,
            parent_work_mode,
        )
        parent_now_read_only = effective_parent_work_mode in _READ_ONLY_WORK_MODES
        if parent_now_read_only and not entry.read_only:
            if not entry.task.done() and not interrupt:
                raise SubagentSecurityError(
                    "Cannot steer a mutating subagent while parent thread is in read-only mode."
                )
            entry.read_only = True
            child_cfg = self._engine._thread_configs.get(child_thread_id)
            child_thread = await self._engine.get_thread(child_thread_id)
            if child_cfg is not None and child_thread is not None:
                _enforce_readonly_config(child_cfg, Path(child_thread.cwd))

        if entry.read_only:
            turn_mode = (
                WorkMode.REVIEW
                if effective_parent_work_mode == WorkMode.REVIEW
                else WorkMode.PLAN
            )
        else:
            turn_mode = WorkMode.DEFAULT

        if not entry.task.done():
            if interrupt:
                await self._engine.interrupt_turn(child_thread_id, entry.turn_id)
                with contextlib.suppress(asyncio.CancelledError):
                    await entry.task
                turn, task = await self._engine.start_turn_task(
                    thread_id=child_thread_id,
                    inputs=[TextInput(text=message)],
                    mode=turn_mode,
                )
                entry.turn_id = turn.id
                entry.task = task
                return "restarted"
            steered = await self._engine.steer_turn(
                child_thread_id,
                entry.turn_id,
                [TextInput(text=message)],
            )
            if steered:
                return "steered"

        turn, task = await self._engine.start_turn_task(
            thread_id=child_thread_id,
            inputs=[TextInput(text=message)],
            mode=turn_mode,
        )
        entry.turn_id = turn.id
        entry.task = task
        return "started"

    async def interrupt_agent(
        self,
        child_thread_id: str,
        *,
        caller_thread_id: str | None = None,
    ) -> bool:
        """Interrupt a running owned subagent turn without removing it from the pool."""
        entry = self._get_owned_agent(child_thread_id, caller_thread_id=caller_thread_id)
        if entry.task.done():
            return False
        await self._engine.interrupt_turn(child_thread_id, entry.turn_id)
        with contextlib.suppress(asyncio.CancelledError):
            await entry.task
        return True

    def get_status(
        self,
        child_thread_id: str,
        *,
        caller_thread_id: str | None = None,
    ) -> dict[str, Any]:
        """Return status metadata for one owned subagent (not-found on unauthorized access)."""
        entry = self._get_owned_agent(child_thread_id, caller_thread_id=caller_thread_id)
        return self._serialize_agent_status(entry)

    async def close_agent(
        self,
        child_thread_id: str,
        *,
        caller_thread_id: str | None = None,
    ) -> bool:
        """Interrupt an active owned subagent turn and remove it from the managed agent map."""
        entry = self._agents.get(child_thread_id)
        if entry is None:
            return False
        if caller_thread_id is not None and entry.parent_thread_id != caller_thread_id:
            return False
        self._agents.pop(child_thread_id, None)

        if not entry.task.done():
            await self._engine.interrupt_turn(child_thread_id, entry.turn_id)
            with contextlib.suppress(asyncio.CancelledError):
                await entry.task
        self._engine._subagent_depths.pop(child_thread_id, None)
        return True

    def list_agents(self, parent_thread_id: str | None = None) -> list[dict[str, Any]]:
        """List managed subagents, optionally filtered by ``parent_thread_id``."""
        result: list[dict[str, Any]] = []
        for entry in self._agents.values():
            if parent_thread_id is not None and entry.parent_thread_id != parent_thread_id:
                continue
            result.append(self._serialize_agent_status(entry))
        return result


class SpawnAgentTool:
    """Built-in orchestrator tool for spawning a subagent under the current thread."""

    name: str = "spawn_agent"
    description: str = (
        "Spawn an isolated subagent thread under the current parent thread to handle "
        "parallel exploration or bounded implementation work."
    )
    is_mutating: bool = False

    def __init__(
        self,
        manager: SubagentManager,
        parent_thread_id_getter: Callable[[], str | None],
        *,
        parent_work_mode_getter: Callable[[], WorkMode | None] | None = None,
    ) -> None:
        self._manager = manager
        self._parent_thread_id_getter = parent_thread_id_getter
        self._parent_work_mode_getter = parent_work_mode_getter

    def json_schema(self) -> dict[str, Any]:
        role_names = sorted(self._manager.roles.keys())
        roles_hint = ", ".join(repr(r) for r in role_names)
        return {
            "type": "object",
            "properties": {
                "role": {
                    "type": "string",
                    "description": f"Subagent role name (available: {roles_hint}).",
                    "default": "default",
                },
                "prompt": {
                    "type": "string",
                    "description": "Clear, self-contained task instructions for the subagent.",
                },
                "title": {
                    "type": "string",
                    "description": "Optional short title for the child thread.",
                },
                "fork_context": {
                    "type": "boolean",
                    "description": (
                        "When true, fork the current thread's conversation history into the "
                        "subagent instead of starting fresh."
                    ),
                    "default": False,
                },
                "requested_overrides": {
                    "type": "object",
                    "description": "Optional non-escalating overrides for the child subagent.",
                },
                "worktree": {
                    "type": "boolean",
                    "description": (
                        "When true, create an isolated detached Git worktree for the child "
                        "subagent's workspace (falls back gracefully if not a Git repo)."
                    ),
                    "default": False,
                },
                "provider": {
                    "type": "string",
                    "description": "Optional model provider ID to pin the child subagent to.",
                },
                "model": {
                    "type": "string",
                    "description": "Optional model ID to pin the child subagent to.",
                },
                "reasoning_effort": {
                    "type": "string",
                    "enum": [e.value for e in ReasoningEffort],
                    "description": "Optional reasoning effort level for the child subagent.",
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

        raw_fork = arguments.get("fork_context", False)
        if not isinstance(raw_fork, bool):
            return ToolResult(
                output="Invalid argument 'fork_context': expected a boolean.",
                is_error=True,
            )

        raw_overrides = arguments.get("requested_overrides")
        if raw_overrides is not None and not isinstance(raw_overrides, dict):
            return ToolResult(
                output="Invalid argument 'requested_overrides': expected an object.",
                is_error=True,
            )

        raw_worktree = arguments.get("worktree", False)
        if not isinstance(raw_worktree, bool):
            return ToolResult(
                output="Invalid argument 'worktree': expected a boolean.",
                is_error=True,
            )

        raw_provider = arguments.get("provider")
        if raw_provider is not None and (
            not isinstance(raw_provider, str) or not raw_provider.strip()
        ):
            return ToolResult(
                output="Invalid argument 'provider': expected a non-empty string.",
                is_error=True,
            )

        raw_model = arguments.get("model")
        if raw_model is not None and (not isinstance(raw_model, str) or not raw_model.strip()):
            return ToolResult(
                output="Invalid argument 'model': expected a non-empty string.",
                is_error=True,
            )

        raw_effort = arguments.get("reasoning_effort")
        parsed_effort: ReasoningEffort | None = None
        if raw_effort is not None:
            if not isinstance(raw_effort, str):
                return ToolResult(
                    output="Invalid argument 'reasoning_effort': expected a string.",
                    is_error=True,
                )
            try:
                parsed_effort = ReasoningEffort(raw_effort)
            except ValueError:
                allowed = ", ".join(e.value for e in ReasoningEffort)
                return ToolResult(
                    output=(
                        f"Invalid argument 'reasoning_effort': {raw_effort!r} "
                        f"(expected one of: {allowed})."
                    ),
                    is_error=True,
                )

        parent_work_mode = (
            self._parent_work_mode_getter() if self._parent_work_mode_getter is not None else None
        )
        try:
            child_thread_id = await self._manager.spawn_agent(
                parent_thread_id,
                role=role.strip(),
                prompt=prompt,
                title=raw_title,
                fork_context=raw_fork,
                requested_overrides=raw_overrides,
                worktree=raw_worktree,
                provider=raw_provider.strip() if isinstance(raw_provider, str) else None,
                model=raw_model.strip() if isinstance(raw_model, str) else None,
                reasoning_effort=parsed_effort,
                parent_work_mode=parent_work_mode,
            )
        except (SubagentSecurityError, KeyError, RuntimeError, ValueError) as exc:
            return ToolResult(output=str(exc), is_error=True)

        entry = self._manager._agents.get(child_thread_id)
        payload: dict[str, Any] = {
            "child_thread_id": child_thread_id,
            "parent_thread_id": parent_thread_id,
            "role": role.strip(),
            "worktree_path": entry.worktree_path if entry is not None else None,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=False,
            metadata=payload,
        )


class WaitAgentTool:
    """Built-in orchestrator tool for awaiting one or more spawned subagents."""

    name: str = "wait_agent"
    description: str = (
        "Wait for one (`child_thread_id`) or more (`targets`) spawned subagents to finish "
        "and return their final responses."
    )
    is_mutating: bool = False

    def __init__(
        self,
        manager: SubagentManager,
        caller_thread_id_getter: Callable[[], str | None] | None = None,
    ) -> None:
        self._manager = manager
        self._caller_thread_id_getter = caller_thread_id_getter

    def _resolve_caller_thread_id(self) -> str | None:
        raw = (
            self._caller_thread_id_getter()
            if self._caller_thread_id_getter is not None
            else _CURRENT_THREAD_ID.get()
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        return None

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "child_thread_id": {
                    "type": "string",
                    "description": "Single child thread ID returned by spawn_agent.",
                },
                "targets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Multiple child thread IDs to await concurrently.",
                },
                "timeout_seconds": {
                    "type": "number",
                    "description": (
                        "Maximum seconds to wait for completion "
                        f"(default {DEFAULT_WAIT_TIMEOUT_SECONDS}, max {MAX_WAIT_TIMEOUT_SECONDS})."
                    ),
                    "default": DEFAULT_WAIT_TIMEOUT_SECONDS,
                    "exclusiveMinimum": 0,
                    "maximum": MAX_WAIT_TIMEOUT_SECONDS,
                },
            },
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        caller_thread_id = self._resolve_caller_thread_id()
        if self._caller_thread_id_getter is not None and caller_thread_id is None:
            return ToolResult(
                output="Cannot wait for subagent: no active caller thread ID.",
                is_error=True,
            )

        raw_timeout = arguments.get("timeout_seconds", DEFAULT_WAIT_TIMEOUT_SECONDS)
        if (
            isinstance(raw_timeout, bool)
            or not isinstance(raw_timeout, int | float)
            or raw_timeout <= 0
            or raw_timeout > MAX_WAIT_TIMEOUT_SECONDS
        ):
            return ToolResult(
                output=(
                    "Invalid argument 'timeout_seconds': expected a number in "
                    f"(0, {MAX_WAIT_TIMEOUT_SECONDS}]."
                ),
                is_error=True,
            )
        timeout = float(raw_timeout)

        raw_targets = arguments.get("targets")
        if raw_targets is not None:
            if (
                not isinstance(raw_targets, list)
                or not raw_targets
                or not all(isinstance(t, str) and t.strip() for t in raw_targets)
            ):
                return ToolResult(
                    output="Invalid argument 'targets': expected a non-empty list of thread IDs.",
                    is_error=True,
                )
            try:
                results = await self._manager.wait_agents(
                    [t.strip() for t in raw_targets],
                    timeout_seconds=timeout,
                    caller_thread_id=caller_thread_id,
                )
            except (KeyError, TimeoutError, ValueError) as exc:
                return ToolResult(output=str(exc), is_error=True)

            serialized = [
                {
                    "child_thread_id": res.child_thread_id,
                    "role": res.role,
                    "status": res.status.value,
                    "final_response": res.final_response,
                    "error": res.error,
                    "worktree_path": res.worktree_path,
                }
                for res in results
            ]
            multi_payload: dict[str, Any] = {"results": serialized}
            any_failed = any(res.status == TurnStatus.FAILED for res in results)
            return ToolResult(
                output=json.dumps(multi_payload),
                is_error=any_failed,
                metadata=multi_payload,
            )

        child_thread_id = arguments.get("child_thread_id")
        if not isinstance(child_thread_id, str) or not child_thread_id.strip():
            return ToolResult(
                output="Provide either 'child_thread_id' or a non-empty 'targets' list.",
                is_error=True,
            )

        try:
            result = await self._manager.wait_agent(
                child_thread_id.strip(),
                timeout_seconds=timeout,
                caller_thread_id=caller_thread_id,
            )
        except (KeyError, TimeoutError, ValueError) as exc:
            return ToolResult(output=str(exc), is_error=True)

        payload: dict[str, Any] = {
            "child_thread_id": result.child_thread_id,
            "role": result.role,
            "status": result.status.value,
            "final_response": result.final_response,
            "error": result.error,
            "worktree_path": result.worktree_path,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=result.status == TurnStatus.FAILED,
            metadata=payload,
        )


class SendInputTool:
    """Built-in orchestrator tool for sending follow-up instructions to a subagent."""

    name: str = "send_input"
    description: str = (
        "Send a follow-up message to an existing subagent (steers if running, starts a new "
        "turn if idle, or interrupts and restarts when interrupt=true)."
    )
    is_mutating: bool = False

    def __init__(
        self,
        manager: SubagentManager,
        caller_thread_id_getter: Callable[[], str | None] | None = None,
        *,
        parent_work_mode_getter: Callable[[], WorkMode | None] | None = None,
    ) -> None:
        self._manager = manager
        self._caller_thread_id_getter = caller_thread_id_getter
        self._parent_work_mode_getter = parent_work_mode_getter

    def _resolve_caller_thread_id(self) -> str | None:
        raw = (
            self._caller_thread_id_getter()
            if self._caller_thread_id_getter is not None
            else _CURRENT_THREAD_ID.get()
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        return None

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "child_thread_id": {
                    "type": "string",
                    "description": "Child thread ID returned by spawn_agent.",
                },
                "message": {
                    "type": "string",
                    "description": "Follow-up instruction or clarification for the subagent.",
                },
                "interrupt": {
                    "type": "boolean",
                    "description": "If true, interrupt the subagent's current work first.",
                    "default": False,
                },
            },
            "required": ["child_thread_id", "message"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd
        caller_thread_id = self._resolve_caller_thread_id()
        if self._caller_thread_id_getter is not None and caller_thread_id is None:
            return ToolResult(
                output="Cannot send input to subagent: no active caller thread ID.",
                is_error=True,
            )

        child_thread_id = arguments.get("child_thread_id")
        if not isinstance(child_thread_id, str) or not child_thread_id.strip():
            return ToolResult(
                output="Invalid argument 'child_thread_id': expected a non-empty string.",
                is_error=True,
            )
        message = arguments.get("message")
        if not isinstance(message, str) or not message.strip():
            return ToolResult(
                output="Invalid argument 'message': expected a non-empty string.",
                is_error=True,
            )
        raw_interrupt = arguments.get("interrupt", False)
        if not isinstance(raw_interrupt, bool):
            return ToolResult(
                output="Invalid argument 'interrupt': expected a boolean.",
                is_error=True,
            )

        parent_work_mode = (
            self._parent_work_mode_getter() if self._parent_work_mode_getter is not None else None
        )
        try:
            action = await self._manager.send_input(
                child_thread_id.strip(),
                message,
                interrupt=raw_interrupt,
                caller_thread_id=caller_thread_id,
                parent_work_mode=parent_work_mode,
            )
        except (SubagentSecurityError, KeyError, RuntimeError, ValueError) as exc:
            return ToolResult(output=str(exc), is_error=True)

        payload = {
            "child_thread_id": child_thread_id.strip(),
            "action": action,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=False,
            metadata=payload,
        )


class ListAgentsTool:
    """Built-in orchestrator tool for inspecting active/completed subagents and slot budget."""

    name: str = "list_agents"
    description: str = (
        "List subagents spawned by the current thread along with active and available slot counts."
    )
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
            "properties": {},
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del arguments, cwd
        parent_thread_id = self._parent_thread_id_getter()
        if not isinstance(parent_thread_id, str) or not parent_thread_id.strip():
            return ToolResult(
                output="Cannot list subagents: no active parent thread ID.",
                is_error=True,
            )
        cleaned_parent_id = parent_thread_id.strip()
        agents = self._manager.list_agents(cleaned_parent_id)
        active = sum(1 for item in agents if item.get("active"))
        max_subagents: int | None = None
        parent_thread = await self._manager._engine.get_thread(cleaned_parent_id)
        if parent_thread is not None:
            parent_cfg = self._manager._engine._resolve_thread_config(parent_thread)
            max_subagents = self._manager.effective_max_subagents(
                parent_thread.provider,
                parent_cfg,
            )

        payload: dict[str, Any] = {
            "active_subagents": active,
            "max_subagents": max_subagents,
            "available_slots": (
                max(0, max_subagents - active) if max_subagents is not None else None
            ),
            "agents": agents,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=False,
            metadata=payload,
        )


class CloseAgentTool:
    """Built-in orchestrator tool for interrupting and closing a spawned subagent."""

    name: str = "close_agent"
    description: str = "Interrupt an active subagent turn and remove it from the active pool."
    is_mutating: bool = False

    def __init__(
        self,
        manager: SubagentManager,
        caller_thread_id_getter: Callable[[], str | None] | None = None,
    ) -> None:
        self._manager = manager
        self._caller_thread_id_getter = caller_thread_id_getter

    def _resolve_caller_thread_id(self) -> str | None:
        raw = (
            self._caller_thread_id_getter()
            if self._caller_thread_id_getter is not None
            else _CURRENT_THREAD_ID.get()
        )
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
        return None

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
        caller_thread_id = self._resolve_caller_thread_id()
        if self._caller_thread_id_getter is not None and caller_thread_id is None:
            return ToolResult(
                output="Cannot close subagent: no active caller thread ID.",
                is_error=True,
            )

        child_thread_id = arguments.get("child_thread_id")
        if not isinstance(child_thread_id, str) or not child_thread_id.strip():
            return ToolResult(
                output="Invalid argument 'child_thread_id': expected a non-empty string.",
                is_error=True,
            )

        closed = await self._manager.close_agent(
            child_thread_id.strip(),
            caller_thread_id=caller_thread_id,
        )
        payload = {
            "child_thread_id": child_thread_id.strip(),
            "closed": closed,
        }
        return ToolResult(
            output=json.dumps(payload),
            is_error=not closed,
            metadata=payload,
        )
