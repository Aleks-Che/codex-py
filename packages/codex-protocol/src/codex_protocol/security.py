"""Security, sandboxing, permission profile, and approval models."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, Field


class ExecutionTrustMode(StrEnum):
    """Explicit runtime trust boundary declaration."""

    TRUSTED_LOCAL_DEV = "trusted_local_dev"
    OS_SANDBOXED = "os_sandboxed"


class ApprovalPolicy(StrEnum):
    """When to pause execution for user or automated approval."""

    ON_REQUEST = "on-request"
    NEVER = "never"


class ApprovalsReviewer(StrEnum):
    """Who evaluates approval requests when approval_policy != never."""

    USER = "user"
    AUTO_REVIEW = "auto_review"


class ApprovalDecision(StrEnum):
    """Outcome of an approval request."""

    ACCEPT = "accept"
    ACCEPT_FOR_SESSION = "acceptForSession"
    DECLINE = "decline"
    CANCEL = "cancel"
    REDIRECT = "redirect"


class ClientDisconnectPolicy(StrEnum):
    """What happens to pending approval requests if the client disconnects."""

    CANCEL = "cancel"  # Strict fail-closed default


class ToolExecutionStatus(StrEnum):
    """Crash-safe tool lifecycle state machine.

    `unknown` marks side-effecting tool calls interrupted by a crash between
    `running` and `completed`; they must never be silently re-executed on resume.
    """

    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    DECLINED = "declined"
    UNKNOWN = "unknown"


class SandboxMode(StrEnum):
    """Built-in sandbox presets."""

    READ_ONLY = "read-only"
    WORKSPACE_WRITE = "workspace-write"
    DANGER_FULL_ACCESS = "danger-full-access"


class ExecDecision(StrEnum):
    """Execpolicy rule decision priority: forbidden > prompt > allow."""

    ALLOW = "allow"
    PROMPT = "prompt"
    FORBIDDEN = "forbidden"


class ProjectTrustLevel(StrEnum):
    """Trust level stored per project root."""

    UNTRUSTED = "untrusted"
    TRUSTED = "trusted"


class NetworkPolicy(BaseModel):
    """Network access rules for sandboxed command execution."""

    enabled: bool = False
    allow_domains: list[str] = Field(default_factory=list)
    deny_domains: list[str] = Field(default_factory=list)
    block_private_ips: bool = True


class PermissionProfile(BaseModel):
    """Named permission profile (modern Codex permissions model)."""

    name: str
    extends: str | None = None
    description: str = ""
    writable_roots: list[str] = Field(default_factory=list)
    readable_roots: list[str] = Field(default_factory=list)
    read_only_paths: list[str] = Field(
        default_factory=lambda: [".git", ".codex", ".agents", ".aws"]
    )
    denied_globs: list[str] = Field(default_factory=lambda: ["**/*.env", "**/.env.*"])
    network: NetworkPolicy = Field(default_factory=NetworkPolicy)


class ShellEnvironmentPolicy(BaseModel):
    """Controls which environment variables leak into child shell processes."""

    inherit: str = "core"
    ignore_default_excludes: bool = False
    default_exclude_substrings: list[str] = Field(
        default_factory=lambda: ["KEY", "SECRET", "TOKEN"]
    )
    exclude_globs: list[str] = Field(default_factory=list)
    include_vars: list[str] = Field(default_factory=list)
