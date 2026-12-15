"""Lifecycle hooks engine with SHA-256 trust pinning and fail-closed enforcement."""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import hmac
import json
import os
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Protocol

from pydantic import BaseModel, Field

from codex_core.paths import get_codex_home
from codex_core.process import run_command_bounded
from codex_core.security import build_sanitized_env
from codex_protocol import ShellEnvironmentPolicy


class HookEvent(StrEnum):
    """Lifecycle events that can trigger user or managed hooks."""

    SESSION_START = "SessionStart"
    USER_PROMPT_SUBMIT = "UserPromptSubmit"
    PRE_TOOL_USE = "PreToolUse"
    PERMISSION_REQUEST = "PermissionRequest"
    POST_TOOL_USE = "PostToolUse"
    PRE_COMPACT = "PreCompact"
    STOP = "Stop"


class HookAction(StrEnum):
    """Decision returned by a lifecycle hook."""

    ALLOW = "allow"
    BLOCK = "block"
    MODIFY = "modify"


_FAIL_CLOSED_EVENTS: frozenset[HookEvent] = frozenset(
    {HookEvent.PRE_TOOL_USE, HookEvent.PERMISSION_REQUEST}
)


class HookDefinition(BaseModel):
    """Declarative specification of a single lifecycle hook."""

    name: str
    event: HookEvent
    command: str
    matcher: str = "*"
    timeout_seconds: float = Field(default=15.0, gt=0.0)
    source_file: str | None = None
    script_path: str | None = None
    managed: bool = False


@dataclass(slots=True)
class HookDecision:
    """Aggregated outcome of running hooks for an event."""

    action: HookAction
    reason: str = ""
    modified_arguments: dict[str, Any] | None = None
    stdout: str = ""


class HookTrustError(PermissionError):
    """Raised when a hook is untrusted or its pinned SHA-256 digest no longer matches."""

    def __init__(
        self,
        hook_name: str,
        expected_hash: str | None,
        actual_hash: str,
        message: str | None = None,
    ) -> None:
        self.hook_name = hook_name
        self.expected_hash = expected_hash
        self.actual_hash = actual_hash
        if message is None:
            if expected_hash is None:
                message = (
                    f"Hook '{hook_name}' is not trusted (actual SHA-256: {actual_hash})."
                )
            else:
                message = (
                    f"Hook '{hook_name}' failed SHA-256 trust verification "
                    f"(expected: {expected_hash}, actual: {actual_hash})."
                )
        super().__init__(message)


def _resolve_script_path(defn: HookDefinition) -> Path | None:
    """Resolve ``defn.script_path`` relative to ``defn.source_file`` when relative."""
    if not defn.script_path:
        return None
    script = Path(defn.script_path)
    if script.is_absolute():
        return script
    if defn.source_file:
        candidate = Path(defn.source_file).parent / script
        if candidate.exists():
            return candidate
        if not script.exists():
            return candidate
    return script


class _HashUpdater(Protocol):
    def update(self, data: bytes, /) -> None: ...


def _hash_optional_file(hasher: _HashUpdater, label: bytes, file_path: Path | None) -> None:
    """Feed a domain-separated, length-prefixed file payload into ``hasher``."""
    hasher.update(label)
    if file_path is None:
        hasher.update(b":none\x00")
        return
    if file_path.is_file():
        data = file_path.read_bytes()
        hasher.update(f":file:{len(data)}:".encode("ascii"))
        hasher.update(data)
        hasher.update(b"\x00")
    else:
        hasher.update(b":missing\x00")


def compute_hook_hash(defn: HookDefinition) -> str:
    """Compute a deterministic SHA-256 hex digest covering hook metadata and backing files.

    Covers canonical JSON of ``(name, event, command, matcher)``, plus the raw bytes of
    ``script_path`` (if provided and existing), plus the raw bytes of ``source_file``
    (if provided and existing).
    """
    canonical = json.dumps(
        {
            "name": defn.name,
            "event": str(defn.event),
            "command": defn.command,
            "matcher": defn.matcher,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")

    hasher = hashlib.sha256()
    hasher.update(f"def:{len(canonical)}:".encode("ascii"))
    hasher.update(canonical)
    hasher.update(b"\x00")

    _hash_optional_file(hasher, b"script", _resolve_script_path(defn))
    source_path = Path(defn.source_file) if defn.source_file else None
    _hash_optional_file(hasher, b"source", source_path)

    return hasher.hexdigest()


class HookTrustStore:
    """Persistent SHA-256 trust pin store for lifecycle hooks."""

    def __init__(self, trust_file: Path | None = None) -> None:
        self._trust_file = (
            trust_file.resolve()
            if trust_file is not None
            else (get_codex_home() / "hooks_trust.json")
        )

    @property
    def trust_file(self) -> Path:
        """Return the path to the backing JSON trust store file."""
        return self._trust_file

    def _read_records(self) -> dict[str, str]:
        """Load pinned ``{hook_name: sha256_hex}`` records from disk."""
        if not self._trust_file.is_file():
            return {}
        try:
            raw = json.loads(self._trust_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}
        if not isinstance(raw, dict):
            return {}
        hooks_map = raw.get("hooks", raw)
        if not isinstance(hooks_map, dict):
            return {}
        return {
            str(key): str(val)
            for key, val in hooks_map.items()
            if isinstance(key, str) and isinstance(val, str)
        }

    def _write_records_atomic(self, records: dict[str, str]) -> None:
        """Persist ``records`` atomically across Windows, macOS, and Linux."""
        self._trust_file.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps({"hooks": records}, indent=2, sort_keys=True) + "\n"

        fd, tmp_name = tempfile.mkstemp(
            dir=str(self._trust_file.parent),
            prefix=".hooks_trust_",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self._trust_file)
        except BaseException:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
            raise

    def trust_hook(self, defn: HookDefinition) -> str:
        """Compute and atomically persist the SHA-256 trust pin for ``defn``."""
        digest = compute_hook_hash(defn)
        records = self._read_records()
        records[defn.name] = digest
        self._write_records_atomic(records)
        return digest

    def revoke_hook(self, name: str) -> bool:
        """Remove a hook trust pin by name; return True if a pin was removed."""
        records = self._read_records()
        if name not in records:
            return False
        del records[name]
        self._write_records_atomic(records)
        return True

    def verify_trusted(self, defn: HookDefinition) -> None:
        """Verify ``defn`` matches its pinned SHA-256 digest, or raise ``HookTrustError``."""
        if defn.managed:
            return
        actual_hash = compute_hook_hash(defn)
        records = self._read_records()
        expected_hash = records.get(defn.name)
        if expected_hash is None or not hmac.compare_digest(expected_hash, actual_hash):
            raise HookTrustError(
                hook_name=defn.name,
                expected_hash=expected_hash,
                actual_hash=actual_hash,
            )


def load_hooks_file(path: Path, *, managed: bool = False) -> list[HookDefinition]:
    """Load hook definitions from a JSON file with schema ``{"hooks": [...]}``."""
    resolved = path.resolve()
    raw = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Hooks file '{resolved}' must contain a JSON object.")
    entries = raw.get("hooks")
    if not isinstance(entries, list):
        raise ValueError(f"Hooks file '{resolved}' must contain a 'hooks' list.")

    definitions: list[HookDefinition] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError(f"Each entry in '{resolved}' must be a JSON object.")
        merged = dict(entry)
        merged["source_file"] = str(resolved)
        # Never allow an untrusted hooks JSON file to self-elevate to managed=True.
        merged["managed"] = managed
        definitions.append(HookDefinition.model_validate(merged))
    return definitions


def _parse_stdout_decision(stdout: str) -> tuple[HookAction, str, dict[str, Any] | None] | None:
    """Parse an optional JSON decision object from the last non-empty stdout line."""
    lines = [line.strip() for line in stdout.splitlines() if line.strip()]
    if not lines:
        return None
    try:
        parsed = json.loads(lines[-1])
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    raw_action = parsed.get("action")
    if not isinstance(raw_action, str):
        return None
    try:
        action = HookAction(raw_action)
    except ValueError:
        return None

    raw_reason = parsed.get("reason")
    reason = str(raw_reason) if raw_reason is not None else ""
    raw_modified = parsed.get("modified_arguments")
    modified_arguments = dict(raw_modified) if isinstance(raw_modified, dict) else None
    return action, reason, modified_arguments


class HookRunner:
    """Executes matched lifecycle hooks after fail-closed SHA-256 trust verification."""

    def __init__(
        self,
        hooks: Sequence[HookDefinition],
        trust_store: HookTrustStore,
        *,
        env_policy: ShellEnvironmentPolicy | None = None,
    ) -> None:
        self._hooks: tuple[HookDefinition, ...] = tuple(hooks)
        self._trust_store = trust_store
        self._env_policy = env_policy if env_policy is not None else ShellEnvironmentPolicy()

    async def run_event(
        self,
        event: HookEvent,
        *,
        target: str = "",
        payload: dict[str, Any] | None = None,
        cwd: Path,
    ) -> HookDecision:
        """Run all matching hooks for ``event`` and return the aggregated ``HookDecision``."""
        matched = [
            hook
            for hook in self._hooks
            if hook.event == event and fnmatch.fnmatchcase(target, hook.matcher)
        ]
        if not matched:
            return HookDecision(action=HookAction.ALLOW)

        current_payload: dict[str, Any] = dict(payload) if payload is not None else {}
        if isinstance(current_payload.get("arguments"), dict):
            current_payload["arguments"] = dict(current_payload["arguments"])

        modified_arguments: dict[str, Any] | None = None
        was_modified = False
        last_reason = ""
        stdout_parts: list[str] = []

        for hook in matched:
            # Fail-closed trust verification BEFORE any subprocess execution.
            self._trust_store.verify_trusted(hook)

            env = build_sanitized_env(self._env_policy)
            env["CODEX_HOOK_EVENT"] = str(event)
            env["CODEX_HOOK_PAYLOAD"] = json.dumps(current_payload, ensure_ascii=False)

            result = await run_command_bounded(
                hook.command,
                cwd=cwd,
                env=env,
                timeout_seconds=hook.timeout_seconds,
            )

            if result.stdout:
                if stdout_parts and not stdout_parts[-1].endswith("\n"):
                    stdout_parts.append("\n")
                stdout_parts.append(result.stdout)

            parsed = _parse_stdout_decision(result.stdout)

            if event in _FAIL_CLOSED_EVENTS and (result.timed_out or result.exit_code != 0):
                if parsed is not None and parsed[1]:
                    fail_reason = parsed[1]
                elif result.timed_out:
                    fail_reason = f"Hook '{hook.name}' timed out after {hook.timeout_seconds}s."
                else:
                    stderr_text = result.stderr.strip()
                    fail_reason = (
                        stderr_text
                        if stderr_text
                        else f"Hook '{hook.name}' exited with code {result.exit_code}."
                    )
                return HookDecision(
                    action=HookAction.BLOCK,
                    reason=fail_reason,
                    stdout="".join(stdout_parts),
                )

            if parsed is None:
                continue

            action, reason, hook_modified = parsed
            if action == HookAction.BLOCK:
                return HookDecision(
                    action=HookAction.BLOCK,
                    reason=reason or f"Blocked by hook '{hook.name}'.",
                    stdout="".join(stdout_parts),
                )

            if reason:
                last_reason = reason

            if action == HookAction.MODIFY:
                was_modified = True
                if hook_modified is not None:
                    if modified_arguments is None:
                        modified_arguments = dict(hook_modified)
                    else:
                        modified_arguments.update(hook_modified)

                    if isinstance(current_payload.get("arguments"), dict):
                        current_payload["arguments"] = {
                            **current_payload["arguments"],
                            **hook_modified,
                        }
                    else:
                        current_payload.update(hook_modified)

        if was_modified:
            return HookDecision(
                action=HookAction.MODIFY,
                reason=last_reason,
                modified_arguments=modified_arguments,
                stdout="".join(stdout_parts),
            )
        return HookDecision(
            action=HookAction.ALLOW,
            reason=last_reason,
            stdout="".join(stdout_parts),
        )
