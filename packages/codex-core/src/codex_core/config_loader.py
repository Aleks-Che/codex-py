"""Layered configuration loader, TOML overrides, and project trust persistence."""

from __future__ import annotations

import copy
import datetime
import json
import math
import os
import re
import tempfile
import tomllib
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from codex_core.paths import get_codex_home
from codex_core.permissions import (
    BUILTIN_PERMISSION_PROFILES,
    is_sandbox_mode_compatible_with_default_permissions,
    validate_grantable_path,
)
from codex_protocol.config import PROTECTED_PROJECT_CONFIG_KEYS, CodexConfig
from codex_protocol.items import ModelQueueEntry
from codex_protocol.security import NetworkPolicy, PermissionProfile, ProjectTrustLevel

TRUST_FILENAME = "trust.toml"
CONFIG_FILENAME = "config.toml"


@dataclass(slots=True)
class ConfigLoadResult:
    """Resolved configuration along with load warnings and trust metadata."""

    config: CodexConfig
    warnings: list[str]
    project_root: Path
    trusted: bool


def _normalize_project_key(path: Path | str) -> str:
    """Return a canonical, OS-normalized absolute path key for trust comparisons."""
    return os.path.normcase(str(Path(path).resolve()))


def _iter_dirs_from_root_to_cwd(project_root: Path, cwd: Path) -> list[Path]:
    """Return directories from ``project_root`` down to ``cwd`` inclusive."""
    resolved_root = project_root.resolve()
    resolved_cwd = cwd.resolve()
    try:
        rel = resolved_cwd.relative_to(resolved_root)
    except ValueError:
        return [resolved_cwd]

    dirs = [resolved_root]
    current = resolved_root
    for part in rel.parts:
        current = current / part
        dirs.append(current)
    return dirs


def find_project_root(cwd: Path, markers: Sequence[str] = (".git",)) -> Path:
    """Walk upward from ``cwd.resolve()`` looking for any marker; fallback to ``cwd.resolve()``."""
    resolved = cwd.resolve()
    start = resolved.parent if resolved.is_file() else resolved
    for candidate in (start, *start.parents):
        for marker in markers:
            if (candidate / marker).exists():
                return candidate
    return resolved


def parse_toml_override(expr: str) -> tuple[str, Any]:
    """Parse a ``key=value`` CLI override where ``value`` is parsed as TOML.

    Supports dotted keys such as
    ``model_providers.ollama.base_url="http://localhost:11434/v1"``.
    Raises ``ValueError`` on malformed input.
    """
    if "=" not in expr:
        raise ValueError(f"Expected 'key=value' override expression, got: {expr!r}")

    raw_key, raw_val = expr.split("=", 1)
    key = raw_key.strip()
    val_str = raw_val.strip()

    if not key:
        raise ValueError(f"Empty key in override expression: {expr!r}")
    if not val_str:
        raise ValueError(f"Empty value in override expression: {expr!r}")

    parts = key.split(".")
    if any(not part.strip() for part in parts):
        raise ValueError(f"Malformed dotted key in override expression: {expr!r}")

    # Validate that the key itself is valid TOML dotted-key syntax.
    try:
        tomllib.loads(f"{key} = true")
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid key {key!r} in override expression: {exc}") from exc

    try:
        parsed = tomllib.loads(f"v = {val_str}")
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Invalid TOML value {val_str!r} for key {key!r}: {exc}") from exc

    if len(parsed) != 1 or "v" not in parsed:
        raise ValueError(f"Malformed value in override expression: {expr!r}")

    return key, parsed["v"]


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``override`` onto ``base`` without mutating either input."""
    result: dict[str, Any] = {k: copy.deepcopy(v) for k, v in base.items()}
    for key, value in override.items():
        existing = result.get(key)
        if isinstance(existing, dict) and isinstance(value, dict):
            result[key] = deep_merge(existing, value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def _expand_dotted_overrides(overrides: dict[str, Any]) -> dict[str, Any]:
    """Expand top-level dotted keys in ``overrides`` into nested dicts."""
    expanded: dict[str, Any] = {}
    for raw_key, value in overrides.items():
        if "." in raw_key:
            parts = raw_key.split(".")
            if any(not part for part in parts):
                raise ValueError(f"Invalid dotted override key: {raw_key!r}")
            nested: dict[str, Any] = {}
            cursor = nested
            for part in parts[:-1]:
                child: dict[str, Any] = {}
                cursor[part] = child
                cursor = child
            cursor[parts[-1]] = copy.deepcopy(value)
            expanded = deep_merge(expanded, nested)
        else:
            expanded = deep_merge(expanded, {raw_key: value})
    return expanded


def _read_toml_file(path: Path) -> dict[str, Any]:
    """Read and parse a TOML file from disk."""
    try:
        raw = path.read_text(encoding="utf-8")
        return tomllib.loads(raw)
    except tomllib.TOMLDecodeError as exc:
        raise ValueError(f"Failed to parse TOML file {path}: {exc}") from exc


_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _toml_quote(value: str) -> str:
    """Format a Python string as a valid TOML basic string literal."""
    return json.dumps(value, ensure_ascii=False).replace("\x7f", "\\u007f")


def _toml_key(key: str) -> str:
    """Format a TOML key as a bare key when valid, otherwise quote it."""
    if _TOML_BARE_KEY_RE.match(key):
        return key
    return _toml_quote(key)


def _toml_value(value: Any) -> str:
    """Format a scalar, temporal, list, or inline dict Python value as a TOML literal."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"Non-finite float cannot be serialized to TOML: {value!r}")
        return repr(value)
    if isinstance(value, str):
        return _toml_quote(value)
    if isinstance(value, datetime.datetime | datetime.date | datetime.time):
        return value.isoformat()
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    if isinstance(value, dict):
        inner = ", ".join(
            f"{_toml_key(str(k))} = {_toml_value(v)}"
            for k, v in value.items()
            if v is not None
        )
        return "{" + inner + "}"
    raise TypeError(f"Unsupported TOML value type: {type(value).__name__}")


def _is_array_of_tables(value: Any) -> bool:
    """Return True when ``value`` is a non-empty list of TOML tables (dicts)."""
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, dict) for item in value)
    )


def _serialize_toml_table(
    data: dict[str, Any],
    prefix: list[str],
    lines: list[str],
    *,
    emit_header: bool,
) -> None:
    """Recursively serialize a TOML mapping preserving nested tables and table arrays."""
    scalars: list[tuple[str, Any]] = []
    table_arrays: list[tuple[str, list[dict[str, Any]]]] = []
    subtables: list[tuple[str, dict[str, Any]]] = []

    for key, value in data.items():
        if value is None:
            continue
        if isinstance(value, dict):
            subtables.append((key, value))
        elif _is_array_of_tables(value):
            table_arrays.append((key, value))
        else:
            scalars.append((key, value))

    if emit_header and (scalars or (not table_arrays and not subtables)):
        if lines and lines[-1] != "":
            lines.append("")
        header = ".".join(_toml_key(part) for part in prefix)
        lines.append(f"[{header}]")

    for key, value in scalars:
        lines.append(f"{_toml_key(key)} = {_toml_value(value)}")

    for key, items in table_arrays:
        arr_prefix = [*prefix, key]
        arr_header = ".".join(_toml_key(part) for part in arr_prefix)
        for item in items:
            if lines and lines[-1] != "":
                lines.append("")
            lines.append(f"[[{arr_header}]]")
            _serialize_toml_table(item, arr_prefix, lines, emit_header=False)

    for key, sub in subtables:
        _serialize_toml_table(sub, [*prefix, key], lines, emit_header=True)


def _dump_toml_dict(data: dict[str, Any]) -> str:
    """Serialize a TOML-compatible dictionary to a validated TOML string."""
    lines: list[str] = []
    _serialize_toml_table(data, [], lines, emit_header=False)
    payload = "\n".join(lines).rstrip() + "\n" if lines else ""
    if payload:
        tomllib.loads(payload)
    return payload


def _atomic_write_toml(path: Path, payload: str, *, prefix: str = ".config.") -> Path:
    """Validate and atomically write a TOML payload to ``path``."""
    if payload:
        tomllib.loads(payload)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=prefix, suffix=".toml.tmp", dir=path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise
    return path


def _merge_projects_mapping(
    existing_projects: dict[str, Any],
    incoming_projects: dict[str, Any],
) -> dict[str, Any]:
    """Merge project trust entries using canonical normalized paths for deduplication."""
    merged: dict[str, Any] = {k: copy.deepcopy(v) for k, v in existing_projects.items()}
    norm_to_key: dict[str, str] = {_normalize_project_key(k): k for k in merged}

    for raw_key, entry in incoming_projects.items():
        norm = _normalize_project_key(raw_key)
        prior_key = norm_to_key.get(norm)
        if prior_key is not None and prior_key != raw_key:
            merged.pop(prior_key, None)
        merged[raw_key] = copy.deepcopy(entry)
        norm_to_key[norm] = raw_key

    return merged


def is_project_trusted(project_root: Path, config: CodexConfig) -> bool:
    """Return ``True`` if ``project_root`` is marked ``TRUSTED`` in ``config.projects``."""
    target = _normalize_project_key(project_root)
    matched: ProjectTrustLevel | None = None
    for raw_key, entry in config.projects.items():
        if _normalize_project_key(raw_key) == target:
            matched = entry.trust_level
    return matched == ProjectTrustLevel.TRUSTED


def save_project_trust(
    project_root: Path,
    level: ProjectTrustLevel,
    *,
    home: Path | None = None,
) -> Path:
    """Persist a project's trust level into ``<home>/trust.toml``.

    Uses a dedicated file alongside ``config.toml`` so user comments and formatting
    in ``config.toml`` are never clobbered.
    """
    resolved_home = (home or get_codex_home()).resolve()
    resolved_home.mkdir(parents=True, exist_ok=True)
    trust_path = resolved_home / TRUST_FILENAME

    existing_projects: dict[str, Any] = {}
    if trust_path.is_file():
        existing_data = _read_toml_file(trust_path)
        raw_projects = existing_data.get("projects")
        if isinstance(raw_projects, dict):
            existing_projects = raw_projects

    canonical_str = str(project_root.resolve())
    updated_projects = _merge_projects_mapping(
        existing_projects,
        {canonical_str: {"trust_level": level.value}},
    )

    lines: list[str] = [
        "# Project trust decisions managed by codex-py.",
        "",
    ]
    for proj_key in sorted(updated_projects):
        entry = updated_projects[proj_key]
        trust_val = (
            entry.get("trust_level", ProjectTrustLevel.UNTRUSTED.value)
            if isinstance(entry, dict)
            else ProjectTrustLevel.UNTRUSTED.value
        )
        lines.append(f"[projects.{_toml_quote(proj_key)}]")
        lines.append(f"trust_level = {_toml_quote(str(trust_val))}")
        lines.append("")

    payload = "\n".join(lines)

    # Atomic write via temporary file in the same directory.
    fd, tmp_name = tempfile.mkstemp(prefix=".trust.", suffix=".toml.tmp", dir=resolved_home)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
        os.replace(tmp_path, trust_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    return trust_path


def _append_model_queue_toml(
    lines: list[str],
    table_header: str,
    entries: Sequence[ModelQueueEntry],
) -> None:
    """Append a TOML array-of-tables section for prioritized model failover queue entries."""
    for entry in entries:
        if not entry.provider.strip() or not entry.model.strip():
            continue
        lines.append(f"[[{table_header}]]")
        lines.append(f"provider = {_toml_value(entry.provider)}")
        lines.append(f"model = {_toml_value(entry.model)}")
        if entry.reasoning_effort is not None:
            lines.append(f"reasoning_effort = {_toml_value(entry.reasoning_effort.value)}")
        lines.append(f"enabled = {_toml_value(entry.enabled)}")
        lines.append(f"cooldown_seconds = {_toml_value(entry.cooldown_seconds)}")
        lines.append("")


def save_user_config(config: CodexConfig, *, home: Path | None = None) -> Path:
    """Persist user-level settings and provider definitions atomically to ``<home>/config.toml``.

    Never writes raw API keys (only ``api_key_env`` and ``require_api_key``) and never touches
    ``<home>/trust.toml``.
    """
    resolved_home = (home or get_codex_home()).resolve()
    resolved_home.mkdir(parents=True, exist_ok=True)
    config_path = resolved_home / CONFIG_FILENAME

    has_default_permissions = bool(
        config.default_permissions is not None and config.default_permissions.strip()
    )
    write_sandbox_mode = not has_default_permissions or (
        "sandbox_mode" in config.model_fields_set
        and is_sandbox_mode_compatible_with_default_permissions(config)
    )

    lines: list[str] = [
        "# User configuration managed by codex-py.",
        "# API keys are stored in the OS keyring or environment variables, never in this file.",
        "",
        f"model = {_toml_value(config.model)}",
        f"model_provider = {_toml_value(config.model_provider)}",
        f"model_reasoning_effort = {_toml_value(config.model_reasoning_effort.value)}",
        f"model_context_window = {_toml_value(config.model_context_window)}",
        f"compact_threshold_ratio = {_toml_value(config.compact_threshold_ratio)}",
        f"max_turn_iterations = {_toml_value(config.max_turn_iterations)}",
        f"unlimited_turn_iterations = {_toml_value(config.unlimited_turn_iterations)}",
        f"debug_logging = {_toml_value(config.debug_logging)}",
        f"ui_language = {_toml_value(config.ui_language)}",
        f"approval_policy = {_toml_value(config.approval_policy.value)}",
        f"approvals_reviewer = {_toml_value(config.approvals_reviewer.value)}",
    ]
    if write_sandbox_mode:
        lines.append(f"sandbox_mode = {_toml_value(config.sandbox_mode.value)}")
    lines.extend(
        [
            f"sandbox_extra_readable_roots = {_toml_value(config.sandbox_extra_readable_roots)}",
            f"sandbox_extra_writable_roots = {_toml_value(config.sandbox_extra_writable_roots)}",
            f"max_command_output_bytes = {_toml_value(config.max_command_output_bytes)}",
            f"project_doc_max_bytes = {_toml_value(config.project_doc_max_bytes)}",
            f"disabled_skills = {_toml_value(sorted(set(config.disabled_skills)))}",
            f"deleted_providers = {_toml_value(sorted(set(config.deleted_providers)))}",
            f"system_prompt_language = {_toml_value(config.system_prompt_language)}",
            f"chat_storage_in_app_dir = {_toml_value(config.chat_storage_in_app_dir)}",
            f"retention_archived_only = {_toml_value(config.retention_archived_only)}",
        ]
    )
    if config.default_permissions is not None and config.default_permissions.strip():
        lines.append(f"default_permissions = {_toml_value(config.default_permissions.strip())}")
    if config.session_retention_days is not None:
        lines.append(f"session_retention_days = {_toml_value(config.session_retention_days)}")
    if config.max_retained_sessions is not None:
        lines.append(f"max_retained_sessions = {_toml_value(config.max_retained_sessions)}")
    if config.chat_storage_dir is not None and config.chat_storage_dir.strip():
        lines.append(f"chat_storage_dir = {_toml_value(config.chat_storage_dir.strip())}")
    if config.system_prompt is not None and config.system_prompt.strip():
        lines.append(f"system_prompt = {_toml_value(config.system_prompt)}")
    non_empty_prompts = {
        k.strip().lower(): v
        for k, v in config.system_prompts.items()
        if isinstance(k, str) and k.strip() and isinstance(v, str) and v.strip()
    }
    if non_empty_prompts:
        lines.append("")
        lines.append("[system_prompts]")
        for lang_key in sorted(non_empty_prompts):
            lines.append(
                f"{_toml_key(lang_key)} = {_toml_value(non_empty_prompts[lang_key])}"
            )
    lines.extend(
        [
            "",
            "[commit]",
            f"language = {_toml_value(config.commit.language)}",
            f"preset = {_toml_value(config.commit.preset)}",
            f"prompt = {_toml_value(config.commit.prompt)}",
            f"include_branch_name = {_toml_value(config.commit.include_branch_name)}",
            f"branch_in_summary = {_toml_value(config.commit.branch_in_summary)}",
            f"branch_in_description = {_toml_value(config.commit.branch_in_description)}",
            f"max_diff_chars = {_toml_value(config.commit.max_diff_chars)}",
            "",
        ]
    )

    wf = config.workflow
    max_retries = _toml_value(wf.max_worker_retries_per_milestone)
    lines.extend(
        [
            "[workflow]",
            f"context_strategy = {_toml_value(wf.context_strategy.value)}",
            f"supervisor_fix_policy = {_toml_value(wf.supervisor_fix_policy.value)}",
            f"require_plan_approval = {_toml_value(wf.require_plan_approval)}",
            f"use_worktree = {_toml_value(wf.use_worktree)}",
            f"parallel_worker_worktrees = {_toml_value(wf.parallel_worker_worktrees)}",
            f"auto_checkpoint = {_toml_value(wf.auto_checkpoint)}",
            f"enable_visual_qa = {_toml_value(wf.enable_visual_qa)}",
            f"verify_commands = {_toml_value(wf.verify_commands)}",
            f"acceptance_criteria = {_toml_value(wf.acceptance_criteria)}",
            f"max_iterations = {_toml_value(wf.max_iterations)}",
            f"max_worker_retries_per_milestone = {max_retries}",
            f"stall_limit = {_toml_value(wf.stall_limit)}",
            "",
        ]
    )
    _append_model_queue_toml(lines, "workflow.lead_queue", wf.lead_queue)
    _append_model_queue_toml(lines, "workflow.worker_queue", wf.worker_queue)
    _append_model_queue_toml(lines, "workflow.evaluator_queue", wf.evaluator_queue)
    _append_model_queue_toml(lines, "model_failover_queue", config.model_failover_queue)

    for provider_id in sorted(config.model_providers):
        provider = config.model_providers[provider_id]
        provider_key = _toml_key(provider_id)
        lines.append(f"[model_providers.{provider_key}]")
        lines.append(f"name = {_toml_value(provider.name)}")
        lines.append(f"base_url = {_toml_value(provider.base_url)}")
        lines.append(f"wire_api = {_toml_value(provider.wire_api.value)}")
        lines.append(f"api_key_env = {_toml_value(provider.api_key_env)}")
        lines.append(f"require_api_key = {_toml_value(provider.require_api_key)}")
        lines.append(f"timeout_seconds = {_toml_value(provider.timeout_seconds)}")
        lines.append(
            f"stream_idle_timeout_seconds = {_toml_value(provider.stream_idle_timeout_seconds)}"
        )
        lines.append(f"stream_max_retries = {_toml_value(provider.stream_max_retries)}")
        lines.append(
            f"max_concurrent_sessions = {_toml_value(provider.max_concurrent_sessions)}"
        )
        lines.append(f"show_in_chat = {_toml_value(provider.show_in_chat)}")
        if provider.context_window is not None:
            lines.append(f"context_window = {_toml_value(provider.context_window)}")
        lines.append("")

        caps = provider.capabilities
        lines.append(f"[model_providers.{provider_key}.capabilities]")
        lines.append(f"streaming_tools = {_toml_value(caps.streaming_tools)}")
        lines.append(f"images = {_toml_value(caps.images)}")
        lines.append(f"structured_outputs = {_toml_value(caps.structured_outputs)}")
        lines.append(f"reasoning = {_toml_value(caps.reasoning)}")
        lines.append(f"usage = {_toml_value(caps.usage)}")
        lines.append(f"cache_usage = {_toml_value(caps.cache_usage)}")
        lines.append(f"cancellation = {_toml_value(caps.cancellation)}")
        lines.append("")

        if provider.default_headers:
            lines.append(f"[model_providers.{provider_key}.default_headers]")
            for header_name in sorted(provider.default_headers):
                header_val = provider.default_headers[header_name]
                lines.append(f"{_toml_key(header_name)} = {_toml_value(header_val)}")
            lines.append("")

        for model_cfg in provider.models:
            if not model_cfg.id.strip():
                continue
            lines.append(f"[[model_providers.{provider_key}.models]]")
            lines.append(f"id = {_toml_value(model_cfg.id)}")
            if model_cfg.display_name:
                lines.append(f"display_name = {_toml_value(model_cfg.display_name)}")
            if model_cfg.context_window is not None:
                lines.append(f"context_window = {_toml_value(model_cfg.context_window)}")
            lines.append(f"reasoning_supported = {_toml_value(model_cfg.reasoning_supported)}")
            effort_val = _toml_value(model_cfg.default_reasoning_effort.value)
            lines.append(f"default_reasoning_effort = {effort_val}")
            efforts = [e.value for e in model_cfg.supported_reasoning_efforts]
            lines.append(f"supported_reasoning_efforts = {_toml_value(efforts)}")
            lines.append("")

    default_profile_ref = PermissionProfile(name="__default__")
    default_network_ref = NetworkPolicy()
    for prof_id in sorted(config.permissions):
        prof = config.permissions[prof_id]
        prof_key = _toml_key(prof_id)
        lines.append(f"[permissions.{prof_key}]")
        lines.append(f"name = {_toml_value(prof.name)}")
        if prof.extends is not None:
            lines.append(f"extends = {_toml_value(prof.extends)}")
        if prof.description:
            lines.append(f"description = {_toml_value(prof.description)}")
        lines.append(f"writable_roots = {_toml_value(prof.writable_roots)}")
        lines.append(f"readable_roots = {_toml_value(prof.readable_roots)}")
        if (
            "read_only_paths" in prof.model_fields_set
            or prof.read_only_paths != default_profile_ref.read_only_paths
        ):
            lines.append(f"read_only_paths = {_toml_value(prof.read_only_paths)}")
        if (
            "denied_globs" in prof.model_fields_set
            or prof.denied_globs != default_profile_ref.denied_globs
        ):
            lines.append(f"denied_globs = {_toml_value(prof.denied_globs)}")
        lines.append("")

        if "network" in prof.model_fields_set or prof.network != default_network_ref:
            net = prof.network
            lines.append(f"[permissions.{prof_key}.network]")
            lines.append(f"enabled = {_toml_value(net.enabled)}")
            lines.append(f"allow_domains = {_toml_value(net.allow_domains)}")
            lines.append(f"deny_domains = {_toml_value(net.deny_domains)}")
            lines.append(f"block_private_ips = {_toml_value(net.block_private_ips)}")
            lines.append("")

    payload = "\n".join(lines)
    return _atomic_write_toml(config_path, payload, prefix=".config.")


def _resolve_user_config_path(config_path: Path | None = None) -> Path:
    """Resolve the user-level ``config.toml`` target path (never project ``.codex``)."""
    if config_path is not None:
        return config_path.expanduser().resolve()
    return (get_codex_home() / CONFIG_FILENAME).resolve()


def _path_match_key(raw: str | Path) -> str:
    """Normalize a path string for cross-platform canonical deduplication and removal."""
    path_obj = Path(str(raw)).expanduser()
    try:
        resolved = path_obj.resolve()
    except OSError:
        resolved = path_obj
    return os.path.normcase(os.path.normpath(str(resolved)))


def _validate_config_dict(raw_data: dict[str, Any]) -> CodexConfig:
    """Validate layered config data while preserving explicit ``model_fields_set`` provenance."""
    data = copy.deepcopy(raw_data)

    raw_permissions = data.get("permissions")
    if isinstance(raw_permissions, dict):
        for prof_key, prof_val in raw_permissions.items():
            if isinstance(prof_key, str) and isinstance(prof_val, dict):
                prof_val.setdefault("name", prof_key)

    has_providers = "model_providers" in data
    has_deleted = "deleted_providers" in data
    if has_providers or has_deleted:
        default_providers = CodexConfig().model_dump(mode="json")["model_providers"]
        raw_providers = data.get("model_providers")
        if isinstance(raw_providers, dict):
            merged_providers: Any = deep_merge(default_providers, raw_providers)
        elif not has_providers:
            merged_providers = default_providers
        else:
            merged_providers = raw_providers
        raw_deleted = data.get("deleted_providers")
        if isinstance(raw_deleted, list) and isinstance(merged_providers, dict):
            for pid in raw_deleted:
                if isinstance(pid, str):
                    merged_providers.pop(pid, None)
        data["model_providers"] = merged_providers

    return CodexConfig.model_validate(data)


def _validate_user_config_dict(raw_data: dict[str, Any]) -> CodexConfig:
    """Validate a user config TOML dictionary as ``CodexConfig`` preserving field provenance."""
    return _validate_config_dict(raw_data)


def _extract_str_list(container: dict[str, Any], key: str) -> list[str]:
    """Read a string list from ``container[key]``, returning ``[]`` when absent."""
    raw = container.get(key)
    if raw is None:
        return []
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Expected list of strings for config key '{key}'.")
    return list(raw)


def grant_permission_path(
    raw_path: str | Path,
    *,
    access: Literal["ro", "rw"] = "ro",
    profile: str | None = None,
    config_path: Path | None = None,
) -> tuple[CodexConfig, Path]:
    """Validate and persist a granted readable/writable root in user ``config.toml``.

    Always operates on user-level configuration (never project ``.codex/config.toml``),
    preserving unrelated keys atomically. Returns ``(updated_config, canonical_path)``.
    """
    if access not in ("ro", "rw"):
        raise ValueError(f"Invalid access mode {access!r}; expected 'ro' or 'rw'.")

    canonical = validate_grantable_path(raw_path)
    canonical_str = str(canonical)
    canonical_key = _path_match_key(canonical)

    target_config_path = _resolve_user_config_path(config_path)
    raw_data: dict[str, Any] = (
        _read_toml_file(target_config_path) if target_config_path.is_file() else {}
    )

    if profile is None:
        config_key = (
            "sandbox_extra_readable_roots" if access == "ro" else "sandbox_extra_writable_roots"
        )
        opposite_key = (
            "sandbox_extra_writable_roots" if access == "ro" else "sandbox_extra_readable_roots"
        )
        if opposite_key in raw_data:
            opposite_existing = _extract_str_list(raw_data, opposite_key)
            opposite_kept = [
                item for item in opposite_existing if _path_match_key(item) != canonical_key
            ]
            if len(opposite_kept) != len(opposite_existing):
                raw_data[opposite_key] = opposite_kept
        existing = _extract_str_list(raw_data, config_key)
        if not any(_path_match_key(item) == canonical_key for item in existing):
            existing.append(canonical_str)
        raw_data[config_key] = existing
    else:
        profile_name = profile.strip()
        if not profile_name:
            raise ValueError("Profile name must be a non-empty string.")
        if profile_name in BUILTIN_PERMISSION_PROFILES:
            raise ValueError(
                f"Cannot modify built-in permission profile '{profile_name}'. "
                "Omit --profile to grant a global extra root, or target a custom profile name."
            )

        raw_permissions = raw_data.get("permissions")
        if raw_permissions is None:
            permissions_table: dict[str, Any] = {}
            raw_data["permissions"] = permissions_table
        elif isinstance(raw_permissions, dict):
            permissions_table = raw_permissions
        else:
            raise ValueError("Expected '[permissions]' table in user config.toml.")

        existing_profile = permissions_table.get(profile_name)
        if existing_profile is None:
            profile_entry: dict[str, Any] = {
                "name": profile_name,
                "extends": ":workspace",
                "readable_roots": [],
                "writable_roots": [],
            }
            permissions_table[profile_name] = profile_entry
        elif isinstance(existing_profile, dict):
            profile_entry = existing_profile
            profile_entry.setdefault("name", profile_name)
        else:
            raise ValueError(
                f"Expected '[permissions.{profile_name}]' table in user config.toml."
            )

        field_key = "readable_roots" if access == "ro" else "writable_roots"
        opposite_field_key = "writable_roots" if access == "ro" else "readable_roots"
        if opposite_field_key in profile_entry:
            opposite_existing = _extract_str_list(profile_entry, opposite_field_key)
            opposite_kept = [
                item for item in opposite_existing if _path_match_key(item) != canonical_key
            ]
            if len(opposite_kept) != len(opposite_existing):
                profile_entry[opposite_field_key] = opposite_kept
        existing_roots = _extract_str_list(profile_entry, field_key)
        if not any(_path_match_key(item) == canonical_key for item in existing_roots):
            existing_roots.append(canonical_str)
        profile_entry[field_key] = existing_roots

    updated_config = _validate_user_config_dict(raw_data)
    payload = _dump_toml_dict(raw_data)
    _atomic_write_toml(target_config_path, payload, prefix=".config.")
    return updated_config, canonical


def revoke_permission_path(
    raw_path: str | Path,
    *,
    access: Literal["ro", "rw", "all"] = "all",
    profile: str | None = None,
    config_path: Path | None = None,
) -> tuple[CodexConfig, bool, Path]:
    """Remove a granted path from user ``config.toml`` matching canonically.

    Matches case-insensitively on Windows via ``os.path.normcase``. Operates strictly on
    user-level configuration and returns ``(updated_config, removed, canonical_path)``.
    """
    if access not in ("ro", "rw", "all"):
        raise ValueError(f"Invalid access mode {access!r}; expected 'ro', 'rw', or 'all'.")

    raw_str = str(raw_path).strip()
    if not raw_str or "\x00" in raw_str:
        raise ValueError("Permission path must be a non-empty string without null bytes.")
    canonical = Path(raw_str).expanduser().resolve()
    target_key = _path_match_key(canonical)

    target_config_path = _resolve_user_config_path(config_path)
    raw_data: dict[str, Any] = (
        _read_toml_file(target_config_path) if target_config_path.is_file() else {}
    )

    removed = False
    if profile is None:
        keys_to_prune: tuple[str, ...] = (
            ("sandbox_extra_readable_roots",)
            if access == "ro"
            else ("sandbox_extra_writable_roots",)
            if access == "rw"
            else ("sandbox_extra_readable_roots", "sandbox_extra_writable_roots")
        )
        for key in keys_to_prune:
            if key not in raw_data:
                continue
            existing = _extract_str_list(raw_data, key)
            kept = [item for item in existing if _path_match_key(item) != target_key]
            if len(kept) != len(existing):
                raw_data[key] = kept
                removed = True
    else:
        profile_name = profile.strip()
        if not profile_name:
            raise ValueError("Profile name must be a non-empty string.")
        if profile_name in BUILTIN_PERMISSION_PROFILES:
            raise ValueError(
                f"Cannot modify built-in permission profile '{profile_name}'. "
                "Omit --profile to revoke a global extra root, or target a custom profile name."
            )

        raw_permissions = raw_data.get("permissions")
        if raw_permissions is not None and not isinstance(raw_permissions, dict):
            raise ValueError("Expected '[permissions]' table in user config.toml.")
        profile_entry = (
            raw_permissions.get(profile_name) if isinstance(raw_permissions, dict) else None
        )
        if profile_entry is None:
            raise ValueError(f"Unknown permission profile '{profile_name}'.")
        if not isinstance(profile_entry, dict):
            raise ValueError(
                f"Expected '[permissions.{profile_name}]' table in user config.toml."
            )

        fields_to_prune: tuple[str, ...] = (
            ("readable_roots",)
            if access == "ro"
            else ("writable_roots",)
            if access == "rw"
            else ("readable_roots", "writable_roots")
        )
        for field_key in fields_to_prune:
            if field_key not in profile_entry:
                continue
            existing = _extract_str_list(profile_entry, field_key)
            kept = [item for item in existing if _path_match_key(item) != target_key]
            if len(kept) != len(existing):
                profile_entry[field_key] = kept
                removed = True

    updated_config = _validate_user_config_dict(raw_data)
    if removed:
        payload = _dump_toml_dict(raw_data)
        _atomic_write_toml(target_config_path, payload, prefix=".config.")
    return updated_config, removed, canonical


def list_permission_paths(
    *,
    profile: str | None = None,
    config: CodexConfig | None = None,
    config_path: Path | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(readable_roots, writable_roots)`` for global extra roots or a named profile."""
    if config is not None:
        effective_config = config
    else:
        target_config_path = _resolve_user_config_path(config_path)
        if target_config_path.is_file():
            effective_config = _validate_user_config_dict(_read_toml_file(target_config_path))
        else:
            effective_config = CodexConfig()

    if profile is None:
        return (
            list(effective_config.sandbox_extra_readable_roots),
            list(effective_config.sandbox_extra_writable_roots),
        )

    profile_name = profile.strip()
    if not profile_name:
        raise ValueError("Profile name must be a non-empty string.")

    custom_profile = effective_config.permissions.get(profile_name)
    if custom_profile is not None:
        return list(custom_profile.readable_roots), list(custom_profile.writable_roots)

    builtin_profile = BUILTIN_PERMISSION_PROFILES.get(profile_name)
    if builtin_profile is not None:
        return list(builtin_profile.readable_roots), list(builtin_profile.writable_roots)

    raise ValueError(f"Unknown permission profile '{profile_name}'.")


def load_config(
    *,
    cwd: Path | None = None,
    home: Path | None = None,
    profile: str | None = None,
    cli_overrides: dict[str, Any] | None = None,
) -> ConfigLoadResult:
    """Load and merge layered configuration from defaults, user, profile, project, and CLI.

    Precedence (lowest -> highest):
      1. ``CodexConfig()`` defaults
      2. User ``<home>/config.toml`` + ``<home>/trust.toml``
      3. Profile ``<home>/<profile>.config.toml`` (raises ``FileNotFoundError`` if missing)
      4. Trusted project ``.codex/config.toml`` walked from ``project_root`` down to ``cwd``
         (only when ``trusted=True``; strips keys in ``PROTECTED_PROJECT_CONFIG_KEYS`` with warning)
      5. ``cli_overrides`` (supports dotted keys via nested dict expansion)
    """
    resolved_cwd = (cwd or Path.cwd()).resolve()
    resolved_home = (home or get_codex_home()).resolve()
    warnings: list[str] = []

    # Layer 1: Defaults are applied by CodexConfig.model_validate() so that
    # model_fields_set accurately reflects only keys explicitly set in layers 2-5.
    merged: dict[str, Any] = {}

    # Layer 2: User config.toml + trust.toml
    user_config_path = resolved_home / CONFIG_FILENAME
    if user_config_path.is_file():
        merged = deep_merge(merged, _read_toml_file(user_config_path))

    trust_config_path = resolved_home / TRUST_FILENAME
    if trust_config_path.is_file():
        trust_data = _read_toml_file(trust_config_path)
        trust_projects = trust_data.get("projects")
        if isinstance(trust_projects, dict):
            existing_projects = merged.get("projects")
            base_projects = existing_projects if isinstance(existing_projects, dict) else {}
            merged["projects"] = _merge_projects_mapping(base_projects, trust_projects)

    # Layer 3: Named profile
    if profile is not None:
        profile_path = resolved_home / f"{profile}.{CONFIG_FILENAME}"
        if not profile_path.is_file():
            raise FileNotFoundError(f"Profile config not found: {profile_path}")
        merged = deep_merge(merged, _read_toml_file(profile_path))

    # Determine project root and trust status from layers 1-3 before loading project configs.
    expanded_cli = _expand_dotted_overrides(cli_overrides) if cli_overrides else {}
    pre_config = _validate_config_dict(merged)
    cli_markers = expanded_cli.get("project_root_markers")
    markers: Sequence[str] = (
        cli_markers
        if isinstance(cli_markers, list) and all(isinstance(m, str) for m in cli_markers)
        else pre_config.project_root_markers
    )
    project_root = find_project_root(resolved_cwd, markers)
    trusted = is_project_trusted(project_root, pre_config)

    # Layer 4: Trusted project .codex/config.toml (root -> cwd)
    if trusted:
        for directory in _iter_dirs_from_root_to_cwd(project_root, resolved_cwd):
            project_cfg_path = directory / ".codex" / CONFIG_FILENAME
            if not project_cfg_path.is_file():
                continue
            project_data = _read_toml_file(project_cfg_path)
            for key in sorted(list(project_data.keys())):
                if key in PROTECTED_PROJECT_CONFIG_KEYS:
                    del project_data[key]
                    warnings.append(
                        f"Ignored protected key '{key}' in project config {project_cfg_path}"
                    )
            merged = deep_merge(merged, project_data)

    # Layer 5: CLI overrides
    if expanded_cli:
        merged = deep_merge(merged, expanded_cli)

    config = _validate_config_dict(merged)
    return ConfigLoadResult(
        config=config,
        warnings=warnings,
        project_root=project_root,
        trusted=trusted,
    )
