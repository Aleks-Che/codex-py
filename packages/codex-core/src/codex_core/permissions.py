"""Permission profile catalog, inheritance resolution, and config validation."""

from __future__ import annotations

import os
import sys
from collections.abc import Iterable, Mapping
from pathlib import Path

from codex_protocol import (
    CodexConfig,
    NetworkPolicy,
    PermissionProfile,
    SandboxMode,
)

_DEFAULT_READ_ONLY_PATHS: tuple[str, ...] = (".git", ".codex", ".agents", ".aws")
_DEFAULT_DENIED_GLOBS: tuple[str, ...] = ("**/*.env", "**/.env.*")
_SENSITIVE_CREDENTIAL_DIRS: frozenset[str] = frozenset({".ssh", ".aws", ".gnupg"})

_LEGACY_SANDBOX_TO_PROFILE: dict[SandboxMode, str] = {
    SandboxMode.READ_ONLY: ":read-only",
    SandboxMode.WORKSPACE_WRITE: ":workspace",
    SandboxMode.DANGER_FULL_ACCESS: ":danger-full-access",
}


def _build_builtin_profiles() -> dict[str, PermissionProfile]:
    """Construct immutable-by-convention built-in permission profiles."""
    return {
        ":read-only": PermissionProfile(
            name=":read-only",
            description="Read-only workspace access with outbound network disabled.",
            writable_roots=[],
            read_only_paths=list(_DEFAULT_READ_ONLY_PATHS),
            denied_globs=list(_DEFAULT_DENIED_GLOBS),
            network=NetworkPolicy(enabled=False),
        ),
        ":workspace": PermissionProfile(
            name=":workspace",
            description="Write access scoped to the workspace root; protected paths read-only.",
            writable_roots=[],
            read_only_paths=list(_DEFAULT_READ_ONLY_PATHS),
            denied_globs=list(_DEFAULT_DENIED_GLOBS),
            network=NetworkPolicy(enabled=False),
        ),
        ":danger-full-access": PermissionProfile(
            name=":danger-full-access",
            description="Unrestricted filesystem and network access.",
            writable_roots=["*"],
            read_only_paths=[],
            denied_globs=[],
            network=NetworkPolicy(enabled=True, block_private_ips=False),
        ),
    }


BUILTIN_PERMISSION_PROFILES: dict[str, PermissionProfile] = _build_builtin_profiles()


def _dedupe_ordered(items: Iterable[str]) -> list[str]:
    """Return unique items preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _resolve_root_path(raw: str, workspace_root: Path) -> Path:
    """Resolve a permission root path relative to ``workspace_root``."""
    path_obj = Path(raw.strip()).expanduser()
    if not path_obj.is_absolute():
        path_obj = workspace_root / path_obj
    try:
        return path_obj.resolve()
    except OSError:
        return path_obj


def _root_match_key(raw: str, workspace_root: Path) -> str:
    """Return a canonical cross-platform comparison key for a permission root path."""
    stripped = raw.strip()
    if stripped == "*":
        return "*"
    resolved = _resolve_root_path(stripped, workspace_root)
    normalized = os.path.normcase(os.path.normpath(str(resolved)))
    if sys.platform == "darwin":
        return normalized.lower()
    return normalized


def _is_subpath_key(child_key: str, parent_key: str) -> bool:
    """Return True if normalized ``child_key`` equals or resides inside ``parent_key``."""
    if parent_key == "*":
        return child_key != "*"
    if child_key == "*":
        return False
    try:
        return os.path.commonpath([parent_key, child_key]) == parent_key
    except ValueError:
        return False


def _is_strict_subpath_key(child_key: str, parent_key: str) -> bool:
    """Return True if normalized ``child_key`` resides strictly inside ``parent_key``."""
    return child_key != parent_key and _is_subpath_key(child_key, parent_key)


def _dedupe_paths(items: Iterable[str], workspace_root: Path) -> list[str]:
    """Return canonically unique root paths preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        key = _root_match_key(item, workspace_root)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result


def _merge_root_layer(
    writable_roots: list[str],
    readable_roots: list[str],
    layer_writable: list[str],
    layer_readable: list[str],
    workspace_root: Path,
    read_only_overrides: list[str] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Apply a child/overlay root layer with canonical and nested override precedence.

    - Paths explicitly listed only in ``layer_readable`` downgrade matching inherited
      ``writable_roots`` to read-only (removing exact matches from ``writable_roots``),
      and when strictly nested inside a remaining effective writable root, record a
      canonical path in ``read_only_overrides`` so writes are blocked on that subtree.
    - Paths explicitly listed in ``layer_writable`` upgrade matching inherited
      ``readable_roots`` and clear any prior ``read_only_overrides`` covered by (equal
      to or nested beneath) that newly granted writable root, while preserving strictly
      broader ancestor ``read_only_overrides`` so most-specific-path-wins applies for
      descendant RW regrades (e.g. ``external`` RW -> ``external/nested`` RO ->
      ``external/nested/deep`` RW).
    """
    current_ro_overrides = list(read_only_overrides) if read_only_overrides else []
    layer_w_keys = {_root_match_key(item, workspace_root) for item in layer_writable}
    layer_r_keys = {_root_match_key(item, workspace_root) for item in layer_readable}
    downgraded_keys = layer_r_keys - layer_w_keys

    if downgraded_keys:
        writable_roots = [
            root
            for root in writable_roots
            if _root_match_key(root, workspace_root) not in downgraded_keys
        ]
    if layer_w_keys:
        readable_roots = [
            root
            for root in readable_roots
            if not any(
                _is_subpath_key(_root_match_key(root, workspace_root), w_key)
                for w_key in layer_w_keys
            )
        ]
        current_ro_overrides = [
            ro
            for ro in current_ro_overrides
            if not any(
                _is_subpath_key(_root_match_key(ro, workspace_root), w_key)
                for w_key in layer_w_keys
            )
        ]

    next_writable = _dedupe_paths([*writable_roots, *layer_writable], workspace_root)
    filtered_layer_readable = [
        root
        for root in layer_readable
        if _root_match_key(root, workspace_root) not in layer_w_keys
    ]
    next_readable = _dedupe_paths(
        [*readable_roots, *filtered_layer_readable],
        workspace_root,
    )

    next_writable_keys = [_root_match_key(root, workspace_root) for root in next_writable]
    new_ro_overrides: list[str] = []
    for root in filtered_layer_readable:
        r_key = _root_match_key(root, workspace_root)
        if r_key == "*":
            continue
        if any(_is_strict_subpath_key(r_key, w_key) for w_key in next_writable_keys):
            new_ro_overrides.append(str(_resolve_root_path(root, workspace_root)))

    next_ro_overrides = _dedupe_paths(
        [*current_ro_overrides, *new_ro_overrides],
        workspace_root,
    )
    return next_writable, next_readable, next_ro_overrides


def _build_catalog(config: CodexConfig) -> dict[str, PermissionProfile]:
    """Combine built-in permission profiles with configured custom profiles."""
    catalog: dict[str, PermissionProfile] = {
        key: profile.model_copy(deep=True)
        for key, profile in BUILTIN_PERMISSION_PROFILES.items()
    }
    for key, profile in config.permissions.items():
        if key in BUILTIN_PERMISSION_PROFILES:
            raise ValueError(f"Cannot override built-in permission profile '{key}'.")
        catalog[key] = profile
    return catalog


def _find_inheritance_chain(
    target_name: str,
    catalog: Mapping[str, PermissionProfile],
) -> list[tuple[str, PermissionProfile]]:
    """Walk ``extends`` links from ``target_name`` to root with cycle detection.

    Returns profiles ordered from base ancestor -> target.
    """
    chain: list[tuple[str, PermissionProfile]] = []
    visiting: list[str] = []
    current: str | None = target_name

    while current is not None:
        if current in visiting:
            cycle_path = " -> ".join([*visiting, current])
            raise ValueError(
                f"Cycle detected in permission profile inheritance: {cycle_path}"
            )
        profile = catalog.get(current)
        if profile is None:
            if visiting:
                raise ValueError(
                    f"Permission profile '{visiting[-1]}' extends unknown parent '{current}'."
                )
            raise ValueError(f"Unknown permission profile '{current}'.")
        visiting.append(current)
        chain.append((current, profile))
        current = profile.extends

    chain.reverse()
    return chain


def is_sandbox_mode_compatible_with_default_permissions(config: CodexConfig) -> bool:
    """Return True when ``config.sandbox_mode`` matches ``config.default_permissions``."""
    if config.default_permissions is None or not config.default_permissions.strip():
        return True

    target_name = config.default_permissions.strip()
    try:
        catalog = _build_catalog(config)
        chain = _find_inheritance_chain(target_name, catalog)
    except ValueError:
        return False

    expected_builtin = _LEGACY_SANDBOX_TO_PROFILE[config.sandbox_mode]
    root_name = chain[0][0]
    if target_name != expected_builtin and root_name != expected_builtin:
        return False

    return not (
        config.sandbox_mode == SandboxMode.READ_ONLY
        and any(entry.writable_roots for _name, entry in chain)
    )


def validate_permission_config(config: CodexConfig) -> None:
    """Validate that ``default_permissions`` and legacy ``sandbox_mode`` do not conflict.

    Raises ``ValueError`` when an explicit legacy ``sandbox_mode`` conflicts with
    ``default_permissions`` or when ``default_permissions`` references an unknown profile.
    """
    if config.default_permissions is None:
        return

    catalog = _build_catalog(config)
    chain = _find_inheritance_chain(config.default_permissions, catalog)

    if "sandbox_mode" not in config.model_fields_set:
        return

    expected_builtin = _LEGACY_SANDBOX_TO_PROFILE[config.sandbox_mode]
    root_name = chain[0][0]
    if config.default_permissions != expected_builtin and root_name != expected_builtin:
        raise ValueError(
            f"Conflicting permission configuration: explicit legacy sandbox_mode="
            f"'{config.sandbox_mode.value}' (implies '{expected_builtin}') is incompatible "
            f"with default_permissions='{config.default_permissions}'."
        )

    if config.sandbox_mode == SandboxMode.READ_ONLY and any(
        entry.writable_roots for _name, entry in chain
    ):
        raise ValueError(
            f"Conflicting permission configuration: explicit legacy sandbox_mode="
            f"'{config.sandbox_mode.value}' cannot be combined with "
            f"default_permissions='{config.default_permissions}' that declares writable_roots."
        )


def _merge_network_policy(
    parent: NetworkPolicy,
    child: PermissionProfile,
) -> NetworkPolicy:
    """Merge a child profile's ``NetworkPolicy`` onto a resolved parent policy."""
    if "network" not in child.model_fields_set:
        return parent.model_copy(deep=True)

    child_net = child.network
    enabled = (
        child_net.enabled
        if "enabled" in child_net.model_fields_set
        else parent.enabled
    )
    block_private_ips = (
        child_net.block_private_ips
        if "block_private_ips" in child_net.model_fields_set
        else parent.block_private_ips
    )
    allow_domains = _dedupe_ordered([*parent.allow_domains, *child_net.allow_domains])
    deny_domains = _dedupe_ordered([*parent.deny_domains, *child_net.deny_domains])

    return NetworkPolicy(
        enabled=enabled,
        allow_domains=allow_domains,
        deny_domains=deny_domains,
        block_private_ips=block_private_ips,
    )


def validate_grantable_path(raw_path: str | Path) -> Path:
    """Validate and canonicalize a filesystem path before granting permission access.

    Expands ``~`` and resolves symlinks/junctions canonically. Rejects empty/UNC paths,
    filesystem roots (``/``, ``C:\\``), sensitive credential directories
    (``.ssh``, ``.aws``, ``.gnupg``), and nonexistent paths with ``ValueError``.
    """
    raw_str = str(raw_path).strip()
    if not raw_str:
        raise ValueError("Permission path must be a non-empty path.")
    if "\x00" in raw_str:
        raise ValueError("Permission path must not contain null bytes.")
    if raw_str.replace("\\", "/").startswith("//"):
        raise ValueError(f"UNC network paths cannot be granted: '{raw_str}'.")

    expanded = Path(raw_str).expanduser()
    try:
        resolved = expanded.resolve()
    except OSError as exc:
        raise ValueError(f"Failed to resolve path '{raw_str}': {exc}") from exc

    if str(resolved).replace("\\", "/").startswith("//"):
        raise ValueError(f"Path '{raw_str}' resolves to a UNC network location.")

    if resolved == resolved.parent:
        raise ValueError(
            f"Refusing to grant filesystem root '{resolved}'. "
            "Grant a specific subdirectory instead."
        )

    for part in (*expanded.parts, *resolved.parts):
        if part.lower() in _SENSITIVE_CREDENTIAL_DIRS:
            raise ValueError(
                f"Refusing to grant sensitive credential directory '{part}' in path '{resolved}'."
            )

    if not resolved.exists():
        raise ValueError(f"Path does not exist: '{resolved}'.")

    return resolved


def resolve_permission_profile(
    config: CodexConfig,
    *,
    workspace_root: Path | None = None,
    name: str | None = None,
    profile_name: str | None = None,
) -> PermissionProfile:
    """Resolve the effective ``PermissionProfile`` for ``workspace_root``.

    Resolves ``extends`` chains deterministically with cycle detection, merges
    filesystem and network fields from base ancestor to target, injects
    ``[str(workspace_root.resolve())]`` for the ``:workspace`` built-in profile,
    and merges ``config.sandbox_extra_readable_roots`` / ``sandbox_extra_writable_roots``
    (never granting write roots to strictly read-only profiles).
    """
    validate_permission_config(config)

    if name is not None and profile_name is not None and name != profile_name:
        raise ValueError(
            f"Conflicting profile names provided: name={name!r}, profile_name={profile_name!r}."
        )
    explicit_name = name if name is not None else profile_name

    if explicit_name is not None:
        target_name = explicit_name
    elif config.default_permissions is not None:
        target_name = config.default_permissions
    else:
        target_name = _LEGACY_SANDBOX_TO_PROFILE[config.sandbox_mode]

    catalog = _build_catalog(config)
    chain = _find_inheritance_chain(target_name, catalog)
    effective_ws = workspace_root if workspace_root is not None else Path.cwd()
    resolved_ws = str(effective_ws.resolve())

    writable_roots: list[str] = []
    readable_roots: list[str] = []
    read_only_overrides: list[str] = []
    read_only_paths: list[str] = []
    denied_globs: list[str] = []
    description = ""
    network = NetworkPolicy()

    for idx, (entry_name, entry) in enumerate(chain):
        entry_writable = [raw.strip() for raw in entry.writable_roots if raw.strip()]
        if entry_name == ":workspace":
            entry_writable = [resolved_ws, *entry_writable]
        entry_readable = [raw.strip() for raw in entry.readable_roots if raw.strip()]

        if idx == 0:
            writable_roots, readable_roots, read_only_overrides = _merge_root_layer(
                [],
                [],
                entry_writable,
                entry_readable,
                effective_ws,
                [],
            )
            read_only_paths = _dedupe_ordered(entry.read_only_paths)
            denied_globs = _dedupe_ordered(entry.denied_globs)
            description = entry.description
            network = entry.network.model_copy(deep=True)
            continue

        writable_roots, readable_roots, read_only_overrides = _merge_root_layer(
            writable_roots,
            readable_roots,
            entry_writable,
            entry_readable,
            effective_ws,
            read_only_overrides,
        )
        if "read_only_paths" in entry.model_fields_set:
            read_only_paths = _dedupe_ordered([*read_only_paths, *entry.read_only_paths])
        if "denied_globs" in entry.model_fields_set:
            denied_globs = _dedupe_ordered([*denied_globs, *entry.denied_globs])
        if entry.description:
            description = entry.description
        network = _merge_network_policy(network, entry)

    extra_readable = [
        raw.strip() for raw in config.sandbox_extra_readable_roots if raw.strip()
    ]
    extra_writable = [
        raw.strip() for raw in config.sandbox_extra_writable_roots if raw.strip()
    ]

    is_strictly_readonly = (
        target_name == ":read-only"
        or config.sandbox_mode == SandboxMode.READ_ONLY
        or (chain[0][0] == ":read-only" and not writable_roots)
    )
    if is_strictly_readonly:
        # Never escalate strictly read-only profiles with writable roots;
        # downgrade global extra writable roots to read-only access instead.
        writable_roots = []
        readable_roots = _dedupe_paths(
            [*readable_roots, *extra_readable, *extra_writable],
            effective_ws,
        )
    else:
        writable_roots, readable_roots, read_only_overrides = _merge_root_layer(
            writable_roots,
            readable_roots,
            extra_writable,
            extra_readable,
            effective_ws,
            read_only_overrides,
        )
        if read_only_overrides:
            existing_abs_keys = {
                _root_match_key(item, effective_ws)
                for item in read_only_paths
                if Path(item.strip()).expanduser().is_absolute()
            }
            for ro_override in read_only_overrides:
                ro_key = _root_match_key(ro_override, effective_ws)
                if ro_key not in existing_abs_keys:
                    existing_abs_keys.add(ro_key)
                    read_only_paths.append(ro_override)

    return PermissionProfile(
        name=target_name,
        extends=None,
        description=description,
        writable_roots=writable_roots,
        readable_roots=readable_roots,
        read_only_paths=read_only_paths,
        denied_globs=denied_globs,
        network=network,
    )
