"""Permission profile catalog, inheritance resolution, and config validation."""

from __future__ import annotations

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
    read_only_paths: list[str] = []
    denied_globs: list[str] = []
    description = ""
    network = NetworkPolicy()

    for idx, (entry_name, entry) in enumerate(chain):
        entry_writable = list(entry.writable_roots)
        if entry_name == ":workspace":
            entry_writable = [resolved_ws, *entry_writable]

        if idx == 0:
            writable_roots = _dedupe_ordered(entry_writable)
            readable_roots = _dedupe_ordered(entry.readable_roots)
            read_only_paths = _dedupe_ordered(entry.read_only_paths)
            denied_globs = _dedupe_ordered(entry.denied_globs)
            description = entry.description
            network = entry.network.model_copy(deep=True)
            continue

        writable_roots = _dedupe_ordered([*writable_roots, *entry_writable])
        readable_roots = _dedupe_ordered([*readable_roots, *entry.readable_roots])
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

    readable_roots = _dedupe_ordered([*readable_roots, *extra_readable])

    is_strictly_readonly = (
        target_name == ":read-only"
        or config.sandbox_mode == SandboxMode.READ_ONLY
        or (chain[0][0] == ":read-only" and not writable_roots)
    )
    if is_strictly_readonly:
        # Never escalate strictly read-only profiles with writable roots;
        # downgrade global extra writable roots to read-only access instead.
        readable_roots = _dedupe_ordered([*readable_roots, *extra_writable])
    elif extra_writable:
        writable_roots = _dedupe_ordered([*writable_roots, *extra_writable])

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
