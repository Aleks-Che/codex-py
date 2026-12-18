"""Workspace path security, environment sanitization, and approval gate policy."""

from __future__ import annotations

import fnmatch
import os
import stat
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path, PurePosixPath
from typing import Any

from codex_protocol import ApprovalDecision, ApprovalPolicy, ShellEnvironmentPolicy

_DEFAULT_READ_ONLY_PATHS: tuple[str, ...] = (".git", ".codex", ".agents", ".aws")
_DEFAULT_DENIED_GLOBS: tuple[str, ...] = ("**/*.env", "**/.env.*")


class PathSecurityError(ValueError):
    """Raised when a path violates workspace boundary or sensitivity rules."""


def _is_unc_path(raw: str) -> bool:
    """Return True if ``raw`` looks like a UNC or extended-UNC network path."""
    stripped = raw.strip()
    if not stripped:
        return False
    return stripped.replace("\\", "/").startswith("//")


def _norm_for_containment(path: Path) -> str:
    """Normalize a canonical path for cross-platform case-safe containment checks."""
    normalized = os.path.normcase(os.path.normpath(str(path)))
    if sys.platform == "darwin":
        return normalized.lower()
    return normalized


def _matches_denied_glob(relative: Path, pattern: str) -> bool:
    """Match a workspace-relative path against a denied glob pattern case-insensitively."""
    pat = pattern.strip().replace("\\", "/").lower()
    if not pat:
        return False

    rel_posix = PurePosixPath(*relative.parts).as_posix().lower()
    name_lower = relative.name.lower()

    if fnmatch.fnmatchcase(rel_posix, pat) or fnmatch.fnmatchcase(name_lower, pat):
        return True

    if pat.startswith("**/"):
        tail = pat[3:]
        if fnmatch.fnmatchcase(rel_posix, tail) or fnmatch.fnmatchcase(name_lower, tail):
            return True
        if "/" not in tail:
            if any(fnmatch.fnmatchcase(part.lower(), tail) for part in relative.parts):
                return True
        else:
            parts_lower = [part.lower() for part in relative.parts]
            for idx in range(len(parts_lower)):
                suffix = "/".join(parts_lower[idx:])
                if fnmatch.fnmatchcase(suffix, tail):
                    return True

    return False


def _matches_protected_prefix(relative: Path, protected: str) -> bool:
    """Return True if ``relative`` targets or resides inside ``protected``."""
    cleaned = protected.strip().replace("\\", "/").strip("/")
    if not cleaned:
        return False

    cleaned_lower = cleaned.lower()
    if "/" not in cleaned_lower:
        return any(part.lower() == cleaned_lower for part in relative.parts)

    rel_posix = PurePosixPath(*relative.parts).as_posix().lower()
    return rel_posix == cleaned_lower or rel_posix.startswith(f"{cleaned_lower}/")


def _is_within_root(root_norm: str, target_norm: str) -> bool:
    """Return True when normalized ``target_norm`` resides inside ``root_norm``."""
    try:
        return os.path.commonpath([root_norm, target_norm]) == root_norm
    except ValueError:
        return False


class PathGuard:
    """Enforces workspace confinement, readable/writable roots, path denial, and hardlink safety."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        read_only_paths: Sequence[str] = _DEFAULT_READ_ONLY_PATHS,
        denied_globs: Sequence[str] = _DEFAULT_DENIED_GLOBS,
        writable_roots: Sequence[str | Path] | None = None,
        readable_roots: Sequence[str | Path] | None = None,
    ) -> None:
        self._workspace_root = Path(os.path.realpath(workspace_root))
        self._root_norm = _norm_for_containment(self._workspace_root)
        self._read_only_paths = tuple(read_only_paths)
        relative_ro: list[str] = []
        absolute_ro: list[tuple[str, str]] = []
        seen_abs_ro: set[str] = set()
        for raw_ro in read_only_paths:
            cleaned = str(raw_ro).strip()
            if not cleaned or _is_unc_path(cleaned):
                continue
            ro_path = Path(cleaned).expanduser()
            if ro_path.is_absolute():
                canonical_ro = Path(os.path.realpath(ro_path))
                ro_norm = _norm_for_containment(canonical_ro)
                if ro_norm not in seen_abs_ro:
                    seen_abs_ro.add(ro_norm)
                    absolute_ro.append((cleaned, ro_norm))
            else:
                relative_ro.append(cleaned)
        self._relative_read_only_paths = tuple(relative_ro)
        self._absolute_read_only_paths = tuple(absolute_ro)
        self._denied_globs = tuple(denied_globs)

        allow_all_writes = False
        resolved_roots: list[Path] = []
        resolved_norms: list[str] = []
        seen_norms: set[str] = set()

        if writable_roots is None:
            resolved_roots.append(self._workspace_root)
            resolved_norms.append(self._root_norm)
        else:
            for raw_root in writable_roots:
                raw_str = str(raw_root).strip()
                if not raw_str:
                    continue
                if raw_str == "*":
                    allow_all_writes = True
                    continue
                if _is_unc_path(raw_str):
                    continue
                root_obj = Path(raw_str).expanduser()
                candidate = (
                    root_obj if root_obj.is_absolute() else (self._workspace_root / root_obj)
                )
                canonical = Path(os.path.realpath(candidate))
                norm = _norm_for_containment(canonical)
                if norm not in seen_norms:
                    seen_norms.add(norm)
                    resolved_roots.append(canonical)
                    resolved_norms.append(norm)

        self._allow_all_writes = allow_all_writes
        self._writable_roots = tuple(resolved_roots)
        self._writable_root_norms = tuple(resolved_norms)

        resolved_readable: list[Path] = []
        resolved_readable_norms: list[str] = []
        seen_readable_norms: set[str] = set()

        if readable_roots is not None:
            for raw_root in readable_roots:
                raw_str = str(raw_root).strip()
                if not raw_str or raw_str == "*" or _is_unc_path(raw_str):
                    continue
                root_obj = Path(raw_str).expanduser()
                candidate = (
                    root_obj if root_obj.is_absolute() else (self._workspace_root / root_obj)
                )
                canonical = Path(os.path.realpath(candidate))
                norm = _norm_for_containment(canonical)
                if norm not in seen_readable_norms:
                    seen_readable_norms.add(norm)
                    resolved_readable.append(canonical)
                    resolved_readable_norms.append(norm)

        self._readable_roots = tuple(resolved_readable)
        self._readable_root_norms = tuple(resolved_readable_norms)

    @property
    def workspace_root(self) -> Path:
        """Return the canonicalized workspace root path."""
        return self._workspace_root

    @property
    def writable_roots(self) -> tuple[Path, ...]:
        """Return the canonicalized writable root paths (empty means read-only unless wildcard)."""
        return self._writable_roots

    @property
    def readable_roots(self) -> tuple[Path, ...]:
        """Return the canonicalized extra readable root paths."""
        return self._readable_roots

    @property
    def allow_all_writes(self) -> bool:
        """Return True when wildcard ``'*'`` writable root is active."""
        return self._allow_all_writes

    def ensure_writable(self, raw_path: str | Path) -> Path:
        """Resolve and validate ``raw_path`` for writing under active permission rules."""
        return self.resolve_checked(raw_path, write=True)

    def resolve_checked(self, raw_path: str | Path, *, write: bool = False) -> Path:
        """Resolve and validate ``raw_path`` against all workspace security invariants."""
        raw_str = str(raw_path)
        if not raw_str or not raw_str.strip():
            raise PathSecurityError("Path must be a non-empty string.")
        if "\x00" in raw_str:
            raise PathSecurityError("Path must not contain null bytes.")
        if _is_unc_path(raw_str):
            raise PathSecurityError(f"UNC paths are not permitted: '{raw_str}'.")

        path_obj = Path(raw_str)
        candidate = path_obj if path_obj.is_absolute() else (self._workspace_root / path_obj)

        # Resolve symlinks and Windows junctions before checking containment.
        target = Path(os.path.realpath(candidate))
        if _is_unc_path(str(target)) and not _is_unc_path(str(self._workspace_root)):
            raise PathSecurityError(f"Path '{raw_str}' resolves to a UNC location.")

        target_norm = _norm_for_containment(target)
        in_workspace = _is_within_root(self._root_norm, target_norm)

        matched_writable_root: Path | None = None
        matched_writable_norm: str | None = None
        for root_path, root_norm in zip(
            self._writable_roots, self._writable_root_norms, strict=True
        ):
            if _is_within_root(root_norm, target_norm) and (
                matched_writable_root is None
                or len(root_path.parts) > len(matched_writable_root.parts)
            ):
                matched_writable_root = root_path
                matched_writable_norm = root_norm

        matched_readable_root: Path | None = None
        matched_readable_norm: str | None = None
        for root_path, root_norm in zip(
            self._readable_roots, self._readable_root_norms, strict=True
        ):
            if _is_within_root(root_norm, target_norm) and (
                matched_readable_root is None
                or len(root_path.parts) > len(matched_readable_root.parts)
            ):
                matched_readable_root = root_path
                matched_readable_norm = root_norm

        base_root: Path | None
        if write:
            if not self._allow_all_writes:
                if not self._writable_root_norms:
                    raise PathSecurityError(
                        f"Writing to '{raw_str}' is not permitted in read-only mode "
                        "(no writable roots)."
                    )
                if matched_writable_root is None:
                    raise PathSecurityError(
                        f"Writing to '{raw_str}' is not permitted outside allowed writable roots."
                    )
            if matched_readable_norm is not None:
                is_narrower_ro = matched_writable_norm is None or (
                    matched_readable_norm != matched_writable_norm
                    and _is_within_root(matched_writable_norm, matched_readable_norm)
                )
                if is_narrower_ro:
                    raise PathSecurityError(
                        f"Writing to '{raw_str}' is not permitted inside read-only root "
                        f"'{matched_readable_root}'."
                    )
            for protected_raw, protected_norm in self._absolute_read_only_paths:
                if _is_within_root(protected_norm, target_norm):
                    raise PathSecurityError(
                        f"Writing to protected path '{raw_str}' ({protected_raw}) is not permitted."
                    )
            base_root = (
                self._workspace_root
                if in_workspace
                else (matched_writable_root or matched_readable_root)
            )
        else:
            if in_workspace:
                base_root = self._workspace_root
            elif matched_readable_root is not None:
                base_root = matched_readable_root
            elif matched_writable_root is not None:
                base_root = matched_writable_root
            elif self._allow_all_writes:
                base_root = None
            else:
                raise PathSecurityError(
                    f"Path '{raw_str}' escapes workspace root '{self._workspace_root}'."
                )

        if base_root is not None:
            rel_parts = target.parts[len(base_root.parts) :]
        else:
            rel_parts = target.parts[1:]

        check_parts = rel_parts
        if not check_parts and target.is_file():
            check_parts = (target.name,)

        if check_parts:
            relative = Path(*check_parts)
            for pattern in self._denied_globs:
                if _matches_denied_glob(relative, pattern):
                    raise PathSecurityError(
                        f"Access to '{raw_str}' is denied by security policy ({pattern})."
                    )

            # `.git` metadata is always blocked for both reads and writes.
            if _matches_protected_prefix(relative, ".git"):
                raise PathSecurityError(
                    f"Access to '.git' metadata path '{raw_str}' is not permitted."
                )

            if write:
                for protected in self._relative_read_only_paths:
                    if _matches_protected_prefix(relative, protected):
                        raise PathSecurityError(
                            f"Writing to protected path '{raw_str}' ({protected}) is not permitted."
                        )

        if write:
            try:
                st = os.lstat(target)
            except FileNotFoundError:
                st = None
            except OSError as exc:
                raise PathSecurityError(f"Unable to inspect target '{raw_str}': {exc}") from exc

            if st is not None and not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1:
                raise PathSecurityError(
                    f"Refusing to write through hardlinked file '{raw_str}' (nlink={st.st_nlink})."
                )

        return target


def build_sanitized_env(
    policy: ShellEnvironmentPolicy,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a sanitized environment mapping according to ``ShellEnvironmentPolicy``."""
    source = os.environ if base_env is None else base_env
    case_insensitive = sys.platform == "win32"

    include_exact = set(policy.include_vars)
    include_upper = {var.upper() for var in policy.include_vars}
    default_substrings = [sub.upper() for sub in policy.default_exclude_substrings if sub]

    sanitized: dict[str, str] = {}
    for key, value in source.items():
        key_upper = key.upper()
        is_included = key_upper in include_upper if case_insensitive else key in include_exact
        if is_included:
            sanitized[key] = value
            continue

        if not policy.ignore_default_excludes and any(
            sub in key_upper for sub in default_substrings
        ):
            continue

        excluded_by_glob = False
        for glob_pattern in policy.exclude_globs:
            if case_insensitive:
                if fnmatch.fnmatchcase(key_upper, glob_pattern.upper()):
                    excluded_by_glob = True
                    break
            elif fnmatch.fnmatchcase(key, glob_pattern):
                excluded_by_glob = True
                break
        if excluded_by_glob:
            continue

        sanitized[key] = value

    return sanitized


class PolicyApprovalGate:
    """Default ``ApprovalGate`` implementing Codex approval policy & session allowlist."""

    def __init__(
        self,
        policy: ApprovalPolicy = ApprovalPolicy.ON_REQUEST,
        requester: Callable[..., Awaitable[ApprovalDecision]] | None = None,
    ) -> None:
        self._policy = policy
        self._requester = requester
        self._session_allowed_kinds: set[str] = set()

    @property
    def policy(self) -> ApprovalPolicy:
        """Return the configured ``ApprovalPolicy``."""
        return self._policy

    async def request_approval(
        self,
        *,
        thread_id: str,
        turn_id: str,
        item_id: str,
        kind: str,
        summary: str,
        details: dict[str, Any],
    ) -> ApprovalDecision:
        """Evaluate whether an operation is approved according to policy and session state."""
        if self._policy == ApprovalPolicy.NEVER:
            return ApprovalDecision.ACCEPT

        if kind in self._session_allowed_kinds:
            return ApprovalDecision.ACCEPT

        if self._requester is None:
            return ApprovalDecision.CANCEL

        decision = await self._requester(
            thread_id=thread_id,
            turn_id=turn_id,
            item_id=item_id,
            kind=kind,
            summary=summary,
            details=details,
        )
        if decision == ApprovalDecision.ACCEPT_FOR_SESSION:
            self._session_allowed_kinds.add(kind)
        return decision
