"""Workspace path security, environment sanitization, and approval gate policy."""

from __future__ import annotations

import fnmatch
import os
import stat
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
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


@dataclass(frozen=True, slots=True)
class _RelativeReadOnlyRule:
    """Normalized relative read-only rule evaluated against matched roots."""

    raw: str
    parts: tuple[str, ...]
    parts_lower: tuple[str, ...]
    match_any_depth: bool


def _is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True if ``path`` is a symlink or (on Windows) an NTFS junction/reparse point."""
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True

    is_junction_fn = getattr(path, "is_junction", None)
    if callable(is_junction_fn):
        try:
            if is_junction_fn():
                return True
        except OSError:
            return True

    if sys.platform == "win32":
        try:
            st = os.lstat(path)
            attrs = getattr(st, "st_file_attributes", 0)
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
            if attrs & reparse_flag:
                return True
        except FileNotFoundError:
            return False
        except OSError:
            return True

    return False


def _split_relative_segments(raw: str) -> list[str]:
    """Split a relative path string into non-empty segments using OS path semantics."""
    normalized = raw.replace("\\", "/") if os.name == "nt" else raw
    return [seg for seg in normalized.split("/") if seg]


def _normalize_relative_segments(
    segments: Sequence[str],
) -> tuple[tuple[str, ...] | None, bool]:
    """Lexically normalize relative path segments.

    Returns ``(normalized_parts, escaped_above_root)``:
    - ``(None, True)`` if ``..`` traverses above the root.
    - ``((), False)`` if segments normalize to the root itself (e.g. ``"."`` or ``"a/.."``).
    - ``(tuple(stack), False)`` otherwise.
    """
    stack: list[str] = []
    for seg in segments:
        if seg == ".":
            continue
        if seg == "..":
            if not stack:
                return None, True
            stack.pop()
        else:
            stack.append(seg)
    return tuple(stack), False


def _resolve_relative_segments_stepwise(
    base: Path,
    raw_segments: Sequence[str],
    *,
    only_if_reparse: bool = False,
) -> Path | None:
    """Walk ``raw_segments`` from ``base``, resolving symlinks/junctions step-by-step.

    When ``only_if_reparse`` is True, returns ``None`` if no traversed component is a
    symlink or Windows reparse point/junction.
    """
    current = base
    saw_reparse = False
    for seg in raw_segments:
        if seg == ".":
            continue
        if seg == "..":
            current = current.parent
            continue
        nxt = current / seg
        if _is_symlink_or_reparse_point(nxt):
            saw_reparse = True
            try:
                current = Path(os.path.realpath(nxt))
            except OSError:
                current = nxt
        else:
            current = nxt

    if only_if_reparse and not saw_reparse:
        return None
    try:
        return Path(os.path.realpath(current))
    except OSError:
        return current


def _match_relative_rule_depth(
    anchor_depth: int,
    rel_parts: tuple[str, ...],
    rule: _RelativeReadOnlyRule,
) -> int | None:
    """Return canonical path depth of the deepest match of ``rule`` under an anchor root."""
    if not rule.parts_lower:
        return anchor_depth

    rel_lower = tuple(part.lower() for part in rel_parts)
    if rule.match_any_depth:
        needle = rule.parts_lower[0]
        deepest_idx: int | None = None
        for idx, part in enumerate(rel_lower):
            if part == needle:
                deepest_idx = idx
        if deepest_idx is None:
            return None
        return anchor_depth + deepest_idx + 1

    prefix_len = len(rule.parts_lower)
    if len(rel_lower) >= prefix_len and rel_lower[:prefix_len] == rule.parts_lower:
        return anchor_depth + prefix_len
    return None


def _matches_protected_prefix(relative: Path, protected: str) -> bool:
    """Return True if ``relative`` targets or resides inside ``protected``."""
    raw_segments = _split_relative_segments(protected.strip())
    if not raw_segments:
        return False

    normalized_parts, escaped = _normalize_relative_segments(raw_segments)
    if escaped or normalized_parts is None:
        return False

    is_bare_single_name = len(raw_segments) == 1 and raw_segments[0] not in {".", ".."}
    rule = _RelativeReadOnlyRule(
        raw=protected,
        parts=normalized_parts,
        parts_lower=tuple(part.lower() for part in normalized_parts),
        match_any_depth=is_bare_single_name,
    )
    return _match_relative_rule_depth(0, relative.parts, rule) is not None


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
        self._denied_globs = tuple(denied_globs)

        allow_all_writes = False
        resolved_roots: list[Path] = []
        resolved_norms: list[str] = []
        seen_norms: set[str] = set()

        if writable_roots is None:
            resolved_roots.append(self._workspace_root)
            resolved_norms.append(self._root_norm)
            seen_norms.add(self._root_norm)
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

        # Normalize read_only_paths into canonical absolute entries and lexically normalized
        # root-relative rules (also guarding symlink/NTFS-junction intermediate traversal).
        reparse_check_bases: list[Path] = [self._workspace_root]
        seen_check_bases: set[str] = {self._root_norm}
        for w_root, w_norm in zip(self._writable_roots, self._writable_root_norms, strict=True):
            if w_norm not in seen_check_bases:
                seen_check_bases.add(w_norm)
                reparse_check_bases.append(w_root)

        relative_ro: list[_RelativeReadOnlyRule] = []
        seen_rel_ro: set[tuple[tuple[str, ...], bool]] = set()
        absolute_ro: list[tuple[str, Path, str]] = []
        seen_abs_ro: set[str] = set()

        def _add_abs_ro(raw_label: str, canonical: Path) -> None:
            ro_norm = _norm_for_containment(canonical)
            if ro_norm not in seen_abs_ro:
                seen_abs_ro.add(ro_norm)
                absolute_ro.append((raw_label, canonical, ro_norm))

        for raw_ro in read_only_paths:
            cleaned = str(raw_ro).strip()
            if not cleaned or _is_unc_path(cleaned):
                continue
            if "\x00" in cleaned:
                raise PathSecurityError("Read-only path must not contain null bytes.")
            ro_path = Path(cleaned).expanduser()
            if ro_path.is_absolute() or bool(ro_path.drive) or bool(ro_path.root):
                canonical_ro = Path(os.path.realpath(ro_path))
                _add_abs_ro(cleaned, canonical_ro)
                continue

            raw_segments = _split_relative_segments(cleaned)
            if not raw_segments:
                continue

            normalized_parts, escaped = _normalize_relative_segments(raw_segments)
            if escaped or normalized_parts is None:
                # Relative path lexically escapes above root (e.g. "../sibling"):
                # resolve canonically relative to workspace_root so writes there are blocked.
                stepwise_target = _resolve_relative_segments_stepwise(
                    self._workspace_root,
                    raw_segments,
                    only_if_reparse=False,
                )
                if stepwise_target is not None:
                    _add_abs_ro(cleaned, stepwise_target)
                lexical_candidate = self._workspace_root / Path(*raw_segments)
                _add_abs_ro(cleaned, Path(os.path.realpath(lexical_candidate)))
                continue

            is_bare_single_name = len(raw_segments) == 1 and raw_segments[0] not in {".", ".."}
            parts_lower = tuple(part.lower() for part in normalized_parts)
            rel_key = (parts_lower, is_bare_single_name)
            if rel_key not in seen_rel_ro:
                seen_rel_ro.add(rel_key)
                relative_ro.append(
                    _RelativeReadOnlyRule(
                        raw=cleaned,
                        parts=normalized_parts,
                        parts_lower=parts_lower,
                        match_any_depth=is_bare_single_name,
                    )
                )

            # Guard against intermediate or target symlinks / Windows NTFS junctions redirecting
            # the relative path to another location inside writable roots.
            for base in reparse_check_bases:
                reparse_target = _resolve_relative_segments_stepwise(
                    base,
                    raw_segments,
                    only_if_reparse=True,
                )
                if reparse_target is not None:
                    _add_abs_ro(cleaned, reparse_target)

        self._relative_read_only_paths = tuple(relative_ro)
        self._absolute_read_only_paths = tuple(absolute_ro)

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
        for root_path, root_norm in zip(
            self._readable_roots, self._readable_root_norms, strict=True
        ):
            if _is_within_root(root_norm, target_norm) and (
                matched_readable_root is None
                or len(root_path.parts) > len(matched_readable_root.parts)
            ):
                matched_readable_root = root_path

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

            # Wildcard "*" has depth 0 (broader than any concrete path).
            writable_depth = (
                len(matched_writable_root.parts) if matched_writable_root is not None else 0
            )
            if (
                matched_readable_root is not None
                and len(matched_readable_root.parts) > writable_depth
            ):
                raise PathSecurityError(
                    f"Writing to '{raw_str}' is not permitted inside read-only root "
                    f"'{matched_readable_root}'."
                )

            deepest_ro_depth: int | None = None
            deepest_ro_label: str | None = None

            for protected_raw, protected_path, protected_norm in self._absolute_read_only_paths:
                if _is_within_root(protected_norm, target_norm):
                    depth = len(protected_path.parts)
                    if deepest_ro_depth is None or depth > deepest_ro_depth:
                        deepest_ro_depth = depth
                        deepest_ro_label = protected_raw

            anchor_roots: list[tuple[int, tuple[str, ...]]] = []
            if in_workspace:
                anchor_roots.append(
                    (
                        len(self._workspace_root.parts),
                        target.parts[len(self._workspace_root.parts) :],
                    )
                )
            if matched_writable_root is not None and (
                not in_workspace or matched_writable_norm != self._root_norm
            ):
                anchor_roots.append(
                    (
                        len(matched_writable_root.parts),
                        target.parts[len(matched_writable_root.parts) :],
                    )
                )
            if not anchor_roots:
                anchor_roots.append((1, target.parts[1:]))

            for anchor_depth, anchor_rel_parts in anchor_roots:
                for rule in self._relative_read_only_paths:
                    matched_depth = _match_relative_rule_depth(
                        anchor_depth,
                        anchor_rel_parts,
                        rule,
                    )
                    if matched_depth is not None and (
                        deepest_ro_depth is None or matched_depth > deepest_ro_depth
                    ):
                        deepest_ro_depth = matched_depth
                        deepest_ro_label = rule.raw

            # Most-specific-path-wins for read_only_paths vs concrete writable_roots;
            # at equal depth (depth(R) >= depth(W)), read-only/deny wins over write.
            if deepest_ro_depth is not None and deepest_ro_depth >= writable_depth:
                raise PathSecurityError(
                    f"Writing to protected path '{raw_str}' ({deepest_ro_label}) is not permitted."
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

        if base_root is not None and base_root.name.lower() == ".git":
            raise PathSecurityError(
                f"Access to '.git' metadata path '{raw_str}' is not permitted."
            )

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
