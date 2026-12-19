"""Cross-platform OS sandbox backends and unified sandboxed command execution."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fnmatch
import hashlib
import inspect
import json
import logging
import math
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Awaitable, Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal, NoReturn, Protocol, runtime_checkable
from uuid import uuid4

from codex_core.network_proxy import (
    ManagedSandboxProxy,
    SandboxProxyEndpoint,
    build_uds_proxy_shim_code,
    validate_windows_sid,
)
from codex_core.permissions import resolve_permission_profile
from codex_core.process import CommandResult, run_command_bounded
from codex_protocol import CodexConfig, ExecutionTrustMode, PermissionProfile

logger = logging.getLogger(__name__)

_WIN_SANDBOX_ENV_VAR = "CODEX_WIN_SANDBOX_BIN"
_WIN_SANDBOX_ALLOW_DEV_ENV_VAR = "CODEX_ALLOW_DEV_SANDBOX_BIN"
_WIN_SANDBOX_LOCK_TIMEOUT_ENV_VAR = "CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS"
_WIN_SANDBOX_BINARY_NAME = "codex-win-sandbox.exe"
_WIN_SANDBOX_REL_CANDIDATES: tuple[Path, ...] = (
    Path("native") / "codex-win-sandbox" / "target" / "release" / _WIN_SANDBOX_BINARY_NAME,
    Path("native") / "codex-win-sandbox" / "target" / "debug" / _WIN_SANDBOX_BINARY_NAME,
)
_LIVE_PROBE_TIMEOUT_SECONDS = 5.0
_WIN_LIVE_PROBE_TIMEOUT_SECONDS = 10.0
_WIN_MIN_LOCK_TIMEOUT_MS = 30_000
_WIN_TIMEOUT_CLEANUP_GRACE_SECONDS = 5.0
_WIN_STATUS_FALLBACK_PREFIX = "CODEX_SANDBOX_STATUS:"
_WIN_STATUS_FALLBACK_PREFIX_BYTES = b"CODEX_SANDBOX_STATUS:"
_MAX_WIN_PROFILE_NAME_LEN = 64
_SANDBOX_UDS_MOUNT_PATH = "/tmp/codex-proxy.sock"
_PLACEHOLDER_STATE_DIR_ENV_VAR = "CODEX_SANDBOX_PLACEHOLDER_STATE_DIR"
_WIN_PLACEHOLDER_STATE_DIR_NAME = "codex-py-placeholder-leases"

_PLACEHOLDER_THREAD_LOCKS_GUARD = threading.Lock()
_PLACEHOLDER_THREAD_LOCKS: dict[str, threading.Lock] = {}

_WIN_LIVE_PROBE_REQUIRED_FIELDS: tuple[str, ...] = (
    "appcontainer_enforced",
    "fs_outside_read_blocked",
    "fs_readonly_write_blocked",
    "fs_workspace_write_ok",
    "network_blocked",
)
_WIN_LIVE_PROBE_CACHE: dict[tuple[str, int, int], tuple[bool, str]] = {}


class SandboxUnavailableError(RuntimeError):
    """Raised fail-closed when an OS sandbox is required but unavailable or unsupported."""


@dataclass(slots=True)
class SandboxCommandSpec:
    """Parameters describing a shell command to wrap inside an OS sandbox."""

    command: str
    cwd: Path
    profile: PermissionProfile
    timeout_seconds: float = 60.0
    env: dict[str, str] | None = None
    denied_paths: tuple[Path, ...] = ()
    proxy_port: int | None = None
    proxy_unix_socket: Path | None = None
    proxy_pipe_name: str | None = None
    profile_name: str | None = None
    max_processes: int | None = None
    max_memory_mb: int | None = None
    lock_timeout_ms: int | None = None
    status_file: Path | None = None
    require_existing_read_only_paths: bool = False


@runtime_checkable
class SandboxBackend(Protocol):
    """Platform-specific OS sandbox wrapper protocol."""

    name: str

    def is_available(self) -> bool: ...

    def enforces_isolation(
        self,
        profile: PermissionProfile | None = None,
    ) -> tuple[bool, str]: ...

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]: ...


def _escape_sbpl_string(value: str) -> str:
    """Escape a path string for safe embedding inside SBPL double quotes."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_root_path(raw_root: str, cwd: Path) -> Path:
    path = Path(raw_root)
    if path.is_absolute():
        return path
    return cwd / path


def _resolve_home_dir() -> Path | None:
    """Return the user's home directory, preferring ``HOME`` when set."""
    env_home = os.environ.get("HOME")
    if env_home:
        return Path(env_home)
    try:
        return Path.home()
    except (RuntimeError, OSError):
        return None


def _is_subpath(child: Path, parent: Path) -> bool:
    """Return True if ``child`` is equal to or nested inside ``parent``."""
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def _path_dedup_key(path: Path) -> str:
    """Return a platform-normalized deduplication key for ``path``."""
    return os.path.normcase(str(path))


def _is_within_granted_roots(candidate: Path, granted_roots: Sequence[Path]) -> bool:
    """Return True iff canonical ``candidate`` is equal to or nested inside any granted root."""
    try:
        resolved_candidate = candidate.resolve()
    except OSError:
        return False
    for root in granted_roots:
        try:
            resolved_root = root.resolve()
        except OSError:
            continue
        if _is_subpath(resolved_candidate, resolved_root):
            return True
    return False


def _resolve_system_python_posix() -> str:
    """Return a POSIX ``python3`` binary outside ``$HOME`` (safe when ``$HOME`` is hidden)."""
    home_dir = _resolve_home_dir()
    resolved_home: Path | None = None
    if home_dir is not None:
        with contextlib.suppress(OSError):
            resolved_home = home_dir.resolve()

    tmp_root: Path | None = None
    with contextlib.suppress(OSError):
        candidate_tmp = Path("/tmp")
        if candidate_tmp.exists():
            tmp_root = candidate_tmp.resolve()

    def _is_usable(candidate: Path) -> bool:
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            return False
        try:
            resolved = candidate.resolve()
        except OSError:
            return False
        if not resolved.is_file():
            return False
        if resolved_home is not None and (
            _is_subpath(candidate, resolved_home) or _is_subpath(resolved, resolved_home)
        ):
            return False
        return not (
            tmp_root is not None
            and (_is_subpath(candidate, tmp_root) or _is_subpath(resolved, tmp_root))
        )

    for fixed_candidate in (
        Path("/usr/bin/python3"),
        Path("/opt/homebrew/bin/python3"),
        Path("/usr/local/bin/python3"),
    ):
        if _is_usable(fixed_candidate):
            return str(fixed_candidate)

    for raw_dir in os.environ.get("PATH", "").split(os.pathsep):
        if not raw_dir:
            continue
        for exe_name in ("python3", "python"):
            candidate = Path(raw_dir) / exe_name
            if _is_usable(candidate):
                return str(candidate)

    return "/usr/bin/python3"


def _is_absolute_any_platform(raw_path: str) -> bool:
    """Return True if ``raw_path`` is absolute under POSIX or Windows path syntax."""
    has_drive_prefix = len(raw_path) >= 2 and raw_path[1] == ":" and raw_path[0].isalpha()
    is_unc = raw_path.startswith("\\\\") or raw_path.startswith("//")
    return (
        raw_path.startswith("/")
        or has_drive_prefix
        or is_unc
        or PurePosixPath(raw_path).is_absolute()
        or PureWindowsPath(raw_path).is_absolute()
    )


def _inspect_reparse_point(path: Path) -> Literal["reparse", "regular", "missing"]:
    """Classify ``path`` as ``'reparse'``, ``'regular'``, or ``'missing'`` (V6).

    Returns ``'missing'`` ONLY on ``FileNotFoundError`` / ``NotADirectoryError``.
    Raises ``SandboxUnavailableError`` immediately on any other inspection ``OSError``
    (e.g. ``PermissionError`` during ``is_symlink()``, ``is_junction()``, or ``os.lstat()``).
    """
    try:
        if path.is_symlink():
            return "reparse"
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError as exc:
        raise SandboxUnavailableError(
            f"Failed to inspect path {path} for symlink/reparse status: {exc}"
        ) from exc

    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        try:
            if bool(is_junction()):
                return "reparse"
        except (FileNotFoundError, NotADirectoryError):
            return "missing"
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Failed to inspect path {path} for symlink/reparse status: {exc}"
            ) from exc

    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except OSError as exc:
        raise SandboxUnavailableError(
            f"Failed to inspect path {path} for symlink/reparse status: {exc}"
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        return "reparse"
    if os.name == "nt":
        file_attrs = int(getattr(st, "st_file_attributes", 0))
        reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
        if bool(file_attrs & reparse_flag):
            return "reparse"
    return "regular"


def _is_symlink_or_reparse_point(path: Path) -> bool:
    """Return True iff ``path`` is a symlink, Windows NTFS junction, or reparse point (U7).

    Returns ``False`` only when ``path`` does not exist or is verified to be a non-reparse
    regular entry. Any other inspection ``OSError`` (e.g. ``PermissionError``) fails closed
    by returning ``True``.
    """
    try:
        return _inspect_reparse_point(path) == "reparse"
    except SandboxUnavailableError:
        return True


def _normalize_lexical_absolute_path(raw_path: Path) -> Path:
    """Normalize ``.`` and ``..`` in an absolute path purely lexically without following links."""
    return type(raw_path)(os.path.normpath(str(raw_path)))


def _relative_parts_if_subpath(child: Path, parent: Path) -> tuple[str, ...] | None:
    """Return ``child``'s path parts relative to ``parent`` (case-safe on Windows), or None."""
    try:
        return child.relative_to(parent).parts
    except ValueError:
        pass
    if os.name == "nt":
        child_norm = Path(os.path.normcase(str(child)))
        parent_norm = Path(os.path.normcase(str(parent)))
        try:
            rel_len = len(child_norm.relative_to(parent_norm).parts)
        except ValueError:
            return None
        if rel_len == 0:
            return ()
        return child.parts[-rel_len:]
    return None


def _validate_absolute_lexical_in_root_path(
    raw_abs: Path,
    raw_granted_roots: Sequence[Path],
    resolved_granted_roots: Sequence[Path],
    raw_spec: str,
) -> None:
    """Fail closed if an absolute in-root lexical path traverses an escaping link (U7)."""
    candidate_roots: list[Path] = []
    seen_roots: set[str] = set()
    for root in (*raw_granted_roots, *resolved_granted_roots):
        if root.is_absolute():
            lex_root = _normalize_lexical_absolute_path(root)
            key = _path_dedup_key(lex_root)
            if key not in seen_roots:
                seen_roots.add(key)
                candidate_roots.append(lex_root)
        with contextlib.suppress(OSError, ValueError):
            res_root = root.resolve()
            key = _path_dedup_key(res_root)
            if key not in seen_roots:
                seen_roots.add(key)
                candidate_roots.append(res_root)

    # 1. Check raw (pre-dotdot-collapse) prefix match so paths like
    #    `<root>/escape/../.codex` cannot hide an escaping symlink/junction behind `..`.
    for root_form in candidate_roots:
        raw_rel = _relative_parts_if_subpath(raw_abs, root_form)
        if raw_rel is not None:
            _walk_and_validate_relative_path(
                root_form,
                raw_rel,
                resolved_granted_roots,
                raw_spec,
                has_wildcard_root=False,
            )

    # 2. Check lexically normalized path (resolves `.` and `..` without following links)
    #    so paths entering a granted root via `..` (or direct `<root>/escape/.codex`) are
    #    validated component-by-component before `Path.resolve()`.
    lexical_abs = _normalize_lexical_absolute_path(raw_abs)
    for root_form in candidate_roots:
        lex_rel = _relative_parts_if_subpath(lexical_abs, root_form)
        if lex_rel is None:
            continue
        current = root_form
        for part in lex_rel:
            if not part or part == ".":
                continue
            nxt = current / part
            nxt_kind = _inspect_reparse_point(nxt)
            if nxt_kind == "reparse":
                try:
                    resolved_nxt = nxt.resolve()
                except (OSError, ValueError) as exc:
                    raise SandboxUnavailableError(
                        f"read_only_path {raw_spec!r} traverses unreadable symlink/junction {nxt}: "
                        f"{exc}"
                    ) from exc
                if not _is_within_granted_roots(resolved_nxt, resolved_granted_roots):
                    raise SandboxUnavailableError(
                        f"read_only_path {raw_spec!r} traverses symlink/junction {nxt} "
                        "escaping granted roots."
                    )
                current = resolved_nxt
                continue
            if nxt_kind == "missing":
                break
            current = nxt


def _split_os_relative_segments(cleaned_rel: str) -> list[str]:
    """Split a relative path using OS-native separators only (U7).

    On Windows (``os.name == 'nt'``), both ``\\`` and ``/`` act as path separators.
    On POSIX (``os.name != 'nt'``), only ``/`` is a separator and ``\\`` is preserved
    as a literal filename character so validation and materialization inspect the exact
    same path.
    """
    normalized = cleaned_rel.replace("\\", "/") if os.name == "nt" else cleaned_rel
    return [segment for segment in normalized.split("/") if segment and segment != "."]


def _walk_and_validate_relative_path(
    base: Path,
    segments: Sequence[str],
    allowed_roots: Sequence[Path],
    raw_spec: str,
    *,
    has_wildcard_root: bool = False,
) -> Path:
    """Walk ``segments`` from ``base``, failing closed on escaping symlinks/junctions (U7)."""
    current = base
    for part in segments:
        if part == "..":
            current = current.parent
            continue
        nxt = current / part
        if (
            not has_wildcard_root
            and _is_within_granted_roots(current, allowed_roots)
            and _inspect_reparse_point(nxt) == "reparse"
        ):
            try:
                resolved_nxt = nxt.resolve()
            except (OSError, ValueError) as exc:
                raise SandboxUnavailableError(
                    f"read_only_path {raw_spec!r} traverses unreadable symlink/junction {nxt}: "
                    f"{exc}"
                ) from exc
            if not _is_within_granted_roots(resolved_nxt, allowed_roots):
                raise SandboxUnavailableError(
                    f"read_only_path {raw_spec!r} traverses symlink/junction {nxt} "
                    "escaping granted roots."
                )
            current = resolved_nxt
            continue
        current = nxt
    return current


def _check_resolved_chain_symlink_escapes(
    root: Path,
    resolved_target: Path,
    allowed_roots: Sequence[Path],
    raw_spec: str,
) -> None:
    """Verify no existing component between ``root`` and ``resolved_target`` escapes via link."""
    try:
        rel_parts = resolved_target.relative_to(root).parts
    except ValueError:
        return
    current = root
    for part in rel_parts:
        if not part or part == ".":
            continue
        nxt = current / part
        nxt_kind = _inspect_reparse_point(nxt)
        if nxt_kind == "reparse":
            try:
                resolved_nxt = nxt.resolve()
            except (OSError, ValueError) as exc:
                raise SandboxUnavailableError(
                    f"read_only_path {raw_spec!r} traverses unreadable symlink/junction {nxt}: "
                    f"{exc}"
                ) from exc
            if not _is_within_granted_roots(resolved_nxt, allowed_roots):
                raise SandboxUnavailableError(
                    f"read_only_path {raw_spec!r} traverses symlink/junction {nxt} "
                    "escaping granted roots."
                )
            current = resolved_nxt
            continue
        if nxt_kind == "missing":
            break
        current = nxt


def _resolve_in_root_read_only_paths(
    read_only_paths: Sequence[str],
    overlay_bases: Sequence[Path],
    granted_roots: Sequence[Path],
    *,
    has_wildcard_root: bool = False,
) -> list[Path]:
    """Normalize and validate ``read_only_paths`` inside ``granted_roots`` (H2 + T3 + U7).

    - Uses a single OS-consistent segment normalization for both symlink/junction validation and
      candidate path construction (U7).
    - Lexically/canonically normalizes relative paths containing ``..`` (e.g.
      ``existing/../.codex`` -> ``<workspace>/.codex``) so in-root targets are never silently
      skipped.
    - Rejects null bytes and in-root symlink/NTFS-junction escapes fail-closed via
      ``SandboxUnavailableError``.
    - Excludes explicit non-traversing paths that normalize outside all ``granted_roots`` (H2)
      so external ungranted paths are never bound or granted read access.
    - Deduplicates normalized targets while preserving order.
    """
    resolved_granted: list[Path] = []
    for root in granted_roots:
        with contextlib.suppress(OSError, ValueError):
            resolved_granted.append(root.resolve())

    resolved_bases: list[Path] = []
    seen_bases: set[str] = set()
    for base in overlay_bases:
        try:
            resolved_base = base.resolve()
        except (OSError, ValueError):
            continue
        key = _path_dedup_key(resolved_base)
        if key not in seen_bases:
            seen_bases.add(key)
            resolved_bases.append(resolved_base)

    results: list[Path] = []
    seen_targets: set[str] = set()

    for protected in read_only_paths:
        cleaned = protected.strip()
        if not cleaned:
            continue
        if "\x00" in cleaned:
            raise SandboxUnavailableError(
                f"read_only_paths entry {protected!r} must not contain null bytes; failing closed."
            )

        is_abs = _is_absolute_any_platform(cleaned)

        candidate_paths: list[Path] = []
        if is_abs:
            raw_abs = Path(cleaned)
            if not raw_abs.is_absolute():
                # Foreign-platform absolute path cannot lie inside local roots.
                continue
            if not has_wildcard_root:
                _validate_absolute_lexical_in_root_path(
                    raw_abs,
                    granted_roots,
                    resolved_granted,
                    protected,
                )
            candidate_paths.append(raw_abs)
        else:
            segments = _split_os_relative_segments(cleaned)
            for base in resolved_bases:
                candidate_paths.append(
                    _walk_and_validate_relative_path(
                        base,
                        segments,
                        resolved_granted,
                        protected,
                        has_wildcard_root=has_wildcard_root,
                    )
                )

        for raw_candidate in candidate_paths:
            try:
                resolved_candidate = raw_candidate.resolve()
            except (OSError, ValueError) as exc:
                raise SandboxUnavailableError(
                    f"Failed to resolve read_only_path {protected!r}: {exc}"
                ) from exc

            if not has_wildcard_root:
                containing_root: Path | None = None
                for root in resolved_granted:
                    if _is_subpath(resolved_candidate, root):
                        containing_root = root
                        break
                if containing_root is None:
                    # H2: never emit or grant external paths outside granted roots.
                    continue
                _check_resolved_chain_symlink_escapes(
                    containing_root,
                    resolved_candidate,
                    resolved_granted,
                    protected,
                )

            cand_key = _path_dedup_key(resolved_candidate)
            if cand_key not in seen_targets:
                seen_targets.add(cand_key)
                results.append(resolved_candidate)

    return results


def _resolve_placeholder_targets(
    writable_roots: Sequence[Path],
    read_only_paths: Sequence[str],
    *,
    has_wildcard_root: bool = False,
) -> tuple[list[Path], list[tuple[Path, list[str]]]]:
    """Resolve normalized in-root placeholder ``(base, rel_parts)`` targets for ``writable_roots``.

    Normalizes relative ``..`` segments using OS-consistent separators (T3 + U7), supports
    wildcard ``writable_roots=["*"]`` (U4) for both relative and absolute protected paths,
    rejects null bytes and escaping symlinks/junctions fail-closed with
    ``SandboxUnavailableError``, and ignores explicit external paths when not wildcard.
    """
    resolved_bases: list[Path] = []
    seen_bases: set[str] = set()
    for raw_base in writable_roots:
        try:
            resolved_base = raw_base.resolve()
        except (OSError, ValueError) as exc:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder for {raw_base}: {exc}"
            ) from exc
        if not resolved_base.is_dir():
            continue
        key = _path_dedup_key(resolved_base)
        if key not in seen_bases:
            seen_bases.add(key)
            resolved_bases.append(resolved_base)

    if not resolved_bases and not has_wildcard_root:
        return [], []

    targets: list[tuple[Path, list[str]]] = []
    seen_targets: set[str] = set()

    def _record_target(base: Path, target: Path) -> None:
        try:
            rel_parts = [
                part
                for part in target.relative_to(base).parts
                if part and part != "."
            ]
        except ValueError as exc:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder for {target}: {exc}"
            ) from exc
        if not rel_parts or ".." in rel_parts:
            return
        target_key = _path_dedup_key(base.joinpath(*rel_parts))
        if target_key not in seen_targets:
            seen_targets.add(target_key)
            targets.append((base, rel_parts))

    for protected in read_only_paths:
        cleaned = protected.strip()
        if not cleaned:
            continue
        if "\x00" in cleaned:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder for {protected}: null byte in path"
            )

        is_abs = _is_absolute_any_platform(cleaned)

        if is_abs:
            raw_abs = Path(cleaned)
            if not raw_abs.is_absolute():
                # Foreign-platform absolute path cannot lie inside local writable roots.
                continue
            if not has_wildcard_root:
                _validate_absolute_lexical_in_root_path(
                    raw_abs,
                    writable_roots,
                    resolved_bases,
                    protected,
                )
            try:
                resolved_abs = raw_abs.resolve()
            except (OSError, ValueError) as exc:
                raise SandboxUnavailableError(
                    f"Failed to prepare read-only placeholder for {raw_abs}: {exc}"
                ) from exc
            matched_base = False
            for base in resolved_bases:
                if _is_subpath(resolved_abs, base):
                    if not has_wildcard_root:
                        _check_resolved_chain_symlink_escapes(
                            base,
                            resolved_abs,
                            resolved_bases,
                            protected,
                        )
                    _record_target(base, resolved_abs)
                    matched_base = True
            if not matched_base and has_wildcard_root and resolved_abs.anchor:
                anchor = Path(resolved_abs.anchor)
                if anchor.is_dir():
                    _record_target(anchor, resolved_abs)
        else:
            segments = _split_os_relative_segments(cleaned)
            for base in resolved_bases:
                raw_candidate = _walk_and_validate_relative_path(
                    base,
                    segments,
                    resolved_bases,
                    protected,
                    has_wildcard_root=has_wildcard_root,
                )
                try:
                    resolved_target = raw_candidate.resolve()
                except (OSError, ValueError) as exc:
                    raise SandboxUnavailableError(
                        f"Failed to prepare read-only placeholder for {protected}: {exc}"
                    ) from exc
                if _is_subpath(resolved_target, base):
                    _record_target(base, resolved_target)
                elif has_wildcard_root and resolved_target.anchor:
                    anchor = Path(resolved_target.anchor)
                    if anchor.is_dir():
                        _record_target(anchor, resolved_target)
                # Outside writable roots when not wildcard (e.g. ../outside_dir); never create.

    return resolved_bases, targets


def _prepare_read_only_placeholders(
    writable_roots: Sequence[Path],
    read_only_paths: Sequence[str],
    created_dirs: list[Path],
    *,
    has_wildcard_root: bool = False,
) -> None:
    """Create temporary empty placeholder dirs for nonexistent in-root ``read_only_paths``.

    Supports both relative paths (including normalized in-root ``..`` segments such as
    ``existing/../.codex``) and canonical absolute paths that lie strictly inside any
    existing ``writable_roots`` directory (or anywhere when ``has_wildcard_root=True``),
    rejecting escaping symlinks/junctions fail-closed and ignoring paths outside
    ``writable_roots``. Records only newly created directories into ``created_dirs`` so callers
    can remove them in reverse order on teardown.
    """
    initial_len = len(created_dirs)
    locally_created: list[Path] = []

    def _rollback_and_fail(candidate: Path | str, exc: Exception) -> NoReturn:
        _cleanup_placeholder_dirs(locally_created)
        del created_dirs[initial_len:]
        raise SandboxUnavailableError(
            f"Failed to prepare read-only placeholder for {candidate}: {exc}"
        ) from exc

    _resolved_bases, targets = _resolve_placeholder_targets(
        writable_roots,
        read_only_paths,
        has_wildcard_root=has_wildcard_root,
    )
    if not targets:
        return

    for base, parts in targets:
        candidate = base.joinpath(*parts)
        current = base
        for idx, part in enumerate(parts):
            nxt = current / part
            try:
                nxt_kind = _inspect_reparse_point(nxt)
            except SandboxUnavailableError as exc:
                _rollback_and_fail(candidate, exc)
            if nxt_kind == "reparse":
                try:
                    resolved_nxt = nxt.resolve()
                except (OSError, ValueError) as exc:
                    _rollback_and_fail(candidate, exc)
                if not has_wildcard_root and not _is_subpath(resolved_nxt, base):
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"symlink/junction {nxt} escapes writable root {base}"),
                    )
                if idx < len(parts) - 1 and not resolved_nxt.is_dir():
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"intermediate symlink/junction {nxt} is not a directory"),
                    )
                current = nxt
                continue

            if nxt_kind == "regular":
                try:
                    resolved_nxt = nxt.resolve()
                except (OSError, ValueError) as exc:
                    _rollback_and_fail(candidate, exc)
                if not has_wildcard_root and not _is_subpath(resolved_nxt, base):
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"path {resolved_nxt} escapes writable root {base}"),
                    )
                if idx < len(parts) - 1 and not resolved_nxt.is_dir():
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"intermediate path {nxt} is not a directory"),
                    )
                current = nxt
                continue

            try:
                resolved_parent = current.resolve()
            except (OSError, ValueError) as exc:
                _rollback_and_fail(candidate, exc)
            if not has_wildcard_root and not _is_subpath(resolved_parent, base):
                _rollback_and_fail(
                    candidate,
                    ValueError(f"parent path {resolved_parent} escapes writable root {base}"),
                )
            try:
                nxt.mkdir(exist_ok=False)
            except FileExistsError:
                # Another process created it concurrently; verify it is usable and do not
                # claim ownership for teardown.
                try:
                    concurrent_kind = _inspect_reparse_point(nxt)
                except SandboxUnavailableError as exc:
                    _rollback_and_fail(candidate, exc)
                if concurrent_kind == "reparse":
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"concurrently created symlink/junction at {nxt}"),
                    )
                if idx < len(parts) - 1 and not nxt.is_dir():
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"concurrently created non-directory at {nxt}"),
                    )
                current = nxt
                continue
            except (OSError, ValueError) as exc:
                _rollback_and_fail(candidate, exc)

            created_dirs.append(nxt)
            locally_created.append(nxt)
            current = nxt


def _cleanup_placeholder_dirs(created_dirs: Sequence[Path]) -> None:
    """Remove temporary placeholder directories in reverse creation order."""
    for placeholder_dir in reversed(created_dirs):
        try:
            placeholder_dir.rmdir()
        except FileNotFoundError:
            continue
        except OSError as exc:
            logger.warning(
                "Failed to remove temporary read-only placeholder directory %s: %s",
                placeholder_dir,
                exc,
            )


_MAX_PORTABLE_PID = 0x7FFF_FFFF
_MAX_IDENTITY_INT = (1 << 128) - 1


def _is_valid_pid(value: object) -> bool:
    """Return True iff ``value`` is a non-bool positive int within portable 32-bit PID range."""
    return (
        isinstance(value, int)
        and not isinstance(value, bool)
        and 0 < value <= _MAX_PORTABLE_PID
    )


def _parse_finite_timestamp(value: object) -> float | None:
    """Convert numeric ``value`` to a finite ``float`` without raising ``OverflowError``."""
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    try:
        ts = float(value)
    except (OverflowError, ValueError):
        return None
    return ts if math.isfinite(ts) else None


def _is_pid_alive(pid: int) -> bool:
    """Return True if process ``pid`` appears alive on the current host OS.

    Defensive fail-closed behavior (P12-1): out-of-range / unconvertible PIDs
    (``pid > _MAX_PORTABLE_PID`` or ``OverflowError``) are NEVER classified as dead.
    """
    if isinstance(pid, bool) or not isinstance(pid, int):
        return True
    if pid <= 0:
        return False
    if pid > _MAX_PORTABLE_PID:
        return True
    if pid == os.getpid():
        return True
    if sys.platform != "win32":
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OverflowError:
            return True
        except OSError:
            return False
        return True

    import ctypes

    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return False
    kernel32 = windll.kernel32
    process_query_limited_info = 0x1000
    still_active = 259
    try:
        handle = kernel32.OpenProcess(process_query_limited_info, False, int(pid))
    except OverflowError:
        return True
    if not handle:
        return False
    try:
        exit_code = ctypes.c_ulong(0)
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return False
        return int(exit_code.value) == still_active
    finally:
        kernel32.CloseHandle(handle)


@contextlib.contextmanager
def _placeholder_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an in-process and (on POSIX) cross-process ``flock(LOCK_EX)`` lock."""
    lock_key = _path_dedup_key(lock_path)
    with _PLACEHOLDER_THREAD_LOCKS_GUARD:
        thread_lock = _PLACEHOLDER_THREAD_LOCKS.setdefault(lock_key, threading.Lock())

    with thread_lock:
        if sys.platform != "win32":
            import fcntl

            lock_path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)
        else:
            yield


def _resolve_placeholder_state_root(state_dir: Path | None = None) -> Path:
    """Resolve the single stable coordination state root independent of TMPDIR/TEMP/TMP (U2).

    Resolution order:
    1. Explicit ``state_dir`` parameter (unit tests).
    2. Explicit ``CODEX_SANDBOX_PLACEHOLDER_STATE_DIR`` env var (test override only).
    3. On POSIX (``os.name != 'nt'``): ``/tmp/codex-py-bwrap-placeholders-<uid>`` created
       ``0o700`` and verified via ``lstat`` to be a real directory owned by ``os.getuid()``.
    4. On Windows (``os.name == 'nt'``): ``%LOCALAPPDATA%/codex-py-placeholder-leases``
       (falling back to ``Path.home() / "codex-py-placeholder-leases"``). Never reads
       ``TMPDIR``/``TEMP``/``TMP``.
    """
    if state_dir is not None:
        try:
            state_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder coordination directory: {exc}"
            ) from exc
        return state_dir

    env_override = os.environ.get(_PLACEHOLDER_STATE_DIR_ENV_VAR, "").strip()
    if env_override:
        override_path = Path(env_override)
        try:
            override_path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder coordination directory: {exc}"
            ) from exc
        return override_path

    getuid = getattr(os, "getuid", None)
    if os.name != "nt" and callable(getuid):
        uid = int(getuid())
        root = Path("/tmp") / f"codex-py-bwrap-placeholders-{uid}"
        try:
            with contextlib.suppress(FileExistsError):
                os.mkdir(root, 0o700)
            st = os.lstat(root)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise SandboxUnavailableError(
                    f"Placeholder coordination root {root} is not a real directory; refusing."
                )
            if st.st_uid != uid:
                raise SandboxUnavailableError(
                    f"Placeholder coordination root {root} is owned by uid {st.st_uid}, "
                    f"expected {uid}; refusing."
                )
            if (st.st_mode & 0o077) != 0:
                os.chmod(root, 0o700)
        except SandboxUnavailableError:
            raise
        except OSError as exc:
            raise SandboxUnavailableError(
                f"Failed to prepare read-only placeholder coordination directory {root}: {exc}"
            ) from exc
        return root

    local_app_data = os.environ.get("LOCALAPPDATA", "").strip()
    base_dir = Path(local_app_data) if local_app_data else Path.home()
    root = base_dir / _WIN_PLACEHOLDER_STATE_DIR_NAME
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SandboxUnavailableError(
            f"Failed to prepare read-only placeholder coordination directory {root}: {exc}"
        ) from exc
    return root


PlaceholderRemoveStatus = Literal[
    "removed",
    "quarantined",
    "not_found",
    "replaced",
    "not_empty",
    "rollback_failed",
    "error",
]

_WIN_GENERIC_WRITE = 0x40000000
_WIN_DELETE = 0x00010000
_WIN_FILE_READ_ATTRIBUTES = 0x0080
_WIN_FILE_SHARE_READ = 0x00000001
_WIN_FILE_SHARE_WRITE = 0x00000002
_WIN_FILE_SHARE_DELETE = 0x00000004
_WIN_OPEN_EXISTING = 3
_WIN_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_WIN_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_WIN_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_WIN_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_WIN_FILE_DISPOSITION_INFO_CLASS = 4
_WIN_ERROR_INVALID_FUNCTION = 1
_WIN_ERROR_FILE_NOT_FOUND = 2
_WIN_ERROR_PATH_NOT_FOUND = 3
_WIN_ERROR_ACCESS_DENIED = 5
_WIN_ERROR_NOT_SAME_DEVICE = 17
_WIN_ERROR_WRITE_PROTECT = 19
_WIN_ERROR_CRC = 23
_WIN_ERROR_SHARING_VIOLATION = 32
_WIN_ERROR_NOT_SUPPORTED = 50
_WIN_ERROR_FILE_EXISTS = 80
_WIN_ERROR_DISK_FULL = 112
_WIN_ERROR_DIR_NOT_EMPTY = 145
_WIN_ERROR_ALREADY_EXISTS = 183
_WIN_ERROR_IO_DEVICE = 1117

_LINUX_AT_FDCWD = -100
_LINUX_RENAME_NOREPLACE = 1
_DARWIN_AT_FDCWD = -2
_DARWIN_RENAME_EXCL = 4

_WIN32_KERNEL32_LOCK = threading.Lock()
_WIN32_KERNEL32_CACHE: Any | None = None
_POSIX_LIBC_LOCK = threading.Lock()
_POSIX_LIBC_CACHE: Any | None = None


def _get_win32_kernel32() -> Any | None:
    """Return a configured ``kernel32`` ``WinDLL(use_last_error=True)`` handle on Windows."""
    global _WIN32_KERNEL32_CACHE
    if _WIN32_KERNEL32_CACHE is not None:
        return _WIN32_KERNEL32_CACHE

    import ctypes

    win_dll_cls = getattr(ctypes, "WinDLL", None)
    if win_dll_cls is None:
        return None
    with _WIN32_KERNEL32_LOCK:
        if _WIN32_KERNEL32_CACHE is not None:
            return _WIN32_KERNEL32_CACHE
        kernel32 = win_dll_cls("kernel32", use_last_error=True)
        kernel32.CreateFileW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
        ]
        kernel32.CreateFileW.restype = ctypes.c_void_p
        kernel32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        kernel32.GetFileInformationByHandle.restype = ctypes.c_int
        kernel32.SetFileInformationByHandle.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            ctypes.c_void_p,
            ctypes.c_uint32,
        ]
        kernel32.SetFileInformationByHandle.restype = ctypes.c_int
        kernel32.MoveFileExW.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_wchar_p,
            ctypes.c_uint32,
        ]
        kernel32.MoveFileExW.restype = ctypes.c_int
        kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
        kernel32.FlushFileBuffers.restype = ctypes.c_int
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        kernel32.CloseHandle.restype = ctypes.c_int
        _WIN32_KERNEL32_CACHE = kernel32
        return kernel32


def _get_posix_libc() -> Any | None:
    """Return a configured ``libc`` ``CDLL(None, use_errno=True)`` handle on POSIX."""
    global _POSIX_LIBC_CACHE
    if _POSIX_LIBC_CACHE is not None:
        return _POSIX_LIBC_CACHE

    import ctypes

    with _POSIX_LIBC_LOCK:
        if _POSIX_LIBC_CACHE is not None:
            return _POSIX_LIBC_CACHE
        libc = ctypes.CDLL(None, use_errno=True)
        if sys.platform.startswith("linux"):
            fn = getattr(libc, "renameat2", None)
            if fn is not None:
                fn.argtypes = [
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_uint,
                ]
                fn.restype = ctypes.c_int
        elif sys.platform == "darwin":
            fn = getattr(libc, "renameatx_np", None)
            if fn is not None:
                fn.argtypes = [
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_int,
                    ctypes.c_char_p,
                    ctypes.c_uint,
                ]
                fn.restype = ctypes.c_int
        _POSIX_LIBC_CACHE = libc
        return libc


def _raise_posix_rename_errno(err: int, src: Path, dst: Path) -> NoReturn:
    """Map POSIX ``errno`` from atomic no-replace rename to the appropriate ``OSError``."""
    msg = os.strerror(err) if err > 0 else f"rename failed (errno={err})"
    if err == errno.EEXIST:
        raise FileExistsError(err, msg, str(src))
    if err == errno.ENOENT:
        raise FileNotFoundError(err, msg, str(src))
    if err in (errno.EACCES, errno.EPERM):
        raise PermissionError(err, msg, str(src))
    raise OSError(err, f"{msg} ({src} -> {dst})", str(src))


def _rename_noreplace(
    src: Path,
    dst: Path,
    *,
    src_dir_fd: int | None = None,
    dst_dir_fd: int | None = None,
) -> None:
    """Atomically rename ``src`` to ``dst`` without replacing an existing destination (V3).

    Fails with ``FileExistsError`` if ``dst`` exists, never overwrites an existing destination,
    and never falls back to destructive ``os.rename()``.
    """
    if os.name == "nt":
        if src_dir_fd is not None or dst_dir_fd is not None:
            raise OSError(errno.ENOSYS, "dir_fd is not supported for Windows MoveFileExW")
        kernel32 = _get_win32_kernel32()
        if kernel32 is None:
            raise OSError(errno.ENOSYS, "Windows kernel32 MoveFileExW unavailable")
        if not kernel32.MoveFileExW(
            _win32_path_str(src),
            _win32_path_str(dst),
            0,
        ):
            err = _win32_last_error()
            if err in (_WIN_ERROR_ALREADY_EXISTS, _WIN_ERROR_FILE_EXISTS):
                raise FileExistsError(
                    errno.EEXIST,
                    f"Destination already exists (winerror={err})",
                    str(src),
                )
            if err in (_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND):
                raise FileNotFoundError(
                    errno.ENOENT,
                    f"Path not found (winerror={err})",
                    str(src),
                )
            if err == _WIN_ERROR_NOT_SAME_DEVICE:
                raise OSError(
                    errno.EXDEV,
                    f"Cross-device rename not supported (winerror={err})",
                    str(src),
                )
            if err == _WIN_ERROR_ACCESS_DENIED:
                raise PermissionError(
                    errno.EACCES,
                    f"Access denied (winerror={err})",
                    str(src),
                )
            raise OSError(
                0,
                f"MoveFileExW failed (winerror={err})",
                str(src),
            )
        return

    import ctypes

    if sys.platform.startswith("linux"):
        libc = _get_posix_libc()
        renameat2 = getattr(libc, "renameat2", None) if libc is not None else None
        if renameat2 is None:
            raise OSError(errno.ENOSYS, "atomic no-replace rename (renameat2) unavailable")
        sfd = _LINUX_AT_FDCWD if src_dir_fd is None else int(src_dir_fd)
        dfd = _LINUX_AT_FDCWD if dst_dir_fd is None else int(dst_dir_fd)
        ctypes.set_errno(0)
        rc = int(renameat2(sfd, os.fsencode(src), dfd, os.fsencode(dst), _LINUX_RENAME_NOREPLACE))
        if rc != 0:
            _raise_posix_rename_errno(int(ctypes.get_errno()), src, dst)
        return

    if sys.platform == "darwin":
        libc = _get_posix_libc()
        renameatx_np = getattr(libc, "renameatx_np", None) if libc is not None else None
        if renameatx_np is None:
            raise OSError(errno.ENOSYS, "atomic no-replace rename (renameatx_np) unavailable")
        sfd = _DARWIN_AT_FDCWD if src_dir_fd is None else int(src_dir_fd)
        dfd = _DARWIN_AT_FDCWD if dst_dir_fd is None else int(dst_dir_fd)
        ctypes.set_errno(0)
        rc = int(renameatx_np(sfd, os.fsencode(src), dfd, os.fsencode(dst), _DARWIN_RENAME_EXCL))
        if rc != 0:
            _raise_posix_rename_errno(int(ctypes.get_errno()), src, dst)
        return

    raise OSError(errno.ENOSYS, "atomic no-replace rename unavailable")


def _win32_last_error() -> int:
    """Return ``ctypes.get_last_error()`` safely across platforms."""
    import ctypes

    get_last_error = getattr(ctypes, "get_last_error", None)
    return int(get_last_error()) if callable(get_last_error) else 0


def _win32_path_str(path: Path) -> str:
    """Return a Win32 path string, applying extended-length prefix only when needed."""
    raw = str(path)
    if len(raw) >= 248 and not raw.startswith("\\\\?\\"):
        if raw.startswith("\\\\"):
            return "\\\\?\\UNC\\" + raw[2:]
        return "\\\\?\\" + raw
    return raw


def _is_dir_not_empty_error(exc: OSError) -> bool:
    """Return True if ``exc`` indicates a directory is not empty (POSIX or Windows)."""
    if exc.errno in (errno.ENOTEMPTY, errno.EEXIST):
        return True
    return getattr(exc, "winerror", None) == _WIN_ERROR_DIR_NOT_EMPTY


DirIdentityStatus = Literal["ok", "missing", "not_dir_or_reparse", "error"]
StateLoadStatus = Literal["ok", "missing", "invalid", "error"]
_QUARANTINE_ROOTS_FILENAME = "quarantine_roots.json"
_QUARANTINE_ROOTS_LOCK_FILENAME = "quarantine_roots.lock"
_QUARANTINE_RECOVERY_LOCK_FILENAME = "quarantine_recovery.lock"
_PENDING_DISPOSALS_FILENAME = "pending_disposals.state"
_PENDING_DISPOSALS_LOCK_FILENAME = "pending_disposals.lock"


def _query_dir_identity_windows_checked(
    path: Path,
) -> tuple[DirIdentityStatus, list[int] | None]:
    """Query ``[dwVolumeSerialNumber, file_index]`` via handle-based Win32 API (U2a/N4)."""
    import ctypes

    try:
        reparse_kind = _inspect_reparse_point(path)
    except SandboxUnavailableError:
        return ("error", None)
    if reparse_kind == "missing":
        return ("missing", None)
    if reparse_kind == "reparse":
        return ("not_dir_or_reparse", None)

    kernel32 = _get_win32_kernel32()
    if kernel32 is None:
        return ("error", None)

    class _WinFileTime(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_uint32),
            ("dwHighDateTime", ctypes.c_uint32),
        ]

    class _WinByHandleFileInfo(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTime", _WinFileTime),
            ("ftLastAccessTime", _WinFileTime),
            ("ftLastWriteTime", _WinFileTime),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    invalid_handle = ctypes.c_void_p(-1).value
    handle = kernel32.CreateFileW(
        _win32_path_str(path),
        _WIN_FILE_READ_ATTRIBUTES,
        _WIN_FILE_SHARE_READ | _WIN_FILE_SHARE_WRITE | _WIN_FILE_SHARE_DELETE,
        None,
        _WIN_OPEN_EXISTING,
        _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    if not handle or handle == invalid_handle:
        err = _win32_last_error()
        if err in (_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND):
            return ("missing", None)
        return ("error", None)
    try:
        info = _WinByHandleFileInfo()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            return ("error", None)
        attrs = int(info.dwFileAttributes)
        if (attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT) or not (
            attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY
        ):
            return ("not_dir_or_reparse", None)
        vol = int(info.dwVolumeSerialNumber)
        file_index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
        if vol == 0 and file_index == 0:
            return ("error", None)
        return ("ok", [vol, file_index])
    finally:
        kernel32.CloseHandle(handle)


def _query_dir_identity_windows(path: Path) -> list[int] | None:
    """Query ``[dwVolumeSerialNumber, file_index]`` via handle-based Win32 API (U2a)."""
    status, identity = _query_dir_identity_windows_checked(path)
    return identity if status == "ok" else None


def _query_dir_identity_checked(path: Path) -> tuple[DirIdentityStatus, list[int] | None]:
    """Return structured ``(status, [dev/vol, ino/file_index] | None)`` for ``path`` (N4).

    Distinguishes confirmed missing entries (``'missing'``), confirmed non-directory /
    symlink / reparse points (``'not_dir_or_reparse'``), and transient inspection
    ``OSError`` failures such as ``PermissionError`` (``'error'``), so transient errors
    can never be misclassified as directory replacement.
    """
    if os.name == "nt":
        return _query_dir_identity_windows_checked(path)
    try:
        reparse_kind = _inspect_reparse_point(path)
    except SandboxUnavailableError:
        return ("error", None)
    if reparse_kind == "missing":
        return ("missing", None)
    if reparse_kind == "reparse":
        return ("not_dir_or_reparse", None)
    try:
        st = os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None)
    except OSError:
        return ("error", None)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return ("not_dir_or_reparse", None)
    return ("ok", [int(st.st_dev), int(st.st_ino)])


def _query_dir_identity(path: Path) -> list[int] | None:
    """Return ``[dev/vol, ino/file_index]`` for a real non-reparse directory, else ``None``."""
    status, identity = _query_dir_identity_checked(path)
    return identity if status == "ok" else None


def _placeholder_state_files(state_root: Path, canonical_path: Path) -> tuple[Path, Path]:
    """Return per-canonical-placeholder ``(lock_path, json_state_path)`` under ``state_root``."""
    digest = hashlib.sha256(_path_dedup_key(canonical_path).encode("utf-8")).hexdigest()
    return (
        state_root / f"{digest}.lock",
        state_root / f"{digest}.json",
    )


def _raise_win32_dir_flush_error(err: int, directory: Path, *, op: str) -> NoReturn:
    """Raise ``OSError`` with preserved POSIX ``errno`` and ``winerror`` for Win32 dir flush."""
    if err in (_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND):
        exc: OSError = FileNotFoundError(
            errno.ENOENT,
            f"{op} failed on directory (winerror={err})",
            str(directory),
        )
    elif err == _WIN_ERROR_ACCESS_DENIED:
        exc = PermissionError(
            errno.EACCES,
            f"{op} failed on directory: access denied (winerror={err})",
            str(directory),
        )
    elif err == _WIN_ERROR_DISK_FULL:
        exc = OSError(
            errno.ENOSPC,
            f"{op} failed on directory: disk full (winerror={err})",
            str(directory),
        )
    elif err == _WIN_ERROR_WRITE_PROTECT:
        exc = OSError(
            errno.EROFS,
            f"{op} failed on directory: write protected (winerror={err})",
            str(directory),
        )
    else:
        exc = OSError(
            errno.EIO,
            f"{op} failed on directory (winerror={err})",
            str(directory),
        )
    if sys.platform == "win32":
        with contextlib.suppress(AttributeError):
            exc.winerror = err
    raise exc


def _fsync_directory_durable(directory: Path) -> None:
    """Durably flush parent directory metadata updates after atomic replace (P8-8/P9-4/P10-1).

    Allowlists strictly unsupported-filesystem errors (``EINVAL``/``ENOTSUP``/``EOPNOTSUPP`` on
    POSIX; ``ERROR_INVALID_FUNCTION``/``ERROR_NOT_SUPPORTED`` on Windows) and propagates
    permission, I/O, or storage failures such as ``EACCES``, ``EIO``, ``ENOSPC``, and ``EROFS``.
    """
    if os.name == "nt":
        import ctypes

        kernel32 = _get_win32_kernel32()
        if kernel32 is None:
            raise OSError(
                errno.ENOSYS,
                "Windows kernel32 FlushFileBuffers unavailable",
                str(directory),
            )
        invalid_handle = ctypes.c_void_p(-1).value
        handle = kernel32.CreateFileW(
            _win32_path_str(directory),
            _WIN_GENERIC_WRITE,
            _WIN_FILE_SHARE_READ | _WIN_FILE_SHARE_WRITE | _WIN_FILE_SHARE_DELETE,
            None,
            _WIN_OPEN_EXISTING,
            _WIN_FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
        if not handle or handle == invalid_handle:
            err = _win32_last_error()
            if err in (
                _WIN_ERROR_INVALID_FUNCTION,
                _WIN_ERROR_NOT_SUPPORTED,
            ):
                return
            _raise_win32_dir_flush_error(err, directory, op="CreateFileW")
        try:
            if not kernel32.FlushFileBuffers(handle):
                err = _win32_last_error()
                if err in (
                    _WIN_ERROR_INVALID_FUNCTION,
                    _WIN_ERROR_NOT_SUPPORTED,
                ):
                    return
                _raise_win32_dir_flush_error(err, directory, op="FlushFileBuffers")
        finally:
            kernel32.CloseHandle(handle)
        return

    unsupported_errnos = {
        errno.EINVAL,
        getattr(errno, "ENOTSUP", errno.EINVAL),
        getattr(errno, "EOPNOTSUPP", errno.EINVAL),
    }
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd: int | None = None
    try:
        fd = os.open(str(directory), dir_flags)
        os.fsync(fd)
    except OSError as exc:
        if exc.errno in unsupported_errnos:
            return
        raise
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _atomic_replace_json_no_dir_fsync(target_path: Path, payload: object) -> None:
    """Atomically write ``0o600`` temp JSON, ``fsync`` file contents, and ``os.replace``."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, sort_keys=True)
    tmp_path = target_path.parent / f".{target_path.name}.{os.getpid()}.{uuid4().hex[:8]}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        handle = os.fdopen(fd, "w", encoding="utf-8")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise
    try:
        with handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target_path)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise


def _atomic_write_json_durable(target_path: Path, payload: object) -> None:
    """Atomically write JSON with ``0o600`` mode, file ``fsync``, and durable dir flush (P9-4)."""
    _atomic_replace_json_no_dir_fsync(target_path, payload)
    _fsync_directory_durable(target_path.parent)


def _parse_atomic_temp_pid(filename: str) -> int | None:
    """Extract owning ``<pid>`` from ``[.<name>|<name>].<pid>.<hex8>.tmp``, or return None."""
    parts = filename.split(".")
    if len(parts) < 4 or parts[-1] != "tmp":
        return None
    if not any(part for part in parts[:-3]):
        return None
    hex_part = parts[-2]
    pid_part = parts[-3]
    if len(hex_part) != 8 or not all(ch in "0123456789abcdefABCDEF" for ch in hex_part):
        return None
    if not pid_part.isdigit() or len(pid_part) > 10:
        return None
    pid = int(pid_part)
    return pid if _is_valid_pid(pid) else None


def _reconcile_stale_temp_files(directory: Path) -> int:
    """Remove abandoned dead-PID ``*.tmp`` staging files inside ``directory`` (P8-8)."""
    removed = 0
    try:
        if _inspect_reparse_point(directory) != "regular":
            return 0
        with os.scandir(directory) as entries:
            candidates = [Path(entry.path) for entry in entries if entry.name.endswith(".tmp")]
    except (OSError, SandboxUnavailableError):
        return 0

    for candidate in candidates:
        pid = _parse_atomic_temp_pid(candidate.name)
        if pid is None or _is_pid_alive(pid):
            continue
        try:
            if _inspect_reparse_point(candidate) != "regular":
                continue
            st = os.lstat(candidate)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            candidate.unlink()
            removed += 1
        except (OSError, SandboxUnavailableError):
            continue
    return removed


def _extract_state_forbidden_roots(state: dict[str, object] | None) -> list[Path]:
    """Extract persisted ``forbidden_roots`` paths from a placeholder lease ``state`` (P8-6)."""
    if state is None:
        return []
    raw = state.get("forbidden_roots")
    if not isinstance(raw, list):
        return []
    return [Path(item) for item in raw if isinstance(item, str) and item]


def _extract_state_wildcard_writable(state: dict[str, object] | None) -> bool:
    """Return True iff placeholder lease ``state`` marks wildcard ``'*'`` writable root (P9-3)."""
    return bool(state is not None and state.get("wildcard_writable") is True)


def _merge_forbidden_root_strings(
    primary: Sequence[Path],
    secondary: Sequence[Path] = (),
) -> list[str]:
    """Return deduplicated string representations of ``primary`` + ``secondary`` roots (P8-6)."""
    merged: list[str] = []
    seen: set[str] = set()
    for root in (*primary, *secondary):
        raw = str(root)
        if not raw:
            continue
        key = _path_dedup_key(root)
        if key not in seen:
            seen.add(key)
            merged.append(raw)
    return merged


def _validate_placeholder_state_payload(raw: object) -> dict[str, object] | None:
    """Strictly validate and canonicalize a per-placeholder lease state dict (P10-2/P11-1/P12)."""
    if not isinstance(raw, dict):
        return None
    raw_path = raw.get("path")
    raw_managed = raw.get("managed")
    raw_identity = raw.get("identity")
    raw_leases = raw.get("leases")
    if (
        not isinstance(raw_path, str)
        or not raw_path
        or "\x00" in raw_path
        or not Path(raw_path).is_absolute()
        or not isinstance(raw_managed, bool)
        or not isinstance(raw_identity, list)
        or len(raw_identity) != 2
        or not all(
            isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _MAX_IDENTITY_INT
            for v in raw_identity
        )
        or not isinstance(raw_leases, list)
    ):
        return None
    cleaned_leases: list[list[int | str]] = []
    for entry in raw_leases:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or not _is_valid_pid(entry[0])
            or not isinstance(entry[1], str)
            or not entry[1]
            or "\x00" in entry[1]
        ):
            return None
        cleaned_leases.append([entry[0], entry[1]])
    loaded: dict[str, object] = {
        "path": raw_path,
        "managed": raw_managed,
        "identity": [int(raw_identity[0]), int(raw_identity[1])],
        "leases": cleaned_leases,
    }
    if "quarantined_graveyards" in raw:
        raw_graveyards = raw["quarantined_graveyards"]
        if not isinstance(raw_graveyards, list):
            return None
        deduped_graveyards: list[str] = []
        for g in raw_graveyards:
            if not isinstance(g, str) or not g or "\x00" in g:
                return None
            if g not in deduped_graveyards:
                deduped_graveyards.append(g)
        if deduped_graveyards:
            loaded["quarantined_graveyards"] = deduped_graveyards
    if "last_graveyard" in raw:
        raw_last_graveyard = raw["last_graveyard"]
        if (
            not isinstance(raw_last_graveyard, str)
            or not raw_last_graveyard
            or "\x00" in raw_last_graveyard
        ):
            return None
        loaded["last_graveyard"] = raw_last_graveyard
    if "pending_claim" in raw:
        raw_pending_claim = raw["pending_claim"]
        if not isinstance(raw_pending_claim, dict):
            return None
        pc_qpath = raw_pending_claim.get("quarantine_path")
        pc_mpath = raw_pending_claim.get("manifest_path")
        if (
            not isinstance(pc_qpath, str)
            or not pc_qpath
            or "\x00" in pc_qpath
            or not isinstance(pc_mpath, str)
            or not pc_mpath
            or "\x00" in pc_mpath
        ):
            return None
        loaded["pending_claim"] = {
            "quarantine_path": pc_qpath,
            "manifest_path": pc_mpath,
        }
    if "forbidden_roots" in raw:
        raw_forbidden = raw["forbidden_roots"]
        if not isinstance(raw_forbidden, list):
            return None
        parsed_forbidden: list[Path] = []
        for item in raw_forbidden:
            if not isinstance(item, str) or not item or "\x00" in item:
                return None
            item_path = Path(item)
            if not item_path.is_absolute():
                return None
            parsed_forbidden.append(item_path)
        deduped_forbidden = _merge_forbidden_root_strings(parsed_forbidden)
        if deduped_forbidden:
            loaded["forbidden_roots"] = deduped_forbidden
    if "wildcard_writable" in raw:
        raw_wildcard = raw["wildcard_writable"]
        if not isinstance(raw_wildcard, bool):
            return None
        if raw_wildcard:
            loaded["wildcard_writable"] = True
    return loaded


def _load_single_placeholder_state_checked(
    state_path: Path,
) -> tuple[StateLoadStatus, dict[str, object] | None]:
    """Load and validate a placeholder lease state, distinguishing missing/invalid/error (P13-3)."""
    try:
        reparse_kind = _inspect_reparse_point(state_path)
    except SandboxUnavailableError:
        return ("error", None)
    if reparse_kind == "missing":
        return ("missing", None)
    if reparse_kind == "reparse":
        return ("invalid", None)

    try:
        st = os.lstat(state_path)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None)
    except OSError:
        return ("error", None)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ("invalid", None)

    try:
        raw_text = state_path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None)
    except (IsADirectoryError, UnicodeDecodeError):
        return ("invalid", None)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return ("invalid", None)
        return ("error", None)

    try:
        raw = json.loads(raw_text)
    except ValueError:
        return ("invalid", None)

    validated = _validate_placeholder_state_payload(raw)
    if validated is None:
        return ("invalid", None)
    return ("ok", validated)


def _load_single_placeholder_state(state_path: Path) -> dict[str, object] | None:
    """Load per-placeholder lease state ``{path, managed, identity, leases}`` (P10-2/P11-1/P12)."""
    status, loaded = _load_single_placeholder_state_checked(state_path)
    return loaded if status == "ok" else None


def _audit_placeholder_lease_states(state_root: Path) -> int:
    """Count and warn on malformed or unreadable lease state files in ``state_root`` (P13-3)."""
    if not state_root.is_dir():
        return 0
    try:
        json_files = sorted(state_root.glob("*.json"))
    except OSError as exc:
        logger.warning("Failed to list placeholder lease states in %s: %s", state_root, exc)
        return 1
    errors = 0
    for state_path in json_files:
        if state_path.name == _QUARANTINE_ROOTS_FILENAME:
            continue
        st_status, _ = _load_single_placeholder_state_checked(state_path)
        if st_status in ("invalid", "error"):
            logger.warning(
                "Detected %s placeholder lease state file %s (preserving bytes without mutation)",
                st_status,
                state_path,
            )
            errors += 1
    return errors


def _record_rollback_failure(state: dict[str, object] | None, graveyard: Path) -> None:
    """Durably record an un-rolled-back graveyard path in placeholder ``state`` (V3)."""
    if state is None:
        return
    graveyard_str = str(graveyard)
    existing = state.get("quarantined_graveyards")
    recorded: list[str] = (
        [entry for entry in existing if isinstance(entry, str)]
        if isinstance(existing, list)
        else []
    )
    if graveyard_str not in recorded:
        recorded.append(graveyard_str)
    state["quarantined_graveyards"] = recorded
    state["last_graveyard"] = graveyard_str


def _has_tracked_graveyards(state: dict[str, object] | None) -> bool:
    """Return True iff ``state`` records unrecovered graveyard or pending claim state (V3/P8-7)."""
    if state is None:
        return False
    if isinstance(state.get("pending_claim"), dict):
        return True
    raw = state.get("quarantined_graveyards")
    return isinstance(raw, list) and any(isinstance(entry, str) and bool(entry) for entry in raw)


def _save_single_placeholder_state(
    state_path: Path,
    state: dict[str, object] | None,
    *,
    allow_empty_leases: bool = False,
) -> None:
    """Validate and durably persist placeholder lease state, or delete when unleased (P12-2)."""
    if state is None:
        with contextlib.suppress(OSError):
            state_path.unlink()
        return
    validated = _validate_placeholder_state_payload(state)
    if validated is None:
        raise OSError(errno.EINVAL, f"Malformed placeholder lease state for {state_path}")
    leases = validated["leases"]
    assert isinstance(leases, list)
    if not leases and not allow_empty_leases:
        with contextlib.suppress(OSError):
            state_path.unlink()
        return
    _atomic_write_json_durable(state_path, validated)


def _prune_single_placeholder_leases(
    state: dict[str, object],
    *,
    release_lease: tuple[int, str] | None = None,
) -> list[list[int | str]]:
    """Filter dead PIDs (and optional ``release_lease``) from a single placeholder state."""
    raw_leases = state.get("leases")
    if not isinstance(raw_leases, list):
        raise OSError(errno.EINVAL, "Malformed placeholder lease list")
    kept: list[list[int | str]] = []
    for entry in raw_leases:
        if (
            not isinstance(entry, list)
            or len(entry) != 2
            or not _is_valid_pid(entry[0])
            or not isinstance(entry[1], str)
            or not entry[1]
            or "\x00" in entry[1]
        ):
            raise OSError(errno.EINVAL, "Malformed placeholder lease entry")
        pid, token = entry[0], entry[1]
        if release_lease is not None and (pid, token) == release_lease:
            continue
        if _is_pid_alive(pid):
            kept.append([pid, token])
    state["leases"] = kept
    return kept


def _try_remove_managed_placeholder_windows(
    path: Path,
    expected_identity: list[int],
    *,
    _before_delete_hook: Callable[[Path], None] | None = None,
) -> PlaceholderRemoveStatus:
    """Handle-based atomic verify-and-delete on Windows with zero pathname TOCTOU (U2a/N4)."""
    import ctypes

    precheck_status, precheck_identity = _query_dir_identity_checked(path)
    if precheck_status == "missing":
        return "not_found"
    if precheck_status == "error":
        logger.warning(
            "Failed to inspect temporary read-only placeholder directory %s",
            path,
        )
        return "error"
    if precheck_status == "not_dir_or_reparse" or precheck_identity != expected_identity:
        return "replaced"

    kernel32 = _get_win32_kernel32()
    if kernel32 is None:
        return "error"

    class _WinFileTime(ctypes.Structure):
        _fields_ = [
            ("dwLowDateTime", ctypes.c_uint32),
            ("dwHighDateTime", ctypes.c_uint32),
        ]

    class _WinByHandleFileInfo(ctypes.Structure):
        _fields_ = [
            ("dwFileAttributes", ctypes.c_uint32),
            ("ftCreationTime", _WinFileTime),
            ("ftLastAccessTime", _WinFileTime),
            ("ftLastWriteTime", _WinFileTime),
            ("dwVolumeSerialNumber", ctypes.c_uint32),
            ("nFileSizeHigh", ctypes.c_uint32),
            ("nFileSizeLow", ctypes.c_uint32),
            ("nNumberOfLinks", ctypes.c_uint32),
            ("nFileIndexHigh", ctypes.c_uint32),
            ("nFileIndexLow", ctypes.c_uint32),
        ]

    class _WinFileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    invalid_handle = ctypes.c_void_p(-1).value
    win_path = _win32_path_str(path)
    access = _WIN_DELETE | _WIN_FILE_READ_ATTRIBUTES
    flags = _WIN_FILE_FLAG_BACKUP_SEMANTICS | _WIN_FILE_FLAG_OPEN_REPARSE_POINT

    # Exclude FILE_SHARE_DELETE so no external handle with DELETE access can coexist
    # or cancel delete-pending after SetFileInformationByHandle (V5).
    handle = kernel32.CreateFileW(
        win_path,
        access,
        _WIN_FILE_SHARE_READ | _WIN_FILE_SHARE_WRITE,
        None,
        _WIN_OPEN_EXISTING,
        flags,
        None,
    )
    if not handle or handle == invalid_handle:
        err = _win32_last_error()
        if err in (_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND):
            return "not_found"
        if err == _WIN_ERROR_SHARING_VIOLATION:
            logger.warning(
                "Deferring removal of temporary read-only placeholder directory %s: "
                "external handle holds delete/sharing access (winerror=%s)",
                path,
                err,
            )
            return "error"
        logger.warning(
            "Failed to open temporary read-only placeholder directory %s (winerror=%s)",
            path,
            err,
        )
        return "error"

    try:
        info = _WinByHandleFileInfo()
        if not kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
            err = _win32_last_error()
            logger.warning(
                "Failed to inspect handle for placeholder directory %s (winerror=%s)",
                path,
                err,
            )
            return "error"

        attrs = int(info.dwFileAttributes)
        if (attrs & _WIN_FILE_ATTRIBUTE_REPARSE_POINT) or not (
            attrs & _WIN_FILE_ATTRIBUTE_DIRECTORY
        ):
            return "replaced"

        actual_identity = [
            int(info.dwVolumeSerialNumber),
            (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow),
        ]
        if actual_identity != expected_identity:
            return "replaced"

        if _before_delete_hook is not None:
            _before_delete_hook(path)

        disp = _WinFileDispositionInfo(1)
        if not kernel32.SetFileInformationByHandle(
            handle,
            _WIN_FILE_DISPOSITION_INFO_CLASS,
            ctypes.byref(disp),
            ctypes.sizeof(disp),
        ):
            err = _win32_last_error()
            if err == _WIN_ERROR_DIR_NOT_EMPTY:
                return "not_empty"
            if err in (_WIN_ERROR_FILE_NOT_FOUND, _WIN_ERROR_PATH_NOT_FOUND):
                return "not_found"
            logger.warning(
                "Failed to mark temporary read-only placeholder directory %s for deletion "
                "(winerror=%s)",
                path,
                err,
            )
            return "error"
        return "removed"
    finally:
        kernel32.CloseHandle(handle)


def _prepare_quarantine_dir(quarantine_dir: Path) -> Path:
    """Create and verify a private ``0o700`` non-symlink quarantine directory (V2)."""
    quarantine_dir.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(FileExistsError):
        os.mkdir(quarantine_dir, 0o700)
    st = os.lstat(quarantine_dir)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise OSError(
            errno.ENOTDIR,
            f"Quarantine directory {quarantine_dir} is not a real directory",
        )
    if os.name == "nt":
        file_attrs = int(getattr(st, "st_file_attributes", 0))
        reparse_flag = int(getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400))
        if bool(file_attrs & reparse_flag):
            raise OSError(
                errno.ENOTDIR,
                f"Quarantine directory {quarantine_dir} is a reparse point",
            )
    getuid = getattr(os, "getuid", None)
    if os.name != "nt" and callable(getuid):
        uid = int(getuid())
        if st.st_uid != uid:
            raise OSError(
                errno.EPERM,
                f"Quarantine directory {quarantine_dir} is owned by uid {st.st_uid}, "
                f"expected {uid}",
            )
        if (st.st_mode & 0o077) != 0:
            os.chmod(quarantine_dir, 0o700)
    return quarantine_dir


def _quarantine_uid_tag() -> str:
    """Return a stable per-user suffix for private same-filesystem quarantine directories."""
    getuid = getattr(os, "getuid", None)
    if os.name != "nt" and callable(getuid):
        return str(int(getuid()))
    return "local"


ManifestLoadStatus = Literal["ok", "missing", "invalid", "error"]
ManifestRemoveStatus = Literal["removed", "unlink_error", "fsync_error"]
_VALID_QUARANTINE_PHASES: frozenset[str] = frozenset(
    {
        "pending_claim",
        "verified_quarantined",
        "rollback_failed",
        "disappeared_after_claim",
    }
)


def _load_quarantine_roots_checked(
    roots_path: Path,
) -> tuple[Literal["ok", "missing", "invalid", "error"], list[str]]:
    """Load and validate ``quarantine_roots.json`` without swallowing corruption/errors (P10-3)."""
    try:
        reparse_kind = _inspect_reparse_point(roots_path)
    except SandboxUnavailableError:
        return ("error", [])
    if reparse_kind == "missing":
        return ("missing", [])
    if reparse_kind == "reparse":
        return ("invalid", [])

    try:
        st = os.lstat(roots_path)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", [])
    except OSError:
        return ("error", [])
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ("invalid", [])

    try:
        raw_text = roots_path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", [])
    except (IsADirectoryError, UnicodeDecodeError):
        return ("invalid", [])
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return ("invalid", [])
        return ("error", [])

    try:
        raw = json.loads(raw_text)
    except ValueError:
        return ("invalid", [])
    if not isinstance(raw, dict):
        return ("invalid", [])
    raw_roots = raw.get("roots")
    if not isinstance(raw_roots, list):
        return ("invalid", [])

    existing: list[str] = []
    seen: set[str] = set()
    for item in raw_roots:
        if not isinstance(item, str) or not item or "\x00" in item:
            return ("invalid", [])
        item_path = Path(item)
        if not item_path.is_absolute():
            return ("invalid", [])
        key = _path_dedup_key(item_path)
        if key not in seen:
            seen.add(key)
            existing.append(item)
    return ("ok", existing)


def _register_quarantine_root(state_root: Path, quarantine_dir: Path) -> None:
    """Durably register a non-default same-fs quarantine root for recovery (N3/P8-3/P8-8/P10-3)."""
    default_qdir = state_root / "quarantine"
    if _path_dedup_key(quarantine_dir) == _path_dedup_key(default_qdir):
        return
    with contextlib.suppress(OSError, ValueError):
        if _path_dedup_key(quarantine_dir.resolve()) == _path_dedup_key(default_qdir.resolve()):
            return

    state_root.mkdir(parents=True, exist_ok=True)
    roots_path = state_root / _QUARANTINE_ROOTS_FILENAME
    lock_path = state_root / _QUARANTINE_ROOTS_LOCK_FILENAME
    with _placeholder_lock(lock_path):
        reg_status, existing = _load_quarantine_roots_checked(roots_path)
        if reg_status == "invalid":
            raise OSError(
                errno.EIO,
                f"Quarantine roots registry {roots_path} is corrupted; refusing to overwrite",
                str(roots_path),
            )
        if reg_status == "error":
            raise OSError(
                errno.EIO,
                f"Failed to read quarantine roots registry {roots_path}",
                str(roots_path),
            )
        seen = {_path_dedup_key(Path(item)) for item in existing}
        qdir_key = _path_dedup_key(quarantine_dir)
        if qdir_key not in seen:
            existing.append(str(quarantine_dir))
            _atomic_write_json_durable(roots_path, {"roots": existing})


def _list_quarantine_roots_checked(state_root: Path) -> tuple[list[Path], bool]:
    """Return ``(quarantine_roots, registry_failed)`` for default + registered roots (P10-3)."""
    roots: list[Path] = []
    seen: set[str] = set()

    def _add(candidate: Path) -> None:
        key = _path_dedup_key(candidate)
        if key not in seen:
            seen.add(key)
            roots.append(candidate)

    _add(state_root / "quarantine")
    roots_path = state_root / _QUARANTINE_ROOTS_FILENAME
    reg_status, loaded_roots = _load_quarantine_roots_checked(roots_path)
    registry_failed = reg_status in ("invalid", "error")
    if reg_status == "ok":
        for item in loaded_roots:
            _add(Path(item))
    return (roots, registry_failed)


def _list_quarantine_roots(state_root: Path) -> list[Path]:
    """Return default quarantine dir plus all registered same-fs quarantine roots (N1/N3)."""
    roots, _ = _list_quarantine_roots_checked(state_root)
    return roots


def _build_forbidden_root_forms(forbidden_roots: Sequence[Path]) -> list[Path]:
    """Collect normalized lexical and resolved path forms for ``forbidden_roots`` (P8-6)."""
    forms: list[Path] = []
    seen: set[str] = set()
    for froot in forbidden_roots:
        if froot.is_absolute():
            lex = _normalize_lexical_absolute_path(froot)
            lkey = _path_dedup_key(lex)
            if lkey not in seen:
                seen.add(lkey)
                forms.append(lex)
        with contextlib.suppress(OSError, ValueError):
            res = froot.resolve()
            rkey = _path_dedup_key(res)
            if rkey not in seen:
                seen.add(rkey)
                forms.append(res)
    return forms


def _is_path_inside_forbidden_roots(candidate: Path, forbidden_forms: Sequence[Path]) -> bool:
    """Return True iff ``candidate`` (lexical or resolved) lies inside any ``forbidden_forms``."""
    if not forbidden_forms:
        return False
    lex_cand = (
        _normalize_lexical_absolute_path(candidate) if candidate.is_absolute() else candidate
    )
    for froot in forbidden_forms:
        if _relative_parts_if_subpath(lex_cand, froot) is not None:
            return True
    try:
        res_cand = candidate.resolve()
    except (OSError, ValueError):
        return True
    return any(_relative_parts_if_subpath(res_cand, froot) is not None for froot in forbidden_forms)


def _select_same_fs_quarantine_dir(
    target_path: Path,
    state_root: Path,
    *,
    exclude_dirs: set[Path] | None = None,
    forbidden_roots: Sequence[Path] = (),
    has_wildcard_root: bool = False,
) -> Path | None:
    """Select and prepare a verified private ``0o700`` quarantine dir on ``target_path``'s mount.

    Candidate order (skipping ``exclude_dirs`` and any path equal to or nested inside
    ``forbidden_roots`` or ``target_path.parent``):
    1. ``state_root / "quarantine"`` (if on the same ``st_dev`` as ``target_path.parent``).
    2. Fail closed (return ``None``) before ANY non-default selection if ``has_wildcard_root`` is
       True or concrete ``forbidden_roots`` are unavailable (e.g. legacy lease state) (P9-3).
    3. ``home / ".cache" / f"codex-py-placeholder-quarantine-{uid_tag}"`` (if home exists on the
       same ``st_dev``, is writable, and lies strictly outside ``forbidden_roots``).
    4. Strict ancestors of ``target_path.parent`` on the same ``st_dev`` that lie strictly outside
       ``forbidden_roots`` (never ``target_path.parent`` or any writable workspace directory).

    Mandatorily and durably registers any chosen non-default quarantine root in
    ``state_root / "quarantine_roots.json"`` before returning; registration failure rejects the
    candidate (N1/N3/P8-3/P8-6/P9-3).
    """
    try:
        target_parent = target_path.parent
        target_dev = os.stat(target_parent).st_dev
    except OSError:
        return None

    excluded_keys: set[str] = set()
    if exclude_dirs:
        for ex in exclude_dirs:
            excluded_keys.add(_path_dedup_key(ex))
            with contextlib.suppress(OSError, ValueError):
                excluded_keys.add(_path_dedup_key(ex.resolve()))

    target_key = _path_dedup_key(target_path)
    concrete_forbidden_forms = _build_forbidden_root_forms(forbidden_roots)
    forbidden_forms = _build_forbidden_root_forms((*forbidden_roots, target_parent, target_path))

    def _is_excluded(candidate: Path) -> bool:
        if _path_dedup_key(candidate) in excluded_keys:
            return True
        if _path_dedup_key(candidate) == target_key:
            return True
        with contextlib.suppress(OSError, ValueError):
            if _path_dedup_key(candidate.resolve()) in excluded_keys:
                return True
        return False

    def _is_forbidden(candidate: Path) -> bool:
        return _is_path_inside_forbidden_roots(candidate, forbidden_forms)

    def _try_candidate(candidate: Path, *, register: bool) -> Path | None:
        if _is_excluded(candidate) or _is_forbidden(candidate):
            return None
        existed_before = candidate.exists()
        try:
            prepared = _prepare_quarantine_dir(candidate)
            st = os.lstat(prepared)
        except OSError:
            return None
        if _is_forbidden(prepared) or st.st_dev != target_dev:
            if not existed_before:
                with contextlib.suppress(OSError):
                    prepared.rmdir()
            return None
        if not os.access(prepared, os.W_OK | os.X_OK):
            return None
        if register:
            try:
                _register_quarantine_root(state_root, prepared)
            except OSError as exc:
                logger.warning(
                    "Failed to durably register same-filesystem quarantine root %s in %s: %s",
                    prepared,
                    state_root,
                    exc,
                )
                if not existed_before:
                    with contextlib.suppress(OSError):
                        prepared.rmdir()
                return None
        return prepared

    uid_tag = _quarantine_uid_tag()

    # 1. Default state_root/quarantine if on the same st_dev and outside forbidden_roots.
    default_qdir = state_root / "quarantine"
    if not _is_excluded(default_qdir) and not _is_forbidden(default_qdir):
        state_dev: int | None = None
        try:
            state_root.mkdir(parents=True, exist_ok=True)
            state_dev = os.stat(state_root).st_dev
        except OSError:
            state_dev = None
        if state_dev == target_dev:
            chosen = _try_candidate(default_qdir, register=False)
            if chosen is not None:
                return chosen

    # P9-3: Never guess workspace boundaries from target.parent or $HOME when concrete writable
    # roots are unknown (legacy/no-root state) or wildcard "*" writable access is active.
    if has_wildcard_root or not concrete_forbidden_forms:
        return None

    # 2. User home cache directory if on the same st_dev, writable, and outside forbidden_roots.
    home_dir = _resolve_home_dir()
    if home_dir is not None:
        resolved_home: Path | None = None
        home_st: os.stat_result | None = None
        try:
            resolved_home = home_dir.resolve()
            home_st = os.stat(resolved_home)
        except (OSError, ValueError):
            resolved_home = None
            home_st = None
        if (
            resolved_home is not None
            and home_st is not None
            and stat.S_ISDIR(home_st.st_mode)
            and home_st.st_dev == target_dev
        ):
            cache_dir = resolved_home / ".cache"
            cache_ok = True
            try:
                cache_kind = _inspect_reparse_point(cache_dir)
                if cache_kind == "reparse":
                    cache_ok = False
                elif cache_kind == "regular":
                    cache_st = os.stat(cache_dir)
                    if not stat.S_ISDIR(cache_st.st_mode) or cache_st.st_dev != target_dev:
                        cache_ok = False
            except (OSError, SandboxUnavailableError):
                cache_ok = False
            if cache_ok:
                home_candidate = cache_dir / f"codex-py-placeholder-quarantine-{uid_tag}"
                chosen = _try_candidate(home_candidate, register=True)
                if chosen is not None:
                    return chosen

    # 3. Walk ONLY strict ancestors of target_path.parent on the same st_dev that lie strictly
    #    outside forbidden_roots (never target_path.parent or inside writable workspace roots).
    same_fs_strict_ancestors: list[Path] = []
    cur = target_parent.parent
    visited_anc: set[str] = {_path_dedup_key(target_parent)}
    while True:
        cur_key = _path_dedup_key(cur)
        if cur_key in visited_anc:
            break
        visited_anc.add(cur_key)
        try:
            anc_st = os.stat(cur)
        except OSError:
            break
        if anc_st.st_dev != target_dev:
            break
        same_fs_strict_ancestors.append(cur)
        if cur.parent == cur:
            break
        cur = cur.parent

    qname = f".codex-py-quarantine-{uid_tag}"
    for ancestor in same_fs_strict_ancestors:
        if _is_forbidden(ancestor):
            continue
        chosen = _try_candidate(ancestor / qname, register=True)
        if chosen is not None:
            return chosen

    return None


def _write_quarantine_manifest(manifest_path: Path, payload: dict[str, object]) -> None:
    """Durably and atomically write a staged quarantine manifest JSON file (N1/P8-8)."""
    _atomic_write_json_durable(manifest_path, payload)


def _load_quarantine_manifest_checked(
    manifest_path: Path,
) -> tuple[ManifestLoadStatus, dict[str, object] | None]:
    """Load and validate a quarantine manifest, distinguishing transient read errors (P8-7)."""
    try:
        reparse_kind = _inspect_reparse_point(manifest_path)
    except SandboxUnavailableError:
        return ("error", None)
    if reparse_kind == "missing":
        return ("missing", None)
    if reparse_kind == "reparse":
        return ("invalid", None)

    try:
        st = os.lstat(manifest_path)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None)
    except OSError:
        return ("error", None)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ("invalid", None)

    try:
        raw_text = manifest_path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None)
    except (IsADirectoryError, UnicodeDecodeError):
        return ("invalid", None)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return ("invalid", None)
        return ("error", None)

    try:
        raw = json.loads(raw_text)
    except ValueError:
        return ("invalid", None)
    if not isinstance(raw, dict):
        return ("invalid", None)
    orig_path = raw.get("original_path")
    q_path = raw.get("quarantine_path")
    raw_id = raw.get("identity")
    if (
        not isinstance(orig_path, str)
        or not orig_path
        or "\x00" in orig_path
        or not isinstance(q_path, str)
        or not q_path
        or "\x00" in q_path
        or not isinstance(raw_id, list)
        or len(raw_id) != 2
        or not all(
            isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= _MAX_IDENTITY_INT
            for v in raw_id
        )
    ):
        return ("invalid", None)
    if "phase" in raw:
        raw_phase = raw["phase"]
        if not isinstance(raw_phase, str) or raw_phase not in _VALID_QUARANTINE_PHASES:
            return ("invalid", None)
        phase = raw_phase
    else:
        phase = "verified_quarantined"
    loaded: dict[str, object] = {
        "phase": phase,
        "original_path": orig_path,
        "quarantine_path": q_path,
        "identity": [int(raw_id[0]), int(raw_id[1])],
    }
    if "pid" in raw:
        raw_pid = raw["pid"]
        if not _is_valid_pid(raw_pid):
            return ("invalid", None)
        assert isinstance(raw_pid, int)
        loaded["pid"] = raw_pid
    for ts_key in ("created_at", "verified_at", "updated_at"):
        if ts_key in raw:
            parsed_ts = _parse_finite_timestamp(raw[ts_key])
            if parsed_ts is None:
                return ("invalid", None)
            loaded[ts_key] = parsed_ts
    if "error" in raw:
        raw_err = raw["error"]
        if not isinstance(raw_err, str) or not raw_err or "\x00" in raw_err:
            return ("invalid", None)
        loaded["error"] = raw_err
    return ("ok", loaded)


_VALID_DISPOSAL_KINDS: frozenset[str] = frozenset(
    {
        "pruned",
        "disposed",
        "cleaned_stale_pending",
        "unused_claim",
    }
)
_VALID_DISPOSAL_STATUSES: frozenset[str] = frozenset({"pending", "completing"})
DisposalCompleteStatus = Literal[
    "completed",
    "completed_flush_error",
    "already_completed",
]


def _validate_pending_disposal_entry(entry: object) -> dict[str, object] | None:
    """Strictly validate a single durable pending-disposal tracking record (P13-1/P14-2)."""
    if not isinstance(entry, dict):
        return None
    raw_orig = entry.get("original_path")
    raw_qpath = entry.get("quarantine_path")
    raw_mpath = entry.get("manifest_path")
    raw_qdir = entry.get("quarantine_dir")
    raw_kind = entry.get("kind")
    raw_pid = entry.get("pid")
    raw_dir_flush = entry.get("needs_dir_flush")
    raw_state_flush = entry.get("needs_state_dir_flush")
    if "status" in entry:
        raw_status = entry["status"]
        if not isinstance(raw_status, str) or raw_status not in _VALID_DISPOSAL_STATUSES:
            return None
        status = raw_status
    else:
        status = "pending"
    if (
        not isinstance(raw_orig, str)
        or not isinstance(raw_qpath, str)
        or not isinstance(raw_mpath, str)
        or not isinstance(raw_qdir, str)
        or not isinstance(raw_kind, str)
        or raw_kind not in _VALID_DISPOSAL_KINDS
        or not _is_valid_pid(raw_pid)
        or not isinstance(raw_dir_flush, bool)
        or not isinstance(raw_state_flush, bool)
    ):
        return None
    orig_p = _is_clean_normalized_abs_path(raw_orig)
    q_p = _is_clean_normalized_abs_path(raw_qpath)
    m_p = _is_clean_normalized_abs_path(raw_mpath)
    qdir_p = _is_clean_normalized_abs_path(raw_qdir)
    if orig_p is None or q_p is None or m_p is None or qdir_p is None:
        return None
    if (
        m_p.suffix != ".json"
        or m_p.stem != q_p.name
        or _path_dedup_key(m_p.parent) != _path_dedup_key(qdir_p)
        or _path_dedup_key(q_p.parent) != _path_dedup_key(qdir_p)
    ):
        return None
    assert isinstance(raw_pid, int)
    return {
        "original_path": str(orig_p),
        "quarantine_path": str(q_p),
        "manifest_path": str(m_p),
        "quarantine_dir": str(qdir_p),
        "kind": raw_kind,
        "pid": raw_pid,
        "needs_dir_flush": raw_dir_flush,
        "needs_state_dir_flush": raw_state_flush,
        "status": status,
    }


def _make_pending_disposal_record(
    orig_path: Path,
    qpath: Path,
    manifest_path: Path,
    *,
    kind: str,
    needs_dir_flush: bool = False,
    needs_state_dir_flush: bool = False,
    status: str = "pending",
) -> dict[str, object]:
    """Construct a normalized durable pending-disposal tracking record (P13-1/P14-2)."""
    norm_orig = _normalize_lexical_absolute_path(orig_path)
    norm_qpath = _normalize_lexical_absolute_path(qpath)
    norm_mpath = _normalize_lexical_absolute_path(manifest_path)
    norm_qdir = _normalize_lexical_absolute_path(manifest_path.parent)
    return {
        "original_path": str(norm_orig),
        "quarantine_path": str(norm_qpath),
        "manifest_path": str(norm_mpath),
        "quarantine_dir": str(norm_qdir),
        "kind": kind,
        "pid": os.getpid(),
        "needs_dir_flush": needs_dir_flush,
        "needs_state_dir_flush": needs_state_dir_flush,
        "status": status,
    }


def _load_pending_disposals_checked(
    disposals_path: Path,
) -> tuple[StateLoadStatus, list[dict[str, object]]]:
    """Load and validate ``pending_disposals.state`` without swallowing corruption/errors."""
    try:
        reparse_kind = _inspect_reparse_point(disposals_path)
    except SandboxUnavailableError:
        return ("error", [])
    if reparse_kind == "missing":
        return ("missing", [])
    if reparse_kind == "reparse":
        return ("invalid", [])

    try:
        st = os.lstat(disposals_path)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", [])
    except OSError:
        return ("error", [])
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return ("invalid", [])

    try:
        raw_text = disposals_path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", [])
    except (IsADirectoryError, UnicodeDecodeError):
        return ("invalid", [])
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return ("invalid", [])
        return ("error", [])

    try:
        raw = json.loads(raw_text)
    except ValueError:
        return ("invalid", [])
    if not isinstance(raw, dict):
        return ("invalid", [])
    raw_items = raw.get("disposals")
    if not isinstance(raw_items, list):
        return ("invalid", [])

    parsed: list[dict[str, object]] = []
    seen_manifests: set[str] = set()
    for item in raw_items:
        valid = _validate_pending_disposal_entry(item)
        if valid is None:
            return ("invalid", [])
        mkey = _path_dedup_key(Path(str(valid["manifest_path"])))
        if mkey not in seen_manifests:
            seen_manifests.add(mkey)
            parsed.append(valid)
    return ("ok", parsed)


def _upsert_pending_disposal(
    state_root: Path,
    record: dict[str, object],
    *,
    update_only_if_present: bool = False,
) -> bool:
    """Durably upsert ``record`` in ``state_root / pending_disposals.state`` (P13-1/P14-1).

    When ``update_only_if_present=True``, updates the entry only if it still exists (avoiding
    resurrecting a record already completed by a concurrent worker) and returns whether an
    existing entry was updated.
    """
    valid = _validate_pending_disposal_entry(record)
    if valid is None:
        raise OSError(errno.EINVAL, "Malformed pending disposal record")
    state_root.mkdir(parents=True, exist_ok=True)
    disposals_path = state_root / _PENDING_DISPOSALS_FILENAME
    lock_path = state_root / _PENDING_DISPOSALS_LOCK_FILENAME
    target_key = _path_dedup_key(Path(str(valid["manifest_path"])))
    with _placeholder_lock(lock_path):
        st_status, existing = _load_pending_disposals_checked(disposals_path)
        if st_status == "invalid":
            raise OSError(
                errno.EIO,
                f"Pending disposals state {disposals_path} is corrupted; refusing to overwrite",
                str(disposals_path),
            )
        if st_status == "error":
            raise OSError(
                errno.EIO,
                f"Failed to read pending disposals state {disposals_path}",
                str(disposals_path),
            )
        updated: list[dict[str, object]] = []
        replaced = False
        for item in existing:
            if _path_dedup_key(Path(str(item["manifest_path"]))) == target_key:
                updated.append(valid)
                replaced = True
            else:
                updated.append(item)
        if not replaced:
            if update_only_if_present:
                return False
            updated.append(valid)
        _atomic_write_json_durable(disposals_path, {"disposals": updated})
        return True


def _remove_pending_disposal(state_root: Path, manifest_path: Path) -> bool:
    """Atomically claim and remove the pending-disposal record for ``manifest_path`` (P14-1).

    Returns ``True`` iff this caller actually removed an existing record (atomic completion
    winner), or ``False`` if the record was already completed and removed by another worker.
    """
    disposals_path = state_root / _PENDING_DISPOSALS_FILENAME
    lock_path = state_root / _PENDING_DISPOSALS_LOCK_FILENAME
    target_key = _path_dedup_key(manifest_path)
    with _placeholder_lock(lock_path):
        st_status, existing = _load_pending_disposals_checked(disposals_path)
        if st_status == "missing":
            return False
        if st_status == "invalid":
            raise OSError(
                errno.EIO,
                f"Pending disposals state {disposals_path} is corrupted; refusing to overwrite",
                str(disposals_path),
            )
        if st_status == "error":
            raise OSError(
                errno.EIO,
                f"Failed to read pending disposals state {disposals_path}",
                str(disposals_path),
            )
        remaining = [
            item
            for item in existing
            if _path_dedup_key(Path(str(item["manifest_path"]))) != target_key
        ]
        if len(remaining) == len(existing):
            return False
        if remaining:
            _atomic_write_json_durable(disposals_path, {"disposals": remaining})
        else:
            _atomic_write_json_durable(disposals_path, {"disposals": []})
            with contextlib.suppress(FileNotFoundError):
                disposals_path.unlink()
            _fsync_directory_durable(state_root)
        return True


def _compact_empty_terminal_disposals_journal(state_root: Path) -> bool:
    """Retry directory flush and unlink an empty terminal ``pending_disposals.state`` (P14-2).

    Returns ``True`` iff cleanly removed or no longer empty/present; ``False`` on ``OSError``.
    """
    disposals_path = state_root / _PENDING_DISPOSALS_FILENAME
    lock_path = state_root / _PENDING_DISPOSALS_LOCK_FILENAME
    try:
        with _placeholder_lock(lock_path):
            st_status, existing = _load_pending_disposals_checked(disposals_path)
            if st_status == "missing":
                return True
            if st_status in ("invalid", "error"):
                return False
            if existing:
                return True
            # Flush the prior empty-terminal replacement first, then unlink & flush removal.
            _fsync_directory_durable(state_root)
            with contextlib.suppress(FileNotFoundError):
                disposals_path.unlink()
            _fsync_directory_durable(state_root)
            return True
    except OSError as exc:
        logger.warning(
            "Failed to flush/remove empty terminal pending disposals journal %s: %s",
            disposals_path,
            exc,
        )
        return False


def _complete_pending_disposal(
    state_root: Path,
    manifest_path: Path,
) -> DisposalCompleteStatus:
    """Execute the 3-step durable terminal completion protocol for ``manifest_path`` (P14-2).

    Step 1 (durable terminal commit): atomically mark record ``status="completing"`` and flush
    ``state_root``. Pre-replace or post-replace flush failure raises ``OSError`` while the record
    remains on disk (``pending`` or ``completing``) so the next retry finishes and claims the
    single completion counter.
    Step 2 (durable compaction): atomically rewrite ``pending_disposals.state`` to
    ``{"disposals": remaining}`` (even when ``remaining == []``) and flush ``state_root``. If
    the post-replace flush fails, returns ``"completed_flush_error"`` (completion is committed
    and awarded once, error is surfaced, and empty terminal ``{"disposals": []}`` or remaining
    records stay on disk for the next run to flush).
    Step 3 (empty terminal unlink): only after ``{"disposals": []}`` is durably flushed in Step 2,
    unlink ``pending_disposals.state`` and flush ``state_root``; a post-unlink flush error
    returns ``"completed_flush_error"`` while crash resurrection can only restore empty
    ``{"disposals": []}`` (zero resurrected disposal records).
    """
    disposals_path = state_root / _PENDING_DISPOSALS_FILENAME
    lock_path = state_root / _PENDING_DISPOSALS_LOCK_FILENAME
    target_key = _path_dedup_key(manifest_path)
    with _placeholder_lock(lock_path):
        st_status, existing = _load_pending_disposals_checked(disposals_path)
        if st_status == "missing":
            return "already_completed"
        if st_status == "invalid":
            raise OSError(
                errno.EIO,
                f"Pending disposals state {disposals_path} is corrupted; refusing to overwrite",
                str(disposals_path),
            )
        if st_status == "error":
            raise OSError(
                errno.EIO,
                f"Failed to read pending disposals state {disposals_path}",
                str(disposals_path),
            )

        target_idx: int | None = None
        for idx, item in enumerate(existing):
            if _path_dedup_key(Path(str(item["manifest_path"]))) == target_key:
                target_idx = idx
                break
        if target_idx is None:
            return "already_completed"

        # Step 1: Durable terminal mark ("completing") + parent dir flush.
        if existing[target_idx].get("status") != "completing":
            marked = [dict(item) for item in existing]
            marked[target_idx]["status"] = "completing"
            _atomic_replace_json_no_dir_fsync(disposals_path, {"disposals": marked})
        _fsync_directory_durable(state_root)

        # Step 2: Durable compaction to remaining records (or explicit empty terminal journal).
        remaining = [item for idx, item in enumerate(existing) if idx != target_idx]
        _atomic_replace_json_no_dir_fsync(disposals_path, {"disposals": remaining})
        try:
            _fsync_directory_durable(state_root)
        except OSError as exc:
            logger.warning(
                "Pending disposal %s compacted out of %s, but post-replace directory flush "
                "failed (terminal journal retained for flush retry): %s",
                manifest_path,
                disposals_path,
                exc,
            )
            return "completed_flush_error"

        # Step 3: Only after empty terminal {"disposals": []} is durably flushed, unlink it.
        if not remaining:
            with contextlib.suppress(FileNotFoundError):
                disposals_path.unlink()
            try:
                _fsync_directory_durable(state_root)
            except OSError as exc:
                logger.warning(
                    "Empty terminal pending disposals journal %s unlinked after durable commit, "
                    "but post-unlink directory flush failed: %s",
                    disposals_path,
                    exc,
                )
                return "completed_flush_error"
        return "completed"


def _remove_quarantine_manifest_checked(
    manifest_path: Path,
    *,
    entry_removed: bool = False,
) -> ManifestRemoveStatus:
    """Unlink ``manifest_path`` and durably flush its parent dir (P11-2/P12-3/P13-2).

    Returns:
    - ``"removed"``: manifest unlinked (or already ``FileNotFoundError``) AND parent directory
      ``_fsync_directory_durable()`` succeeded.
    - ``"unlink_error"``: ``unlink()`` raised a non-``ENOENT`` ``OSError``; manifest remains on
      disk, so callers must increment ``errors``, suppress clean counters, and retain
      ``pending_claim`` for the next run to rediscover.
    - ``"fsync_error"``: manifest is confirmed absent from the directory (unlinked or already
      ``FileNotFoundError``), but ``_fsync_directory_durable()`` failed; callers must increment
      ``errors``, suppress clean counters, reconcile ``pending_claim`` out of lease state, and
      retain durable pending-disposal tracking so the next retry completes the directory flush.
    """
    try:
        manifest_path.unlink()
    except FileNotFoundError:
        pass
    except OSError as exc:
        if entry_removed:
            logger.warning(
                "Partial quarantine cleanup: entry was removed, but failed to unlink manifest %s "
                "(retaining manifest and pending_claim for next run): %s",
                manifest_path,
                exc,
            )
        else:
            logger.warning("Failed to unlink quarantine manifest %s: %s", manifest_path, exc)
        return "unlink_error"
    try:
        _fsync_directory_durable(manifest_path.parent)
    except OSError as exc:
        logger.warning(
            "Manifest %s is absent/unlinked, but failed to durably flush parent directory "
            "(reconciling pending_claim and retaining retry flush tracking): %s",
            manifest_path,
            exc,
        )
        return "fsync_error"
    return "removed"


def _load_quarantine_manifest(manifest_path: Path) -> dict[str, object] | None:
    """Load and validate a quarantine manifest JSON file, returning None unless valid (N1)."""
    status, loaded = _load_quarantine_manifest_checked(manifest_path)
    return loaded if status == "ok" else None


def _sync_failed_pending_claim(
    state: dict[str, object] | None,
    *,
    state_root: Path | None = None,
    suppress_missing_manifest_graveyard: bool = False,
) -> None:
    """Reconcile ``pending_claim`` in ``state`` without phantom graveyards (P8-1/P14-1)."""
    if state is None:
        return
    raw_pc = state.get("pending_claim")
    if not isinstance(raw_pc, dict):
        return
    qpath_str = raw_pc.get("quarantine_path")
    mpath_str = raw_pc.get("manifest_path")
    if (
        not isinstance(qpath_str, str)
        or not qpath_str
        or not isinstance(mpath_str, str)
        or not mpath_str
    ):
        return

    load_status, manifest = _load_quarantine_manifest_checked(Path(mpath_str))
    if load_status in ("error", "invalid"):
        # Transient read error or unreadable/corrupt manifest: preserve pending_claim & state.
        return
    if load_status == "missing":
        # P14-1: Check pending_disposals.state FIRST! When the journal is corrupt/unreadable,
        # holds a matching active disposal record, or is an unflushed empty terminal journal,
        # preserve pending_claim untouched so transient faults NEVER create phantom graveyards.
        if state_root is not None:
            disp_status, disposals = _load_pending_disposals_checked(
                state_root / _PENDING_DISPOSALS_FILENAME
            )
            if disp_status in ("invalid", "error"):
                return
            if disp_status == "ok":
                if not disposals:
                    return
                mkey = _path_dedup_key(Path(mpath_str))
                if any(
                    _path_dedup_key(Path(str(d["manifest_path"]))) == mkey for d in disposals
                ):
                    return

        # Belt-and-suspenders (P8-1): only treat missing manifest as pre-claim cleanup if
        # orig_path still exists at its original workspace path with matching identity.
        raw_orig = state.get("path")
        if isinstance(raw_orig, str) and raw_orig:
            orig_status, orig_id = _query_dir_identity_checked(Path(raw_orig))
            if orig_status == "ok" and orig_id == state.get("identity"):
                state.pop("pending_claim", None)
                return
            if orig_status == "error":
                return

        if suppress_missing_manifest_graveyard:
            # Recovery encountered errors during this sweep; suppress legacy missing-manifest
            # graveyard heuristic until recovery converges cleanly (P14-1).
            return

        # Inspection errors on quarantine_path MUST fail closed without mutating metadata.
        try:
            _inspect_reparse_point(Path(qpath_str))
        except SandboxUnavailableError:
            return
        _record_rollback_failure(state, Path(qpath_str))
        state.pop("pending_claim", None)
        return

    assert manifest is not None
    phase = manifest.get("phase")
    if phase in ("rollback_failed", "disappeared_after_claim"):
        _record_rollback_failure(state, Path(qpath_str))
        state.pop("pending_claim", None)
    elif phase == "verified_quarantined":
        state.pop("pending_claim", None)
    # When phase == "pending_claim" (live PID or unrecovered), keep pending_claim in state.


def _reconcile_disposed_pending_claim_locked(
    state_path: Path,
    manifest_path: Path,
    *,
    in_memory_state: dict[str, object] | None = None,
) -> tuple[bool, bool]:
    """Reconcile matching ``pending_claim`` on disk under ``state_path``'s lock (P13-1/P14-2).

    Returns ``(reconciled_ok, wrote_disk)``. Always reads ``state_path`` from disk rather than
    relying solely on ``in_memory_state``, fails closed on read/parse/save errors, and keeps
    ``in_memory_state`` synchronized with confirmed on-disk state.
    """
    st_status, disk_state = _load_single_placeholder_state_checked(state_path)
    if st_status == "missing":
        if in_memory_state is not None:
            in_memory_state.pop("pending_claim", None)
        return (True, False)
    if st_status in ("invalid", "error") or disk_state is None:
        logger.warning(
            "Cannot clear disposed pending_claim in %s (%s lease state)",
            state_path,
            st_status,
        )
        return (False, False)

    manifest_key = _path_dedup_key(manifest_path)
    raw_pc = disk_state.get("pending_claim")
    if (
        isinstance(raw_pc, dict)
        and isinstance(raw_pc.get("manifest_path"), str)
        and _path_dedup_key(Path(str(raw_pc["manifest_path"]))) == manifest_key
    ):
        if in_memory_state is not None:
            in_memory_state["pending_claim"] = raw_pc
        updated_state = {k: v for k, v in disk_state.items() if k != "pending_claim"}
        try:
            _save_single_placeholder_state(
                state_path,
                updated_state,
                allow_empty_leases=True,
            )
        except OSError as exc:
            logger.warning(
                "Failed to clear disposed pending_claim in %s for %s: %s",
                state_path,
                manifest_path,
                exc,
            )
            post_status, post_disk = _load_single_placeholder_state_checked(state_path)
            if (
                in_memory_state is not None
                and post_status == "ok"
                and post_disk is not None
                and "pending_claim" not in post_disk
            ):
                in_memory_state.pop("pending_claim", None)
            return (False, False)
        if in_memory_state is not None:
            in_memory_state.pop("pending_claim", None)
        return (True, True)

    if in_memory_state is not None and "pending_claim" in in_memory_state:
        mem_pc = in_memory_state.get("pending_claim")
        if (
            isinstance(mem_pc, dict)
            and isinstance(mem_pc.get("manifest_path"), str)
            and _path_dedup_key(Path(str(mem_pc["manifest_path"]))) == manifest_key
        ):
            in_memory_state.pop("pending_claim", None)
    return (True, False)


def _clear_disposed_pending_claim(
    state_root: Path,
    orig_path: Path,
    manifest_path: Path,
    *,
    flush_state_dir_if_absent: bool = False,
) -> bool:
    """Clear matching ``pending_claim`` from ``orig_path``'s lease state after confirmed unlink."""
    candidate_paths: list[Path] = [orig_path]
    with contextlib.suppress(OSError, ValueError):
        resolved_orig = orig_path.resolve()
        if _path_dedup_key(resolved_orig) != _path_dedup_key(orig_path):
            candidate_paths.append(resolved_orig)

    ok = True
    wrote_any = False
    for cand in candidate_paths:
        lock_path, state_path = _placeholder_state_files(state_root, cand)
        try:
            pre_kind = _inspect_reparse_point(state_path)
        except SandboxUnavailableError as exc:
            logger.warning("Failed to inspect placeholder lease state %s: %s", state_path, exc)
            ok = False
            continue
        if pre_kind == "missing":
            continue
        if pre_kind == "reparse":
            logger.warning("Refusing symlink/reparse placeholder lease state %s", state_path)
            ok = False
            continue
        try:
            with _placeholder_lock(lock_path):
                rec_ok, wrote_disk = _reconcile_disposed_pending_claim_locked(
                    state_path,
                    manifest_path,
                )
                if not rec_ok:
                    ok = False
                elif wrote_disk:
                    wrote_any = True
        except OSError as exc:
            logger.warning(
                "Failed to lock placeholder lease state %s for %s: %s",
                state_path,
                manifest_path,
                exc,
            )
            ok = False
    if ok and flush_state_dir_if_absent and not wrote_any and state_root.is_dir():
        try:
            _fsync_directory_durable(state_root)
        except OSError as exc:
            logger.warning(
                "Failed to durably flush state directory %s after pending_claim reconciliation: %s",
                state_root,
                exc,
            )
            ok = False
    return ok


def _collect_retryable_pending_disposals_locked(
    effective_state_root: Path,
    report: dict[str, int],
    disposals_to_finalize: list[tuple[dict[str, object], ManifestRemoveStatus, bool]],
) -> None:
    """Reconcile durable ``pending_disposals.state`` entries under recovery lock (P13-1)."""
    disposals_path = effective_state_root / _PENDING_DISPOSALS_FILENAME
    disp_status, saved_disposals = _load_pending_disposals_checked(disposals_path)
    if disp_status in ("invalid", "error"):
        logger.warning(
            "Pending disposals state %s is %s; preserving without overwrite",
            disposals_path,
            disp_status,
        )
        report["errors"] += 1
        return
    if disp_status != "ok":
        return

    if not saved_disposals:
        # Empty terminal journal {"disposals": []} left behind after a Step-2 post-replace
        # flush failure or Step-3 crash resurrection: retry parent flush and unlink cleanly.
        if not _compact_empty_terminal_disposals_journal(effective_state_root):
            report["errors"] += 1
        return

    for rec_entry in saved_disposals:
        owner_pid = rec_entry["pid"]
        assert isinstance(owner_pid, int)
        if owner_pid != os.getpid() and _is_pid_alive(owner_pid):
            continue
        m_path = Path(str(rec_entry["manifest_path"]))
        q_path = Path(str(rec_entry["quarantine_path"]))
        q_dir = Path(str(rec_entry["quarantine_dir"]))
        try:
            m_kind = _inspect_reparse_point(m_path)
        except SandboxUnavailableError:
            report["errors"] += 1
            continue
        if m_kind in ("regular", "reparse"):
            # Manifest still exists (e.g. crashed before unlink): drop stale pre-unlink intent
            # so normal manifest scanning processes it cleanly.
            with contextlib.suppress(OSError):
                _remove_pending_disposal(effective_state_root, m_path)
            continue
        try:
            q_kind = _inspect_reparse_point(q_path)
        except SandboxUnavailableError:
            report["errors"] += 1
            continue
        if q_kind != "missing":
            logger.warning(
                "Pending disposal %s still observes quarantine entry state %r; preserving",
                m_path,
                q_kind,
            )
            report["errors"] += 1
            continue
        retry_rm_status: ManifestRemoveStatus = "removed"
        if rec_entry.get("status") != "completing" or bool(rec_entry.get("needs_dir_flush", False)):
            try:
                _fsync_directory_durable(q_dir)
            except OSError as exc:
                logger.warning(
                    "Retry directory flush failed for pending disposal %s in %s: %s",
                    m_path,
                    q_dir,
                    exc,
                )
                retry_rm_status = "fsync_error"
        disposals_to_finalize.append((dict(rec_entry), retry_rm_status, True))


def _begin_manifest_disposal_locked(
    effective_state_root: Path,
    orig_path: Path,
    qpath: Path,
    manifest_path: Path,
    *,
    kind: str,
    entry_removed: bool,
    report: dict[str, int],
    disposals_to_finalize: list[tuple[dict[str, object], ManifestRemoveStatus, bool]],
) -> None:
    """Persist durable disposal intent, unlink manifest, and queue post-lock finalization."""
    disposal_record = _make_pending_disposal_record(
        orig_path,
        qpath,
        manifest_path,
        kind=kind,
    )
    try:
        _upsert_pending_disposal(effective_state_root, disposal_record)
    except OSError as exc:
        logger.warning(
            "Failed to record pending disposal for %s (retaining manifest): %s",
            manifest_path,
            exc,
        )
        report["errors"] += 1
        return

    rm_status = _remove_quarantine_manifest_checked(
        manifest_path,
        entry_removed=entry_removed,
    )
    if rm_status == "unlink_error":
        with contextlib.suppress(OSError):
            _remove_pending_disposal(effective_state_root, manifest_path)
        report["errors"] += 1
        return
    if rm_status == "fsync_error":
        disposal_record["needs_dir_flush"] = True
        with contextlib.suppress(OSError):
            _upsert_pending_disposal(effective_state_root, disposal_record)
    disposals_to_finalize.append((disposal_record, rm_status, False))


def _finalize_pending_disposals(
    effective_state_root: Path,
    disposals_to_finalize: list[tuple[dict[str, object], ManifestRemoveStatus, bool]],
    report: dict[str, int],
    *,
    mode: Literal["recover", "prune"],
) -> None:
    """Clear ``pending_claim``, clear completed disposal tracking, and update counters (P13-1)."""
    for disp_entry, rm_status, is_retry in disposals_to_finalize:
        orig_p = Path(str(disp_entry["original_path"]))
        man_p = Path(str(disp_entry["manifest_path"]))
        kind = str(disp_entry["kind"])
        need_state_flush = bool(disp_entry.get("needs_state_dir_flush", False)) or is_retry
        state_ok = _clear_disposed_pending_claim(
            effective_state_root,
            orig_p,
            man_p,
            flush_state_dir_if_absent=need_state_flush,
        )
        if rm_status == "removed" and state_ok:
            try:
                complete_status = _complete_pending_disposal(effective_state_root, man_p)
            except OSError as exc:
                logger.warning(
                    "Failed to durably commit completion for pending disposal %s: %s",
                    man_p,
                    exc,
                )
                report["errors"] += 1
                continue
            if complete_status == "already_completed":
                # Another concurrent recovery/pruning worker already claimed and completed this
                # disposal record; do not double-count scanned or clean completion counters (P14-1).
                continue
            if complete_status == "completed_flush_error":
                # Record was durably marked "completing" and compacted out (terminal empty journal
                # or remaining records retained on disk for flush retry), but the trailing dir flush
                # failed: award the committed completion once AND surface the flush error (P14-2).
                report["errors"] += 1
            if mode == "prune" and kind == "pruned":
                if is_retry:
                    report["scanned"] += 1
                report["pruned"] += 1
            elif mode == "recover" and kind == "disposed":
                if is_retry:
                    report["scanned"] += 1
                report["disposed"] += 1
            elif mode == "recover" and kind in ("cleaned_stale_pending", "unused_claim"):
                if is_retry:
                    report["scanned"] += 1
                report["cleaned_stale_pending"] += 1
        else:
            disp_entry["needs_dir_flush"] = rm_status == "fsync_error"
            disp_entry["needs_state_dir_flush"] = not state_ok
            with contextlib.suppress(OSError):
                _upsert_pending_disposal(
                    effective_state_root,
                    disp_entry,
                    update_only_if_present=is_retry,
                )
            if rm_status == "fsync_error":
                report["errors"] += 1
            if not state_ok:
                report["errors"] += 1


def _sync_retained_failed_claim_in_state(
    state_root: Path,
    orig_path: Path,
    qpath: Path,
    manifest_path: Path,
    expected_id: list[int],
) -> None:
    """Record ``qpath`` in ``quarantined_graveyards`` and clear ``pending_claim`` on recovery."""
    candidate_paths: list[Path] = [orig_path]
    with contextlib.suppress(OSError, ValueError):
        resolved_orig = orig_path.resolve()
        if _path_dedup_key(resolved_orig) != _path_dedup_key(orig_path):
            candidate_paths.append(resolved_orig)

    manifest_key = _path_dedup_key(manifest_path)
    for cand in candidate_paths:
        lock_path, state_path = _placeholder_state_files(state_root, cand)
        if not state_path.is_file():
            continue
        with contextlib.suppress(OSError), _placeholder_lock(lock_path):
            state = _load_single_placeholder_state(state_path)
            if state is None or state.get("managed") is not True:
                continue
            raw_pc = state.get("pending_claim")
            pc_matches = False
            if isinstance(raw_pc, dict):
                pc_mpath = raw_pc.get("manifest_path")
                if isinstance(pc_mpath, str) and _path_dedup_key(Path(pc_mpath)) == manifest_key:
                    pc_matches = True
            if pc_matches or state.get("identity") == expected_id:
                _record_rollback_failure(state, qpath)
                if pc_matches:
                    state.pop("pending_claim", None)
                _save_single_placeholder_state(state_path, state, allow_empty_leases=True)


def _try_remove_managed_placeholder_posix_claim(
    path: Path,
    expected_identity: list[int],
    *,
    state: dict[str, object] | None = None,
    state_root: Path | None = None,
    state_path: Path | None = None,
    quarantine_dir: Path | None = None,
    forbidden_roots: Sequence[Path] = (),
    has_wildcard_root: bool = False,
    _after_precheck_hook: Callable[[Path], None] | None = None,
    _after_write_ahead_hook: Callable[[Path, Path], None] | None = None,
    _after_claim_hook: Callable[[Path, Path], None] | None = None,
    _after_postclaim_hook: Callable[[Path], None] | None = None,
    _after_manifest_verified_hook: Callable[[Path, Path], None] | None = None,
) -> PlaceholderRemoveStatus:
    """Atomic no-replace claim-and-quarantine placeholder removal without rmdir (V2/N1-N4/P8/P9)."""
    if not path.name or path == path.parent:
        return "replaced"

    # 1. Pre-check symlink/reparse status, directory identity, and emptiness using structured
    #    identity classification so transient inspection errors never become "replaced" (N4).
    precheck_status, precheck_identity = _query_dir_identity_checked(path)
    if precheck_status == "missing":
        return "not_found"
    if precheck_status == "error":
        logger.warning(
            "Failed to inspect temporary read-only placeholder directory %s",
            path,
        )
        return "error"
    if precheck_status == "not_dir_or_reparse" or precheck_identity != expected_identity:
        return "replaced"

    try:
        with os.scandir(path) as entries:
            if any(True for _ in entries):
                return "not_empty"
    except FileNotFoundError:
        return "not_found"
    except NotADirectoryError:
        return "replaced"
    except OSError as exc:
        logger.warning(
            "Failed to scan temporary read-only placeholder directory %s: %s",
            path,
            exc,
        )
        return "error"

    # 2. Optional deterministic fault-injection hook right after pre-check and before claim.
    if _after_precheck_hook is not None:
        _after_precheck_hook(path)

    effective_forbidden_roots: tuple[Path, ...] = (
        *forbidden_roots,
        *_extract_state_forbidden_roots(state),
    )
    effective_wildcard = bool(has_wildcard_root or _extract_state_wildcard_writable(state))
    forbidden_forms = _build_forbidden_root_forms(effective_forbidden_roots)

    # 3. Resolve state root and initial private 0o700 quarantine directory strictly outside
    #    forbidden_roots (with automatic same-filesystem EXDEV fallback below) (N3/P8-3/P8-6/P9-3).
    try:
        if state_root is not None:
            effective_state_root = state_root
        elif quarantine_dir is not None:
            effective_state_root = quarantine_dir.parent
        else:
            effective_state_root = _resolve_placeholder_state_root()

        if quarantine_dir is not None and not _is_path_inside_forbidden_roots(
            quarantine_dir, forbidden_forms
        ):
            effective_quarantine_dir = _prepare_quarantine_dir(quarantine_dir)
        else:
            init_excluded = {quarantine_dir} if quarantine_dir is not None else None
            selected_qdir = _select_same_fs_quarantine_dir(
                path,
                effective_state_root,
                exclude_dirs=init_excluded,
                forbidden_roots=effective_forbidden_roots,
                has_wildcard_root=effective_wildcard,
            )
            if selected_qdir is None:
                logger.warning(
                    "No writable same-filesystem quarantine directory found for placeholder %s",
                    path,
                )
                return "error"
            effective_quarantine_dir = selected_qdir
    except (OSError, SandboxUnavailableError) as exc:
        logger.warning(
            "Failed to prepare quarantine directory for placeholder %s: %s",
            path,
            exc,
        )
        return "error"

    use_dir_fd = (
        os.name != "nt"
        and os.open in os.supports_dir_fd
        and os.lstat in os.supports_dir_fd
    )
    parent_fd: int | None = None
    quarantine_fd: int | None = None
    entry_name = ""
    quarantine_entry = effective_quarantine_dir
    manifest_path = effective_quarantine_dir / "pending.json"
    claim_created_at = 0.0
    wrote_manifest = False
    attempted_state_pending_claim = False
    wrote_state_pending_claim = False

    def _clear_unused_pending_claim() -> ManifestRemoveStatus:
        if (
            not wrote_manifest
            and not attempted_state_pending_claim
            and not wrote_state_pending_claim
        ):
            return "removed"
        disp_rec = _make_pending_disposal_record(
            path,
            quarantine_entry,
            manifest_path,
            kind="unused_claim",
        )
        try:
            _upsert_pending_disposal(effective_state_root, disp_rec)
        except OSError as exc:
            logger.warning(
                "Failed to record pending disposal for unused claim %s (retaining manifest): %s",
                manifest_path,
                exc,
            )
            return "unlink_error"

        rm_status = _remove_quarantine_manifest_checked(manifest_path)
        if rm_status == "unlink_error":
            with contextlib.suppress(OSError):
                _remove_pending_disposal(effective_state_root, manifest_path)
            return "unlink_error"

        # P14-2: After any attempted write to state_path, ALWAYS reconcile pending_claim directly
        # against disk (never rely solely on whether caller-owned in-memory `state` has the key).
        # If checked readback or save fails, fail closed and keep `pending_disposals.state`.
        state_ok = True
        need_state_reconcile = (
            attempted_state_pending_claim
            or wrote_state_pending_claim
            or (state is not None and "pending_claim" in state)
        )
        if need_state_reconcile:
            if state_path is not None:
                state_ok, _wrote_disk = _reconcile_disposed_pending_claim_locked(
                    state_path,
                    manifest_path,
                    in_memory_state=state,
                )
            elif state is not None:
                state.pop("pending_claim", None)

        if rm_status == "removed" and state_ok:
            try:
                complete_status = _complete_pending_disposal(effective_state_root, manifest_path)
            except OSError as exc:
                logger.warning(
                    "Failed to durably complete unused-claim disposal record %s: %s",
                    manifest_path,
                    exc,
                )
                return "fsync_error"
            if complete_status == "completed_flush_error":
                return "fsync_error"
            return "removed"

        disp_rec["needs_dir_flush"] = rm_status == "fsync_error"
        disp_rec["needs_state_dir_flush"] = not state_ok
        with contextlib.suppress(OSError):
            _upsert_pending_disposal(effective_state_root, disp_rec)
        return "fsync_error"

    def _persist_state_after_postclaim_failure() -> None:
        _record_rollback_failure(state, quarantine_entry)
        if state is not None:
            state.pop("pending_claim", None)
            if state_path is not None:
                with contextlib.suppress(OSError):
                    _save_single_placeholder_state(state_path, state, allow_empty_leases=True)

    def _record_postclaim_disappearance() -> PlaceholderRemoveStatus:
        """Handle post-claim disappearance durably without returning 'not_found' (N2)."""
        _persist_state_after_postclaim_failure()
        disappeared_payload: dict[str, object] = {
            "phase": "disappeared_after_claim",
            "original_path": str(path),
            "quarantine_path": str(quarantine_entry),
            "identity": list(expected_identity),
            "pid": os.getpid(),
            "created_at": claim_created_at,
            "updated_at": time.time(),
        }
        with contextlib.suppress(OSError):
            _write_quarantine_manifest(manifest_path, disappeared_payload)
        logger.warning(
            "Claimed placeholder directory %s disappeared from quarantine path %s "
            "before verification completed; preserving durable tracking state",
            path,
            quarantine_entry,
        )
        return "rollback_failed"

    def _record_postclaim_mismatch(
        detail: str = "post-claim identity or type mismatch",
    ) -> PlaceholderRemoveStatus:
        """Retain claimed entry in quarantine without mutable-name rollback (P8-2/P9-1)."""
        _persist_state_after_postclaim_failure()
        mismatch_payload: dict[str, object] = {
            "phase": "rollback_failed",
            "original_path": str(path),
            "quarantine_path": str(quarantine_entry),
            "identity": list(expected_identity),
            "pid": os.getpid(),
            "created_at": claim_created_at,
            "updated_at": time.time(),
            "error": detail,
        }
        with contextlib.suppress(OSError):
            _write_quarantine_manifest(manifest_path, mismatch_payload)
        logger.warning(
            "Refusing automatic rollback of quarantine entry %s to %s (%s); "
            "retaining in quarantine with durable tracking",
            quarantine_entry,
            path,
            detail,
        )
        return "rollback_failed"

    def _record_postclaim_nonempty() -> PlaceholderRemoveStatus:
        """Retain post-claim non-empty entry without mutable-name rollback (P9-1)."""
        return _record_postclaim_mismatch(
            "post-claim directory non-empty; retained in quarantine "
            "without automatic mutable-name rollback"
        )

    def _record_postclaim_inspection_error(exc: BaseException | str) -> PlaceholderRemoveStatus:
        """Refuse rollback on post-claim inspection error; retain tracking (P8-2/P9-1)."""
        _persist_state_after_postclaim_failure()
        err_payload: dict[str, object] = {
            "phase": "rollback_failed",
            "original_path": str(path),
            "quarantine_path": str(quarantine_entry),
            "identity": list(expected_identity),
            "pid": os.getpid(),
            "created_at": claim_created_at,
            "updated_at": time.time(),
            "error": f"post-claim inspection error: {exc}",
        }
        with contextlib.suppress(OSError):
            _write_quarantine_manifest(manifest_path, err_payload)
        logger.warning(
            "Failed to inspect claimed placeholder directory %s at %s (%s); "
            "retaining in quarantine and preserving durable tracking",
            path,
            quarantine_entry,
            exc,
        )
        return "rollback_failed"

    try:
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        qdir_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
        if use_dir_fd:
            try:
                parent_fd = os.open(str(path.parent), dir_flags)
            except FileNotFoundError:
                return "not_found"
            except OSError as exc:
                logger.warning(
                    "Failed to open parent directory for placeholder %s: %s",
                    path,
                    exc,
                )
                return "error"

        # 4. Mandatory durable root registration + write-ahead claim intent BEFORE
        #    _rename_noreplace, with automatic same-fs EXDEV fallback (N1/N3/P8-3/P8-6/P9-3).
        excluded_qdirs: set[Path] = set()
        claimed = False
        for _attempt in range(3):
            if state_root is not None or quarantine_dir is None or _attempt > 0:
                try:
                    _register_quarantine_root(effective_state_root, effective_quarantine_dir)
                except OSError as exc:
                    logger.warning(
                        "Failed to durably register quarantine root %s in %s for %s: %s",
                        effective_quarantine_dir,
                        effective_state_root,
                        path,
                        exc,
                    )
                    return "error"

            entry_name = f"reap-{os.getpid()}-{uuid4().hex}"
            quarantine_entry = effective_quarantine_dir / entry_name
            manifest_path = effective_quarantine_dir / f"{entry_name}.json"
            claim_created_at = time.time()

            pending_payload: dict[str, object] = {
                "phase": "pending_claim",
                "original_path": str(path),
                "quarantine_path": str(quarantine_entry),
                "identity": list(expected_identity),
                "pid": os.getpid(),
                "created_at": claim_created_at,
            }
            wrote_manifest = False
            attempted_state_pending_claim = False
            wrote_state_pending_claim = False
            try:
                _write_quarantine_manifest(manifest_path, pending_payload)
                wrote_manifest = True
                if state is not None:
                    pc_payload: dict[str, str] = {
                        "quarantine_path": str(quarantine_entry),
                        "manifest_path": str(manifest_path),
                    }
                    if state_path is not None:
                        candidate_state = {**state, "pending_claim": pc_payload}
                        attempted_state_pending_claim = True
                        _save_single_placeholder_state(
                            state_path,
                            candidate_state,
                            allow_empty_leases=True,
                        )
                    state["pending_claim"] = pc_payload
                    wrote_state_pending_claim = True
            except OSError as exc:
                if state is not None and state_path is not None and attempted_state_pending_claim:
                    disk_status, disk_state = _load_single_placeholder_state_checked(state_path)
                    if (
                        disk_status == "ok"
                        and disk_state is not None
                        and isinstance(disk_state.get("pending_claim"), dict)
                    ):
                        state["pending_claim"] = disk_state["pending_claim"]
                        wrote_state_pending_claim = True
                logger.warning(
                    "Failed to write pending_claim intent for placeholder %s at %s: %s",
                    path,
                    manifest_path,
                    exc,
                )
                _clear_unused_pending_claim()
                return "error"

            if _after_write_ahead_hook is not None:
                _after_write_ahead_hook(manifest_path, quarantine_entry)

            if use_dir_fd:
                try:
                    quarantine_fd = os.open(str(effective_quarantine_dir), qdir_flags)
                except OSError as exc:
                    logger.warning(
                        "Failed to open quarantine directory %s for placeholder %s: %s",
                        effective_quarantine_dir,
                        path,
                        exc,
                    )
                    _clear_unused_pending_claim()
                    return "error"

            try:
                if use_dir_fd:
                    _rename_noreplace(
                        Path(path.name),
                        Path(entry_name),
                        src_dir_fd=parent_fd,
                        dst_dir_fd=quarantine_fd,
                    )
                else:
                    _rename_noreplace(path, quarantine_entry)
                claimed = True
                break
            except FileNotFoundError:
                if _clear_unused_pending_claim() != "removed":
                    return "error"
                return "not_found"
            except OSError as exc:
                clear_status = _clear_unused_pending_claim()
                if quarantine_fd is not None:
                    with contextlib.suppress(OSError):
                        os.close(quarantine_fd)
                    quarantine_fd = None
                if clear_status != "removed":
                    return "error"
                if exc.errno == errno.EXDEV:
                    excluded_qdirs.add(effective_quarantine_dir)
                    fallback_qdir = _select_same_fs_quarantine_dir(
                        path,
                        effective_state_root,
                        exclude_dirs=excluded_qdirs,
                        forbidden_roots=effective_forbidden_roots,
                        has_wildcard_root=effective_wildcard,
                    )
                    if fallback_qdir is not None:
                        effective_quarantine_dir = fallback_qdir
                        continue
                logger.warning(
                    "Failed to quarantine temporary read-only placeholder directory %s: %s",
                    path,
                    exc,
                )
                return "error"

        if not claimed:
            return "error"

        if _after_claim_hook is not None:
            _after_claim_hook(manifest_path, quarantine_entry)

        # 5. Immediately verify claimed identity and emptiness (N2 / P8-2 / P9-1: NEVER perform
        #    automatic mutable-name rollback into workspace; retain post-claim non-empty or
        #    mismatched entries as phase="rollback_failed" for offline inspection).
        if use_dir_fd:
            entry_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
            try:
                entry_fd = os.open(entry_name, entry_flags, dir_fd=quarantine_fd)
            except FileNotFoundError:
                return _record_postclaim_disappearance()
            except OSError as exc:
                if exc.errno in (errno.ENOTDIR, errno.ELOOP):
                    return _record_postclaim_mismatch()
                return _record_postclaim_inspection_error(exc)

            try:
                claimed_st = os.fstat(entry_fd)
                if (
                    not stat.S_ISDIR(claimed_st.st_mode)
                    or [int(claimed_st.st_dev), int(claimed_st.st_ino)] != expected_identity
                ):
                    claimed_ok = False
                    is_nonempty = False
                else:
                    claimed_ok = True
                    if os.listdir in os.supports_fd:
                        is_nonempty = bool(os.listdir(entry_fd))
                    else:
                        with os.scandir(quarantine_entry) as entries:
                            is_nonempty = any(True for _ in entries)
            except FileNotFoundError:
                return _record_postclaim_disappearance()
            except NotADirectoryError:
                return _record_postclaim_mismatch()
            except OSError as exc:
                return _record_postclaim_inspection_error(exc)
            finally:
                with contextlib.suppress(OSError):
                    os.close(entry_fd)

            if not claimed_ok:
                return _record_postclaim_mismatch()
        else:
            claimed_status, claimed_identity = _query_dir_identity_checked(quarantine_entry)
            if claimed_status == "missing":
                return _record_postclaim_disappearance()
            if claimed_status == "error":
                return _record_postclaim_inspection_error("identity query error")
            if claimed_status == "not_dir_or_reparse" or claimed_identity != expected_identity:
                return _record_postclaim_mismatch()

            try:
                with os.scandir(quarantine_entry) as entries:
                    is_nonempty = any(True for _ in entries)
            except FileNotFoundError:
                return _record_postclaim_disappearance()
            except NotADirectoryError:
                return _record_postclaim_mismatch()
            except OSError as exc:
                return _record_postclaim_inspection_error(exc)

        # 6. Optional deterministic fault-injection hook right after post-claim verification.
        if _after_postclaim_hook is not None:
            _after_postclaim_hook(quarantine_entry)

        if is_nonempty:
            return _record_postclaim_nonempty()

        # 7. Never call rmdir() on the mutable quarantine entry during automated cleanup; promote
        #    the write-ahead manifest atomically to phase="verified_quarantined" (V2 + N1).
        verified_payload: dict[str, object] = {
            "phase": "verified_quarantined",
            "original_path": str(path),
            "quarantine_path": str(quarantine_entry),
            "identity": list(expected_identity),
            "pid": os.getpid(),
            "created_at": claim_created_at,
            "verified_at": time.time(),
        }
        try:
            _write_quarantine_manifest(manifest_path, verified_payload)
        except OSError as exc:
            logger.warning(
                "Failed to finalize quarantine metadata for placeholder %s at %s: %s",
                path,
                quarantine_entry,
                exc,
            )
            _record_rollback_failure(state, quarantine_entry)
            return "error"

        if state is not None:
            state.pop("pending_claim", None)

        if _after_manifest_verified_hook is not None:
            _after_manifest_verified_hook(manifest_path, quarantine_entry)
        return "quarantined"
    finally:
        if quarantine_fd is not None:
            with contextlib.suppress(OSError):
                os.close(quarantine_fd)
        if parent_fd is not None:
            with contextlib.suppress(OSError):
                os.close(parent_fd)


def _validate_quarantine_root_dir(
    qdir: Path,
    expected_uid: int | None,
) -> tuple[Literal["ok", "skip", "error"], Path | None, os.stat_result | None]:
    """Validate that ``qdir`` is a regular, private ``0o700``, uid-owned directory (P8-4)."""
    try:
        reparse_kind = _inspect_reparse_point(qdir)
    except SandboxUnavailableError as exc:
        logger.warning("Failed to inspect quarantine root %s: %s", qdir, exc)
        return ("error", None, None)
    if reparse_kind == "missing":
        return ("skip", None, None)
    if reparse_kind == "reparse":
        logger.warning("Refusing symlink/reparse quarantine root %s", qdir)
        return ("error", None, None)

    try:
        qdir_st = os.lstat(qdir)
    except (FileNotFoundError, NotADirectoryError):
        return ("skip", None, None)
    except OSError as exc:
        logger.warning("Failed to lstat quarantine root %s: %s", qdir, exc)
        return ("error", None, None)

    if stat.S_ISLNK(qdir_st.st_mode) or not stat.S_ISDIR(qdir_st.st_mode):
        logger.warning("Refusing non-directory quarantine root %s", qdir)
        return ("error", None, None)

    if expected_uid is not None and (
        qdir_st.st_uid != expected_uid or (qdir_st.st_mode & 0o077) != 0
    ):
        logger.warning(
            "Refusing non-private quarantine directory %s (uid=%s, mode=%s)",
            qdir,
            qdir_st.st_uid,
            oct(qdir_st.st_mode & 0o777),
        )
        return ("error", None, None)

    try:
        resolved_qdir = qdir.resolve()
        if _inspect_reparse_point(resolved_qdir) != "regular":
            return ("error", None, None)
    except (OSError, ValueError, SandboxUnavailableError) as exc:
        logger.warning("Failed to resolve quarantine root %s: %s", qdir, exc)
        return ("error", None, None)

    return ("ok", resolved_qdir, qdir_st)


def _is_clean_normalized_abs_path(
    raw_str: str,
    *,
    path_cls: type[Path] = Path,
) -> Path | None:
    """Return ``path_cls(raw_str)`` iff ``raw_str`` is absolute with no NUL, ``.`` or ``..``."""
    if not raw_str or "\x00" in raw_str:
        return None
    sep_norm = (
        raw_str.replace("\\", "/") if (os.name == "nt" or sys.platform == "win32") else raw_str
    )
    raw_segments = [seg for seg in sep_norm.split("/") if seg]
    if any(seg in (".", "..") for seg in raw_segments):
        return None
    candidate = path_cls(raw_str)
    if not candidate.is_absolute() or not candidate.name or candidate == candidate.parent:
        return None
    if _normalize_lexical_absolute_path(candidate) != candidate:
        return None
    return candidate


def _validate_manifest_paths_and_containment(
    manifest_path: Path,
    resolved_qdir: Path,
    manifest: dict[str, object],
) -> tuple[bool, Path | None, Path | None]:
    """Verify manifest paths are normalized absolute and ``qpath`` is owned by ``resolved_qdir``."""
    if manifest_path.suffix != ".json" or not manifest_path.stem:
        return (False, None, None)
    try:
        if _inspect_reparse_point(manifest_path) != "regular":
            return (False, None, None)
        if _path_dedup_key(manifest_path.parent.resolve()) != _path_dedup_key(resolved_qdir):
            return (False, None, None)
    except (OSError, ValueError, SandboxUnavailableError):
        return (False, None, None)

    orig_raw = manifest.get("original_path")
    qpath_raw = manifest.get("quarantine_path")
    if not isinstance(orig_raw, str) or not isinstance(qpath_raw, str):
        return (False, None, None)
    path_cls = type(manifest_path)
    orig_path = _is_clean_normalized_abs_path(orig_raw, path_cls=path_cls)
    qpath = _is_clean_normalized_abs_path(qpath_raw, path_cls=path_cls)
    if orig_path is None or qpath is None:
        return (False, None, None)

    if qpath.name != manifest_path.stem:
        return (False, None, None)

    try:
        if _inspect_reparse_point(qpath.parent) != "regular":
            return (False, None, None)
        resolved_qparent = qpath.parent.resolve()
    except (OSError, ValueError, SandboxUnavailableError):
        return (False, None, None)
    if _path_dedup_key(resolved_qparent) != _path_dedup_key(resolved_qdir):
        return (False, None, None)

    return (True, orig_path, qpath)


def _is_strict_subpath_of_any_root(candidate: Path, root_forms: Sequence[Path]) -> bool:
    """Return True iff ``candidate`` and its non-symlink ancestry lie strictly in ``root_forms``."""
    if not root_forms or not candidate.is_absolute() or not candidate.name:
        return False
    root_keys = {_path_dedup_key(froot) for froot in root_forms}
    try:
        resolved_parent = candidate.parent.resolve()
    except (OSError, ValueError):
        return False
    resolved_cand = resolved_parent / candidate.name
    if not any(bool(_relative_parts_if_subpath(resolved_cand, froot)) for froot in root_forms):
        return False

    cur = candidate.parent
    visited: set[str] = set()
    while True:
        cur_key = _path_dedup_key(cur)
        if cur_key in visited:
            return False
        visited.add(cur_key)
        if cur_key in root_keys:
            return True
        try:
            if _inspect_reparse_point(cur) == "reparse":
                return False
            res_cur = cur.resolve()
        except (OSError, ValueError, SandboxUnavailableError):
            return False
        if _path_dedup_key(res_cur) in root_keys:
            return True
        if cur.parent == cur:
            return False
        cur = cur.parent


def _authorize_manifest_original_path(
    effective_state_root: Path,
    manifest_path: Path,
    orig_path: Path,
    qpath: Path,
    expected_id: list[int],
) -> bool:
    """Verify ``orig_path`` is backed by a matching managed lease state & persisted roots (P9-2)."""
    candidate_paths: list[Path] = [orig_path]
    with contextlib.suppress(OSError, ValueError):
        resolved_orig = orig_path.resolve()
        if _path_dedup_key(resolved_orig) != _path_dedup_key(orig_path):
            candidate_paths.append(resolved_orig)

    manifest_key = _path_dedup_key(manifest_path)
    qpath_key = _path_dedup_key(qpath)
    orig_keys = {_path_dedup_key(cand) for cand in candidate_paths}

    for cand in candidate_paths:
        _, state_path = _placeholder_state_files(effective_state_root, cand)
        try:
            if _inspect_reparse_point(state_path) != "regular":
                continue
        except SandboxUnavailableError:
            return False
        lease_state = _load_single_placeholder_state(state_path)
        if lease_state is None or lease_state.get("managed") is not True:
            continue

        raw_state_path = lease_state.get("path")
        if not isinstance(raw_state_path, str) or not raw_state_path:
            continue
        state_target_keys = {_path_dedup_key(Path(raw_state_path))}
        with contextlib.suppress(OSError, ValueError):
            state_target_keys.add(_path_dedup_key(Path(raw_state_path).resolve()))
        if not (state_target_keys & orig_keys):
            continue

        id_matches = lease_state.get("identity") == expected_id
        claim_matches = False
        raw_pc = lease_state.get("pending_claim")
        if isinstance(raw_pc, dict):
            pc_mpath = raw_pc.get("manifest_path")
            pc_qpath = raw_pc.get("quarantine_path")
            if (
                isinstance(pc_mpath, str)
                and _path_dedup_key(Path(pc_mpath)) == manifest_key
            ) or (
                isinstance(pc_qpath, str)
                and _path_dedup_key(Path(pc_qpath)) == qpath_key
            ):
                claim_matches = True
        raw_graveyards = lease_state.get("quarantined_graveyards")
        if isinstance(raw_graveyards, list) and any(
            isinstance(g, str) and _path_dedup_key(Path(g)) == qpath_key
            for g in raw_graveyards
        ):
            claim_matches = True

        if not (id_matches or claim_matches):
            continue

        if _extract_state_wildcard_writable(lease_state):
            return False
        persisted_roots = _extract_state_forbidden_roots(lease_state)
        if not persisted_roots:
            return False
        root_forms = _build_forbidden_root_forms(persisted_roots)
        return _is_strict_subpath_of_any_root(orig_path, root_forms)

    return False


def _inspect_quarantine_entry_via_dir_fd(
    qdir_fd: int,
    entry_name: str,
    qpath: Path,
    expected_id: list[int],
) -> tuple[DirIdentityStatus, list[int] | None, bool | None]:
    """Inspect ``entry_name`` relative to ``qdir_fd`` for identity and emptiness (P8-2/P8-4)."""
    try:
        lst = os.lstat(entry_name, dir_fd=qdir_fd)
    except (FileNotFoundError, NotADirectoryError):
        return ("missing", None, None)
    except OSError:
        return ("error", None, None)

    if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
        return ("not_dir_or_reparse", None, None)

    nofollow_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    entry_fd: int | None = None
    try:
        entry_fd = os.open(entry_name, nofollow_flags, dir_fd=qdir_fd)
        entry_st = os.fstat(entry_fd)
        if not stat.S_ISDIR(entry_st.st_mode):
            return ("not_dir_or_reparse", None, None)
        actual_id = [int(entry_st.st_dev), int(entry_st.st_ino)]
        if actual_id != expected_id:
            return ("ok", actual_id, None)
        if os.listdir in os.supports_fd:
            is_nonempty = bool(os.listdir(entry_fd))
        else:
            with os.scandir(qpath) as entries:
                is_nonempty = any(True for _ in entries)
        return ("ok", actual_id, is_nonempty)
    except FileNotFoundError:
        return ("missing", None, None)
    except NotADirectoryError:
        return ("not_dir_or_reparse", None, None)
    except OSError as exc:
        if exc.errno in (errno.ENOTDIR, errno.ELOOP):
            return ("not_dir_or_reparse", None, None)
        return ("error", None, None)
    finally:
        if entry_fd is not None:
            with contextlib.suppress(OSError):
                os.close(entry_fd)


def recover_quarantined_placeholders(state_root: Path | None = None) -> dict[str, int]:
    """Reconcile staged quarantine manifests across default and same-fs roots (N1/N3/P8/P9).

    For every validated manifest whose owning ``pid`` is no longer alive:
    - ``pending_claim``:
      - Requires ``original_path`` to match an authorized managed lease state with confirmed
        non-empty concrete ``forbidden_roots`` (rejecting malformed fields, legacy states without
        ``forbidden_roots``, and wildcard-writable states) before any state transition (P9-2/P10-2).
      - If ``quarantine_path`` is missing, deletes the stale manifest ONLY when ``original_path``
        still exists with matching ``identity`` (pre-claim crash); otherwise promotes the manifest
        durably to ``disappeared_after_claim`` (P8-1).
      - If ``quarantine_path`` exists with matching ``identity`` and is empty, promotes atomically
        to ``verified_quarantined`` (and irrevocably disposes via handle-based delete on Windows).
      - If ``quarantine_path`` exists and is non-empty, or has a mismatched identity or
        type/reparse, NEVER moves it back into ``original_path``; promotes durably to
        ``rollback_failed`` for offline operator inspection (P8-2/P9-1).
    - ``verified_quarantined``: irrevocably disposes via handle-based delete on Windows; on POSIX
      leaves conservatively quarantined until offline ``prune_quarantined_placeholders()``.
    - ``rollback_failed`` / ``disappeared_after_claim``: retained durably for inspection.
    """
    report: dict[str, int] = {
        "scanned": 0,
        "promoted": 0,
        "rolled_back": 0,
        "disposed": 0,
        "cleaned_stale_pending": 0,
        "retained_quarantined": 0,
        "retained_failed": 0,
        "skipped_alive": 0,
        "errors": 0,
    }
    try:
        effective_state_root = _resolve_placeholder_state_root(state_root)
    except SandboxUnavailableError:
        report["errors"] += 1
        return report

    use_dir_fd = (
        os.name != "nt"
        and os.open in os.supports_dir_fd
        and os.lstat in os.supports_dir_fd
    )
    nofollow_dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    disposals_to_finalize: list[tuple[dict[str, object], ManifestRemoveStatus, bool]] = []
    failed_claims: list[tuple[Path, Path, Path, list[int]]] = []

    lock_path = effective_state_root / _QUARANTINE_RECOVERY_LOCK_FILENAME
    try:
        with _placeholder_lock(lock_path):
            _collect_retryable_pending_disposals_locked(
                effective_state_root,
                report,
                disposals_to_finalize,
            )
            qroots, registry_failed = _list_quarantine_roots_checked(effective_state_root)
            if registry_failed:
                logger.warning(
                    "Failed to load quarantine roots registry in %s; "
                    "non-default quarantine roots may be unreachable",
                    effective_state_root,
                )
                report["errors"] += 1
            getuid = getattr(os, "getuid", None)
            expected_uid = int(getuid()) if (os.name != "nt" and callable(getuid)) else None

            for qdir in qroots:
                root_status, resolved_qdir, qdir_st = _validate_quarantine_root_dir(
                    qdir, expected_uid
                )
                if root_status == "skip":
                    continue
                if root_status == "error" or resolved_qdir is None or qdir_st is None:
                    report["errors"] += 1
                    continue

                _reconcile_stale_temp_files(qdir)

                qdir_fd: int | None = None
                try:
                    if use_dir_fd:
                        try:
                            qdir_fd = os.open(str(qdir), nofollow_dir_flags)
                            fd_qst = os.fstat(qdir_fd)
                            if (
                                not stat.S_ISDIR(fd_qst.st_mode)
                                or [int(fd_qst.st_dev), int(fd_qst.st_ino)]
                                != [int(qdir_st.st_dev), int(qdir_st.st_ino)]
                                or (
                                    expected_uid is not None
                                    and (
                                        fd_qst.st_uid != expected_uid
                                        or (fd_qst.st_mode & 0o077) != 0
                                    )
                                )
                            ):
                                report["errors"] += 1
                                continue
                        except OSError:
                            report["errors"] += 1
                            continue

                    try:
                        manifest_files = sorted(qdir.glob("*.json"))
                    except OSError:
                        report["errors"] += 1
                        continue

                    for manifest_path in manifest_files:
                        load_status, manifest = _load_quarantine_manifest_checked(manifest_path)
                        if load_status == "missing":
                            continue
                        if load_status in ("invalid", "error") or manifest is None:
                            report["errors"] += 1
                            continue
                        report["scanned"] += 1

                        valid_paths, orig_path, qpath = _validate_manifest_paths_and_containment(
                            manifest_path,
                            resolved_qdir,
                            manifest,
                        )
                        if not valid_paths or orig_path is None or qpath is None:
                            report["errors"] += 1
                            continue

                        raw_pid = manifest.get("pid")
                        if isinstance(raw_pid, int) and _is_pid_alive(raw_pid):
                            report["skipped_alive"] += 1
                            continue

                        phase = str(manifest.get("phase", "verified_quarantined"))
                        raw_id = manifest["identity"]
                        assert isinstance(raw_id, list)
                        expected_id = [int(raw_id[0]), int(raw_id[1])]

                        if phase == "pending_claim":
                            if not _authorize_manifest_original_path(
                                effective_state_root,
                                manifest_path,
                                orig_path,
                                qpath,
                                expected_id,
                            ):
                                logger.warning(
                                    "Refusing pending_claim recovery for %s: original_path %s "
                                    "lacks authorized managed lease state in %s",
                                    manifest_path,
                                    orig_path,
                                    effective_state_root,
                                )
                                report["errors"] += 1
                                continue

                            is_nonempty: bool | None = None
                            if use_dir_fd and qdir_fd is not None:
                                id_status, actual_id, is_nonempty = (
                                    _inspect_quarantine_entry_via_dir_fd(
                                        qdir_fd,
                                        qpath.name,
                                        qpath,
                                        expected_id,
                                    )
                                )
                            else:
                                id_status, actual_id = _query_dir_identity_checked(qpath)

                            if id_status == "missing":
                                orig_status, orig_id = _query_dir_identity_checked(orig_path)
                                if orig_status == "ok" and orig_id == expected_id:
                                    _begin_manifest_disposal_locked(
                                        effective_state_root,
                                        orig_path,
                                        qpath,
                                        manifest_path,
                                        kind="cleaned_stale_pending",
                                        entry_removed=False,
                                        report=report,
                                        disposals_to_finalize=disposals_to_finalize,
                                    )
                                elif orig_status == "error":
                                    report["errors"] += 1
                                else:
                                    manifest["phase"] = "disappeared_after_claim"
                                    manifest["updated_at"] = time.time()
                                    try:
                                        _write_quarantine_manifest(manifest_path, manifest)
                                    except OSError:
                                        report["errors"] += 1
                                    else:
                                        failed_claims.append(
                                            (orig_path, qpath, manifest_path, expected_id)
                                        )
                                        report["retained_failed"] += 1
                                continue

                            if id_status == "error":
                                report["errors"] += 1
                                continue

                            if id_status == "not_dir_or_reparse" or actual_id != expected_id:
                                # P8-2: NEVER move an unverified / mismatched entry into workspace!
                                manifest["phase"] = "rollback_failed"
                                manifest["error"] = "post-claim identity or type mismatch"
                                manifest["updated_at"] = time.time()
                                try:
                                    _write_quarantine_manifest(manifest_path, manifest)
                                except OSError:
                                    report["errors"] += 1
                                else:
                                    failed_claims.append(
                                        (orig_path, qpath, manifest_path, expected_id)
                                    )
                                    report["retained_failed"] += 1
                                continue

                            if is_nonempty is None:
                                try:
                                    with os.scandir(qpath) as entries:
                                        is_nonempty = any(True for _ in entries)
                                except FileNotFoundError:
                                    manifest["phase"] = "disappeared_after_claim"
                                    manifest["updated_at"] = time.time()
                                    try:
                                        _write_quarantine_manifest(manifest_path, manifest)
                                    except OSError:
                                        report["errors"] += 1
                                    else:
                                        failed_claims.append(
                                            (orig_path, qpath, manifest_path, expected_id)
                                        )
                                        report["retained_failed"] += 1
                                    continue
                                except NotADirectoryError:
                                    manifest["phase"] = "rollback_failed"
                                    manifest["error"] = "post-claim identity or type mismatch"
                                    manifest["updated_at"] = time.time()
                                    try:
                                        _write_quarantine_manifest(manifest_path, manifest)
                                    except OSError:
                                        report["errors"] += 1
                                    else:
                                        failed_claims.append(
                                            (orig_path, qpath, manifest_path, expected_id)
                                        )
                                        report["retained_failed"] += 1
                                    continue
                                except OSError:
                                    report["errors"] += 1
                                    continue

                            if is_nonempty:
                                # P9-1: NEVER perform automatic mutable-name rollback into
                                # original_path; retain durably as rollback_failed!
                                manifest["phase"] = "rollback_failed"
                                manifest["error"] = (
                                    "post-claim directory non-empty; retained in quarantine "
                                    "without automatic mutable-name rollback"
                                )
                                manifest["updated_at"] = time.time()
                                try:
                                    _write_quarantine_manifest(manifest_path, manifest)
                                except OSError:
                                    report["errors"] += 1
                                else:
                                    failed_claims.append(
                                        (orig_path, qpath, manifest_path, expected_id)
                                    )
                                    report["retained_failed"] += 1
                                continue

                            # Verified empty & matching identity: promote atomically.
                            manifest["phase"] = "verified_quarantined"
                            manifest["verified_at"] = time.time()
                            try:
                                _write_quarantine_manifest(manifest_path, manifest)
                            except OSError:
                                report["errors"] += 1
                                continue
                            report["promoted"] += 1

                            if os.name == "nt":
                                win_status = _try_remove_managed_placeholder_windows(
                                    qpath,
                                    expected_id,
                                )
                                if win_status in ("removed", "not_found"):
                                    _begin_manifest_disposal_locked(
                                        effective_state_root,
                                        orig_path,
                                        qpath,
                                        manifest_path,
                                        kind="disposed",
                                        entry_removed=(win_status == "removed"),
                                        report=report,
                                        disposals_to_finalize=disposals_to_finalize,
                                    )
                                else:
                                    report["retained_quarantined"] += 1
                            else:
                                report["retained_quarantined"] += 1
                            continue

                        if phase == "verified_quarantined":
                            if os.name == "nt":
                                win_status = _try_remove_managed_placeholder_windows(
                                    qpath,
                                    expected_id,
                                )
                                if win_status in ("removed", "not_found"):
                                    _begin_manifest_disposal_locked(
                                        effective_state_root,
                                        orig_path,
                                        qpath,
                                        manifest_path,
                                        kind="disposed",
                                        entry_removed=(win_status == "removed"),
                                        report=report,
                                        disposals_to_finalize=disposals_to_finalize,
                                    )
                                else:
                                    report["retained_quarantined"] += 1
                            else:
                                # POSIX: never run check-then-rmdir during automatic sweeps.
                                report["retained_quarantined"] += 1
                            continue

                        # rollback_failed / disappeared_after_claim / unknown: retain durably.
                        report["retained_failed"] += 1
                finally:
                    if qdir_fd is not None:
                        with contextlib.suppress(OSError):
                            os.close(qdir_fd)
    except OSError as exc:
        logger.warning("Failed to run quarantine recovery in %s: %s", effective_state_root, exc)
        report["errors"] += 1

    for orig_p, qpath_p, man_p, exp_id in failed_claims:
        _sync_retained_failed_claim_in_state(effective_state_root, orig_p, qpath_p, man_p, exp_id)
    _finalize_pending_disposals(
        effective_state_root,
        disposals_to_finalize,
        report,
        mode="recover",
    )
    report["errors"] += _audit_placeholder_lease_states(effective_state_root)

    return report


def prune_quarantined_placeholders(
    state_root: Path | None = None,
    *,
    min_age_seconds: float = 0.0,
    allow_posix_rmdir: bool = False,
) -> dict[str, int]:
    """Offline maintenance consumer to prune ``verified_quarantined`` entries (N1/P8-4/P8-5).

    - Only processes validated manifests in ``phase == "verified_quarantined"`` older than
      ``min_age_seconds`` whose ``quarantine_path`` is a direct child matching ``<manifest_stem>``
      inside a verified non-symlink, private ``0o700``, uid-owned quarantine root.
    - On Windows, handle-bound deletion via ``SetFileInformationByHandle`` without
      ``FILE_SHARE_DELETE`` is kernel-atomic and always safe.
    - Because POSIX (``Linux``/``macOS``) provides no kernel ``frmdir(fd)`` syscall, calling
      ``os.rmdir(name, dir_fd=qdir_fd)`` after ``fstat(entry_fd)`` + ``close(entry_fd)`` cannot
      prevent a concurrent same-UID process from swapping ``name`` inside ``qdir`` between
      ``close`` and ``rmdir``. Therefore ``allow_posix_rmdir`` defaults to ``False`` (retaining
      POSIX quarantine entries safely and incrementing ``skipped_policy``).
    - Passing ``allow_posix_rmdir=True`` is strictly an **offline operator maintenance action**
      that MUST only be run during a maintenance pause when no untrusted or concurrent same-UID
      writers are active.
    """
    report: dict[str, int] = {
        "scanned": 0,
        "pruned": 0,
        "skipped_phase": 0,
        "skipped_age": 0,
        "skipped_mismatch": 0,
        "skipped_not_empty": 0,
        "skipped_policy": 0,
        "errors": 0,
    }
    try:
        effective_state_root = _resolve_placeholder_state_root(state_root)
    except SandboxUnavailableError:
        report["errors"] += 1
        return report

    disposals_to_finalize: list[tuple[dict[str, object], ManifestRemoveStatus, bool]] = []
    lock_path = effective_state_root / _QUARANTINE_RECOVERY_LOCK_FILENAME
    now = time.time()
    try:
        with _placeholder_lock(lock_path):
            _collect_retryable_pending_disposals_locked(
                effective_state_root,
                report,
                disposals_to_finalize,
            )
            qroots, registry_failed = _list_quarantine_roots_checked(effective_state_root)
            if registry_failed:
                logger.warning(
                    "Failed to load quarantine roots registry in %s; "
                    "non-default quarantine roots may be unreachable",
                    effective_state_root,
                )
                report["errors"] += 1
            getuid = getattr(os, "getuid", None)
            expected_uid = int(getuid()) if (os.name != "nt" and callable(getuid)) else None

            for qdir in qroots:
                root_status, resolved_qdir, qdir_st = _validate_quarantine_root_dir(
                    qdir, expected_uid
                )
                if root_status == "skip":
                    continue
                if root_status == "error" or resolved_qdir is None or qdir_st is None:
                    report["errors"] += 1
                    continue

                _reconcile_stale_temp_files(qdir)

                try:
                    manifest_files = sorted(qdir.glob("*.json"))
                except OSError:
                    report["errors"] += 1
                    continue

                for manifest_path in manifest_files:
                    load_status, manifest = _load_quarantine_manifest_checked(manifest_path)
                    if load_status == "missing":
                        continue
                    if load_status in ("invalid", "error") or manifest is None:
                        report["errors"] += 1
                        continue
                    report["scanned"] += 1

                    # P8-4: Validate containment and stem relation BEFORE any phase logic!
                    valid_paths, orig_path, qpath = _validate_manifest_paths_and_containment(
                        manifest_path,
                        resolved_qdir,
                        manifest,
                    )
                    if not valid_paths or orig_path is None or qpath is None:
                        report["skipped_mismatch"] += 1
                        continue

                    if manifest.get("phase") != "verified_quarantined":
                        report["skipped_phase"] += 1
                        continue

                    ts = manifest.get("verified_at") or manifest.get("created_at")
                    if not isinstance(ts, (int, float)):
                        try:
                            ts = manifest_path.stat().st_mtime
                        except OSError:
                            ts = now
                    if min_age_seconds > 0.0 and (now - float(ts)) < min_age_seconds:
                        report["skipped_age"] += 1
                        continue

                    raw_id = manifest["identity"]
                    assert isinstance(raw_id, list)
                    expected_id = [int(raw_id[0]), int(raw_id[1])]

                    if os.name == "nt":
                        win_status = _try_remove_managed_placeholder_windows(qpath, expected_id)
                        if win_status in ("removed", "not_found"):
                            _begin_manifest_disposal_locked(
                                effective_state_root,
                                orig_path,
                                qpath,
                                manifest_path,
                                kind="pruned",
                                entry_removed=(win_status == "removed"),
                                report=report,
                                disposals_to_finalize=disposals_to_finalize,
                            )
                        elif win_status == "replaced":
                            report["skipped_mismatch"] += 1
                        elif win_status == "not_empty":
                            report["skipped_not_empty"] += 1
                        else:
                            report["errors"] += 1
                        continue

                    if not allow_posix_rmdir:
                        report["skipped_policy"] += 1
                        continue

                    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                    nofollow_flags = dir_flags | getattr(os, "O_NOFOLLOW", 0)
                    qdir_fd: int | None = None
                    entry_fd: int | None = None
                    try:
                        qdir_fd = os.open(str(qdir), nofollow_flags)
                        fd_qst = os.fstat(qdir_fd)
                        if (
                            not stat.S_ISDIR(fd_qst.st_mode)
                            or [int(fd_qst.st_dev), int(fd_qst.st_ino)]
                            != [int(qdir_st.st_dev), int(qdir_st.st_ino)]
                            or (
                                expected_uid is not None
                                and (
                                    fd_qst.st_uid != expected_uid
                                    or (fd_qst.st_mode & 0o077) != 0
                                )
                            )
                        ):
                            report["errors"] += 1
                            continue
                        try:
                            entry_fd = os.open(qpath.name, nofollow_flags, dir_fd=qdir_fd)
                        except FileNotFoundError:
                            _begin_manifest_disposal_locked(
                                effective_state_root,
                                orig_path,
                                qpath,
                                manifest_path,
                                kind="pruned",
                                entry_removed=False,
                                report=report,
                                disposals_to_finalize=disposals_to_finalize,
                            )
                            continue
                        except OSError as exc:
                            if exc.errno in (errno.ENOTDIR, errno.ELOOP):
                                report["skipped_mismatch"] += 1
                            else:
                                report["errors"] += 1
                            continue

                        entry_st = os.fstat(entry_fd)
                        if (
                            not stat.S_ISDIR(entry_st.st_mode)
                            or [int(entry_st.st_dev), int(entry_st.st_ino)] != expected_id
                        ):
                            report["skipped_mismatch"] += 1
                            continue

                        if os.listdir in os.supports_fd:
                            is_nonempty = bool(os.listdir(entry_fd))
                        else:
                            with os.scandir(qpath) as entries:
                                is_nonempty = any(True for _ in entries)
                        if is_nonempty:
                            report["skipped_not_empty"] += 1
                            continue

                        os.close(entry_fd)
                        entry_fd = None

                        entry_deleted = True
                        try:
                            if os.rmdir in os.supports_dir_fd:
                                os.rmdir(qpath.name, dir_fd=qdir_fd)
                            else:
                                os.rmdir(qpath)
                        except FileNotFoundError:
                            entry_deleted = False
                        except OSError as exc:
                            if _is_dir_not_empty_error(exc):
                                report["skipped_not_empty"] += 1
                            else:
                                report["errors"] += 1
                            continue

                        _begin_manifest_disposal_locked(
                            effective_state_root,
                            orig_path,
                            qpath,
                            manifest_path,
                            kind="pruned",
                            entry_removed=entry_deleted,
                            report=report,
                            disposals_to_finalize=disposals_to_finalize,
                        )
                    except OSError:
                        report["errors"] += 1
                    finally:
                        if entry_fd is not None:
                            with contextlib.suppress(OSError):
                                os.close(entry_fd)
                        if qdir_fd is not None:
                            with contextlib.suppress(OSError):
                                os.close(qdir_fd)
    except OSError as exc:
        logger.warning(
            "Failed to prune quarantined placeholders in %s: %s",
            effective_state_root,
            exc,
        )
        report["errors"] += 1

    _finalize_pending_disposals(
        effective_state_root,
        disposals_to_finalize,
        report,
        mode="prune",
    )
    report["errors"] += _audit_placeholder_lease_states(effective_state_root)

    return report


def _try_remove_managed_placeholder(
    path: Path,
    state: dict[str, object],
    *,
    quarantine_dir: Path | None = None,
    state_root: Path | None = None,
    state_path: Path | None = None,
    forbidden_roots: Sequence[Path] = (),
    has_wildcard_root: bool = False,
    _before_delete_hook: Callable[[Path], None] | None = None,
    _after_precheck_hook: Callable[[Path], None] | None = None,
    _after_write_ahead_hook: Callable[[Path, Path], None] | None = None,
    _after_claim_hook: Callable[[Path, Path], None] | None = None,
    _after_postclaim_hook: Callable[[Path], None] | None = None,
    _after_manifest_verified_hook: Callable[[Path, Path], None] | None = None,
) -> PlaceholderRemoveStatus:
    """Atomically remove ``path`` ONLY if ``managed=True`` and verified identity matches (U2a)."""
    if state.get("managed") is not True:
        return "replaced"
    expected_identity = state.get("identity")
    if (
        not isinstance(expected_identity, list)
        or len(expected_identity) != 2
        or not all(isinstance(v, int) and not isinstance(v, bool) for v in expected_identity)
    ):
        return "replaced"
    expected = [int(expected_identity[0]), int(expected_identity[1])]
    if os.name == "nt":
        return _try_remove_managed_placeholder_windows(
            path,
            expected,
            _before_delete_hook=_before_delete_hook,
        )
    merged_forbidden: tuple[Path, ...] = (
        *forbidden_roots,
        *_extract_state_forbidden_roots(state),
    )
    effective_wildcard = bool(has_wildcard_root or _extract_state_wildcard_writable(state))
    return _try_remove_managed_placeholder_posix_claim(
        path,
        expected,
        state=state,
        state_root=state_root,
        state_path=state_path,
        quarantine_dir=quarantine_dir,
        forbidden_roots=merged_forbidden,
        has_wildcard_root=effective_wildcard,
        _after_precheck_hook=_after_precheck_hook,
        _after_write_ahead_hook=_after_write_ahead_hook,
        _after_claim_hook=_after_claim_hook,
        _after_postclaim_hook=_after_postclaim_hook,
        _after_manifest_verified_hook=_after_manifest_verified_hook,
    )


def _reap_unleased_managed_ancestors(
    removed_path: Path,
    state_root: Path,
    *,
    forbidden_roots: Sequence[Path] = (),
    has_wildcard_root: bool = False,
) -> None:
    """Walk up ``removed_path``'s ancestors and reap unleased managed parents (U2b).

    Must ONLY be called when no child placeholder lock is held, ensuring at most one
    placeholder lock is acquired at a time (deadlock-free).
    """
    current = removed_path.parent
    visited: set[str] = set()
    while True:
        cur_key = _path_dedup_key(current)
        if cur_key in visited:
            break
        visited.add(cur_key)

        lock_path, state_path = _placeholder_state_files(state_root, current)
        if not state_path.is_file():
            break

        should_continue = False
        try:
            with _placeholder_lock(lock_path):
                state = _load_single_placeholder_state(state_path)
                if state is None or state.get("managed") is not True:
                    break
                _sync_failed_pending_claim(state, state_root=state_root)
                kept = _prune_single_placeholder_leases(state)
                if kept:
                    _save_single_placeholder_state(state_path, state)
                    break
                if isinstance(state.get("pending_claim"), dict):
                    _save_single_placeholder_state(state_path, state, allow_empty_leases=True)
                    break
                status = _try_remove_managed_placeholder(
                    current,
                    state,
                    quarantine_dir=state_root / "quarantine",
                    state_root=state_root,
                    state_path=state_path,
                    forbidden_roots=forbidden_roots,
                    has_wildcard_root=has_wildcard_root or _extract_state_wildcard_writable(state),
                )
                if status in ("removed", "quarantined"):
                    if _has_tracked_graveyards(state):
                        _save_single_placeholder_state(state_path, state, allow_empty_leases=True)
                    else:
                        _save_single_placeholder_state(state_path, None)
                    should_continue = True
                elif status in ("not_found", "replaced"):
                    if _has_tracked_graveyards(state):
                        _save_single_placeholder_state(state_path, state, allow_empty_leases=True)
                    else:
                        _save_single_placeholder_state(state_path, None)
                    break
                else:
                    # "not_empty", "rollback_failed", or transient "error":
                    # keep pending managed ownership.
                    _save_single_placeholder_state(state_path, state, allow_empty_leases=True)
                    break
        except OSError as exc:
            logger.warning(
                "Failed to inspect managed ancestor placeholder %s: %s",
                current,
                exc,
            )
            break

        if not should_continue:
            break
        parent = current.parent
        if parent == current:
            break
        current = parent


def _sweep_stale_placeholder_states(state_root: Path) -> None:
    """Reconcile quarantined manifests and prune dead-PID/unleased states deepest-first (U2b/N1)."""
    recovery_report = recover_quarantined_placeholders(state_root)
    recovery_had_errors = recovery_report["errors"] > 0
    with (
        contextlib.suppress(OSError),
        _placeholder_lock(state_root / _QUARANTINE_ROOTS_LOCK_FILENAME),
    ):
        _reconcile_stale_temp_files(state_root)

    try:
        json_files = list(state_root.glob("*.json"))
    except OSError:
        return

    candidates: list[tuple[int, str, Path]] = []
    for state_path in json_files:
        if state_path.name == _QUARANTINE_ROOTS_FILENAME:
            continue
        preview_status, preview = _load_single_placeholder_state_checked(state_path)
        if preview_status == "missing":
            continue
        if preview_status in ("invalid", "error") or preview is None:
            logger.warning(
                "Skipping %s placeholder lease state file %s during sweep "
                "(preserving bytes without mutation)",
                preview_status,
                state_path,
            )
            continue
        raw_path = preview.get("path")
        if not isinstance(raw_path, str):
            continue
        raw_leases = preview.get("leases")
        if not isinstance(raw_leases, list):
            continue
        has_live = any(
            isinstance(e, list)
            and len(e) == 2
            and _is_valid_pid(e[0])
            and isinstance(e[0], int)
            and _is_pid_alive(e[0])
            for e in raw_leases
        )
        if not has_live:
            candidates.append((len(Path(raw_path).parts), raw_path, state_path))

    # Deepest first so nested orphaned placeholders are removed before their managed parents.
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    for _depth, _path_str, state_path in candidates:
        lock_path = state_path.with_suffix(".lock")
        try:
            with _placeholder_lock(lock_path):
                state_status, state = _load_single_placeholder_state_checked(state_path)
                if state_status == "missing":
                    continue
                if state_status in ("invalid", "error") or state is None:
                    logger.warning(
                        "Skipping %s placeholder lease state file %s under lock "
                        "(preserving bytes without mutation)",
                        state_status,
                        state_path,
                    )
                    continue
                _sync_failed_pending_claim(
                    state,
                    state_root=state_root,
                    suppress_missing_manifest_graveyard=recovery_had_errors,
                )
                kept = _prune_single_placeholder_leases(state)
                if not kept:
                    if isinstance(state.get("pending_claim"), dict):
                        _save_single_placeholder_state(
                            state_path,
                            state,
                            allow_empty_leases=True,
                        )
                        continue
                    raw_path = state.get("path")
                    if isinstance(raw_path, str):
                        status = _try_remove_managed_placeholder(
                            Path(raw_path),
                            state,
                            quarantine_dir=state_root / "quarantine",
                            state_root=state_root,
                            state_path=state_path,
                            forbidden_roots=_extract_state_forbidden_roots(state),
                            has_wildcard_root=_extract_state_wildcard_writable(state),
                        )
                        if status in ("removed", "quarantined", "not_found", "replaced"):
                            if _has_tracked_graveyards(state):
                                _save_single_placeholder_state(
                                    state_path,
                                    state,
                                    allow_empty_leases=True,
                                )
                            else:
                                _save_single_placeholder_state(state_path, None)
                        else:
                            # Keep managed ownership on "not_empty", "rollback_failed",
                            # or transient "error" (U2b / V3 / V5 / N2 / N4).
                            _save_single_placeholder_state(
                                state_path,
                                state,
                                allow_empty_leases=True,
                            )
                    elif _has_tracked_graveyards(state):
                        _save_single_placeholder_state(
                            state_path,
                            state,
                            allow_empty_leases=True,
                        )
                    else:
                        _save_single_placeholder_state(state_path, None)
                else:
                    _save_single_placeholder_state(state_path, state)
        except OSError as exc:
            logger.warning("Failed to sweep stale placeholder state %s: %s", state_path, exc)


@dataclass(slots=True)
class _PlaceholderStep:
    """Single canonical directory step to validate/materialize/lease in sorted order."""

    path: Path
    base: Path
    candidate: Path
    requires_dir: bool


@contextlib.contextmanager
def _coordinated_read_only_placeholders(
    writable_roots: Sequence[Path],
    read_only_paths: Sequence[str],
    *,
    state_dir: Path | None = None,
    has_wildcard_root: bool = False,
) -> Iterator[None]:
    """Global canonical-placeholder-keyed refcounted lifecycle for Linux ``bwrap`` (U2 + U4).

    Uses one stable state root (independent of ``TMPDIR``/``TEMP``/``TMP``) and per-canonical-
    placeholder-path lock/state files (``<sha256>.lock`` and ``<sha256>.json``) storing
    filesystem identity ``[st_dev, st_ino]``, ``managed=True``, and ``[[pid, token], ...]``
    leases. Locks are acquired in deterministic sorted canonical-path order (shallowest first)
    and released in reverse order (deepest first), coordinating seamlessly across ancestor vs
    descendant writable roots and different ``TMPDIR`` environments.
    """
    _resolved_bases, targets = _resolve_placeholder_targets(
        writable_roots,
        read_only_paths,
        has_wildcard_root=has_wildcard_root,
    )
    if not targets:
        yield
        return

    effective_state_dir = _resolve_placeholder_state_root(state_dir)

    # Expand all target chains into unique canonical steps ordered shallowest-first,
    # lexicographically by canonical path key so lock acquisition order is globally deterministic.
    step_map: dict[str, _PlaceholderStep] = {}
    for base, parts in targets:
        candidate = base.joinpath(*parts)
        current = base
        for idx, part in enumerate(parts):
            nxt = current / part
            is_intermediate = idx < len(parts) - 1
            step_key = _path_dedup_key(nxt)
            existing_step = step_map.get(step_key)
            if existing_step is None:
                step_map[step_key] = _PlaceholderStep(
                    path=nxt,
                    base=base,
                    candidate=candidate,
                    requires_dir=is_intermediate,
                )
            elif is_intermediate and not existing_step.requires_dir:
                existing_step.requires_dir = True
            current = nxt

    ordered_steps = sorted(
        step_map.values(),
        key=lambda step: (len(step.path.parts), _path_dedup_key(step.path)),
    )

    lease_pid = os.getpid()
    lease_token = uuid4().hex
    lease_id = (lease_pid, lease_token)
    acquired_placeholders: list[tuple[Path, Path, Path]] = []

    def _release_all() -> None:
        # Release deepest-first so leaf placeholders are removed before managed parents.
        for canonical_path, lock_path, state_path in reversed(acquired_placeholders):
            removed_child = False
            try:
                with _placeholder_lock(lock_path):
                    state = _load_single_placeholder_state(state_path)
                    if state is None:
                        continue
                    _sync_failed_pending_claim(state, state_root=effective_state_dir)
                    kept = _prune_single_placeholder_leases(state, release_lease=lease_id)
                    if not kept:
                        if isinstance(state.get("pending_claim"), dict):
                            _save_single_placeholder_state(
                                state_path,
                                state,
                                allow_empty_leases=True,
                            )
                            continue
                        status = _try_remove_managed_placeholder(
                            canonical_path,
                            state,
                            quarantine_dir=effective_state_dir / "quarantine",
                            state_root=effective_state_dir,
                            state_path=state_path,
                            forbidden_roots=() if has_wildcard_root else _resolved_bases,
                            has_wildcard_root=has_wildcard_root,
                        )
                        if status in ("removed", "quarantined"):
                            if _has_tracked_graveyards(state):
                                _save_single_placeholder_state(
                                    state_path,
                                    state,
                                    allow_empty_leases=True,
                                )
                            else:
                                _save_single_placeholder_state(state_path, None)
                            removed_child = True
                        elif status in ("not_found", "replaced"):
                            if _has_tracked_graveyards(state):
                                _save_single_placeholder_state(
                                    state_path,
                                    state,
                                    allow_empty_leases=True,
                                )
                            else:
                                _save_single_placeholder_state(state_path, None)
                        else:
                            # "not_empty", "rollback_failed", or transient "error": preserve
                            # pending managed ownership with leases=[] (U2b / V3 / V5 / N2 / N4).
                            _save_single_placeholder_state(
                                state_path,
                                state,
                                allow_empty_leases=True,
                            )
                    else:
                        _save_single_placeholder_state(state_path, state)
            except OSError as exc:
                logger.warning(
                    "Failed to release coordinated read-only placeholder lock %s: %s",
                    lock_path,
                    exc,
                    )
            # Walk up managed ancestors ONLY after releasing the child lock (deadlock-free).
            if removed_child:
                _reap_unleased_managed_ancestors(
                    canonical_path,
                    effective_state_dir,
                    forbidden_roots=() if has_wildcard_root else _resolved_bases,
                    has_wildcard_root=has_wildcard_root,
                )
        acquired_placeholders.clear()

    def _fail_step(candidate: Path | str, exc: Exception) -> NoReturn:
        raise SandboxUnavailableError(
            f"Failed to prepare read-only placeholder for {candidate}: {exc}"
        ) from exc

    try:
        for step in ordered_steps:
            nxt = step.path
            base = step.base
            candidate = step.candidate
            lock_path, state_path = _placeholder_state_files(effective_state_dir, nxt)

            with _placeholder_lock(lock_path):
                state = _load_single_placeholder_state(state_path)
                if state is not None:
                    _sync_failed_pending_claim(state, state_root=effective_state_dir)
                    _prune_single_placeholder_leases(state)

                nxt_kind = _inspect_reparse_point(nxt)
                if nxt_kind == "reparse":
                    try:
                        resolved_nxt = nxt.resolve()
                    except (OSError, ValueError) as exc:
                        _fail_step(candidate, exc)
                    if not has_wildcard_root and not _is_subpath(resolved_nxt, base):
                        _fail_step(
                            candidate,
                            ValueError(f"symlink/junction {nxt} escapes writable root {base}"),
                        )
                    if step.requires_dir and not resolved_nxt.is_dir():
                        _fail_step(
                            candidate,
                            ValueError(f"intermediate symlink/junction {nxt} is not a directory"),
                        )
                    if (
                        state is not None
                        and not state.get("leases")
                        and not _has_tracked_graveyards(state)
                    ):
                        _save_single_placeholder_state(state_path, None)
                    continue

                if nxt_kind == "regular":
                    try:
                        resolved_nxt = nxt.resolve()
                    except (OSError, ValueError) as exc:
                        _fail_step(candidate, exc)
                    if not has_wildcard_root and not _is_subpath(resolved_nxt, base):
                        _fail_step(
                            candidate,
                            ValueError(f"path {resolved_nxt} escapes writable root {base}"),
                        )
                    if step.requires_dir and not resolved_nxt.is_dir():
                        _fail_step(
                            candidate,
                            ValueError(f"intermediate path {nxt} is not a directory"),
                        )
                    if state is not None and state.get("managed") is True:
                        id_status, actual_id = _query_dir_identity_checked(nxt)
                        if id_status == "ok" and actual_id == state.get("identity"):
                            leases = state.get("leases")
                            if isinstance(leases, list):
                                if not any(
                                    e[0] == lease_pid and e[1] == lease_token for e in leases
                                ):
                                    leases.append([lease_pid, lease_token])
                                if has_wildcard_root or _extract_state_wildcard_writable(state):
                                    state["wildcard_writable"] = True
                                else:
                                    merged_fb = _merge_forbidden_root_strings(
                                        _extract_state_forbidden_roots(state),
                                        _resolved_bases,
                                    )
                                    if merged_fb:
                                        state["forbidden_roots"] = merged_fb
                                _save_single_placeholder_state(state_path, state)
                                acquired_placeholders.append((nxt, lock_path, state_path))
                        elif id_status == "error":
                            # N4: never delete managed ownership on transient inspection error.
                            _fail_step(
                                candidate,
                                OSError(
                                    f"failed to inspect managed placeholder identity for {nxt}"
                                ),
                            )
                        elif not state.get("leases") and not _has_tracked_graveyards(state):
                            # Replacement dir with no remaining live leases: drop stale ownership.
                            _save_single_placeholder_state(state_path, None)
                    continue

                # Directory does not exist yet: preserve tracked graveyards / unresolved
                # pending_claim if any, else drop stale state.
                carried_graveyards: object | None = None
                carried_last_graveyard: object | None = None
                carried_pending_claim: object | None = None
                carried_forbidden_roots: list[Path] = []
                carried_wildcard_writable = False
                if state is not None and _has_tracked_graveyards(state):
                    carried_graveyards = state.get("quarantined_graveyards")
                    carried_last_graveyard = state.get("last_graveyard")
                    carried_pending_claim = state.get("pending_claim")
                    carried_forbidden_roots = _extract_state_forbidden_roots(state)
                    carried_wildcard_writable = _extract_state_wildcard_writable(state)
                elif state is not None and not state.get("leases"):
                    _save_single_placeholder_state(state_path, None)
                    state = None

                try:
                    resolved_parent = nxt.parent.resolve()
                except (OSError, ValueError) as exc:
                    _fail_step(candidate, exc)
                if not has_wildcard_root and not _is_subpath(resolved_parent, base):
                    _fail_step(
                        candidate,
                        ValueError(
                            f"parent path {resolved_parent} escapes writable root {base}"
                        ),
                    )
                try:
                    nxt.mkdir(exist_ok=False)
                except FileExistsError:
                    if _inspect_reparse_point(nxt) == "reparse":
                        _fail_step(
                            candidate,
                            ValueError(f"concurrently created symlink/junction at {nxt}"),
                        )
                    if step.requires_dir and not nxt.is_dir():
                        _fail_step(
                            candidate,
                            ValueError(f"concurrently created non-directory at {nxt}"),
                        )
                    reloaded = _load_single_placeholder_state(state_path)
                    if reloaded is not None and reloaded.get("managed") is True:
                        _prune_single_placeholder_leases(reloaded)
                        id_status, actual_id = _query_dir_identity_checked(nxt)
                        if id_status == "ok" and actual_id == reloaded.get("identity"):
                            leases = reloaded.get("leases")
                            if isinstance(leases, list):
                                if not any(
                                    e[0] == lease_pid and e[1] == lease_token for e in leases
                                ):
                                    leases.append([lease_pid, lease_token])
                                if has_wildcard_root or _extract_state_wildcard_writable(reloaded):
                                    reloaded["wildcard_writable"] = True
                                else:
                                    merged_fb = _merge_forbidden_root_strings(
                                        _extract_state_forbidden_roots(reloaded),
                                        _resolved_bases,
                                    )
                                    if merged_fb:
                                        reloaded["forbidden_roots"] = merged_fb
                                _save_single_placeholder_state(state_path, reloaded)
                                acquired_placeholders.append((nxt, lock_path, state_path))
                    continue
                except (OSError, ValueError) as exc:
                    _fail_step(candidate, exc)

                created_identity = _query_dir_identity(nxt)
                if created_identity is None:
                    with contextlib.suppress(OSError):
                        nxt.rmdir()
                    _fail_step(
                        candidate,
                        ValueError(f"failed to query filesystem identity for {nxt}"),
                    )

                new_state: dict[str, object] = {
                    "path": str(nxt),
                    "managed": True,
                    "identity": created_identity,
                    "leases": [[lease_pid, lease_token]],
                }
                if has_wildcard_root or carried_wildcard_writable:
                    new_state["wildcard_writable"] = True
                else:
                    merged_new_fb = _merge_forbidden_root_strings(
                        carried_forbidden_roots,
                        _resolved_bases,
                    )
                    if merged_new_fb:
                        new_state["forbidden_roots"] = merged_new_fb
                if isinstance(carried_graveyards, list) and carried_graveyards:
                    new_state["quarantined_graveyards"] = carried_graveyards
                if isinstance(carried_last_graveyard, str) and carried_last_graveyard:
                    new_state["last_graveyard"] = carried_last_graveyard
                if isinstance(carried_pending_claim, dict) and carried_pending_claim:
                    new_state["pending_claim"] = carried_pending_claim
                _save_single_placeholder_state(state_path, new_state)
                acquired_placeholders.append((nxt, lock_path, state_path))
    except BaseException:
        _release_all()
        raise

    try:
        yield
    finally:
        _release_all()
        _sweep_stale_placeholder_states(effective_state_dir)


def _network_requires_proxy(profile: PermissionProfile) -> bool:
    """Return True iff ``profile.network`` enables networking with filtering rules."""
    net = profile.network
    return bool(
        net.enabled
        and (net.allow_domains or net.deny_domains or net.block_private_ips)
    )


def _validate_denied_globs(denied_globs: Sequence[str]) -> list[str]:
    """Validate workspace-relative ``denied_globs`` patterns, failing closed on bad inputs."""
    normalized: list[str] = []
    for raw in denied_globs:
        if "\x00" in raw:
            raise SandboxUnavailableError(
                "denied_globs must not contain null bytes; failing closed."
            )
        cleaned = raw.strip()
        if not cleaned:
            raise SandboxUnavailableError(
                "denied_globs must not contain empty patterns; failing closed."
            )

        norm = cleaned.replace("\\", "/")
        has_drive_prefix = len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha()
        if (
            norm.startswith("/")
            or has_drive_prefix
            or PurePosixPath(norm).is_absolute()
            or PureWindowsPath(cleaned).is_absolute()
        ):
            raise SandboxUnavailableError(
                f"denied_globs pattern {raw!r} must be relative (absolute paths are rejected); "
                "failing closed."
            )

        parts = [part for part in norm.split("/") if part]
        if ".." in parts:
            raise SandboxUnavailableError(
                f"denied_globs pattern {raw!r} must not contain '..' path traversal; "
                "failing closed."
            )

        while parts and parts[0] == ".":
            parts.pop(0)
        if not parts:
            raise SandboxUnavailableError(
                f"denied_globs pattern {raw!r} is invalid; failing closed."
            )

        normalized.append("/".join(parts))

    return normalized


def _match_glob_parts(
    path_parts: Sequence[str],
    pat_parts: Sequence[str],
    *,
    case_insensitive: bool,
) -> bool:
    """Match relative path segments against glob segments supporting zero-or-more ``**``."""
    n = len(path_parts)
    m = len(pat_parts)
    dp = [False] * (m + 1)
    dp[m] = True
    for j in range(m - 1, -1, -1):
        if pat_parts[j] == "**":
            dp[j] = dp[j + 1]

    for i in range(n - 1, -1, -1):
        next_dp = [False] * (m + 1)
        p_seg = path_parts[i].lower() if case_insensitive else path_parts[i]
        for j in range(m - 1, -1, -1):
            g_seg = pat_parts[j]
            if g_seg == "**":
                next_dp[j] = next_dp[j + 1] or dp[j]
            else:
                g_cmp = g_seg.lower() if case_insensitive else g_seg
                if fnmatch.fnmatchcase(p_seg, g_cmp):
                    next_dp[j] = dp[j + 1]
        dp = next_dp

    return dp[0]


def materialize_denied_globs(
    workspace_root: Path,
    roots: Sequence[Path],
    denied_globs: Sequence[str],
    *,
    max_entries: int = 50_000,
) -> tuple[Path, ...]:
    """Resolve ``denied_globs`` into deduplicated existing concrete paths under allowed roots.

    Validates all patterns first (raising ``SandboxUnavailableError`` on absolute paths or
    ``..`` traversal) and performs a bounded walk across ``workspace_root`` and explicit
    ``roots`` without following symlinks outside their scan root.
    """
    normalized_patterns = _validate_denied_globs(denied_globs)
    if not normalized_patterns:
        return ()

    if max_entries < 1:
        raise SandboxUnavailableError(
            f"denied_globs scan exceeded max_entries={max_entries} while scanning "
            f"{workspace_root}; failing closed."
        )

    parsed_patterns: list[list[str]] = [pat.split("/") for pat in normalized_patterns]
    case_insensitive = sys.platform == "win32"

    scan_roots: list[Path] = []
    seen_roots: set[str] = set()
    for raw_root in (workspace_root, *roots):
        try:
            resolved_root = raw_root.resolve()
        except OSError:
            continue
        if not resolved_root.exists():
            continue
        root_key = _path_dedup_key(resolved_root)
        if root_key not in seen_roots:
            seen_roots.add(root_key)
            scan_roots.append(resolved_root)

    matched: list[Path] = []
    seen_matched: set[str] = set()
    visited = 0

    def _advance_scanned(root: Path) -> None:
        nonlocal visited
        visited += 1
        if visited > max_entries:
            raise SandboxUnavailableError(
                f"denied_globs scan exceeded max_entries={max_entries} while scanning {root}; "
                "failing closed."
            )

    def _record_match(candidate: Path) -> None:
        try:
            resolved_candidate = candidate.resolve()
        except OSError:
            return
        if not resolved_candidate.exists():
            return
        key = _path_dedup_key(resolved_candidate)
        if key not in seen_matched:
            seen_matched.add(key)
            matched.append(resolved_candidate)

    for root in scan_roots:
        if root.is_file():
            _advance_scanned(root)
            if any(
                _match_glob_parts((root.name,), pat, case_insensitive=case_insensitive)
                for pat in parsed_patterns
            ):
                _record_match(root)
            continue

        if not root.is_dir():
            continue

        for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            current_dir = Path(dirpath)
            try:
                rel_dir = current_dir.relative_to(root)
            except ValueError:
                dirnames[:] = []
                continue

            dir_prefix: tuple[str, ...] = () if str(rel_dir) == "." else rel_dir.parts
            dirnames.sort()
            filenames.sort()

            next_dirnames: list[str] = []
            for dname in dirnames:
                _advance_scanned(root)
                dpath = current_dir / dname
                rel_parts = (*dir_prefix, dname)
                if dpath.is_symlink():
                    try:
                        target = dpath.resolve()
                    except OSError:
                        continue
                    if _is_subpath(target, root) and any(
                        _match_glob_parts(rel_parts, pat, case_insensitive=case_insensitive)
                        for pat in parsed_patterns
                    ):
                        _record_match(dpath)
                    continue

                if any(
                    _match_glob_parts(rel_parts, pat, case_insensitive=case_insensitive)
                    for pat in parsed_patterns
                ):
                    _record_match(dpath)
                else:
                    next_dirnames.append(dname)

            dirnames[:] = next_dirnames

            for fname in filenames:
                _advance_scanned(root)
                fpath = current_dir / fname
                if fpath.is_symlink():
                    try:
                        target = fpath.resolve()
                    except OSError:
                        continue
                    if not _is_subpath(target, root):
                        continue
                rel_parts = (*dir_prefix, fname)
                if any(
                    _match_glob_parts(rel_parts, pat, case_insensitive=case_insensitive)
                    for pat in parsed_patterns
                ):
                    _record_match(fpath)

    return tuple(matched)


def _validate_readable_roots(backend_label: str, profile: PermissionProfile) -> None:
    """Reject wildcard entries in ``readable_roots`` fail-closed."""
    for raw_root in profile.readable_roots:
        if raw_root.strip() == "*":
            raise SandboxUnavailableError(
                f"{backend_label} cannot enforce wildcard readable_roots '*'; failing closed."
            )


def _validate_posix_sandbox_profile(backend_label: str, profile: PermissionProfile) -> None:
    """Validate that ``profile`` contains only enforceable controls for a POSIX sandbox."""
    _validate_readable_roots(backend_label, profile)
    _validate_denied_globs(profile.denied_globs)


class WindowsRustSandboxBackend:
    """Windows OS sandbox backend powered by native AppContainer ``codex-win-sandbox.exe``.

    Enforces Windows AppContainer token isolation, scoped per-run NTFS DACLs (strict disk
    isolation limited to ``cwd``, explicit ``readable_roots``, and explicit ``writable_roots``),
    zero AppContainer network capabilities (with optional host Named Pipe proxy bridging), and
    Job Object process/memory/UI restrictions.
    """

    name: str = "windows-rust-sandbox"

    def __init__(self, binary_path: str | Path | None = None) -> None:
        self._explicit_binary = Path(binary_path) if binary_path is not None else None

    def resolve_binary(self) -> Path | None:
        """Locate ``codex-win-sandbox.exe`` strictly from trusted installation locations.

        Never searches untrusted ``Path.cwd()`` or ambient ``PATH``.
        """
        if self._explicit_binary is not None:
            return self._explicit_binary if self._explicit_binary.is_file() else None

        env_override = os.environ.get(_WIN_SANDBOX_ENV_VAR, "").strip()
        if env_override:
            env_path = Path(env_override)
            return env_path if env_path.is_file() else None

        bundled = Path(__file__).resolve().parent / "_bin" / _WIN_SANDBOX_BINARY_NAME
        if bundled.is_file():
            return bundled

        # Packaged/frozen executables (e.g. Desktop release) ship the helper adjacent
        # to sys.executable or inside an adjacent `_bin/` directory. Never trust an
        # ordinary Python interpreter or project-local virtualenv (R1/C1).
        if bool(getattr(sys, "frozen", False)):
            exe_parent = Path(sys.executable).resolve().parent
            for exe_candidate in (
                exe_parent / _WIN_SANDBOX_BINARY_NAME,
                exe_parent / "_bin" / _WIN_SANDBOX_BINARY_NAME,
            ):
                if exe_candidate.is_file():
                    return exe_candidate

        # Development repo checkout lookup is strictly anchored to this package file
        # (never Path.cwd()) and gated behind explicit opt-in CODEX_ALLOW_DEV_SANDBOX_BIN=1.
        if os.environ.get(_WIN_SANDBOX_ALLOW_DEV_ENV_VAR) == "1":
            anchor = Path(__file__).resolve().parent
            for root in (anchor, *anchor.parents):
                for rel_candidate in _WIN_SANDBOX_REL_CANDIDATES:
                    candidate = root / rel_candidate
                    if candidate.is_file():
                        return candidate

        return None

    def is_binary_present(self) -> bool:
        """Return True iff ``codex-win-sandbox.exe`` is present on disk."""
        return self.resolve_binary() is not None

    def validate_profile(self, profile: PermissionProfile) -> None:
        """Validate that ``profile`` can be enforced by AppContainer; raise fail-closed."""
        _validate_readable_roots("Windows AppContainer sandbox", profile)
        for raw_root in profile.writable_roots:
            if raw_root.strip() == "*":
                raise SandboxUnavailableError(
                    "Windows AppContainer sandbox cannot enforce wildcard writable root '*'; "
                    "failing closed."
                )
        _validate_denied_globs(profile.denied_globs)

    def probe_live(self, *, force: bool = False) -> tuple[bool, str]:
        """Run ``codex-win-sandbox.exe --probe`` and verify all AppContainer security checks."""
        if sys.platform != "win32":
            return (
                False,
                f"Windows AppContainer live probe cannot run on platform '{sys.platform}'.",
            )

        exe = self.resolve_binary()
        if exe is None or not exe.is_file():
            return (
                False,
                f"{_WIN_SANDBOX_BINARY_NAME} not found; Windows AppContainer sandbox unavailable.",
            )

        try:
            resolved_exe = exe.resolve()
            stat_info = resolved_exe.stat()
            cache_key = (
                os.path.normcase(str(resolved_exe)),
                stat_info.st_mtime_ns,
                stat_info.st_size,
            )
        except OSError as exc:
            return False, f"Windows AppContainer helper stat failed: {exc}"

        if not force and cache_key in _WIN_LIVE_PROBE_CACHE:
            return _WIN_LIVE_PROBE_CACHE[cache_key]

        try:
            proc = subprocess.run(
                [str(resolved_exe), "--probe"],
                capture_output=True,
                text=True,
                timeout=_WIN_LIVE_PROBE_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            result = (False, f"Windows AppContainer live probe execution failed: {exc}")
            _WIN_LIVE_PROBE_CACHE[cache_key] = result
            return result

        if proc.returncode != 0:
            result = (
                False,
                "Windows AppContainer live probe exited non-zero "
                f"(rc={proc.returncode}, stdout={proc.stdout.strip()!r}, "
                f"stderr={proc.stderr.strip()!r}).",
            )
            _WIN_LIVE_PROBE_CACHE[cache_key] = result
            return result

        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            result = (
                False,
                f"Windows AppContainer live probe returned invalid JSON: {exc}",
            )
            _WIN_LIVE_PROBE_CACHE[cache_key] = result
            return result

        if not isinstance(payload, dict):
            result = (
                False,
                "Windows AppContainer live probe returned a non-object JSON payload.",
            )
            _WIN_LIVE_PROBE_CACHE[cache_key] = result
            return result

        failed_checks = [
            field_name
            for field_name in _WIN_LIVE_PROBE_REQUIRED_FIELDS
            if payload.get(field_name) is not True
        ]
        if failed_checks:
            result = (
                False,
                "Windows AppContainer live probe failed enforcement checks: "
                f"{', '.join(failed_checks)}.",
            )
        else:
            result = (
                True,
                "Windows AppContainer live probe verified filesystem DACL and network isolation.",
            )

        _WIN_LIVE_PROBE_CACHE[cache_key] = result
        return result

    def derive_sid(self, profile_name: str) -> str:
        """Derive and strictly validate the Windows AppContainer SID for ``profile_name``."""
        if not profile_name or "\x00" in profile_name:
            raise SandboxUnavailableError("AppContainer profile_name must be non-empty.")
        if len(profile_name) > _MAX_WIN_PROFILE_NAME_LEN:
            raise SandboxUnavailableError(
                f"AppContainer profile_name exceeds {_MAX_WIN_PROFILE_NAME_LEN} characters."
            )

        exe = self.resolve_binary()
        if exe is None:
            raise SandboxUnavailableError(
                f"{_WIN_SANDBOX_BINARY_NAME} not found; cannot derive AppContainer SID."
            )

        try:
            proc = subprocess.run(
                [str(exe), "--derive-sid", profile_name],
                capture_output=True,
                text=True,
                timeout=_WIN_LIVE_PROBE_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SandboxUnavailableError(
                f"Failed to execute {_WIN_SANDBOX_BINARY_NAME} --derive-sid: {exc}"
            ) from exc

        if proc.returncode != 0:
            detail = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
            raise SandboxUnavailableError(
                f"Failed to derive Windows AppContainer SID for '{profile_name}': {detail}"
            )

        raw_sid = proc.stdout.strip()
        try:
            validated_sid = validate_windows_sid(raw_sid)
        except ValueError as exc:
            raise SandboxUnavailableError(
                f"Derived invalid Windows AppContainer SID for '{profile_name}': {exc}"
            ) from exc

        if not validated_sid.startswith("S-1-15-2-"):
            raise SandboxUnavailableError(
                f"Derived SID '{validated_sid}' is not a Windows AppContainer package SID."
            )

        return validated_sid

    def enforces_isolation(
        self,
        profile: PermissionProfile | None = None,
    ) -> tuple[bool, str]:
        """Return whether ``codex-win-sandbox.exe`` passes live AppContainer checks & profile."""
        if self.resolve_binary() is None:
            return (
                False,
                f"{_WIN_SANDBOX_BINARY_NAME} not found; Windows AppContainer sandbox unavailable.",
            )
        if profile is not None:
            try:
                self.validate_profile(profile)
            except SandboxUnavailableError as exc:
                return False, str(exc)
        return self.probe_live()

    def is_available(self) -> bool:
        """Return True iff the Windows AppContainer sandbox passes live enforcement probing."""
        enforced, _reason = self.enforces_isolation()
        return enforced

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build fail-closed argv invoking AppContainer ``codex-win-sandbox.exe``."""
        exe = self.resolve_binary()
        if exe is None:
            raise SandboxUnavailableError(
                f"{_WIN_SANDBOX_BINARY_NAME} not found; set {_WIN_SANDBOX_ENV_VAR} or build "
                "native/codex-win-sandbox."
            )

        self.validate_profile(spec.profile)

        if spec.max_processes is not None and spec.max_processes <= 0:
            raise SandboxUnavailableError("max_processes must be a positive integer.")
        if spec.max_memory_mb is not None and spec.max_memory_mb <= 0:
            raise SandboxUnavailableError("max_memory_mb must be a positive integer.")
        if spec.lock_timeout_ms is not None and spec.lock_timeout_ms <= 0:
            raise SandboxUnavailableError("lock_timeout_ms must be a positive integer.")

        resolved_cwd = spec.cwd.resolve()

        resolved_readable: list[Path] = []
        seen_readable: set[str] = set()
        for raw_root in spec.profile.readable_roots:
            cleaned = raw_root.strip()
            if not cleaned:
                continue
            root_path = _resolve_root_path(cleaned, resolved_cwd).resolve()
            key = _path_dedup_key(root_path)
            if key not in seen_readable:
                seen_readable.add(key)
                resolved_readable.append(root_path)

        resolved_writable: list[Path] = []
        seen_writable: set[str] = set()
        for raw_root in spec.profile.writable_roots:
            cleaned = raw_root.strip()
            if not cleaned:
                continue
            root_path = _resolve_root_path(cleaned, resolved_cwd).resolve()
            key = _path_dedup_key(root_path)
            if key not in seen_writable:
                seen_writable.add(key)
                resolved_writable.append(root_path)

        mode = "workspace-write" if resolved_writable else "read-only"
        timeout_ms = max(1, int(spec.timeout_seconds * 1000))
        lock_timeout_ms = (
            spec.lock_timeout_ms
            if spec.lock_timeout_ms is not None
            else _compute_windows_lock_timeout_ms(spec.timeout_seconds, env=spec.env)
        )

        argv: list[str] = [
            str(exe),
            "--cwd",
            str(resolved_cwd),
            "--mode",
            mode,
            "--timeout-ms",
            str(timeout_ms),
            "--lock-timeout-ms",
            str(lock_timeout_ms),
        ]

        for root_path in resolved_readable:
            argv.extend(["--readable-root", str(root_path)])

        for root_path in resolved_writable:
            argv.extend(["--writable-root", str(root_path)])

        overlay_bases: list[Path] = []
        seen_bases: set[str] = set()
        for base in (resolved_cwd, *resolved_writable):
            base_key = _path_dedup_key(base)
            if base_key not in seen_bases:
                seen_bases.add(base_key)
                overlay_bases.append(base)

        granted_roots: list[Path] = [resolved_cwd, *resolved_readable, *resolved_writable]
        # T1 + T3: Pass all normalized in-root read_only_paths (both existing and missing!)
        # directly to codex-win-sandbox.exe so missing placeholders are created, protected, and
        # removed atomically inside CrossProcessAclLock.
        for resolved_candidate in _resolve_in_root_read_only_paths(
            spec.profile.read_only_paths,
            overlay_bases,
            granted_roots,
        ):
            argv.extend(["--read-only-path", str(resolved_candidate)])

        effective_denied: tuple[Path, ...] = spec.denied_paths
        if not effective_denied and spec.profile.denied_globs:
            effective_denied = materialize_denied_globs(
                resolved_cwd,
                [*resolved_readable, *resolved_writable],
                spec.profile.denied_globs,
            )

        seen_denied: set[str] = set()
        for denied_path in effective_denied:
            resolved_denied = denied_path.resolve()
            if not resolved_denied.exists():
                continue
            denied_key = _path_dedup_key(resolved_denied)
            if denied_key not in seen_denied:
                seen_denied.add(denied_key)
                argv.extend(["--deny-path", str(resolved_denied)])

        if not spec.profile.network.enabled:
            argv.extend(["--network", "off"])
            if spec.profile_name is not None:
                argv.extend(["--profile-name", spec.profile_name])
        else:
            if not spec.proxy_pipe_name or not spec.profile_name:
                raise SandboxUnavailableError(
                    "Windows AppContainer sandbox requires proxy_pipe_name and profile_name "
                    "when network.enabled=True; failing closed."
                )
            argv.extend(
                [
                    "--network",
                    "proxy-pipe",
                    "--proxy-pipe",
                    spec.proxy_pipe_name,
                    "--profile-name",
                    spec.profile_name,
                ]
            )

        if spec.max_processes is not None:
            argv.extend(["--max-processes", str(spec.max_processes)])
        if spec.max_memory_mb is not None:
            argv.extend(["--max-memory-mb", str(spec.max_memory_mb)])
        if spec.status_file is not None:
            argv.extend(["--status-file", str(spec.status_file)])

        cmd_exe = os.environ.get("COMSPEC") or r"C:\Windows\System32\cmd.exe"
        argv.extend(["--", cmd_exe, "/d", "/s", "/c", spec.command])
        return argv


class LinuxBwrapSandboxBackend:
    """Linux OS sandbox backend using unprivileged ``bubblewrap`` (``bwrap``)."""

    name: str = "linux-bwrap"

    def __init__(self, bwrap_path: str | Path | None = None) -> None:
        self._explicit_binary = str(bwrap_path) if bwrap_path is not None else None
        self._live_probe_result: tuple[bool, str] | None = None

    def resolve_binary(self) -> str | None:
        """Locate ``bwrap`` on PATH or return the explicit override."""
        if self._explicit_binary is not None:
            return self._explicit_binary
        return shutil.which("bwrap")

    def is_binary_present(self) -> bool:
        """Return True iff the ``bwrap`` executable exists on disk."""
        if self._explicit_binary is not None:
            return Path(self._explicit_binary).is_file()
        return shutil.which("bwrap") is not None

    def validate_profile(self, profile: PermissionProfile) -> None:
        """Validate that ``profile`` can be enforced by ``bwrap``; raise fail-closed otherwise."""
        _validate_posix_sandbox_profile("Linux bwrap sandbox", profile)

    def probe_live(self, *, force: bool = False) -> tuple[bool, str]:
        """Execute a live ``bwrap`` probe verifying namespace creation and write denial."""
        if self._live_probe_result is not None and not force:
            return self._live_probe_result

        if not sys.platform.startswith("linux"):
            result = (False, f"Linux bwrap live probe cannot run on platform '{sys.platform}'.")
            self._live_probe_result = result
            return result

        bwrap_bin = self.resolve_binary()
        if bwrap_bin is None or not Path(bwrap_bin).is_file():
            result = (False, "Linux sandbox binary 'bwrap' not found.")
            self._live_probe_result = result
            return result

        try:
            with tempfile.TemporaryDirectory(prefix="codex-bwrap-probe-") as tmpdir:
                sentinel = Path(tmpdir) / "outside_write_probe"
                probe_script = (
                    f"if touch {shlex.quote(str(sentinel))} 2>/dev/null; then "
                    "echo WRITE_ALLOWED; else echo WRITE_DENIED; fi"
                )
                probe_argv = [
                    bwrap_bin,
                    "--die-with-parent",
                    "--new-session",
                    "--unshare-pid",
                    "--unshare-net",
                    "--ro-bind",
                    "/",
                    "/",
                    "--dev",
                    "/dev",
                    "--proc",
                    "/proc",
                    "--chdir",
                    "/",
                    "--",
                    "/bin/sh",
                    "-c",
                    probe_script,
                ]
                proc = subprocess.run(
                    probe_argv,
                    capture_output=True,
                    text=True,
                    timeout=_LIVE_PROBE_TIMEOUT_SECONDS,
                    check=False,
                )
                if (
                    proc.returncode == 0
                    and "WRITE_DENIED" in proc.stdout
                    and not sentinel.exists()
                ):
                    result = (
                        True,
                        "Linux bwrap live probe verified user/PID/net namespaces and write denial.",
                    )
                else:
                    result = (
                        False,
                        "Linux bwrap live probe failed to enforce write denial "
                        f"(rc={proc.returncode}, stdout={proc.stdout.strip()!r}, "
                        f"stderr={proc.stderr.strip()!r}).",
                    )
        except (OSError, subprocess.SubprocessError) as exc:
            result = (False, f"Linux bwrap live probe execution failed: {exc}")

        self._live_probe_result = result
        return result

    def enforces_isolation(
        self,
        profile: PermissionProfile | None = None,
    ) -> tuple[bool, str]:
        """Return whether ``bwrap`` is present, passes live probe, and supports ``profile``."""
        if not self.is_binary_present():
            return False, "Linux sandbox binary 'bwrap' not found."
        if profile is not None:
            try:
                self.validate_profile(profile)
            except SandboxUnavailableError as exc:
                return False, str(exc)
        return self.probe_live()

    def is_available(self) -> bool:
        """Return True iff ``bwrap`` passes live namespace and write-denial probing."""
        enforced, _reason = self.enforces_isolation()
        return enforced

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build a ``bwrap`` command hiding ``$HOME``, isolating PID/net, and enforcing roots."""
        bwrap_bin = self.resolve_binary()
        if bwrap_bin is None:
            raise SandboxUnavailableError("Linux sandbox binary 'bwrap' not found on PATH.")

        self.validate_profile(spec.profile)

        use_uds_proxy = spec.profile.network.enabled and spec.proxy_unix_socket is not None
        if _network_requires_proxy(spec.profile) and spec.proxy_unix_socket is None:
            raise SandboxUnavailableError(
                "Linux bwrap sandbox requires proxy_unix_socket when network.enabled=True "
                "with domain/IP filtering; failing closed."
            )

        argv: list[str] = [
            bwrap_bin,
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
        ]
        if not spec.profile.network.enabled or use_uds_proxy:
            argv.append("--unshare-net")

        argv.extend(["--ro-bind", "/", "/"])
        argv.extend(["--dev", "/dev", "--proc", "/proc"])

        has_wildcard_root = any(
            raw_root.strip() == "*" for raw_root in spec.profile.writable_roots
        )

        # Hide host $HOME secrets (and /tmp when not wildcard) with fresh tmpfs mounts
        # before binding workspace, readable roots, and writable roots.
        home_dir = _resolve_home_dir()
        tmp_dir = Path("/tmp")
        if not has_wildcard_root:
            if home_dir is not None:
                argv.extend(["--tmpfs", str(home_dir)])
            if home_dir is None or home_dir != tmp_dir:
                argv.extend(["--tmpfs", "/tmp"])
            cwd_hidden = (
                (home_dir is not None and _is_subpath(spec.cwd, home_dir) and spec.cwd != home_dir)
                or (_is_subpath(spec.cwd, tmp_dir) and spec.cwd != tmp_dir)
            )
            if cwd_hidden:
                cwd_str = str(spec.cwd)
                argv.extend(["--ro-bind", cwd_str, cwd_str])
        else:
            # Wildcard writable root "/" sits at shallowest depth before deeper RO/RW overlays.
            argv.extend(["--bind", "/", "/"])

        resolved_readable: list[Path] = []
        seen_readable: set[str] = set()
        for raw_root in spec.profile.readable_roots:
            cleaned = raw_root.strip()
            if not cleaned:
                continue
            root_path = _resolve_root_path(cleaned, spec.cwd)
            if not root_path.exists():
                continue
            key = str(root_path)
            if key not in seen_readable:
                seen_readable.add(key)
                resolved_readable.append(root_path)

        bound_roots: list[Path] = []
        seen_writable: set[str] = set()
        for raw_root in spec.profile.writable_roots:
            cleaned = raw_root.strip()
            if not cleaned or cleaned == "*":
                continue
            root_path = _resolve_root_path(cleaned, spec.cwd)
            root_key = _path_dedup_key(root_path)
            if root_key not in seen_writable:
                seen_writable.add(root_key)
                bound_roots.append(root_path)

        # Collect depth-sorted mounts (U6): shallowest canonical depth first, tie-break
        # ro_root (0) < rw_root (1) < read_only_path (2) so descendant RW regrades override
        # ancestor RO while deeper/equal-depth read_only_paths override ancestor/equal RW.
        # tuple: (depth, priority, dedup_key, flag, path_str)
        mount_ops: list[tuple[int, int, str, str, str]] = []

        for root_path in resolved_readable:
            resolved_root = root_path.resolve()
            mount_ops.append(
                (
                    len(resolved_root.parts),
                    0,
                    _path_dedup_key(resolved_root),
                    "--ro-bind",
                    str(root_path),
                )
            )

        resolved_bound_roots: list[Path] = []
        for root_path in bound_roots:
            resolved_root = root_path.resolve()
            resolved_bound_roots.append(resolved_root)
            mount_ops.append(
                (
                    len(resolved_root.parts),
                    1,
                    _path_dedup_key(resolved_root),
                    "--bind",
                    str(root_path),
                )
            )

        # Overlay protected paths as read-only (NEVER --ro-bind-try for writable targets: U4).
        # Never bind external paths outside granted roots (H2); normalize in-root `..` paths (T3).
        granted_roots: list[Path] = [spec.cwd, *resolved_readable, *bound_roots]
        overlay_bases: list[Path] = (
            [spec.cwd, *bound_roots]
            if has_wildcard_root
            else (bound_roots if bound_roots else [spec.cwd])
        )
        for resolved_candidate in _resolve_in_root_read_only_paths(
            spec.profile.read_only_paths,
            overlay_bases,
            granted_roots,
            has_wildcard_root=has_wildcard_root,
        ):
            is_under_writable = has_wildcard_root or any(
                _is_subpath(resolved_candidate, rw_root) for rw_root in resolved_bound_roots
            )
            if not is_under_writable and not resolved_candidate.exists():
                # Read-only mode / non-writable root: path is already read-only and absent.
                continue
            if (
                is_under_writable
                and spec.require_existing_read_only_paths
                and not resolved_candidate.exists()
            ):
                raise SandboxUnavailableError(
                    f"Protected read_only_path {resolved_candidate} does not exist; "
                    "failing closed instead of emitting ineffective --ro-bind-try."
                )
            mount_ops.append(
                (
                    len(resolved_candidate.parts),
                    2,
                    _path_dedup_key(resolved_candidate),
                    "--ro-bind",
                    str(resolved_candidate),
                )
            )

        mount_ops.sort(key=lambda item: (item[0], item[1], item[2]))
        last_flag_for_path: dict[str, str] = {}
        for _depth, _prio, key, flag, path_str in mount_ops:
            if last_flag_for_path.get(key) == flag:
                continue
            last_flag_for_path[key] = flag
            argv.extend([flag, path_str, path_str])

        effective_denied: tuple[Path, ...] = spec.denied_paths
        if not effective_denied and spec.profile.denied_globs:
            effective_denied = materialize_denied_globs(
                spec.cwd,
                [*resolved_readable, *bound_roots],
                spec.profile.denied_globs,
            )

        seen_denied: set[str] = set()
        for denied_path in effective_denied:
            if not denied_path.exists():
                continue
            denied_str = str(denied_path)
            if denied_str in seen_denied:
                continue
            seen_denied.add(denied_str)
            if denied_path.is_dir():
                argv.extend(["--tmpfs", denied_str])
            else:
                argv.extend(["--ro-bind", "/dev/null", denied_str])

        if use_uds_proxy and spec.proxy_unix_socket is not None:
            argv.extend(["--bind", str(spec.proxy_unix_socket), _SANDBOX_UDS_MOUNT_PATH])
            shim_code = build_uds_proxy_shim_code(_SANDBOX_UDS_MOUNT_PATH)
            system_python = _resolve_system_python_posix()
            argv.extend(
                [
                    "--chdir",
                    str(spec.cwd),
                    "--",
                    system_python,
                    "-c",
                    shim_code,
                    "/bin/sh",
                    "-c",
                    spec.command,
                ]
            )
            return argv

        argv.extend(["--chdir", str(spec.cwd), "--", "/bin/sh", "-c", spec.command])
        return argv


class MacOSSeatbeltSandboxBackend:
    """macOS OS sandbox backend using ``sandbox-exec`` with inline Seatbelt SBPL policy."""

    name: str = "macos-seatbelt"

    def __init__(self, sandbox_exec_path: str | Path | None = None) -> None:
        self._explicit_binary = str(sandbox_exec_path) if sandbox_exec_path is not None else None
        self._live_probe_result: tuple[bool, str] | None = None

    def resolve_binary(self) -> str | None:
        """Locate ``sandbox-exec`` via override, PATH, or ``/usr/bin/sandbox-exec``."""
        if self._explicit_binary is not None:
            return self._explicit_binary
        found = shutil.which("sandbox-exec")
        if found is not None:
            return found
        default_path = Path("/usr/bin/sandbox-exec")
        if default_path.is_file():
            return str(default_path)
        return None

    def is_binary_present(self) -> bool:
        """Return True iff ``sandbox-exec`` exists on disk."""
        if self._explicit_binary is not None:
            return Path(self._explicit_binary).is_file()
        return self.resolve_binary() is not None

    def validate_profile(self, profile: PermissionProfile) -> None:
        """Validate that ``profile`` can be enforced by Seatbelt; raise fail-closed otherwise."""
        _validate_posix_sandbox_profile("macOS Seatbelt sandbox", profile)

    def probe_live(self, *, force: bool = False) -> tuple[bool, str]:
        """Execute a live ``sandbox-exec`` probe verifying write denial enforcement."""
        if self._live_probe_result is not None and not force:
            return self._live_probe_result

        if sys.platform != "darwin":
            result = (
                False,
                f"macOS Seatbelt live probe cannot run on platform '{sys.platform}'.",
            )
            self._live_probe_result = result
            return result

        binary = self.resolve_binary()
        if binary is None or not Path(binary).is_file():
            result = (False, "macOS sandbox binary 'sandbox-exec' not found.")
            self._live_probe_result = result
            return result

        try:
            with tempfile.TemporaryDirectory(prefix="codex-seatbelt-probe-") as tmpdir:
                sentinel = Path(tmpdir) / "outside_write_probe"
                probe_script = (
                    f"if touch {shlex.quote(str(sentinel))} 2>/dev/null; then "
                    "echo WRITE_ALLOWED; else echo WRITE_DENIED; fi"
                )
                probe_policy = "(version 1)\n(allow default)\n(deny file-write*)\n(deny network*)"
                proc = subprocess.run(
                    [binary, "-p", probe_policy, "--", "/bin/sh", "-c", probe_script],
                    capture_output=True,
                    text=True,
                    timeout=_LIVE_PROBE_TIMEOUT_SECONDS,
                    check=False,
                )
                if (
                    proc.returncode == 0
                    and "WRITE_DENIED" in proc.stdout
                    and not sentinel.exists()
                ):
                    result = (True, "macOS Seatbelt live probe verified write denial.")
                else:
                    result = (
                        False,
                        "macOS Seatbelt live probe failed to enforce write denial "
                        f"(rc={proc.returncode}, stdout={proc.stdout.strip()!r}, "
                        f"stderr={proc.stderr.strip()!r}).",
                    )
        except (OSError, subprocess.SubprocessError) as exc:
            result = (False, f"macOS Seatbelt live probe execution failed: {exc}")

        self._live_probe_result = result
        return result

    def enforces_isolation(
        self,
        profile: PermissionProfile | None = None,
    ) -> tuple[bool, str]:
        """Return whether ``sandbox-exec`` is present, passes live probe, and supports profile."""
        if not self.is_binary_present():
            return False, "macOS sandbox binary 'sandbox-exec' not found."
        if profile is not None:
            try:
                self.validate_profile(profile)
            except SandboxUnavailableError as exc:
                return False, str(exc)
        return self.probe_live()

    def is_available(self) -> bool:
        """Return True iff ``sandbox-exec`` passes live enforcement probing."""
        enforced, _reason = self.enforces_isolation()
        return enforced

    def build_profile(self, spec: SandboxCommandSpec) -> str:
        """Generate an SBPL Seatbelt policy restricting ``$HOME`` reads, writes, and network."""
        self.validate_profile(spec.profile)

        if _network_requires_proxy(spec.profile) and spec.proxy_port is None:
            raise SandboxUnavailableError(
                "macOS Seatbelt sandbox requires proxy_port when network.enabled=True "
                "with domain/IP filtering; failing closed."
            )
        if spec.proxy_port is not None and not (1 <= spec.proxy_port <= 65535):
            raise SandboxUnavailableError(
                f"macOS Seatbelt sandbox received invalid proxy_port: {spec.proxy_port!r}"
            )

        lines: list[str] = [
            "(version 1)",
            "(allow default)",
            "(deny file-write*)",
        ]

        has_wildcard_root = any(
            raw_root.strip() == "*" for raw_root in spec.profile.writable_roots
        )

        # Deny reading external $HOME secrets while allowing the workspace and system libs.
        home_dir = _resolve_home_dir()
        if home_dir is not None and not has_wildcard_root:
            escaped_home = _escape_sbpl_string(os.path.realpath(home_dir))
            lines.append(f'(deny file-read* (subpath "{escaped_home}"))')
            escaped_cwd = _escape_sbpl_string(os.path.realpath(spec.cwd))
            lines.append(f'(allow file-read* (subpath "{escaped_cwd}"))')

        resolved_readable: list[Path] = []
        seen_read_allows: set[str] = set()
        readable_real_paths: list[str] = []
        for raw_root in spec.profile.readable_roots:
            cleaned = raw_root.strip()
            if not cleaned:
                continue
            root_path = _resolve_root_path(cleaned, spec.cwd)
            real_root = os.path.realpath(root_path)
            if real_root not in seen_read_allows:
                seen_read_allows.add(real_root)
                resolved_readable.append(root_path)
                readable_real_paths.append(real_root)
                escaped = _escape_sbpl_string(real_root)
                lines.append(f'(allow file-read* (subpath "{escaped}"))')

        resolved_roots: list[Path] = []
        writable_real_paths: list[str] = []
        seen_writable_reals: set[str] = set()
        for raw_root in spec.profile.writable_roots:
            cleaned = raw_root.strip()
            if not cleaned or cleaned == "*":
                continue
            root_path = _resolve_root_path(cleaned, spec.cwd)
            resolved_roots.append(root_path)
            real_root = os.path.realpath(root_path)
            if real_root not in seen_read_allows:
                seen_read_allows.add(real_root)
                escaped = _escape_sbpl_string(real_root)
                lines.append(f'(allow file-read* (subpath "{escaped}"))')
            if real_root not in seen_writable_reals:
                seen_writable_reals.add(real_root)
                writable_real_paths.append(real_root)

        if has_wildcard_root:
            lines.append("(allow file-write*)")

        # Emit file-write* rules sorted by canonical path component depth ascending (U6):
        # In SBPL, last matching rule wins, so shallowest -> deepest ordering with tie-break
        # ro_root (0) < rw_root (1) < read_only_path (2) supports parent RW -> child RO ->
        # grandchild RW -> nested RO/DENY.
        # tuple: (depth, priority, real_path, action)
        write_rules: list[tuple[int, int, str, str]] = []
        writable_path_objs = [Path(p) for p in writable_real_paths]

        for real_root in readable_real_paths:
            r_path = Path(real_root)
            if has_wildcard_root or any(
                _is_subpath(r_path, w_path) and r_path != w_path for w_path in writable_path_objs
            ):
                write_rules.append((len(r_path.parts), 0, real_root, "deny"))

        for real_root in writable_real_paths:
            w_path = Path(real_root)
            write_rules.append((len(w_path.parts), 1, real_root, "allow"))

        granted_roots: list[Path] = [spec.cwd, *resolved_readable, *resolved_roots]
        overlay_bases: list[Path] = (
            [spec.cwd, *resolved_roots]
            if has_wildcard_root
            else (resolved_roots if resolved_roots else [spec.cwd])
        )
        for resolved_candidate in _resolve_in_root_read_only_paths(
            spec.profile.read_only_paths,
            overlay_bases,
            granted_roots,
            has_wildcard_root=has_wildcard_root,
        ):
            real_candidate = os.path.realpath(resolved_candidate)
            write_rules.append((len(Path(real_candidate).parts), 2, real_candidate, "deny"))

        write_rules.sort(key=lambda item: (item[0], item[1], item[2]))
        last_action_for_path: dict[str, str] = {}
        for _depth, _prio, real_path, action in write_rules:
            if last_action_for_path.get(real_path) == action:
                continue
            last_action_for_path[real_path] = action
            escaped = _escape_sbpl_string(real_path)
            lines.append(f'({action} file-write* (subpath "{escaped}"))')

        effective_denied: tuple[Path, ...] = spec.denied_paths
        if not effective_denied and spec.profile.denied_globs:
            effective_denied = materialize_denied_globs(
                spec.cwd,
                [*resolved_readable, *resolved_roots],
                spec.profile.denied_globs,
            )

        seen_denied: set[str] = set()
        for denied_path in effective_denied:
            if not denied_path.exists():
                continue
            real_denied = os.path.realpath(denied_path)
            if real_denied in seen_denied:
                continue
            seen_denied.add(real_denied)
            escaped = _escape_sbpl_string(real_denied)
            matcher_kind = "subpath" if denied_path.is_dir() else "literal"
            lines.append(f'(deny file-read* file-write* ({matcher_kind} "{escaped}"))')

        if not spec.profile.network.enabled:
            lines.append("(deny network*)")
        elif spec.proxy_port is not None:
            lines.append("(deny network*)")
            lines.append(
                f'(allow network-outbound (remote ip "localhost:{spec.proxy_port}"))'
            )
        else:
            lines.append("(allow network*)")

        return "\n".join(lines)

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build ``sandbox-exec -p <sbpl> -- /bin/sh -c <command>`` argv."""
        binary = self.resolve_binary()
        if binary is None:
            raise SandboxUnavailableError("macOS sandbox binary 'sandbox-exec' not found.")
        sbpl_profile = self.build_profile(spec)
        return [binary, "-p", sbpl_profile, "--", "/bin/sh", "-c", spec.command]


def select_sandbox_backend(
    trust_mode: ExecutionTrustMode,
    *,
    platform: str | None = None,
    profile: PermissionProfile | None = None,
) -> SandboxBackend | None:
    """Select the OS sandbox backend for ``trust_mode`` (fail-closed for ``OS_SANDBOXED``)."""
    if trust_mode == ExecutionTrustMode.TRUSTED_LOCAL_DEV:
        return None

    target_platform = sys.platform if platform is None else platform
    backend: SandboxBackend
    if target_platform == "win32":
        backend = WindowsRustSandboxBackend()
    elif target_platform.startswith("linux"):
        backend = LinuxBwrapSandboxBackend()
    elif target_platform == "darwin":
        backend = MacOSSeatbeltSandboxBackend()
    else:
        raise SandboxUnavailableError(
            f"No OS sandbox backend is supported on platform '{target_platform}'."
        )

    enforced, reason = backend.enforces_isolation(profile)
    if not enforced:
        raise SandboxUnavailableError(
            f"Required OS sandbox backend '{backend.name}' cannot enforce isolation on "
            f"'{target_platform}': {reason}"
        )

    if not backend.is_available():
        raise SandboxUnavailableError(
            f"Required OS sandbox backend '{backend.name}' is unavailable on '{target_platform}'."
        )

    return backend


def _compute_windows_lock_timeout_ms(
    timeout_seconds: float,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    """Compute cross-process ACL mutex wait timeout in ms (T5).

    Defaults to ``max(30_000, timeout_ms * 3)`` so concurrent runs on the same workspace wait
    cleanly for the mutex and each child gets its full ``timeout_seconds`` after lock acquisition.
    Honors an optional positive-integer ``CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS`` override.
    """
    raw_override = (
        env.get(_WIN_SANDBOX_LOCK_TIMEOUT_ENV_VAR)
        if env is not None
        else None
    )
    if raw_override is None:
        raw_override = os.environ.get(_WIN_SANDBOX_LOCK_TIMEOUT_ENV_VAR)
    if raw_override is not None and raw_override.strip():
        cleaned = raw_override.strip()
        try:
            parsed = int(cleaned)
        except ValueError as exc:
            raise SandboxUnavailableError(
                f"Invalid {_WIN_SANDBOX_LOCK_TIMEOUT_ENV_VAR}={cleaned!r}; "
                "expected a positive integer."
            ) from exc
        if parsed <= 0:
            raise SandboxUnavailableError(
                f"Invalid {_WIN_SANDBOX_LOCK_TIMEOUT_ENV_VAR}={cleaned!r}; must be > 0."
            )
        return parsed

    timeout_ms = max(1, int(timeout_seconds * 1000))
    return max(_WIN_MIN_LOCK_TIMEOUT_MS, timeout_ms * 3)


def _recover_windows_acl_journal(
    exe: Path,
    *,
    env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Execute ``codex-win-sandbox.exe --recover-acl-journal`` and fail loudly on any error (T2).

    Raises ``RuntimeError`` if subprocess execution fails, exits non-zero, returns invalid JSON,
    or reports a non-empty ``errors`` array in the JSON recovery report.
    """
    try:
        if env is not None:
            proc = subprocess.run(
                [str(exe), "--recover-acl-journal"],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
                env=dict(env),
            )
        else:
            proc = subprocess.run(
                [str(exe), "--recover-acl-journal"],
                capture_output=True,
                text=True,
                timeout=15.0,
                check=False,
            )
    except (OSError, subprocess.SubprocessError) as exc:
        msg = f"Windows ACL journal recovery failed ({exe}): {exc}"
        logger.error(msg)
        raise RuntimeError(msg) from exc

    raw_stdout = proc.stdout.strip()
    raw_stderr = proc.stderr.strip()

    payload: object | None = None
    json_error: str | None = None
    if raw_stdout:
        try:
            payload = json.loads(raw_stdout)
        except json.JSONDecodeError as exc:
            json_error = str(exc)

    if proc.returncode != 0:
        reported_errors: object = (
            payload.get("errors") if isinstance(payload, dict) else None
        )
        msg = (
            "Windows ACL journal recovery failed "
            f"(rc={proc.returncode}, errors={reported_errors!r}, "
            f"stdout={raw_stdout!r}, stderr={raw_stderr!r})"
        )
        logger.error(msg)
        raise RuntimeError(msg)

    if not raw_stdout or json_error is not None or not isinstance(payload, dict):
        msg = (
            "Windows ACL journal recovery returned unexpected/invalid JSON "
            f"(rc={proc.returncode}, parse_error={json_error!r}, "
            f"stdout={raw_stdout!r}, stderr={raw_stderr!r})"
        )
        logger.error(msg)
        raise RuntimeError(msg)

    errors = payload.get("errors", [])
    if not isinstance(errors, list) or len(errors) > 0:
        msg = (
            f"Windows ACL journal recovery reported errors: {errors!r} "
            f"(stdout={raw_stdout!r}, stderr={raw_stderr!r})"
        )
        logger.error(msg)
        raise RuntimeError(msg)

    return payload


def _parse_windows_status_stderr_fallback(stderr_text: str) -> dict[str, object] | None:
    """Parse the last valid ``CODEX_SANDBOX_STATUS:{...}`` fallback line from helper stderr (T9)."""
    if not stderr_text:
        return None
    for line in reversed(stderr_text.splitlines()):
        stripped = line.strip()
        if not stripped.startswith(_WIN_STATUS_FALLBACK_PREFIX):
            continue
        raw_json = stripped[len(_WIN_STATUS_FALLBACK_PREFIX) :].strip()
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            logger.warning(
                "Failed to parse Windows sandbox stderr status fallback line %r: %s",
                stripped,
                exc,
            )
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _parse_windows_status_preserved_lines(
    preserved_lines: Sequence[bytes],
) -> dict[str, object] | None:
    """Parse the last valid ``CODEX_SANDBOX_STATUS:{...}`` line captured during streaming (U8)."""
    if not preserved_lines:
        return None
    for raw_line in reversed(preserved_lines):
        decoded = raw_line.decode("utf-8", errors="replace").strip()
        if not decoded.startswith(_WIN_STATUS_FALLBACK_PREFIX):
            continue
        raw_json = decoded[len(_WIN_STATUS_FALLBACK_PREFIX) :].strip()
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            logger.warning(
                "Failed to parse preserved Windows sandbox status line %r: %s",
                decoded,
                exc,
            )
            continue
        if isinstance(payload, dict):
            return payload
    return None


def _read_windows_status(
    status_file: Path | None,
    *,
    stderr_text: str = "",
    preserved_status_lines: Sequence[bytes] = (),
) -> dict[str, object] | None:
    """Read Windows helper JSON status from ``status_file``, falling back to stderr (T5+T9+U8)."""
    if status_file is not None and status_file.is_file():
        try:
            payload = json.loads(status_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Failed to parse Windows sandbox status file %s: %s", status_file, exc)
        else:
            if isinstance(payload, dict):
                return payload
            logger.warning(
                "Windows sandbox status file %s contained non-object JSON payload.",
                status_file,
            )
    preserved_payload = _parse_windows_status_preserved_lines(preserved_status_lines)
    if preserved_payload is not None:
        return preserved_payload
    return _parse_windows_status_stderr_fallback(stderr_text)


def _read_windows_status_timed_out(
    status_file: Path | None,
    *,
    stderr_text: str = "",
    preserved_status_lines: Sequence[bytes] = (),
) -> bool:
    """Parse ``timed_out`` / ``lock_timed_out`` from status file or stderr fallback (T9 + U8)."""
    payload = _read_windows_status(
        status_file,
        stderr_text=stderr_text,
        preserved_status_lines=preserved_status_lines,
    )
    if payload is None:
        return False
    return bool(payload.get("timed_out", False) or payload.get("lock_timed_out", False))


async def execute_sandboxed_command(
    command: str,
    cwd: Path,
    config: CodexConfig,
    *,
    workspace_root: Path | None = None,
    timeout_seconds: float = 60.0,
    max_output_bytes: int | None = None,
    env: Mapping[str, str] | None = None,
    on_stdout: Callable[[str], Awaitable[None]] | None = None,
    on_stderr: Callable[[str], Awaitable[None]] | None = None,
    trust_mode: ExecutionTrustMode | None = None,
    profile: PermissionProfile | None = None,
    backend: SandboxBackend | None = None,
) -> CommandResult:
    """Unified command execution service enforcing ``ExecutionTrustMode`` fail-closed.

    - Resolves the effective ``PermissionProfile`` via ``resolve_permission_profile()`` when
      ``profile`` is not supplied.
    - Under ``ExecutionTrustMode.OS_SANDBOXED``, validates and selects an OS sandbox backend
      (raising ``SandboxUnavailableError`` fail-closed without ever falling back to host shell),
      materializes ``denied_globs``, starts a scoped ``ManagedSandboxProxy`` when networking is
      enabled, and executes the wrapped ``argv`` via ``run_command_bounded(..., argv=argv)``.
    - Under ``ExecutionTrustMode.TRUSTED_LOCAL_DEV``, runs ``run_command_bounded()`` directly.
    """
    effective_workspace_root = workspace_root if workspace_root is not None else cwd
    effective_trust_mode = (
        trust_mode if trust_mode is not None else config.execution_trust_mode
    )
    effective_max_output = (
        max_output_bytes if max_output_bytes is not None else config.max_command_output_bytes
    )
    effective_profile = (
        profile
        if profile is not None
        else resolve_permission_profile(config, workspace_root=effective_workspace_root)
    )

    if effective_trust_mode == ExecutionTrustMode.OS_SANDBOXED:
        selected_backend: SandboxBackend | None
        if backend is not None:
            enforced, reason = backend.enforces_isolation(effective_profile)
            if not enforced:
                raise SandboxUnavailableError(
                    f"OS sandbox backend '{backend.name}' cannot enforce requested policy: "
                    f"{reason}"
                )
            selected_backend = backend
        else:
            selected_backend = select_sandbox_backend(
                effective_trust_mode,
                profile=effective_profile,
            )

        if selected_backend is None:
            raise SandboxUnavailableError(
                "OS_SANDBOXED requested but no enforcing sandbox backend was returned."
            )

        resolved_cwd = cwd.resolve()
        scan_roots: list[Path] = []
        for raw_root in (*effective_profile.readable_roots, *effective_profile.writable_roots):
            cleaned = raw_root.strip()
            if not cleaned or cleaned == "*":
                continue
            scan_roots.append(_resolve_root_path(cleaned, resolved_cwd))

        denied_paths: tuple[Path, ...] = ()
        if effective_profile.denied_globs:
            denied_paths = materialize_denied_globs(
                effective_workspace_root.resolve(),
                [resolved_cwd, *scan_roots],
                effective_profile.denied_globs,
            )

        effective_env: dict[str, str] | None = dict(env) if env is not None else None
        proxy_port: int | None = None
        proxy_unix_socket: Path | None = None
        proxy_pipe_name: str | None = None
        profile_name: str | None = None

        async with contextlib.AsyncExitStack() as stack:
            # T1 + U2 + U4: On Windows, codex-win-sandbox.exe manages missing read_only_paths
            # placeholders atomically inside CrossProcessAclLock. On macOS, Seatbelt uses
            # path-based deny rules without host placeholders. On Linux (bwrap), coordinate
            # missing placeholders globally per canonical path (including wildcard "*").
            if (
                isinstance(selected_backend, LinuxBwrapSandboxBackend)
                and effective_profile.read_only_paths
            ):
                has_wildcard_writable = any(
                    raw_root.strip() == "*" for raw_root in effective_profile.writable_roots
                )
                writable_root_dirs: list[Path] = []
                for raw_root in effective_profile.writable_roots:
                    cleaned = raw_root.strip()
                    if not cleaned or cleaned == "*":
                        continue
                    writable_root_dirs.append(_resolve_root_path(cleaned, resolved_cwd))
                if has_wildcard_writable and resolved_cwd not in writable_root_dirs:
                    writable_root_dirs.insert(0, resolved_cwd)
                if writable_root_dirs or has_wildcard_writable:
                    stack.enter_context(
                        _coordinated_read_only_placeholders(
                            writable_root_dirs,
                            effective_profile.read_only_paths,
                            has_wildcard_root=has_wildcard_writable,
                        )
                    )

            if effective_profile.network.enabled:
                endpoint: SandboxProxyEndpoint | None = None
                if isinstance(selected_backend, WindowsRustSandboxBackend):
                    profile_name = f"codex.py.net.{os.getpid()}.{uuid4().hex[:12]}"
                    sid = await asyncio.to_thread(selected_backend.derive_sid, profile_name)
                    endpoint = await stack.enter_async_context(
                        ManagedSandboxProxy(
                            effective_profile.network,
                            transport="named_pipe",
                            allowed_sid=sid,
                        )
                    )
                    proxy_pipe_name = endpoint.pipe_name
                elif isinstance(selected_backend, LinuxBwrapSandboxBackend):
                    endpoint = await stack.enter_async_context(
                        ManagedSandboxProxy(
                            effective_profile.network,
                            transport="unix",
                        )
                    )
                    proxy_unix_socket = endpoint.unix_socket_path
                elif isinstance(selected_backend, MacOSSeatbeltSandboxBackend):
                    endpoint = await stack.enter_async_context(
                        ManagedSandboxProxy(
                            effective_profile.network,
                            transport="tcp",
                        )
                    )
                    proxy_port = endpoint.port

                if endpoint is not None:
                    base_env = (
                        dict(effective_env)
                        if effective_env is not None
                        else dict(os.environ)
                    )
                    if isinstance(selected_backend, WindowsRustSandboxBackend):
                        # Strip host loopback proxy URLs; the in-sandbox Rust
                        # --internal-pipe-proxy-shim binds intra-AppContainer 127.0.0.1
                        # and injects HTTP_PROXY/HTTPS_PROXY/NO_PROXY for the child.
                        for proxy_key in (
                            "HTTP_PROXY",
                            "HTTPS_PROXY",
                            "http_proxy",
                            "https_proxy",
                            "NO_PROXY",
                            "no_proxy",
                        ):
                            base_env.pop(proxy_key, None)
                        if endpoint.pipe_name is not None:
                            base_env["CODEX_SANDBOX_PROXY_PIPE"] = endpoint.pipe_name
                    else:
                        base_env.update(endpoint.proxy_env)
                    effective_env = base_env

            is_win_backend = isinstance(selected_backend, WindowsRustSandboxBackend)
            status_file_path: Path | None = None
            lock_timeout_ms: int | None = None
            if is_win_backend:
                status_dir = stack.enter_context(
                    tempfile.TemporaryDirectory(prefix="codex-win-sbx-status-")
                )
                status_file_path = Path(status_dir) / "status.json"
                lock_timeout_ms = _compute_windows_lock_timeout_ms(
                    timeout_seconds,
                    env=effective_env,
                )

            spec = SandboxCommandSpec(
                command=command,
                cwd=cwd,
                profile=effective_profile,
                timeout_seconds=timeout_seconds,
                env=effective_env,
                denied_paths=denied_paths,
                proxy_port=proxy_port,
                proxy_unix_socket=proxy_unix_socket,
                proxy_pipe_name=proxy_pipe_name,
                profile_name=profile_name,
                lock_timeout_ms=lock_timeout_ms,
                status_file=status_file_path,
                require_existing_read_only_paths=isinstance(
                    selected_backend, LinuxBwrapSandboxBackend
                ),
            )
            wrapped_argv = selected_backend.build_argv(spec)
            win_exe = Path(wrapped_argv[0]) if is_win_backend and wrapped_argv else None
            outer_timeout = (
                ((lock_timeout_ms or 0) / 1000.0)
                + timeout_seconds
                + _WIN_TIMEOUT_CLEANUP_GRACE_SECONDS
                if is_win_backend
                else timeout_seconds
            )
            captured_status_lines: list[bytes] = []
            run_kwargs: dict[str, Any] = {
                "cwd": cwd,
                "env": effective_env,
                "timeout_seconds": outer_timeout,
                "max_output_bytes": effective_max_output,
                "on_stdout": on_stdout,
                "on_stderr": on_stderr,
                "argv": wrapped_argv,
            }
            if is_win_backend:
                run_sig = inspect.signature(run_command_bounded)
                if (
                    "preserved_stderr_prefixes" in run_sig.parameters
                    or any(
                        param.kind == inspect.Parameter.VAR_KEYWORD
                        for param in run_sig.parameters.values()
                    )
                ):
                    run_kwargs["preserved_stderr_prefixes"] = (
                        _WIN_STATUS_FALLBACK_PREFIX_BYTES,
                    )
                    run_kwargs["preserved_stderr_lines"] = captured_status_lines

            needs_win_recovery = False
            try:
                result = await run_command_bounded(command, **run_kwargs)
                if is_win_backend and result.timed_out:
                    needs_win_recovery = True
            except BaseException:
                if is_win_backend:
                    needs_win_recovery = True
                raise
            finally:
                if needs_win_recovery and win_exe is not None:
                    # Synchronous checked recovery runs inside finally AFTER
                    # run_command_bounded has reaped the helper PID and BEFORE
                    # returning or re-raising asyncio.CancelledError (R3/H5/T2).
                    # Fails loudly (RuntimeError) if --recover-acl-journal exits non-zero
                    # or reports any recovery errors.
                    _recover_windows_acl_journal(win_exe, env=effective_env)

            if is_win_backend:
                outer_timed_out = result.timed_out
                status_payload = _read_windows_status(
                    status_file_path,
                    stderr_text=result.stderr,
                    preserved_status_lines=captured_status_lines,
                )
                helper_timed_out = bool(
                    status_payload is not None
                    and (
                        status_payload.get("timed_out", False)
                        or status_payload.get("lock_timed_out", False)
                    )
                )
                result.timed_out = outer_timed_out or helper_timed_out
                if (
                    status_payload is not None
                    and status_payload.get("lock_timed_out") is True
                ):
                    lock_err = status_payload.get("error")
                    if (
                        isinstance(lock_err, str)
                        and lock_err
                        and lock_err not in result.stderr
                    ):
                        sep = (
                            "\n"
                            if result.stderr and not result.stderr.endswith("\n")
                            else ""
                        )
                        result.stderr = f"{result.stderr}{sep}{lock_err}"
            return result

    if effective_trust_mode == ExecutionTrustMode.TRUSTED_LOCAL_DEV:
        return await run_command_bounded(
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            max_output_bytes=effective_max_output,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
        )

    raise SandboxUnavailableError(
        f"Unsupported execution trust mode: {effective_trust_mode!r}"
    )
