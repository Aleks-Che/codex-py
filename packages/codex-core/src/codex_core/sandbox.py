"""Cross-platform OS sandbox backends and unified sandboxed command execution."""

from __future__ import annotations

import asyncio
import contextlib
import fnmatch
import json
import logging
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import NoReturn, Protocol, runtime_checkable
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
_WIN_SANDBOX_BINARY_NAME = "codex-win-sandbox.exe"
_WIN_SANDBOX_REL_CANDIDATES: tuple[Path, ...] = (
    Path("native") / "codex-win-sandbox" / "target" / "release" / _WIN_SANDBOX_BINARY_NAME,
    Path("native") / "codex-win-sandbox" / "target" / "debug" / _WIN_SANDBOX_BINARY_NAME,
)
_LIVE_PROBE_TIMEOUT_SECONDS = 5.0
_WIN_LIVE_PROBE_TIMEOUT_SECONDS = 10.0
_WIN_TIMEOUT_CLEANUP_GRACE_SECONDS = 5.0
_MAX_WIN_PROFILE_NAME_LEN = 64
_SANDBOX_UDS_MOUNT_PATH = "/tmp/codex-proxy.sock"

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
    status_file: Path | None = None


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


def _prepare_read_only_placeholders(
    writable_roots: Sequence[Path],
    read_only_paths: Sequence[str],
    created_dirs: list[Path],
) -> None:
    """Create temporary empty placeholder dirs for nonexistent in-root ``read_only_paths``.

    Supports both relative paths and canonical absolute paths that lie strictly inside any
    existing ``writable_roots`` directory, rejecting ``..`` traversal and escaping symlinks.
    Records only newly created directories into ``created_dirs`` so callers can remove them
    in reverse order on teardown. Any failure creating or validating a required placeholder
    rolls back directories created in this call and raises ``SandboxUnavailableError``
    fail-closed before spawning.
    """
    initial_len = len(created_dirs)
    locally_created: list[Path] = []

    def _rollback_and_fail(candidate: Path | str, exc: Exception) -> NoReturn:
        _cleanup_placeholder_dirs(locally_created)
        del created_dirs[initial_len:]
        raise SandboxUnavailableError(
            f"Failed to prepare read-only placeholder for {candidate}: {exc}"
        ) from exc

    resolved_bases: list[Path] = []
    seen_bases: set[str] = set()
    for raw_base in writable_roots:
        try:
            resolved_base = raw_base.resolve()
        except (OSError, ValueError) as exc:
            _rollback_and_fail(raw_base, exc)
        if not resolved_base.is_dir():
            continue
        key = _path_dedup_key(resolved_base)
        if key not in seen_bases:
            seen_bases.add(key)
            resolved_bases.append(resolved_base)

    if not resolved_bases:
        return

    for protected in read_only_paths:
        cleaned = protected.strip()
        if not cleaned:
            continue
        if "\x00" in cleaned:
            _rollback_and_fail(protected, ValueError("null byte in path"))

        norm = cleaned.replace("\\", "/")
        has_drive_prefix = len(norm) >= 2 and norm[1] == ":" and norm[0].isalpha()
        is_abs = (
            norm.startswith("/")
            or has_drive_prefix
            or PurePosixPath(norm).is_absolute()
            or PureWindowsPath(cleaned).is_absolute()
        )

        targets: list[tuple[Path, list[str]]] = []
        if is_abs:
            raw_abs = Path(cleaned)
            if not raw_abs.is_absolute():
                # Foreign-platform absolute path cannot lie inside local writable roots.
                continue
            try:
                resolved_abs = raw_abs.resolve()
            except (OSError, ValueError) as exc:
                _rollback_and_fail(raw_abs, exc)
            for base in resolved_bases:
                if not _is_subpath(resolved_abs, base):
                    continue
                try:
                    rel_parts = [
                        part
                        for part in resolved_abs.relative_to(base).parts
                        if part and part != "."
                    ]
                except ValueError as exc:
                    _rollback_and_fail(resolved_abs, exc)
                if not rel_parts or ".." in rel_parts:
                    continue
                targets.append((base, rel_parts))
        else:
            raw_parts = [part for part in norm.split("/") if part]
            if ".." in raw_parts:
                continue
            parts = [part for part in raw_parts if part != "."]
            if not parts:
                continue
            for base in resolved_bases:
                targets.append((base, parts))

        for base, parts in targets:
            candidate = base.joinpath(*parts)
            current = base
            for idx, part in enumerate(parts):
                nxt = current / part
                if nxt.is_symlink():
                    try:
                        resolved_nxt = nxt.resolve()
                    except (OSError, ValueError) as exc:
                        _rollback_and_fail(candidate, exc)
                    if not _is_subpath(resolved_nxt, base):
                        _rollback_and_fail(
                            candidate,
                            ValueError(f"symlink {nxt} escapes writable root {base}"),
                        )
                    if idx < len(parts) - 1 and not resolved_nxt.is_dir():
                        _rollback_and_fail(
                            candidate,
                            ValueError(f"intermediate symlink {nxt} is not a directory"),
                        )
                    current = nxt
                    continue

                if nxt.exists():
                    try:
                        resolved_nxt = nxt.resolve()
                    except (OSError, ValueError) as exc:
                        _rollback_and_fail(candidate, exc)
                    if not _is_subpath(resolved_nxt, base):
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
                if not _is_subpath(resolved_parent, base):
                    _rollback_and_fail(
                        candidate,
                        ValueError(f"parent path {resolved_parent} escapes writable root {base}"),
                    )
                try:
                    nxt.mkdir(exist_ok=False)
                except FileExistsError:
                    # Another process created it concurrently; verify it is usable and do not
                    # claim ownership for teardown.
                    if nxt.is_symlink():
                        _rollback_and_fail(
                            candidate,
                            ValueError(f"concurrently created symlink at {nxt}"),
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

        argv: list[str] = [
            str(exe),
            "--cwd",
            str(resolved_cwd),
            "--mode",
            mode,
            "--timeout-ms",
            str(timeout_ms),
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
        seen_ro_paths: set[str] = set()
        for protected in spec.profile.read_only_paths:
            cleaned = protected.strip()
            if not cleaned:
                continue
            prot_path = Path(cleaned)
            candidates = (
                [prot_path]
                if prot_path.is_absolute()
                else [base / prot_path for base in overlay_bases]
            )
            for candidate in candidates:
                resolved_candidate = candidate.resolve()
                if not _is_within_granted_roots(resolved_candidate, granted_roots):
                    continue
                if not resolved_candidate.exists():
                    continue
                cand_key = _path_dedup_key(resolved_candidate)
                if cand_key not in seen_ro_paths:
                    seen_ro_paths.add(cand_key)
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

        has_wildcard_root = "*" in spec.profile.writable_roots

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
                argv.extend(["--ro-bind", key, key])

        bound_roots: list[Path] = []
        for raw_root in spec.profile.writable_roots:
            if raw_root == "*":
                argv.extend(["--bind", "/", "/"])
                continue
            root_path = _resolve_root_path(raw_root, spec.cwd)
            root_str = str(root_path)
            argv.extend(["--bind", root_str, root_str])
            bound_roots.append(root_path)

        # Overlay protected paths as read-only on top of writable roots (or cwd if read-only).
        # Never bind external paths outside granted roots (H2).
        granted_roots: list[Path] = [spec.cwd, *resolved_readable, *bound_roots]
        overlay_bases = bound_roots if bound_roots else [spec.cwd]
        seen_overlays: set[str] = set()
        for protected in spec.profile.read_only_paths:
            cleaned = protected.strip()
            if not cleaned:
                continue
            prot_path = Path(cleaned)
            candidates = (
                [prot_path]
                if prot_path.is_absolute()
                else [base / prot_path for base in overlay_bases]
            )
            for candidate in candidates:
                if not has_wildcard_root and not _is_within_granted_roots(candidate, granted_roots):
                    continue
                overlay_str = str(candidate)
                if overlay_str not in seen_overlays:
                    seen_overlays.add(overlay_str)
                    flag = "--ro-bind" if candidate.exists() else "--ro-bind-try"
                    argv.extend([flag, overlay_str, overlay_str])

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

        has_wildcard_root = "*" in spec.profile.writable_roots

        # Deny reading external $HOME secrets while allowing the workspace and system libs.
        home_dir = _resolve_home_dir()
        if home_dir is not None and not has_wildcard_root:
            escaped_home = _escape_sbpl_string(os.path.realpath(home_dir))
            lines.append(f'(deny file-read* (subpath "{escaped_home}"))')
            escaped_cwd = _escape_sbpl_string(os.path.realpath(spec.cwd))
            lines.append(f'(allow file-read* (subpath "{escaped_cwd}"))')

        resolved_readable: list[Path] = []
        seen_readable: set[str] = set()
        for raw_root in spec.profile.readable_roots:
            cleaned = raw_root.strip()
            if not cleaned:
                continue
            root_path = _resolve_root_path(cleaned, spec.cwd)
            real_root = os.path.realpath(root_path)
            if real_root not in seen_readable:
                seen_readable.add(real_root)
                resolved_readable.append(root_path)
                escaped = _escape_sbpl_string(real_root)
                lines.append(f'(allow file-read* (subpath "{escaped}"))')

        resolved_roots: list[Path] = []
        for raw_root in spec.profile.writable_roots:
            if raw_root == "*":
                lines.append("(allow file-write*)")
                continue
            root_path = _resolve_root_path(raw_root, spec.cwd)
            resolved_roots.append(root_path)
            escaped = _escape_sbpl_string(os.path.realpath(root_path))
            lines.append(f'(allow file-read* (subpath "{escaped}"))')
            lines.append(f'(allow file-write* (subpath "{escaped}"))')

        granted_roots: list[Path] = [spec.cwd, *resolved_readable, *resolved_roots]
        overlay_bases = resolved_roots if resolved_roots else [spec.cwd]
        seen_protected: set[str] = set()
        for protected in spec.profile.read_only_paths:
            cleaned = protected.strip()
            if not cleaned:
                continue
            prot_path = Path(cleaned)
            candidates = (
                [prot_path]
                if prot_path.is_absolute()
                else [base / prot_path for base in overlay_bases]
            )
            for candidate in candidates:
                if not has_wildcard_root and not _is_within_granted_roots(candidate, granted_roots):
                    continue
                real_candidate = os.path.realpath(candidate)
                if real_candidate not in seen_protected:
                    seen_protected.add(real_candidate)
                    escaped = _escape_sbpl_string(real_candidate)
                    lines.append(f'(deny file-write* (subpath "{escaped}"))')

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


def _recover_windows_acl_journal(exe: Path) -> None:
    """Execute ``codex-win-sandbox.exe --recover-acl-journal`` and log any failure."""
    try:
        proc = subprocess.run(
            [str(exe), "--recover-acl-journal"],
            capture_output=True,
            text=True,
            timeout=15.0,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.error("Failed to run Windows ACL journal recovery (%s): %s", exe, exc)
        return

    if proc.returncode != 0:
        logger.error(
            "Windows ACL journal recovery exited non-zero (rc=%s, stdout=%r, stderr=%r)",
            proc.returncode,
            proc.stdout.strip(),
            proc.stderr.strip(),
        )


def _read_windows_status_timed_out(status_file: Path | None) -> bool:
    """Parse ``timed_out`` from the Windows helper out-of-band JSON status file when present."""
    if status_file is None or not status_file.is_file():
        return False
    try:
        payload = json.loads(status_file.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("Failed to parse Windows sandbox status file %s: %s", status_file, exc)
        return False
    if not isinstance(payload, dict):
        return False
    return bool(payload.get("timed_out", False))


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
            if isinstance(
                selected_backend,
                (WindowsRustSandboxBackend, LinuxBwrapSandboxBackend),
            ) and effective_profile.read_only_paths:
                writable_root_dirs: list[Path] = []
                for raw_root in effective_profile.writable_roots:
                    cleaned = raw_root.strip()
                    if not cleaned or cleaned == "*":
                        continue
                    writable_root_dirs.append(_resolve_root_path(cleaned, resolved_cwd))
                if writable_root_dirs:
                    created_placeholders: list[Path] = []
                    stack.callback(_cleanup_placeholder_dirs, created_placeholders)
                    _prepare_read_only_placeholders(
                        writable_root_dirs,
                        effective_profile.read_only_paths,
                        created_placeholders,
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
            if is_win_backend:
                status_dir = stack.enter_context(
                    tempfile.TemporaryDirectory(prefix="codex-win-sbx-status-")
                )
                status_file_path = Path(status_dir) / "status.json"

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
                status_file=status_file_path,
            )
            wrapped_argv = selected_backend.build_argv(spec)
            win_exe = Path(wrapped_argv[0]) if is_win_backend and wrapped_argv else None
            outer_timeout = (
                timeout_seconds + _WIN_TIMEOUT_CLEANUP_GRACE_SECONDS
                if is_win_backend
                else timeout_seconds
            )
            needs_win_recovery = False
            try:
                result = await run_command_bounded(
                    command,
                    cwd=cwd,
                    env=effective_env,
                    timeout_seconds=outer_timeout,
                    max_output_bytes=effective_max_output,
                    on_stdout=on_stdout,
                    on_stderr=on_stderr,
                    argv=wrapped_argv,
                )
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
                    # returning or re-raising asyncio.CancelledError (R3/H5).
                    _recover_windows_acl_journal(win_exe)

            if is_win_backend:
                outer_timed_out = result.timed_out
                helper_timed_out = _read_windows_status_timed_out(status_file_path)
                result.timed_out = outer_timed_out or helper_timed_out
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
