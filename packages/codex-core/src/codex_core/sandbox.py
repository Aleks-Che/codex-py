"""Cross-platform OS sandbox backends (Windows Rust helper, Linux bwrap, macOS Seatbelt)."""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from codex_protocol import ExecutionTrustMode, PermissionProfile

_WIN_SANDBOX_ENV_VAR = "CODEX_WIN_SANDBOX_BIN"
_WIN_SANDBOX_BINARY_NAME = "codex-win-sandbox.exe"
_WIN_SANDBOX_REL_CANDIDATES: tuple[Path, ...] = (
    Path("native") / "codex-win-sandbox" / "target" / "release" / _WIN_SANDBOX_BINARY_NAME,
    Path("native") / "codex-win-sandbox" / "target" / "debug" / _WIN_SANDBOX_BINARY_NAME,
)


class SandboxUnavailableError(RuntimeError):
    """Raised fail-closed when an OS sandbox is required but unavailable."""


@dataclass(slots=True)
class SandboxCommandSpec:
    """Parameters describing a shell command to wrap inside an OS sandbox."""

    command: str
    cwd: Path
    profile: PermissionProfile
    timeout_seconds: float = 60.0
    env: dict[str, str] | None = None


@runtime_checkable
class SandboxBackend(Protocol):
    """Platform-specific OS sandbox wrapper protocol."""

    name: str

    def is_available(self) -> bool: ...

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]: ...


def _escape_sbpl_string(value: str) -> str:
    """Escape a path string for safe embedding inside SBPL double quotes."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _resolve_root_path(raw_root: str, cwd: Path) -> Path:
    path = Path(raw_root)
    if path.is_absolute():
        return path
    return cwd / path


class WindowsRustSandboxBackend:
    """Windows OS sandbox backend backed by the native ``codex-win-sandbox.exe`` helper."""

    name: str = "windows-rust-sandbox"

    def __init__(self, binary_path: str | Path | None = None) -> None:
        self._explicit_binary = Path(binary_path) if binary_path is not None else None

    def resolve_binary(self) -> Path | None:
        """Locate ``codex-win-sandbox.exe`` via explicit path, env var, bundle, or repo build."""
        if self._explicit_binary is not None:
            return self._explicit_binary if self._explicit_binary.is_file() else None

        env_override = os.environ.get(_WIN_SANDBOX_ENV_VAR)
        if env_override:
            env_path = Path(env_override)
            if env_path.is_file():
                return env_path

        bundled = Path(__file__).resolve().parent / "_bin" / _WIN_SANDBOX_BINARY_NAME
        if bundled.is_file():
            return bundled

        search_roots: list[Path] = []
        for anchor in (Path(__file__).resolve().parent, Path.cwd().resolve()):
            for candidate_root in (anchor, *anchor.parents):
                if candidate_root not in search_roots:
                    search_roots.append(candidate_root)

        for root in search_roots:
            for rel_candidate in _WIN_SANDBOX_REL_CANDIDATES:
                candidate = root / rel_candidate
                if candidate.is_file():
                    return candidate

        which_hit = shutil.which(_WIN_SANDBOX_BINARY_NAME) or shutil.which("codex-win-sandbox")
        if which_hit:
            return Path(which_hit)

        return None

    def is_available(self) -> bool:
        """Return True iff ``codex-win-sandbox.exe`` is present on disk."""
        return self.resolve_binary() is not None

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build fail-closed argv invoking ``codex-win-sandbox.exe`` (no ``--allow-fallback``)."""
        exe = self.resolve_binary()
        if exe is None:
            raise SandboxUnavailableError(
                f"{_WIN_SANDBOX_BINARY_NAME} not found; set {_WIN_SANDBOX_ENV_VAR} or build "
                "native/codex-win-sandbox."
            )

        mode = "workspace-write" if spec.profile.writable_roots else "read-only"
        timeout_ms = max(1, int(spec.timeout_seconds * 1000))

        return [
            str(exe),
            "--cwd",
            str(spec.cwd.resolve()),
            "--mode",
            mode,
            "--timeout-ms",
            str(timeout_ms),
            "--",
            "cmd.exe",
            "/d",
            "/s",
            "/c",
            spec.command,
        ]


class LinuxBwrapSandboxBackend:
    """Linux OS sandbox backend using unprivileged ``bubblewrap`` (``bwrap``)."""

    name: str = "linux-bwrap"

    def __init__(self, bwrap_path: str | Path | None = None) -> None:
        self._explicit_binary = str(bwrap_path) if bwrap_path is not None else None

    def resolve_binary(self) -> str | None:
        """Locate ``bwrap`` on PATH or return the explicit override."""
        if self._explicit_binary is not None:
            return self._explicit_binary
        return shutil.which("bwrap")

    def is_available(self) -> bool:
        """Return True iff ``bwrap`` is installed and executable."""
        if self._explicit_binary is not None:
            return Path(self._explicit_binary).is_file()
        return shutil.which("bwrap") is not None

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build a ``bwrap`` command with RO root, writable roots, and protected RO overlays."""
        bwrap_bin = self.resolve_binary()
        if bwrap_bin is None:
            raise SandboxUnavailableError("Linux sandbox binary 'bwrap' not found on PATH.")

        argv: list[str] = [
            bwrap_bin,
            "--die-with-parent",
            "--new-session",
        ]
        if not spec.profile.network.enabled:
            argv.append("--unshare-net")

        argv.extend(["--ro-bind", "/", "/"])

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
        overlay_bases = bound_roots if bound_roots else [spec.cwd]
        seen_overlays: set[str] = set()
        for protected in spec.profile.read_only_paths:
            cleaned = protected.strip()
            if not cleaned:
                continue
            prot_path = Path(cleaned)
            if prot_path.is_absolute():
                overlay_str = str(prot_path)
                if overlay_str not in seen_overlays:
                    seen_overlays.add(overlay_str)
                    argv.extend(["--ro-bind", overlay_str, overlay_str])
            else:
                for base in overlay_bases:
                    overlay_str = str(base / prot_path)
                    if overlay_str not in seen_overlays:
                        seen_overlays.add(overlay_str)
                        argv.extend(["--ro-bind", overlay_str, overlay_str])

        argv.extend(["--chdir", str(spec.cwd), "--", "/bin/sh", "-c", spec.command])
        return argv


class MacOSSeatbeltSandboxBackend:
    """macOS OS sandbox backend using ``sandbox-exec`` with inline Seatbelt SBPL policy."""

    name: str = "macos-seatbelt"

    def __init__(self, sandbox_exec_path: str | Path | None = None) -> None:
        self._explicit_binary = str(sandbox_exec_path) if sandbox_exec_path is not None else None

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

    def is_available(self) -> bool:
        """Return True iff ``sandbox-exec`` is available on this host."""
        if self._explicit_binary is not None:
            return Path(self._explicit_binary).is_file()
        return self.resolve_binary() is not None

    def build_profile(self, spec: SandboxCommandSpec) -> str:
        """Generate an SBPL Seatbelt policy restricting writes and network egress."""
        lines: list[str] = [
            "(version 1)",
            "(allow default)",
            "(deny file-write*)",
        ]

        resolved_roots: list[Path] = []
        for raw_root in spec.profile.writable_roots:
            if raw_root == "*":
                lines.append("(allow file-write*)")
                continue
            root_path = _resolve_root_path(raw_root, spec.cwd)
            resolved_roots.append(root_path)
            escaped = _escape_sbpl_string(os.path.realpath(root_path))
            lines.append(f'(allow file-write* (subpath "{escaped}"))')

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
                real_candidate = os.path.realpath(candidate)
                if real_candidate not in seen_protected:
                    seen_protected.add(real_candidate)
                    escaped = _escape_sbpl_string(real_candidate)
                    lines.append(f'(deny file-write* (subpath "{escaped}"))')

        if not spec.profile.network.enabled:
            lines.append("(deny network*)")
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

    if not backend.is_available():
        raise SandboxUnavailableError(
            f"Required OS sandbox backend '{backend.name}' is unavailable on '{target_platform}'."
        )

    return backend
