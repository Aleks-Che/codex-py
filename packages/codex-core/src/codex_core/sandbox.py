"""Cross-platform OS sandbox backends and unified sandboxed command execution."""

from __future__ import annotations

import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from codex_core.permissions import resolve_permission_profile
from codex_core.process import CommandResult, run_command_bounded
from codex_protocol import CodexConfig, ExecutionTrustMode, PermissionProfile

_WIN_SANDBOX_ENV_VAR = "CODEX_WIN_SANDBOX_BIN"
_WIN_SANDBOX_BINARY_NAME = "codex-win-sandbox.exe"
_WIN_SANDBOX_REL_CANDIDATES: tuple[Path, ...] = (
    Path("native") / "codex-win-sandbox" / "target" / "release" / _WIN_SANDBOX_BINARY_NAME,
    Path("native") / "codex-win-sandbox" / "target" / "debug" / _WIN_SANDBOX_BINARY_NAME,
)
_LIVE_PROBE_TIMEOUT_SECONDS = 5.0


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


def _validate_posix_sandbox_profile(backend_label: str, profile: PermissionProfile) -> None:
    """Fail closed if ``profile`` requests controls this OS sandbox backend cannot enforce."""
    if profile.denied_globs:
        raise SandboxUnavailableError(
            f"{backend_label} cannot enforce denied_globs ({profile.denied_globs}) on readable "
            "directory trees; failing closed."
        )

    if profile.network.enabled and (
        profile.network.allow_domains
        or profile.network.deny_domains
        or profile.network.block_private_ips
    ):
        raise SandboxUnavailableError(
            f"{backend_label} cannot enforce network domain allow/deny rules or private-IP "
            "blocking when network.enabled=True without forced proxy interception; failing closed."
        )


class WindowsRustSandboxBackend:
    """Windows sandbox helper backend backed by native ``codex-win-sandbox.exe``.

    Note: The current native helper enforces RestrictedToken + JobObject ONLY and does
    NOT enforce AppContainer/DACL filesystem boundaries or network restrictions. It
    therefore fails closed for ``ExecutionTrustMode.OS_SANDBOXED`` while keeping
    ``resolve_binary()``, ``is_binary_present()``, and ``build_argv()`` available for
    explicit diagnostic use.
    """

    name: str = "windows-rust-sandbox"

    def __init__(self, binary_path: str | Path | None = None) -> None:
        self._explicit_binary = Path(binary_path) if binary_path is not None else None

    def resolve_binary(self) -> Path | None:
        """Locate ``codex-win-sandbox.exe`` via explicit path, env, bundle, exe-dir, or repo."""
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

        # Packaged/frozen executables (e.g. Desktop release) ship the helper adjacent
        # to sys.executable or inside an adjacent `_bin/` directory.
        exe_parent = Path(sys.executable).resolve().parent
        for exe_candidate in (
            exe_parent / _WIN_SANDBOX_BINARY_NAME,
            exe_parent / "_bin" / _WIN_SANDBOX_BINARY_NAME,
        ):
            if exe_candidate.is_file():
                return exe_candidate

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

    def is_binary_present(self) -> bool:
        """Return True iff ``codex-win-sandbox.exe`` is present on disk (diagnostic only)."""
        return self.resolve_binary() is not None

    def enforces_isolation(
        self,
        profile: PermissionProfile | None = None,
    ) -> tuple[bool, str]:
        """Always fail closed until Windows AppContainer/DACL FS and network isolation exist."""
        del profile
        if not self.is_binary_present():
            return (
                False,
                f"{_WIN_SANDBOX_BINARY_NAME} not found, and the current Windows native helper "
                "lacks AppContainer/DACL filesystem and network isolation.",
            )
        return (
            False,
            "Windows native helper 'codex-win-sandbox.exe' only enforces RestrictedToken + "
            "JobObject and lacks AppContainer/DACL filesystem boundaries (writable_roots, "
            "read_only_paths, denied_globs) and network isolation; OS_SANDBOXED fails closed.",
        )

    def is_available(self) -> bool:
        """Return False fail-closed because enforced Windows OS sandboxing is not implemented."""
        enforced, _reason = self.enforces_isolation()
        return enforced

    def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
        """Build fail-closed argv invoking ``codex-win-sandbox.exe`` (diagnostic helper)."""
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

        argv: list[str] = [
            bwrap_bin,
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
        ]
        if not spec.profile.network.enabled:
            argv.append("--unshare-net")

        argv.extend(["--ro-bind", "/", "/"])
        argv.extend(["--dev", "/dev", "--proc", "/proc"])

        has_wildcard_root = "*" in spec.profile.writable_roots

        # Hide host $HOME secrets with a fresh tmpfs before binding workspace/writable roots.
        home_dir = _resolve_home_dir()
        if home_dir is not None and not has_wildcard_root:
            argv.extend(["--tmpfs", str(home_dir)])
            if _is_subpath(spec.cwd, home_dir) and spec.cwd != home_dir:
                cwd_str = str(spec.cwd)
                argv.extend(["--ro-bind", cwd_str, cwd_str])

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
      (raising ``SandboxUnavailableError`` fail-closed without ever falling back to host shell)
      and executes the wrapped ``argv`` via ``run_command_bounded(..., argv=argv)``.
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

        spec = SandboxCommandSpec(
            command=command,
            cwd=cwd,
            profile=effective_profile,
            timeout_seconds=timeout_seconds,
            env=dict(env) if env is not None else None,
        )
        wrapped_argv = selected_backend.build_argv(spec)
        return await run_command_bounded(
            command,
            cwd=cwd,
            env=env,
            timeout_seconds=timeout_seconds,
            max_output_bytes=effective_max_output,
            on_stdout=on_stdout,
            on_stderr=on_stderr,
            argv=wrapped_argv,
        )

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
