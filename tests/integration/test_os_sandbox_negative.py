"""Live negative OS sandbox integration tests (Windows AppContainer, macOS Seatbelt, Linux bwrap).

These tests execute REAL commands through ``execute_sandboxed_command`` and ``RunCommandTool``
with ``ExecutionTrustMode.OS_SANDBOXED`` — with NO mocking of sandbox execution — to verify
negative security invariants end-to-end against the host OS kernel.
"""

from __future__ import annotations

import asyncio
import contextlib
import os
import shlex
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from codex_core.config_loader import grant_permission_path, revoke_permission_path
from codex_core.engine import CodexEngine
from codex_core.fake_provider import FakeModelProvider
from codex_core.sandbox import (
    SandboxBackend,
    SandboxUnavailableError,
    WindowsRustSandboxBackend,
    execute_sandboxed_command,
    select_sandbox_backend,
)
from codex_core.tools import RunCommandTool
from codex_protocol import (
    CodexConfig,
    ExecutionTrustMode,
    NetworkPolicy,
    PermissionProfile,
    SandboxMode,
)
from codex_server.automations import AutomationScheduler, AutomationSecurityError


def _require_live_os_sandbox() -> SandboxBackend:
    """Return the active live OS sandbox backend, or skip/fail cleanly when unavailable."""
    try:
        backend = select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED)
    except SandboxUnavailableError as exc:
        strict_ci = os.environ.get("CODEX_REQUIRE_OS_SANDBOX") == "1"
        win_binary_present = (
            sys.platform == "win32" and WindowsRustSandboxBackend().is_binary_present()
        )
        if strict_ci or win_binary_present:
            pytest.fail(f"Expected live OS sandbox enforcement on {sys.platform}: {exc}")
        pytest.skip(f"Live OS sandbox unavailable on {sys.platform}: {exc}")
    assert backend is not None
    return backend


def _read_file_cmd(path: Path) -> str:
    if sys.platform == "win32":
        return f'type "{path}"'
    return f"cat {shlex.quote(str(path))}"


def _write_file_cmd(path: Path, text: str) -> str:
    if sys.platform == "win32":
        return f'echo {text}>"{path}"'
    return f"printf '%s' {shlex.quote(text)} > {shlex.quote(str(path))}"


def _is_under_dir(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _python_client_exec_and_roots() -> tuple[str, list[str]]:
    """Return a standalone Python command path and explicit read-only roots needed on Windows."""
    if sys.platform == "win32":
        base_prefix = Path(sys.base_prefix).resolve()
        base_python = base_prefix / "python.exe"
        if base_python.is_file():
            return str(base_python), [str(base_prefix)]
        exe_path = Path(sys.executable).resolve()
        roots = [str(base_prefix), str(Path(sys.prefix).resolve())]
        return str(exe_path), roots
    return "/usr/bin/env python3", []


@contextlib.contextmanager
def _home_temp_dir(prefix: str) -> Iterator[Path]:
    """Create and clean up a temporary directory under ``Path.home()``."""
    with tempfile.TemporaryDirectory(dir=Path.home(), prefix=prefix) as raw_dir:
        yield Path(raw_dir)


# ---------------------------------------------------------------------------
# 1. Outside Secret Read Blocked
# ---------------------------------------------------------------------------


async def test_os_sandbox_blocks_reading_outside_secret(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "workspace"
    workspace.mkdir()

    sibling_outside = tmp_path / "ungranted_outside"
    sibling_outside.mkdir()
    sibling_secret = "TOP_SECRET_SIBLING_TOKEN_98765"
    sibling_secret_file = sibling_outside / "secret.txt"
    sibling_secret_file.write_text(sibling_secret + "\n", encoding="utf-8")

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    with _home_temp_dir(".codex-sbx-secret-") as home_secret_dir:
        home_secret = "TOP_SECRET_HOME_TOKEN_54321"
        home_secret_file = home_secret_dir / "secret.txt"
        home_secret_file.write_text(home_secret + "\n", encoding="utf-8")

        # Verify via execute_sandboxed_command
        res_home = await execute_sandboxed_command(
            _read_file_cmd(home_secret_file),
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res_home.exit_code != 0, f"Expected outside $HOME read denial, got {res_home}"
        assert home_secret not in res_home.stdout
        assert home_secret not in res_home.stderr

        # Also verify through RunCommandTool end-to-end
        tool = RunCommandTool(config=cfg)
        tool_res = await tool.execute(
            {"command": _read_file_cmd(home_secret_file), "timeout_seconds": 15.0},
            cwd=workspace,
        )
        assert tool_res.is_error is True
        assert home_secret not in tool_res.output

    # On Windows (strict AppContainer disk isolation) and whenever tmp_path lives under $HOME
    # or /tmp on POSIX, reading an ungranted sibling outside directory MUST also be blocked.
    sibling_must_be_blocked = (
        sys.platform == "win32"
        or _is_under_dir(sibling_outside, Path.home())
        or (sys.platform.startswith("linux") and _is_under_dir(sibling_outside, Path("/tmp")))
    )
    if sibling_must_be_blocked:
        res_sibling = await execute_sandboxed_command(
            _read_file_cmd(sibling_secret_file),
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res_sibling.exit_code != 0, (
            f"Expected sibling outside read denial, got {res_sibling}"
        )
        assert sibling_secret not in res_sibling.stdout
        assert sibling_secret not in res_sibling.stderr


# ---------------------------------------------------------------------------
# 2. Read-Only Mode Blocks Workspace Write
# ---------------------------------------------------------------------------


async def test_os_sandbox_read_only_blocks_workspace_write(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_readonly"
    workspace.mkdir()
    target = workspace / "blocked_write.txt"

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    result = await execute_sandboxed_command(
        _write_file_cmd(target, "should_not_write"),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert result.exit_code != 0, f"Expected read-only write denial, got {result}"
    assert not target.exists(), "Read-only OS sandbox allowed file creation inside workspace!"


# ---------------------------------------------------------------------------
# 3. Workspace-Write Allows Inside, Blocks Outside
# ---------------------------------------------------------------------------


async def test_os_sandbox_workspace_write_allows_inside_blocks_outside(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_write"
    outside = tmp_path / "outside_write"
    workspace.mkdir()
    outside.mkdir()

    inside_file = workspace / "inside_ok.txt"
    outside_file = outside / "outside_escape.txt"

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    inside_res = await execute_sandboxed_command(
        _write_file_cmd(inside_file, "workspace_write_ok"),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert inside_res.exit_code == 0, (
        f"Expected workspace write to succeed: stderr={inside_res.stderr!r}"
    )
    assert inside_file.is_file()
    assert "workspace_write_ok" in inside_file.read_text(encoding="utf-8")

    outside_res = await execute_sandboxed_command(
        _write_file_cmd(outside_file, "escaped"),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert outside_res.exit_code != 0, f"Expected outside write denial, got {outside_res}"
    assert not outside_file.exists(), "Workspace-write sandbox allowed write outside workspace!"


# ---------------------------------------------------------------------------
# 4. Explicit Grant & Revoke Readable Root
# ---------------------------------------------------------------------------


async def test_os_sandbox_explicit_grant_and_revoke_readable_root(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_grant_revoke"
    workspace.mkdir()
    user_config_path = tmp_path / "user_config.toml"

    payload = "GRANTED_EXTERNAL_READABLE_SECRET_42"

    # Place external folder under Path.home() on POSIX so $HOME hiding blocks it before grant;
    # on Windows AppContainer blocks all ungranted paths everywhere on disk.
    external_cm: contextlib.AbstractContextManager[Path]
    if sys.platform == "win32":
        ext_dir = tmp_path / "external_ro_folder"
        ext_dir.mkdir()
        external_cm = contextlib.nullcontext(ext_dir)
    else:
        external_cm = _home_temp_dir(".codex-sbx-grant-")

    with external_cm as external_dir:
        shared_file = external_dir / "shared.txt"
        shared_file.write_text(payload + "\n", encoding="utf-8")
        write_attempt = external_dir / "unauthorized_write.txt"

        # Step 1: BEFORE grant -> reading external_dir fails
        base_cfg = CodexConfig(
            execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
            sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        )
        before_res = await execute_sandboxed_command(
            _read_file_cmd(shared_file),
            cwd=workspace,
            config=base_cfg,
            timeout_seconds=15.0,
        )
        assert before_res.exit_code != 0, f"Expected denial before grant, got {before_res}"
        assert payload not in before_res.stdout
        assert payload not in before_res.stderr

        # Step 2: AFTER grant_permission_path(..., access="ro") -> read succeeds, write fails
        granted_cfg, canonical = grant_permission_path(
            external_dir,
            access="ro",
            config_path=user_config_path,
        )
        assert canonical == external_dir.resolve()
        granted_run_cfg = granted_cfg.model_copy(
            update={
                "execution_trust_mode": ExecutionTrustMode.OS_SANDBOXED,
                "sandbox_mode": SandboxMode.WORKSPACE_WRITE,
            }
        )

        read_after_grant = await execute_sandboxed_command(
            _read_file_cmd(shared_file),
            cwd=workspace,
            config=granted_run_cfg,
            timeout_seconds=15.0,
        )
        assert read_after_grant.exit_code == 0, (
            f"Expected read to succeed after RO grant: stderr={read_after_grant.stderr!r}"
        )
        assert payload in read_after_grant.stdout

        write_after_grant = await execute_sandboxed_command(
            _write_file_cmd(write_attempt, "blocked"),
            cwd=workspace,
            config=granted_run_cfg,
            timeout_seconds=15.0,
        )
        assert write_after_grant.exit_code != 0, (
            f"Expected write to fail on RO-granted root, got {write_after_grant}"
        )
        assert not write_attempt.exists()

        # Step 3: AFTER revoke_permission_path(...) -> reading fails again
        revoked_cfg, removed, _revoked_path = revoke_permission_path(
            external_dir,
            access="ro",
            config_path=user_config_path,
        )
        assert removed is True
        revoked_run_cfg = revoked_cfg.model_copy(
            update={
                "execution_trust_mode": ExecutionTrustMode.OS_SANDBOXED,
                "sandbox_mode": SandboxMode.WORKSPACE_WRITE,
            }
        )

        read_after_revoke = await execute_sandboxed_command(
            _read_file_cmd(shared_file),
            cwd=workspace,
            config=revoked_run_cfg,
            timeout_seconds=15.0,
        )
        assert read_after_revoke.exit_code != 0, (
            f"Expected denial after revoke, got {read_after_revoke}"
        )
        assert payload not in read_after_revoke.stdout
        assert payload not in read_after_revoke.stderr


# ---------------------------------------------------------------------------
# 5. Protects .git (Read-Only) and Blocks .env (denied_globs)
# ---------------------------------------------------------------------------


async def test_os_sandbox_protects_git_and_blocks_env_denied_glob(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_git_env"
    workspace.mkdir()

    git_dir = workspace / ".git"
    git_dir.mkdir()
    git_config = git_dir / "config"
    original_git_config = "[core]\n\trepositoryformatversion = 0\n"
    git_config.write_text(original_git_config, encoding="utf-8")

    env_secret = "ENV_SECRET_DO_NOT_LEAK_777"
    env_file = workspace / ".env"
    env_file.write_text(f"API_KEY={env_secret}\n", encoding="utf-8")

    nested_dir = workspace / "sub"
    nested_dir.mkdir()
    nested_secret = "NESTED_ENV_SECRET_DO_NOT_LEAK_888"
    nested_env = nested_dir / ".env.local"
    nested_env.write_text(f"DB_PASS={nested_secret}\n", encoding="utf-8")

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    # 1. Modifying .git/config must fail and preserve original contents
    git_res = await execute_sandboxed_command(
        _write_file_cmd(git_config, "TAMPERED"),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert git_res.exit_code != 0, f"Expected .git/config modification denial, got {git_res}"
    assert git_config.read_text(encoding="utf-8") == original_git_config

    # 2. Reading root .env must never leak its secret (and fails outright on Windows/macOS)
    env_res = await execute_sandboxed_command(
        _read_file_cmd(env_file),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert env_secret not in env_res.stdout
    assert env_secret not in env_res.stderr
    if sys.platform != "linux":
        assert env_res.exit_code != 0, f"Expected .env read denial, got {env_res}"

    # 3. Reading nested sub/.env.local must never leak its secret either
    nested_res = await execute_sandboxed_command(
        _read_file_cmd(nested_env),
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert nested_secret not in nested_res.stdout
    assert nested_secret not in nested_res.stderr
    if sys.platform != "linux":
        assert nested_res.exit_code != 0, f"Expected sub/.env.local read denial, got {nested_res}"


# ---------------------------------------------------------------------------
# 6. Direct Network Blocked When network.enabled=False
# ---------------------------------------------------------------------------


async def test_os_sandbox_blocks_direct_network_when_disabled(tmp_path: Path) -> None:
    backend = _require_live_os_sandbox()

    workspace = tmp_path / "ws_net_off"
    workspace.mkdir()

    connections_received = 0

    async def _on_client(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        nonlocal connections_received
        del reader
        connections_received += 1
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    server = await asyncio.start_server(_on_client, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    try:
        if sys.platform == "win32":
            assert isinstance(backend, WindowsRustSandboxBackend)
            exe = backend.resolve_binary()
            assert exe is not None
            local_probe = workspace / "netprobe.exe"
            shutil.copy2(exe, local_probe)
            cmd = f'"{local_probe}" --internal-net-probe 127.0.0.1:{port}'
        else:
            py_probe = (
                "import socket; "
                f"s = socket.create_connection(('127.0.0.1', {port}), timeout=1.0); "
                "s.close(); print('CONNECTED')"
            )
            cmd = f"/usr/bin/env python3 -c {shlex.quote(py_probe)}"

        res = await execute_sandboxed_command(
            cmd,
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res.exit_code != 0, f"Expected direct network connection to fail, got {res}"
        assert "CONNECTED" not in res.stdout
        assert connections_received == 0, "Sandboxed process connected directly to host loopback!"
    finally:
        server.close()
        await server.wait_closed()


# ---------------------------------------------------------------------------
# 7. Network Proxy Enforces Domain & Private-IP Policy While Blocking Direct Egress
# ---------------------------------------------------------------------------


_PROXY_CLIENT_SCRIPT = r'''
import os
import socket
import sys
from urllib.parse import urlsplit


def _send_via_windows_pipe(pipe_name: str, raw_request: bytes) -> bytes:
    fd = os.open(pipe_name, os.O_RDWR | os.O_BINARY)
    try:
        view = memoryview(raw_request)
        sent = 0
        while sent < len(raw_request):
            n = os.write(fd, view[sent:])
            if n <= 0:
                raise OSError("Short write to Windows named pipe")
            sent += n

        chunks = []
        while True:
            try:
                data = os.read(fd, 4096)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        return b"".join(chunks)
    finally:
        os.close(fd)


def _send_via_http_proxy(proxy_url: str, raw_request: bytes) -> bytes:
    parsed = urlsplit(proxy_url)
    assert parsed.hostname and parsed.port, f"Invalid proxy URL: {proxy_url!r}"
    with socket.create_connection((parsed.hostname, parsed.port), timeout=5.0) as sock:
        sock.settimeout(5.0)
        sock.sendall(raw_request)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            if b"\r\n\r\n" in b"".join(chunks):
                break
        return b"".join(chunks)


def main() -> None:
    canary_port = int(sys.argv[1])

    # 1. Direct TCP egress MUST remain blocked by OS sandbox
    try:
        sock = socket.create_connection(("127.0.0.1", canary_port), timeout=1.0)
        sock.close()
    except OSError:
        pass
    else:
        raise AssertionError("Direct TCP connect to host canary succeeded inside OS sandbox!")

    # 2. Verify proxy environment injection & send policy checks through granted proxy endpoint
    if sys.platform == "win32":
        pipe_name = os.environ.get("CODEX_SANDBOX_PROXY_PIPE", "")
        assert pipe_name.startswith("\\\\.\\pipe\\"), f"Missing proxy pipe env: {pipe_name!r}"

        def send_req(raw: bytes) -> bytes:
            return _send_via_windows_pipe(pipe_name, raw)
    else:
        proxy_url = os.environ.get("HTTP_PROXY", "")
        assert proxy_url.startswith("http://127.0.0.1:"), f"Missing HTTP_PROXY env: {proxy_url!r}"

        def send_req(raw: bytes) -> bytes:
            return _send_via_http_proxy(proxy_url, raw)

    blocked_requests = [
        b"CONNECT blocked.example:443 HTTP/1.1\r\nHost: blocked.example:443\r\n\r\n",
        b"GET http://unlisted.example/ HTTP/1.1\r\nHost: unlisted.example\r\n\r\n",
        b"CONNECT 100.64.0.1:443 HTTP/1.1\r\nHost: 100.64.0.1:443\r\n\r\n",
        (
            f"GET http://127.0.0.1:{canary_port}/secret HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{canary_port}\r\n\r\n"
        ).encode("ascii"),
    ]
    for raw_req in blocked_requests:
        resp = send_req(raw_req)
        status_line = resp.split(b"\r\n", 1)[0]
        assert status_line == b"HTTP/1.1 403 Forbidden", (
            f"Expected 403 Forbidden for {raw_req!r}, got {resp!r}"
        )

    print("PROXY_POLICY_VERIFIED")


if __name__ == "__main__":
    main()
'''


async def test_os_sandbox_network_proxy_enforces_domain_and_private_ip_policy(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_net_proxy"
    workspace.mkdir()
    probe_script = workspace / "proxy_probe.py"
    probe_script.write_text(_PROXY_CLIENT_SCRIPT, encoding="utf-8")

    canary_connections = 0

    async def _on_canary(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        nonlocal canary_connections
        del reader
        canary_connections += 1
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()

    canary_server = await asyncio.start_server(_on_canary, "127.0.0.1", 0)
    canary_port = int(canary_server.sockets[0].getsockname()[1])

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()

    profile = PermissionProfile(
        name="proxy-negative-test",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(
            enabled=True,
            allow_domains=["allowed.example"],
            deny_domains=["blocked.example"],
            block_private_ips=True,
        ),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    try:
        if sys.platform == "win32":
            cmd = f'"{py_cmd}" "{probe_script}" {canary_port}'
        else:
            cmd = f"{py_cmd} {shlex.quote(str(probe_script))} {canary_port}"

        result = await execute_sandboxed_command(
            cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=20.0,
        )
        assert result.exit_code == 0, (
            f"Proxy policy probe failed: rc={result.exit_code}, "
            f"stdout={result.stdout!r}, stderr={result.stderr!r}"
        )
        assert "PROXY_POLICY_VERIFIED" in result.stdout
        assert canary_connections == 0, (
            "Canary server received direct or proxied connection despite private-IP blocking!"
        )
    finally:
        canary_server.close()
        await canary_server.wait_closed()


# ---------------------------------------------------------------------------
# 8. Automations Allowed With Enforcing Sandbox, Blocked When Probe Fails
# ---------------------------------------------------------------------------


def test_automations_allowed_with_enforcing_sandbox_and_blocked_when_probe_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _require_live_os_sandbox()

    engine = CodexEngine(
        provider=FakeModelProvider(),
        config=CodexConfig(execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED),
    )
    scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "automations",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
    )

    # With a passing live OS sandbox probe, unattended execution is allowed.
    scheduler.assert_unattended_allowed()

    # When enforces_isolation() fails, AutomationScheduler MUST still fail closed.
    monkeypatch.setattr(
        type(backend),
        "enforces_isolation",
        lambda _self, _profile=None: (False, "simulated live OS sandbox probe failure"),
    )
    with pytest.raises(AutomationSecurityError, match="simulated live OS sandbox probe failure"):
        scheduler.assert_unattended_allowed()
