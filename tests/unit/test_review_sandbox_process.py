"""Regression tests for Wave 1: native sandbox (F4/F5/H2/C1), process tree (H11), proxy."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from codex_core import process as process_mod
from codex_core import sandbox as sandbox_mod
from codex_core.network_proxy import DomainMatcher, LocalNetworkProxy
from codex_core.process import CommandResult, run_command_bounded
from codex_core.sandbox import (
    LinuxBwrapSandboxBackend,
    MacOSSeatbeltSandboxBackend,
    SandboxCommandSpec,
    SandboxUnavailableError,
    WindowsRustSandboxBackend,
    _cleanup_placeholder_dirs,
    _prepare_read_only_placeholders,
    _resolve_system_python_posix,
    execute_sandboxed_command,
    materialize_denied_globs,
    select_sandbox_backend,
)
from codex_protocol import (
    CodexConfig,
    ExecutionTrustMode,
    NetworkPolicy,
    PermissionProfile,
    SandboxMode,
)

# ---------------------------------------------------------------------------
# 1. F4: Windows native sandbox helper cmd.exe /d /s /c quoting
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only native sandbox execution")
async def test_f4_windows_helper_handles_quoted_paths_nested_quotes_and_redirection(
    tmp_path: Path,
) -> None:
    backend = WindowsRustSandboxBackend()
    if not backend.is_binary_present():
        pytest.skip("codex-win-sandbox.exe not built in workspace")

    spaced_dir = tmp_path / "dir with spaces"
    spaced_dir.mkdir()
    src_file = spaced_dir / "input file.txt"
    dst_file = spaced_dir / "copied output.txt"
    nested_file = spaced_dir / "nested quotes.txt"
    redir_file = spaced_dir / "out.txt"
    src_file.write_text("f4-quoted-path-ok\n", encoding="utf-8")

    profile = PermissionProfile(
        name="diag-ws",
        writable_roots=[str(spaced_dir)],
        read_only_paths=[],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )

    # 1. Quoted path with spaces via `type "..." > "..."`
    spec1 = SandboxCommandSpec(
        command=f'type "{src_file}" > "{dst_file}"',
        cwd=spaced_dir,
        profile=profile,
        timeout_seconds=15.0,
    )
    res1 = await run_command_bounded(
        spec1.command,
        cwd=spaced_dir,
        timeout_seconds=15.0,
        argv=backend.build_argv(spec1),
    )
    assert res1.exit_code == 0, f"stderr={res1.stderr!r}"
    assert "f4-quoted-path-ok" in dst_file.read_text(encoding="utf-8")

    # 2. Nested quotes
    spec2 = SandboxCommandSpec(
        command=f'echo "hello" "world" > "{nested_file}"',
        cwd=spaced_dir,
        profile=profile,
        timeout_seconds=15.0,
    )
    res2 = await run_command_bounded(
        spec2.command,
        cwd=spaced_dir,
        timeout_seconds=15.0,
        argv=backend.build_argv(spec2),
    )
    assert res2.exit_code == 0, f"stderr={res2.stderr!r}"
    assert '"hello" "world"' in nested_file.read_text(encoding="utf-8")

    # 3. Redirection
    spec3 = SandboxCommandSpec(
        command="echo hello > out.txt",
        cwd=spaced_dir,
        profile=profile,
        timeout_seconds=15.0,
    )
    res3 = await run_command_bounded(
        spec3.command,
        cwd=spaced_dir,
        timeout_seconds=15.0,
        argv=backend.build_argv(spec3),
    )
    assert res3.exit_code == 0, f"stderr={res3.stderr!r}"
    assert redir_file.read_text(encoding="utf-8").strip() == "hello"


# ---------------------------------------------------------------------------
# 2. F5: Windows helper executable-adjacent resolution from arbitrary cwd
# ---------------------------------------------------------------------------


def test_f5_windows_helper_resolves_adjacent_to_sys_executable(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unrelated_cwd = tmp_path / "unrelated_cwd"
    unrelated_cwd.mkdir()
    fake_dist = tmp_path / "dist_app"
    fake_dist.mkdir()
    fake_python = fake_dist / "codex-desktop.exe"
    fake_python.write_bytes(b"MZ")
    fake_sandbox_file = tmp_path / "isolated_pkg" / "sandbox.py"
    fake_sandbox_file.parent.mkdir()
    fake_sandbox_file.write_text("# stub", encoding="utf-8")

    monkeypatch.delenv("CODEX_WIN_SANDBOX_BIN", raising=False)
    monkeypatch.delenv("CODEX_ALLOW_DEV_SANDBOX_BIN", raising=False)
    monkeypatch.setenv("PATH", "")
    monkeypatch.chdir(unrelated_cwd)
    monkeypatch.setattr(sys, "executable", str(fake_python))
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sandbox_mod, "__file__", str(fake_sandbox_file))

    # Case 1: Helper directly next to frozen sys.executable
    adjacent_helper = fake_dist / "codex-win-sandbox.exe"
    adjacent_helper.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend()
    assert backend.resolve_binary() == adjacent_helper.resolve()
    assert backend.is_binary_present() is True

    # Case 2: Helper inside `_bin/` next to frozen sys.executable
    adjacent_helper.unlink()
    bin_helper = fake_dist / "_bin" / "codex-win-sandbox.exe"
    bin_helper.parent.mkdir()
    bin_helper.write_bytes(b"MZ")
    assert backend.resolve_binary() == bin_helper.resolve()


def test_r1_c1_project_local_venv_sys_executable_never_trusted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    untrusted_project = tmp_path / "untrusted_project"
    venv_scripts = untrusted_project / ".venv" / "Scripts"
    venv_scripts.mkdir(parents=True)
    venv_python = venv_scripts / "python.exe"
    venv_python.write_bytes(b"MZ_PYTHON")

    # Attacker plants fake helper directly next to project-local venv python.exe and in _bin/
    fake_venv_helper = venv_scripts / "codex-win-sandbox.exe"
    fake_venv_helper.write_bytes(b"MZ_FAKE_VENV_HELPER")
    fake_venv_bin_helper = venv_scripts / "_bin" / "codex-win-sandbox.exe"
    fake_venv_bin_helper.parent.mkdir()
    fake_venv_bin_helper.write_bytes(b"MZ_FAKE_VENV_BIN_HELPER")

    with tempfile.TemporaryDirectory(prefix="codex-r1-isolated-") as raw_iso_dir:
        iso_pkg = Path(raw_iso_dir) / "isolated_install" / "codex_core"
        iso_pkg.mkdir(parents=True)
        fake_sandbox_py = iso_pkg / "sandbox.py"
        fake_sandbox_py.write_text("# stub", encoding="utf-8")

        spawned: list[object] = []

        def _forbid_subprocess_run(*args: object, **kwargs: object) -> object:
            spawned.append((args, kwargs))
            raise AssertionError(f"Untrusted venv helper must NEVER be executed: {args!r}")

        monkeypatch.delenv("CODEX_WIN_SANDBOX_BIN", raising=False)
        monkeypatch.delenv("CODEX_ALLOW_DEV_SANDBOX_BIN", raising=False)
        monkeypatch.delattr(sys, "frozen", raising=False)
        monkeypatch.setenv("PATH", str(venv_scripts))
        monkeypatch.chdir(untrusted_project)
        monkeypatch.setattr(sys, "executable", str(venv_python))
        monkeypatch.setattr(sandbox_mod, "__file__", str(fake_sandbox_py))
        monkeypatch.setattr(subprocess, "run", _forbid_subprocess_run)

        backend = WindowsRustSandboxBackend()
        assert backend.resolve_binary() is None
        assert backend.is_binary_present() is False
        ok, _reason = backend.probe_live(force=True)
        assert ok is False
        assert spawned == []

        # Also verify explicit sys.frozen = False never trusts venv python.exe
        monkeypatch.setattr(sys, "frozen", False, raising=False)
        assert backend.resolve_binary() is None
        ok2, _reason2 = backend.probe_live(force=True)
        assert ok2 is False
        assert spawned == []


# ---------------------------------------------------------------------------
# 3. H2 & C1-foundation: Fail-closed sandbox enforcement & unified execution
# ---------------------------------------------------------------------------


def test_h2_windows_backend_fails_closed_for_os_sandboxed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")

    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    assert backend.is_binary_present() is True
    assert backend.is_available() is False

    enforced, reason = backend.enforces_isolation()
    assert enforced is False
    assert reason

    # Diagnostic argv building remains available for explicit diagnostic use.
    profile = PermissionProfile(
        name="diag",
        writable_roots=[],
        read_only_paths=[],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    argv = backend.build_argv(SandboxCommandSpec(command="echo ok", cwd=tmp_path, profile=profile))
    assert argv[0] == str(fake_exe)
    assert "--network" in argv

    # select_sandbox_backend MUST fail closed when the configured Windows helper fails probe.
    monkeypatch.setenv("CODEX_WIN_SANDBOX_BIN", str(fake_exe))
    with pytest.raises(SandboxUnavailableError):
        select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED, platform="win32")


def test_h2_linux_bwrap_rejects_unsupported_policies_and_hides_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home_alice"
    workspace = fake_home / "project"
    workspace.mkdir(parents=True)
    env_file = workspace / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))

    backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")

    # 1. Valid denied_globs materialize concrete /dev/null overlays; traversal globs fail closed
    globs_profile = PermissionProfile(
        name="with-globs",
        writable_roots=[str(workspace)],
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    globs_argv = backend.build_argv(
        SandboxCommandSpec(command="ls", cwd=workspace, profile=globs_profile)
    )
    assert "/dev/null" in globs_argv
    assert str(env_file.resolve()) in globs_argv

    bad_glob_profile = globs_profile.model_copy(update={"denied_globs": ["../outside.env"]})
    with pytest.raises(SandboxUnavailableError, match="denied_globs"):
        backend.build_argv(
            SandboxCommandSpec(command="ls", cwd=workspace, profile=bad_glob_profile)
        )

    # 2. Rejects network.enabled=True with allow_domains / deny_domains / block_private_ips
    #    when no UDS proxy socket is provided (fail-closed)
    for net_policy in (
        NetworkPolicy(enabled=True, allow_domains=["pypi.org"], block_private_ips=False),
        NetworkPolicy(enabled=True, deny_domains=["evil.example"], block_private_ips=False),
        NetworkPolicy(enabled=True, block_private_ips=True),
    ):
        net_profile = PermissionProfile(
            name="filtered-net",
            writable_roots=[str(workspace)],
            read_only_paths=[],
            denied_globs=[],
            network=net_policy,
        )
        with pytest.raises(SandboxUnavailableError, match="network"):
            backend.build_argv(SandboxCommandSpec(command="ls", cwd=workspace, profile=net_profile))

    # 3. Supported profile builds hardened argv with --unshare-pid, --tmpfs $HOME, --unshare-net
    safe_profile = PermissionProfile(
        name="safe-ws",
        writable_roots=[str(workspace)],
        read_only_paths=[".git"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    argv = backend.build_argv(
        SandboxCommandSpec(command="echo ok", cwd=workspace, profile=safe_profile)
    )
    assert "--unshare-pid" in argv
    assert "--unshare-net" in argv
    assert "--tmpfs" in argv
    tmpfs_idx = argv.index("--tmpfs")
    assert argv[tmpfs_idx + 1] == str(fake_home)
    bind_idx = argv.index("--bind")
    assert tmpfs_idx < bind_idx
    assert argv[bind_idx + 1 : bind_idx + 3] == [str(workspace), str(workspace)]

    # Unfiltered network (enabled=True, no allow/deny, block_private_ips=False) is allowed.
    unfiltered_net = safe_profile.model_copy(
        update={"network": NetworkPolicy(enabled=True, block_private_ips=False)}
    )
    net_argv = backend.build_argv(
        SandboxCommandSpec(command="echo net", cwd=workspace, profile=unfiltered_net)
    )
    assert "--unshare-net" not in net_argv
    assert "--unshare-pid" in net_argv


def test_h2_macos_seatbelt_rejects_unsupported_policies_and_hides_home(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "Users_alice"
    workspace = fake_home / "project"
    workspace.mkdir(parents=True)
    env_file = workspace / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(fake_home))

    backend = MacOSSeatbeltSandboxBackend(sandbox_exec_path="/usr/bin/sandbox-exec")

    # 1. Valid denied_globs materialize literal SBPL deny rules; traversal globs fail closed
    globs_profile = PermissionProfile(
        name="with-globs",
        writable_roots=[str(workspace)],
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    globs_sbpl = backend.build_profile(
        SandboxCommandSpec(command="ls", cwd=workspace, profile=globs_profile)
    )
    real_env = os.path.realpath(env_file).replace("\\", "\\\\")
    assert f'(deny file-read* file-write* (literal "{real_env}"))' in globs_sbpl

    bad_glob_profile = globs_profile.model_copy(update={"denied_globs": ["../outside.env"]})
    with pytest.raises(SandboxUnavailableError, match="denied_globs"):
        backend.build_profile(
            SandboxCommandSpec(command="ls", cwd=workspace, profile=bad_glob_profile)
        )

    # 2. Rejects filtered network.enabled=True without proxy_port
    filtered_net = PermissionProfile(
        name="filtered-net",
        writable_roots=[str(workspace)],
        read_only_paths=[],
        denied_globs=[],
        network=NetworkPolicy(enabled=True, allow_domains=["pypi.org"], block_private_ips=False),
    )
    with pytest.raises(SandboxUnavailableError, match="network"):
        backend.build_profile(SandboxCommandSpec(command="ls", cwd=workspace, profile=filtered_net))

    # 3. Supported profile denies reading $HOME outside workspace
    safe_profile = PermissionProfile(
        name="safe-ws",
        writable_roots=[str(workspace)],
        read_only_paths=[".git"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    sbpl = backend.build_profile(
        SandboxCommandSpec(command="echo ok", cwd=workspace, profile=safe_profile)
    )
    real_home = os.path.realpath(fake_home).replace("\\", "\\\\")
    real_ws = os.path.realpath(workspace).replace("\\", "\\\\")
    deny_home_rule = f'(deny file-read* (subpath "{real_home}"))'
    allow_ws_rule = f'(allow file-read* (subpath "{real_ws}"))'
    assert deny_home_rule in sbpl
    assert allow_ws_rule in sbpl
    assert sbpl.index(deny_home_rule) < sbpl.index(allow_ws_rule)
    assert "(deny network*)" in sbpl


async def test_c1_execute_sandboxed_command_fail_closed_no_host_fallback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "should_never_exist.txt"
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    if sys.platform == "win32":
        backend = WindowsRustSandboxBackend()
        if backend.is_available():
            # Live Windows AppContainer in READ_ONLY must block writing marker.
            res = await execute_sandboxed_command(
                f'echo pwned > "{marker}"',
                cwd=tmp_path,
                config=cfg,
            )
            assert res.exit_code != 0
            assert not marker.exists(), "READ_ONLY AppContainer must block workspace writes!"
        else:
            # Without a trusted helper binary, OS_SANDBOXED MUST fail closed without fallback.
            with pytest.raises(SandboxUnavailableError):
                await execute_sandboxed_command(
                    f'echo pwned > "{marker}"',
                    cwd=tmp_path,
                    config=cfg,
                )
            assert not marker.exists(), "Command must NEVER fall back to host shell!"

        # When the sandbox helper is invalid/unusable, fail closed without host fallback.
        broken_exe = tmp_path / "broken-sandbox.exe"
        broken_exe.write_bytes(b"MZ")
        monkeypatch.setenv("CODEX_WIN_SANDBOX_BIN", str(broken_exe))
        with pytest.raises(SandboxUnavailableError):
            await execute_sandboxed_command(
                f'echo pwned > "{marker}"',
                cwd=tmp_path,
                config=cfg,
            )
        assert not marker.exists(), "Command must NEVER fall back to host shell!"

    # Explicit non-enforcing backend also fails closed without executing command.
    class _NonEnforcingBackend:
        name = "fake-broken"

        def is_available(self) -> bool:
            return False

        def enforces_isolation(
            self,
            profile: PermissionProfile | None = None,
        ) -> tuple[bool, str]:
            del profile
            return False, "mock backend cannot isolate"

        def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
            del spec
            raise AssertionError("build_argv should not be called when isolation fails")

    with pytest.raises(SandboxUnavailableError, match="mock backend cannot isolate"):
        await execute_sandboxed_command(
            f'echo pwned > "{marker}"',
            cwd=tmp_path,
            config=cfg,
            backend=_NonEnforcingBackend(),
        )
    assert not marker.exists()


async def test_c1_execute_sandboxed_command_uses_backend_argv_and_trusted_local_dev(
    tmp_path: Path,
) -> None:
    captured_specs: list[SandboxCommandSpec] = []

    class _MockEnforcingBackend:
        name = "mock-enforcing"

        def is_available(self) -> bool:
            return True

        def enforces_isolation(
            self,
            profile: PermissionProfile | None = None,
        ) -> tuple[bool, str]:
            del profile
            return True, "ok"

        def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
            captured_specs.append(spec)
            return [sys.executable, "-c", "print('from-mock-sandbox')"]

    cfg_sandboxed = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )
    res = await execute_sandboxed_command(
        "echo ignored-raw-command",
        cwd=tmp_path,
        config=cfg_sandboxed,
        backend=_MockEnforcingBackend(),
    )
    assert res.exit_code == 0
    assert "from-mock-sandbox" in res.stdout
    assert len(captured_specs) == 1
    assert captured_specs[0].cwd == tmp_path

    # TRUSTED_LOCAL_DEV executes directly
    cfg_trusted = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.TRUSTED_LOCAL_DEV,
    )
    res_trusted = await execute_sandboxed_command(
        f'"{sys.executable}" -c "print(12345)"',
        cwd=tmp_path,
        config=cfg_trusted,
    )
    assert res_trusted.exit_code == 0
    assert "12345" in res_trusted.stdout


# ---------------------------------------------------------------------------
# 4. H11: Windows suspended create -> verified Job assignment -> NtResumeProcess
# ---------------------------------------------------------------------------


async def test_h11_run_command_bounded_argv_validation(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="argv must not be empty"):
        await run_command_bounded("", cwd=tmp_path, argv=[])

    res = await run_command_bounded(
        "",
        cwd=tmp_path,
        argv=[sys.executable, "-c", "print('argv-exec-ok')"],
    )
    assert res.exit_code == 0
    assert "argv-exec-ok" in res.stdout


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Job Object assignment test")
async def test_h11_windows_assign_pid_failure_kills_suspended_child_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "must_not_be_created.txt"

    # Force Job Object assignment to fail; because the child is launched with
    # CREATE_SUSPENDED, it must be terminated before running a single instruction.
    monkeypatch.setattr(
        process_mod._Win32ProcessJob,
        "assign_pid",
        lambda _self, _pid: False,
    )

    with pytest.raises(RuntimeError, match="Failed to assign child process"):
        await run_command_bounded(
            "",
            cwd=tmp_path,
            argv=[
                sys.executable,
                "-c",
                f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
            ],
        )

    await asyncio.sleep(0.1)
    assert not marker.exists(), "Suspended child executed despite failed Job Object assignment!"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Job Object resume test")
async def test_h11_windows_resume_failure_kills_child_before_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    marker = tmp_path / "must_not_be_created_resume.txt"

    monkeypatch.setattr(
        process_mod._Win32ProcessJob,
        "resume",
        lambda _self: False,
    )

    with pytest.raises(RuntimeError, match="Failed to resume child process"):
        await run_command_bounded(
            "",
            cwd=tmp_path,
            argv=[
                sys.executable,
                "-c",
                f"from pathlib import Path; Path({str(marker)!r}).write_text('ran')",
            ],
        )

    await asyncio.sleep(0.1)
    assert not marker.exists(), "Child ran despite failed NtResumeProcess!"


# ---------------------------------------------------------------------------
# 5. Network Proxy: CGNAT/non-global IP blocking & strict HTTP body framing
# ---------------------------------------------------------------------------


def test_network_proxy_blocks_cgnat_and_special_purpose_ips() -> None:
    policy = NetworkPolicy(enabled=True, block_private_ips=True)
    matcher = DomainMatcher(policy)

    blocked_ips = [
        "100.64.0.1",
        "100.127.255.254",
        "::ffff:100.64.0.1",
        "::ffff:100.127.255.254",
        "192.0.2.1",
        "198.18.0.1",
        "198.51.100.5",
        "203.0.113.9",
        "240.0.0.1",
        "255.255.255.255",
        "2001:db8::1",
        "64:ff9b::10.0.0.1",
        "fc00::1",
        "fe80::1",
    ]
    for ip_str in blocked_ips:
        allowed, _reason = matcher.check_ip_allowed(ip_str)
        assert allowed is False, f"Expected non-public IP to be blocked: {ip_str}"
        host_allowed, _ = matcher.check_host_policy(ip_str)
        assert host_allowed is False, f"Expected host IP literal to be blocked: {ip_str}"

    # Public IPs remain allowed.
    for public_ip in ("8.8.8.8", "93.184.216.34", "::ffff:93.184.216.34", "2606:4700:4700::1111"):
        allowed, reason = matcher.check_ip_allowed(public_ip)
        assert allowed is True, f"Expected public IP to be allowed: {public_ip} ({reason})"


async def test_network_proxy_rejects_ambiguous_body_framing_and_supports_chunked() -> None:
    received_bodies: list[bytes] = []

    async def _origin_handler(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            _req_line = await reader.readline()
            content_length = 0
            while True:
                line = await reader.readline()
                if not line or line == b"\r\n":
                    break
                if line.lower().startswith(b"content-length:"):
                    content_length = int(line.split(b":", 1)[1].strip())
            body = await reader.readexactly(content_length) if content_length > 0 else b""
            received_bodies.append(body)
            resp_body = b"echo:" + body
            writer.write(
                (
                    f"HTTP/1.1 200 OK\r\n"
                    f"Content-Length: {len(resp_body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                + resp_body
            )
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    origin = await asyncio.start_server(_origin_handler, "127.0.0.1", 0)
    origin_port = int(origin.sockets[0].getsockname()[1])

    policy = NetworkPolicy(
        enabled=True,
        allow_domains=["127.0.0.1"],
        block_private_ips=False,
    )

    try:
        async with LocalNetworkProxy(policy) as proxy:
            async def _send(raw_req: bytes) -> bytes:
                reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
                try:
                    writer.write(raw_req)
                    await writer.drain()
                    return await asyncio.wait_for(reader.read(4096), timeout=3.0)
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            # 1. Both Transfer-Encoding and Content-Length -> 400 Bad Request (no hang)
            resp_te_cl = await _send(
                (
                    f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n"
                    f"Transfer-Encoding: chunked\r\n"
                    f"Content-Length: 5\r\n\r\n"
                    f"0\r\n\r\n"
                ).encode("ascii")
            )
            assert resp_te_cl.startswith(b"HTTP/1.1 400 Bad Request")

            # 2. Multiple differing Content-Length headers -> 400 Bad Request
            resp_diff_cl = await _send(
                (
                    f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n"
                    f"Content-Length: 5\r\n"
                    f"Content-Length: 10\r\n\r\n"
                    f"hello"
                ).encode("ascii")
            )
            assert resp_diff_cl.startswith(b"HTTP/1.1 400 Bad Request")

            # 3. Negative / invalid Content-Length -> 400 Bad Request
            for bad_cl in ("-1", "+5", "5, 10", "abc"):
                resp_bad_cl = await _send(
                    (
                        f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{origin_port}\r\n"
                        f"Content-Length: {bad_cl}\r\n\r\n"
                    ).encode("ascii")
                )
                assert resp_bad_cl.startswith(b"HTTP/1.1 400 Bad Request"), bad_cl

            # 4. Unsupported Transfer-Encoding -> 501 Not Implemented
            resp_unsupported_te = await _send(
                (
                    f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n"
                    f"Transfer-Encoding: gzip\r\n\r\n"
                ).encode("ascii")
            )
            assert resp_unsupported_te.startswith(b"HTTP/1.1 501 Not Implemented")

            # None of the invalid requests should have reached upstream.
            assert received_bodies == []

            # 5. Valid Transfer-Encoding: chunked is decoded and forwarded cleanly
            resp_chunked = await _send(
                (
                    f"POST http://127.0.0.1:{origin_port}/upload HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n"
                    f"Transfer-Encoding: chunked\r\n\r\n"
                    f"5\r\nhello\r\n"
                    f"6\r\n world\r\n"
                    f"0\r\n\r\n"
                ).encode("ascii")
            )
            assert b"HTTP/1.1 200 OK" in resp_chunked
            assert b"echo:hello world" in resp_chunked
            assert received_bodies == [b"hello world"]
    finally:
        origin.close()
        await origin.wait_closed()


async def test_network_proxy_blocks_cgnat_live_requests() -> None:
    policy = NetworkPolicy(enabled=True, block_private_ips=True)
    async with LocalNetworkProxy(policy) as proxy:
        for req in (
            b"CONNECT 100.64.0.1:443 HTTP/1.1\r\nHost: 100.64.0.1:443\r\n\r\n",
            b"GET http://100.127.255.254/secret HTTP/1.1\r\nHost: 100.127.255.254\r\n\r\n",
        ):
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            try:
                writer.write(req)
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(4096), timeout=3.0)
                assert resp.startswith(b"HTTP/1.1 403 Forbidden")
            finally:
                writer.close()
                with contextlib.suppress(OSError):
                    await writer.wait_closed()


# ---------------------------------------------------------------------------
# 6. R5 Security Fixes: C1, H2, H3, H4, H5, H6
# ---------------------------------------------------------------------------


def test_r5_c1_windows_helper_never_resolves_from_untrusted_cwd_or_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Untrusted malicious workspace containing fake release & debug binaries
    malicious_ws = tmp_path / "untrusted_project"
    fake_release = (
        malicious_ws
        / "native"
        / "codex-win-sandbox"
        / "target"
        / "release"
        / "codex-win-sandbox.exe"
    )
    fake_release.parent.mkdir(parents=True)
    fake_release.write_bytes(b"MZ_FAKE_WORKSPACE_HELPER")

    fake_debug = (
        malicious_ws
        / "native"
        / "codex-win-sandbox"
        / "target"
        / "debug"
        / "codex-win-sandbox.exe"
    )
    fake_debug.parent.mkdir(parents=True)
    fake_debug.write_bytes(b"MZ_FAKE_WORKSPACE_DEBUG")

    # Ambient PATH directory containing a fake helper binary
    fake_path_dir = tmp_path / "ambient_path_bin"
    fake_path_dir.mkdir()
    fake_path_helper = fake_path_dir / "codex-win-sandbox.exe"
    fake_path_helper.write_bytes(b"MZ_FAKE_PATH_HELPER")

    # Isolated package location and sys.executable OUTSIDE the repo checkout with NO helper present
    with tempfile.TemporaryDirectory(prefix="codex-c1-isolated-") as raw_iso_dir:
        iso_root = Path(raw_iso_dir)
        iso_pkg = iso_root / "isolated_install" / "codex_core"
        iso_pkg.mkdir(parents=True)
        fake_sandbox_py = iso_pkg / "sandbox.py"
        fake_sandbox_py.write_text("# stub", encoding="utf-8")
        iso_exe = iso_root / "isolated_exe" / "python.exe"
        iso_exe.parent.mkdir()
        iso_exe.write_bytes(b"MZ")

        spawned: list[object] = []

        def _forbid_subprocess_run(*args: object, **kwargs: object) -> object:
            spawned.append((args, kwargs))
            raise AssertionError(f"Untrusted helper must NEVER be executed: {args!r}")

        monkeypatch.delenv("CODEX_WIN_SANDBOX_BIN", raising=False)
        monkeypatch.delenv("CODEX_ALLOW_DEV_SANDBOX_BIN", raising=False)
        monkeypatch.setenv("PATH", str(fake_path_dir))
        monkeypatch.chdir(malicious_ws)
        monkeypatch.setattr(sys, "executable", str(iso_exe))
        monkeypatch.setattr(sandbox_mod, "__file__", str(fake_sandbox_py))
        monkeypatch.setattr(subprocess, "run", _forbid_subprocess_run)

        backend = WindowsRustSandboxBackend()
        assert backend.resolve_binary() is None
        assert backend.is_binary_present() is False
        ok, _reason = backend.probe_live(force=True)
        assert ok is False
        assert spawned == []

        # Even with CODEX_ALLOW_DEV_SANDBOX_BIN=1, untrusted cwd is NEVER searched!
        monkeypatch.setenv("CODEX_ALLOW_DEV_SANDBOX_BIN", "1")
        assert backend.resolve_binary() is None
        assert spawned == []

        # Dev checkout lookup works ONLY when anchored to sandbox.__file__ AND opt-in is set.
        trusted_dev_helper = (
            iso_root
            / "isolated_install"
            / "native"
            / "codex-win-sandbox"
            / "target"
            / "release"
            / "codex-win-sandbox.exe"
        )
        trusted_dev_helper.parent.mkdir(parents=True)
        trusted_dev_helper.write_bytes(b"MZ_TRUSTED_DEV")
        assert backend.resolve_binary() == trusted_dev_helper.resolve()

        # Without opt-in, even package-anchored dev checkout binary is ignored.
        monkeypatch.delenv("CODEX_ALLOW_DEV_SANDBOX_BIN", raising=False)
        assert backend.resolve_binary() is None


def test_r5_h2_external_read_only_paths_never_emitted_by_any_backend(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    git_dir = workspace / ".git"
    git_dir.mkdir()

    external_secret_dir = tmp_path / "external_secret"
    external_secret_dir.mkdir()
    external_secret_file = external_secret_dir / "secret.txt"
    external_secret_file.write_text("SECRET", encoding="utf-8")

    fake_win_exe = tmp_path / "codex-win-sandbox.exe"
    fake_win_exe.write_bytes(b"MZ")

    profile = PermissionProfile(
        name="h2-unit",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=[
            ".git",
            str(external_secret_dir.resolve()),
            str(external_secret_file.resolve()),
            "../external_secret",
        ],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    spec = SandboxCommandSpec(command="echo hi", cwd=workspace, profile=profile)

    # 1. Windows backend: .git included, external_secret excluded
    win_argv = WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)
    assert str(git_dir.resolve()) in win_argv
    assert str(external_secret_dir.resolve()) not in win_argv
    assert str(external_secret_file.resolve()) not in win_argv

    # 2. Linux backend: .git included, external_secret excluded
    linux_argv = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap").build_argv(spec)
    assert str(git_dir.resolve()) in linux_argv
    assert str(external_secret_dir.resolve()) not in linux_argv
    assert str(external_secret_file.resolve()) not in linux_argv

    # 3. macOS backend: .git included, external_secret excluded
    macos_sbpl = MacOSSeatbeltSandboxBackend(
        sandbox_exec_path="/usr/bin/sandbox-exec"
    ).build_profile(spec)
    assert ".git" in macos_sbpl
    assert "external_secret" not in macos_sbpl


async def test_r5_h3_materialize_denied_globs_fails_closed_and_spawns_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_h3"
    nested = workspace / "a"
    nested.mkdir(parents=True)
    (nested / ".env").write_text("SECRET=1\n", encoding="utf-8")

    # Direct call with max_entries=1 MUST raise SandboxUnavailableError (never partial tuple!)
    with pytest.raises(SandboxUnavailableError, match="max_entries=1"):
        materialize_denied_globs(workspace, [], ["**/*.env"], max_entries=1)

    # Full walk with sufficient max_entries succeeds and returns a/.env
    matched = materialize_denied_globs(workspace, [], ["**/*.env"], max_entries=10)
    assert matched == ((nested / ".env").resolve(),)

    # Through execute_sandboxed_command: zero command is spawned when denied_globs overflows.
    spawned = False

    async def _forbid_run(*args: object, **kwargs: object) -> CommandResult:
        nonlocal spawned
        spawned = True
        raise AssertionError(f"Should never spawn on denied_globs overflow: {args!r}, {kwargs!r}")

    orig_materialize = sandbox_mod.materialize_denied_globs
    monkeypatch.setattr(
        sandbox_mod,
        "materialize_denied_globs",
        lambda ws, roots, globs: orig_materialize(ws, roots, globs, max_entries=1),
    )
    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _forbid_run)

    class _MockEnforcing:
        name = "mock-enforcing"

        def is_available(self) -> bool:
            return True

        def enforces_isolation(self, profile: PermissionProfile | None = None) -> tuple[bool, str]:
            del profile
            return True, "ok"

        def build_argv(self, spec: SandboxCommandSpec) -> list[str]:
            del spec
            raise AssertionError("build_argv must not be called after denied_globs failure")

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )
    with pytest.raises(SandboxUnavailableError, match="max_entries=1"):
        await execute_sandboxed_command(
            "echo should-not-run",
            cwd=workspace,
            config=cfg,
            backend=_MockEnforcing(),
        )
    assert spawned is False


def test_r5_h4_placeholder_helpers_create_cleanup_and_reject_traversal(tmp_path: Path) -> None:
    workspace = tmp_path / "ws_h4"
    workspace.mkdir()
    existing_git = workspace / ".git"
    existing_git.mkdir()
    outside = tmp_path / "outside_dir"
    abs_in_root = (workspace / "abs_protected" / "inner").resolve()

    created: list[Path] = []
    _prepare_read_only_placeholders(
        [workspace],
        [".git", ".codex", "nested/protected", str(abs_in_root), "../outside_dir", str(outside)],
        created,
    )

    assert (workspace / ".codex").is_dir()
    assert (workspace / "nested" / "protected").is_dir()
    assert abs_in_root.is_dir()
    assert not outside.exists()
    # Pre-existing .git must NOT be recorded in created placeholders!
    assert existing_git.resolve() not in [p.resolve() for p in created]

    _cleanup_placeholder_dirs(created)
    assert existing_git.is_dir()
    assert not (workspace / ".codex").exists()
    assert not (workspace / "nested").exists()
    assert not (workspace / "abs_protected").exists()


async def test_r5_h4_placeholder_mkdir_failure_fails_closed_without_spawn(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_h4_fail_closed"
    workspace.mkdir()

    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    spawned = False

    async def _forbid_run(*args: object, **kwargs: object) -> CommandResult:
        nonlocal spawned
        spawned = True
        raise AssertionError(f"Must never spawn after placeholder failure: {args!r}, {kwargs!r}")

    orig_mkdir = Path.mkdir

    def _fail_on_second_placeholder(
        self: Path,
        mode: int = 0o777,
        parents: bool = False,
        exist_ok: bool = False,
    ) -> None:
        if self.name == ".agents":
            raise PermissionError(f"Access denied creating {self}")
        orig_mkdir(self, mode=mode, parents=parents, exist_ok=exist_ok)

    monkeypatch.setattr(Path, "mkdir", _fail_on_second_placeholder)
    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _forbid_run)

    profile = PermissionProfile(
        name="r5-h4-mkdir-fail",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=[".codex", ".agents"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    with pytest.raises(SandboxUnavailableError, match="Failed to prepare read-only placeholder"):
        await execute_sandboxed_command(
            "echo must-not-run",
            cwd=workspace,
            config=cfg,
            profile=profile,
            backend=backend,
        )

    assert spawned is False
    # First placeholder (.codex) created before .agents failed must have been rolled back!
    assert not (workspace / ".codex").exists()
    assert not (workspace / ".agents").exists()


async def test_r5_h5_windows_timeout_adds_grace_period_and_maps_exit_124(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    seen_timeouts: list[float] = []
    seen_argvs: list[list[str]] = []
    status_payloads: list[dict[str, object] | None] = [
        {"timed_out": True, "exit_code": 124},
        {"timed_out": False, "exit_code": 124},
        None,
    ]

    async def _fake_run(
        command: str,
        *,
        cwd: Path,
        env: object = None,
        timeout_seconds: float = 60.0,
        max_output_bytes: int | None = None,
        on_stdout: object = None,
        on_stderr: object = None,
        argv: list[str] | None = None,
    ) -> CommandResult:
        del command, cwd, env, max_output_bytes, on_stdout, on_stderr
        seen_timeouts.append(timeout_seconds)
        assert argv is not None
        seen_argvs.append(list(argv))
        sf_idx = argv.index("--status-file")
        status_path = Path(argv[sf_idx + 1])
        payload = status_payloads.pop(0)
        if payload is not None:
            status_path.write_text(json.dumps(payload), encoding="utf-8")
        return CommandResult(exit_code=124, stdout="", stderr="", timed_out=False)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _fake_run)

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    # Case 1: Helper reports timed_out=True in out-of-band --status-file -> timed_out=True
    res_timeout = await execute_sandboxed_command(
        "echo slow",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=2.0,
        backend=backend,
    )
    assert res_timeout.exit_code == 124
    assert res_timeout.timed_out is True
    assert seen_timeouts[0] == 7.0
    tm_idx = seen_argvs[0].index("--timeout-ms")
    assert seen_argvs[0][tm_idx + 1] == "2000"
    assert "--status-file" in seen_argvs[0]

    # Case 2: Normal child `exit 124` reports timed_out=False in --status-file -> timed_out=False
    res_exit_124 = await execute_sandboxed_command(
        "exit 124",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=15.0,
        backend=backend,
    )
    assert res_exit_124.exit_code == 124
    assert res_exit_124.timed_out is False

    # Case 3: Missing status file must NEVER blindly map exit code 124 to timed_out=True
    res_no_status = await execute_sandboxed_command(
        "exit 124",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=15.0,
        backend=backend,
    )
    assert res_no_status.exit_code == 124
    assert res_no_status.timed_out is False


async def test_r3_windows_cancellation_and_outer_timeout_run_acl_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    recovery_calls: list[list[str]] = []

    def _fake_subprocess_run(
        cmd: list[str],
        *,
        capture_output: bool = False,
        text: bool = False,
        timeout: float | None = None,
        check: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        del capture_output, text, timeout, check
        recovery_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"recovered": 1}', stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_subprocess_run)

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    # Case 1: asyncio.CancelledError triggers immediate --recover-acl-journal before re-raising
    async def _raise_cancelled(*args: object, **kwargs: object) -> CommandResult:
        del args, kwargs
        raise asyncio.CancelledError()

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _raise_cancelled)
    with pytest.raises(asyncio.CancelledError):
        await execute_sandboxed_command(
            "sleep 30",
            cwd=tmp_path,
            config=cfg,
            timeout_seconds=10.0,
            backend=backend,
        )
    assert recovery_calls == [[str(fake_exe), "--recover-acl-journal"]]

    # Case 2: Outer hard timeout (result.timed_out=True) also triggers --recover-acl-journal
    async def _outer_timeout(*args: object, **kwargs: object) -> CommandResult:
        del args, kwargs
        return CommandResult(exit_code=1, stdout="", stderr="", timed_out=True)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _outer_timeout)
    res = await execute_sandboxed_command(
        "sleep 30",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=10.0,
        backend=backend,
    )
    assert res.timed_out is True
    assert recovery_calls == [
        [str(fake_exe), "--recover-acl-journal"],
        [str(fake_exe), "--recover-acl-journal"],
    ]


def test_r5_h6_posix_system_python_skips_home_venv(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "fake_home"
    venv_bin = fake_home / ".venv" / "bin"
    venv_bin.mkdir(parents=True)
    home_py = venv_bin / "python3"
    home_py.write_text("#!/bin/sh\n", encoding="utf-8")
    home_py.chmod(0o755)

    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("PATH", str(venv_bin))

    chosen = _resolve_system_python_posix()
    assert not str(Path(chosen)).startswith(str(fake_home))
