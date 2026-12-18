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
    _compute_windows_lock_timeout_ms,
    _coordinated_read_only_placeholders,
    _is_symlink_or_reparse_point,
    _placeholder_state_files,
    _prepare_read_only_placeholders,
    _query_dir_identity,
    _read_windows_status,
    _read_windows_status_timed_out,
    _recover_windows_acl_journal,
    _resolve_in_root_read_only_paths,
    _resolve_placeholder_state_root,
    _resolve_placeholder_targets,
    _resolve_system_python_posix,
    _split_os_relative_segments,
    _walk_and_validate_relative_path,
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

    backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")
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
    monkeypatch.delenv("CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS", raising=False)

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
    # T5: outer_timeout = lock_timeout (30s) + child timeout (2s) + cleanup grace (5s) = 37.0s
    assert seen_timeouts[0] == 37.0
    tm_idx = seen_argvs[0].index("--timeout-ms")
    assert seen_argvs[0][tm_idx + 1] == "2000"
    lt_idx = seen_argvs[0].index("--lock-timeout-ms")
    assert seen_argvs[0][lt_idx + 1] == "30000"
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


# ---------------------------------------------------------------------------
# 7. Third Review Fixes: T1, T2, T3, T5, T9
# ---------------------------------------------------------------------------


async def test_t1_windows_backend_delegates_missing_placeholders_to_rust_helper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_t1_win"
    workspace.mkdir()
    existing_git = workspace / ".git"
    existing_git.mkdir()
    missing_codex = workspace / ".codex"
    assert not missing_codex.exists()

    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    seen_argvs: list[list[str]] = []
    codex_existed_at_spawn: list[bool] = []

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
        del command, cwd, env, timeout_seconds, max_output_bytes, on_stdout, on_stderr
        assert argv is not None
        seen_argvs.append(list(argv))
        # Python MUST NOT pre-create missing .codex on Windows outside CrossProcessAclLock!
        codex_existed_at_spawn.append(missing_codex.exists())
        return CommandResult(exit_code=0, stdout="ok", stderr="", timed_out=False)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _fake_run)

    profile = PermissionProfile(
        name="t1-win-missing-ro",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=[".git", ".codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    res = await execute_sandboxed_command(
        "echo ok",
        cwd=workspace,
        config=cfg,
        profile=profile,
        backend=backend,
    )
    assert res.exit_code == 0
    assert codex_existed_at_spawn == [False]
    assert not missing_codex.exists()

    argv = seen_argvs[0]
    ro_values = [argv[idx + 1] for idx, tok in enumerate(argv) if tok == "--read-only-path"]
    assert str(existing_git.resolve()) in ro_values
    assert str(missing_codex.resolve()) in ro_values


def test_t1_linux_coordinated_placeholders_refcount_and_dead_pid_pruning(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws_t1_linux_coord"
    workspace.mkdir()
    existing_git = workspace / ".git"
    existing_git.mkdir()
    state_dir = tmp_path / "coord_state"

    codex_dir = workspace / ".codex"
    nested_dir = workspace / "nested"
    nested_protected = nested_dir / "protected"

    # Two overlapping leases: releasing the first MUST NOT delete shared placeholders
    # while the second lease is still active.
    cm_a = _coordinated_read_only_placeholders(
        [workspace],
        [".git", ".codex", "nested/protected"],
        state_dir=state_dir,
    )
    cm_b = _coordinated_read_only_placeholders(
        [workspace],
        [".git", ".codex", "nested/protected"],
        state_dir=state_dir,
    )
    cm_a.__enter__()
    try:
        assert codex_dir.is_dir()
        assert nested_protected.is_dir()
        cm_b.__enter__()
        try:
            # Release A while B is still active!
            cm_a.__exit__(None, None, None)
            assert codex_dir.is_dir(), "First release deleted placeholder still leased by B!"
            assert nested_protected.is_dir(), (
                "First release deleted nested placeholder still leased by B!"
            )
            assert existing_git.is_dir()
        finally:
            cm_b.__exit__(None, None, None)
    except BaseException:
        cm_a.__exit__(None, None, None)
        raise

    # After BOTH leases exit, placeholders are cleaned up and pre-existing .git remains.
    assert not codex_dir.exists()
    assert not nested_protected.exists()
    assert not nested_dir.exists()
    assert existing_git.is_dir()

    # Dead-PID lease pruning cleans up stale placeholders from crashed runs using
    # per-canonical-placeholder state files + [st_dev, st_ino] identity verification (U2).
    orphan_dir = workspace / ".orphan_codex"
    orphan_dir.mkdir()
    orphan_resolved = orphan_dir.resolve()
    orphan_id = _query_dir_identity(orphan_resolved)
    assert orphan_id is not None
    state_files = list(state_dir.glob("*.json"))
    assert state_files == []

    # Seed per-placeholder state file with a guaranteed-dead PID lease for orphan_dir.
    _orphan_lock, orphan_state_file = _placeholder_state_files(state_dir, orphan_resolved)
    orphan_state_file.write_text(
        json.dumps(
            {
                "path": str(orphan_resolved),
                "managed": True,
                "identity": orphan_id,
                "leases": [[999_999_999, "dead-crash-token"]],
            }
        ),
        encoding="utf-8",
    )

    with _coordinated_read_only_placeholders(
        [workspace],
        [".codex"],
        state_dir=state_dir,
    ):
        assert codex_dir.is_dir()

    # Exiting the lease swept dead PID 999_999_999 and removed orphan_dir!
    assert not orphan_dir.exists()
    assert not codex_dir.exists()
    assert list(state_dir.glob("*.json")) == []

    # Replacement-directory safety: if a managed placeholder is replaced with a different
    # directory identity before release, release MUST preserve the replacement cleanly.
    replacement_dir = workspace / ".replaced_codex"
    with _coordinated_read_only_placeholders(
        [workspace],
        [".replaced_codex"],
        state_dir=state_dir,
    ):
        assert replacement_dir.is_dir()
        _rep_lock, rep_state_file = _placeholder_state_files(state_dir, replacement_dir.resolve())
        rep_state = json.loads(rep_state_file.read_text(encoding="utf-8"))
        # Mutate stored identity to simulate directory replacement (different inode/dev).
        rep_state["identity"] = [rep_state["identity"][0], rep_state["identity"][1] + 999_999]
        rep_state_file.write_text(json.dumps(rep_state), encoding="utf-8")

    assert replacement_dir.is_dir(), "Replacement directory must NEVER be deleted on release!"
    assert list(state_dir.glob("*.json")) == []
    replacement_dir.rmdir()


async def test_t2_recover_windows_acl_journal_fails_loudly_on_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")

    # 1. Non-zero return code raises RuntimeError
    def _nonzero_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout='{"recovered": 0, "skipped_alive": 0, "errors": ["read_dir failed"]}',
            stderr="journal dir is not a directory",
        )

    monkeypatch.setattr(subprocess, "run", _nonzero_run)
    with pytest.raises(RuntimeError, match="Windows ACL journal recovery failed"):
        _recover_windows_acl_journal(fake_exe)

    # 2. Zero return code with non-empty errors array still raises RuntimeError
    def _errors_with_rc0(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='{"recovered": 0, "skipped_alive": 0, "errors": ["dacl restore failed"]}',
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _errors_with_rc0)
    with pytest.raises(RuntimeError, match="reported errors"):
        _recover_windows_acl_journal(fake_exe)

    # 3. Zero return code with malformed JSON raises RuntimeError
    def _bad_json(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="not-json", stderr="")

    monkeypatch.setattr(subprocess, "run", _bad_json)
    with pytest.raises(RuntimeError, match="invalid JSON"):
        _recover_windows_acl_journal(fake_exe)

    # 4. OSError launching helper raises RuntimeError
    def _os_error(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
        del cmd
        raise OSError("cannot execute helper")

    monkeypatch.setattr(subprocess, "run", _os_error)
    with pytest.raises(RuntimeError, match="cannot execute helper"):
        _recover_windows_acl_journal(fake_exe)

    # 5. Through execute_sandboxed_command: recovery failure on outer timeout or cancellation
    #    propagates RuntimeError loudly instead of being silently swallowed.
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))
    monkeypatch.setattr(subprocess, "run", _nonzero_run)
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    async def _outer_timeout(*args: object, **kwargs: object) -> CommandResult:
        del args, kwargs
        return CommandResult(exit_code=1, stdout="", stderr="", timed_out=True)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _outer_timeout)
    with pytest.raises(RuntimeError, match="Windows ACL journal recovery failed"):
        await execute_sandboxed_command(
            "sleep 30",
            cwd=tmp_path,
            config=cfg,
            timeout_seconds=5.0,
            backend=backend,
        )

    async def _raise_cancelled(*args: object, **kwargs: object) -> CommandResult:
        del args, kwargs
        raise asyncio.CancelledError()

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _raise_cancelled)
    with pytest.raises(RuntimeError, match="Windows ACL journal recovery failed"):
        await execute_sandboxed_command(
            "sleep 30",
            cwd=tmp_path,
            config=cfg,
            timeout_seconds=5.0,
            backend=backend,
        )


def test_t3_relative_dotdot_read_only_paths_normalized_across_all_backends(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws_t3"
    workspace.mkdir()
    existing_dir = workspace / "existing"
    existing_dir.mkdir()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()

    expected_codex = (workspace / ".codex").resolve()
    expected_agents = (workspace / ".agents").resolve()
    assert not expected_codex.exists()
    assert not expected_agents.exists()

    fake_win_exe = tmp_path / "codex-win-sandbox.exe"
    fake_win_exe.write_bytes(b"MZ")

    profile = PermissionProfile(
        name="t3-dotdot",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=[
            "existing/../.codex",
            "a/b/../../.agents",
            "../outside",
            "../../outside",
        ],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    spec = SandboxCommandSpec(command="echo hi", cwd=workspace, profile=profile)

    # 1. Windows: both normalized in-root missing paths are emitted; outside paths excluded.
    win_argv = WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)
    win_ro = [win_argv[i + 1] for i, tok in enumerate(win_argv) if tok == "--read-only-path"]
    assert str(expected_codex) in win_ro
    assert str(expected_agents) in win_ro
    assert all("outside" not in p for p in win_ro)

    # 2. Linux (bwrap) without placeholders yet: emits normalized paths, excludes outside.
    linux_backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")
    linux_argv = linux_backend.build_argv(spec)
    assert str(expected_codex) in linux_argv
    assert str(expected_agents) in linux_argv
    assert all("outside" not in tok for tok in linux_argv)

    # 3. Placeholder preparation normalizes existing/../.codex & a/b/../../.agents -> creates dirs
    #    and Linux build_argv upgrades them to --ro-bind.
    created: list[Path] = []
    _prepare_read_only_placeholders([workspace], profile.read_only_paths, created)
    try:
        assert expected_codex.is_dir()
        assert expected_agents.is_dir()
        assert not (tmp_path / "outside" / ".codex").exists()

        linux_argv_with_ph = linux_backend.build_argv(spec)
        codex_idx = linux_argv_with_ph.index(str(expected_codex))
        assert linux_argv_with_ph[codex_idx - 1] == "--ro-bind"
        agents_idx = linux_argv_with_ph.index(str(expected_agents))
        assert linux_argv_with_ph[agents_idx - 1] == "--ro-bind"
    finally:
        _cleanup_placeholder_dirs(created)
    assert not expected_codex.exists()
    assert not expected_agents.exists()

    # 4. macOS (Seatbelt): emits normalized deny rules for .codex & .agents, excludes outside.
    macos_sbpl = MacOSSeatbeltSandboxBackend(
        sandbox_exec_path="/usr/bin/sandbox-exec"
    ).build_profile(spec)
    escaped_codex = os.path.realpath(expected_codex).replace("\\", "\\\\")
    escaped_agents = os.path.realpath(expected_agents).replace("\\", "\\\\")
    assert f'(deny file-write* (subpath "{escaped_codex}"))' in macos_sbpl
    assert f'(deny file-write* (subpath "{escaped_agents}"))' in macos_sbpl
    assert "outside" not in macos_sbpl


def test_t3_in_root_symlink_escape_rejected_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_t3_symlink"
    workspace.mkdir()
    outside_dir = tmp_path / "outside_target"
    outside_dir.mkdir()
    escape_link = workspace / "escape_link"
    escape_link.mkdir()

    fake_win_exe = tmp_path / "codex-win-sandbox.exe"
    fake_win_exe.write_bytes(b"MZ")

    orig_is_symlink = Path.is_symlink
    orig_resolve = Path.resolve

    def _fake_is_symlink(self: Path) -> bool:
        if self.name == "escape_link":
            return True
        return orig_is_symlink(self)

    def _fake_resolve(self: Path, strict: bool = False) -> Path:
        if self.name == "escape_link":
            return orig_resolve(outside_dir, strict=strict)
        return orig_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
    monkeypatch.setattr(Path, "resolve", _fake_resolve)

    profile = PermissionProfile(
        name="t3-symlink-escape",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=["escape_link/../.codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    spec = SandboxCommandSpec(command="echo hi", cwd=workspace, profile=profile)

    with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
        WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)

    with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
        LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap").build_argv(spec)

    with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
        MacOSSeatbeltSandboxBackend(sandbox_exec_path="/usr/bin/sandbox-exec").build_profile(spec)


async def test_t5_windows_lock_timeout_and_outer_timeout_calculation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS", raising=False)
    assert _compute_windows_lock_timeout_ms(2.0) == 30_000
    assert _compute_windows_lock_timeout_ms(20.0) == 60_000
    assert (
        _compute_windows_lock_timeout_ms(
            2.0,
            env={"CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS": "2500"},
        )
        == 2500
    )

    for bad_val in ("0", "-100", "not-a-number"):
        with pytest.raises(SandboxUnavailableError, match="CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS"):
            _compute_windows_lock_timeout_ms(
                2.0,
                env={"CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS": bad_val},
            )

    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    seen_timeouts: list[float] = []
    seen_argvs: list[list[str]] = []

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
        Path(argv[sf_idx + 1]).write_text(
            json.dumps(
                {
                    "exit_code": 124,
                    "timed_out": True,
                    "lock_timed_out": True,
                    "error": "timed out waiting for cross-process ACL mutex",
                }
            ),
            encoding="utf-8",
        )
        return CommandResult(exit_code=124, stdout="", stderr="", timed_out=False)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _fake_run)
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )

    # Large timeout (20s): lock_timeout_ms = 60_000, outer_timeout = 60 + 20 + 5 = 85.0
    res_large = await execute_sandboxed_command(
        "echo hi",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=20.0,
        backend=backend,
    )
    assert res_large.timed_out is True
    assert "cross-process ACL mutex" in res_large.stderr
    assert seen_timeouts[0] == 85.0
    lt_idx = seen_argvs[0].index("--lock-timeout-ms")
    assert seen_argvs[0][lt_idx + 1] == "60000"

    # Env override CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS=2500 with timeout=2.0 -> outer=9.5
    monkeypatch.setenv("CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS", "2500")
    res_override = await execute_sandboxed_command(
        "echo hi",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=2.0,
        backend=backend,
    )
    assert res_override.timed_out is True
    assert seen_timeouts[1] == 9.5
    lt_idx2 = seen_argvs[1].index("--lock-timeout-ms")
    assert seen_argvs[1][lt_idx2 + 1] == "2500"


async def test_t9_windows_status_stderr_fallback_when_status_file_missing_or_corrupt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    missing_file = tmp_path / "does_not_exist.json"
    corrupt_file = tmp_path / "corrupt.json"
    corrupt_file.write_text("{broken json", encoding="utf-8")
    valid_false_file = tmp_path / "valid_false.json"
    valid_false_file.write_text(
        json.dumps({"exit_code": 0, "timed_out": False, "lock_timed_out": False}),
        encoding="utf-8",
    )

    stderr_timeout = (
        '{"error":"sandbox_timeout","detail":"timed out"}\n'
        'CODEX_SANDBOX_STATUS:{"exit_code":124,"timed_out":true,"lock_timed_out":false,'
        '"status_file_error":"failed to create status parent dir"}\n'
    )
    stderr_lock_timeout = (
        'CODEX_SANDBOX_STATUS:{"exit_code":124,"timed_out":true,"lock_timed_out":true,'
        '"status_file_error":"access denied"}\n'
    )

    # 1. Missing status file -> falls back to CODEX_SANDBOX_STATUS on stderr
    assert _read_windows_status_timed_out(missing_file, stderr_text=stderr_timeout) is True
    parsed = _read_windows_status(missing_file, stderr_text=stderr_lock_timeout)
    assert parsed is not None
    assert parsed["lock_timed_out"] is True
    assert _read_windows_status_timed_out(missing_file, stderr_text=stderr_lock_timeout) is True

    # 2. Corrupt status file -> falls back to CODEX_SANDBOX_STATUS on stderr
    assert _read_windows_status_timed_out(corrupt_file, stderr_text=stderr_timeout) is True

    # 3. Valid status file takes precedence over any spoofed child stderr line
    assert _read_windows_status_timed_out(valid_false_file, stderr_text=stderr_timeout) is False

    # 4. End-to-end through execute_sandboxed_command when status file is never written
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    async def _fake_run_with_stderr_fallback(*args: object, **kwargs: object) -> CommandResult:
        del args, kwargs
        return CommandResult(
            exit_code=124,
            stdout="",
            stderr=stderr_timeout,
            timed_out=False,
        )

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _fake_run_with_stderr_fallback)
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    res = await execute_sandboxed_command(
        "sleep 10",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=1.0,
        backend=backend,
    )
    assert res.exit_code == 124
    assert res.timed_out is True


# ---------------------------------------------------------------------------
# 8. Fourth Review Fixes: U2, U4, U6, U7, U8
# ---------------------------------------------------------------------------


def test_u2_linux_placeholders_coordinate_across_ancestor_and_descendant_bases(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws_u2_anc_desc"
    nested = workspace / "nested"
    nested.mkdir(parents=True)
    shared_codex = nested / ".codex"
    state_dir = tmp_path / "u2_state"
    assert not shared_codex.exists()

    # Process A uses ancestor writable root `workspace` protecting `nested/.codex`.
    # Process B uses descendant writable root `workspace/nested` protecting `.codex`.
    cm_a = _coordinated_read_only_placeholders(
        [workspace],
        ["nested/.codex"],
        state_dir=state_dir,
    )
    cm_b = _coordinated_read_only_placeholders(
        [nested],
        [".codex"],
        state_dir=state_dir,
    )

    linux_backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")
    profile_b = PermissionProfile(
        name="u2-b",
        writable_roots=[str(nested.resolve())],
        readable_roots=[],
        read_only_paths=[".codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )

    cm_a.__enter__()
    try:
        assert shared_codex.is_dir()
        cm_b.__enter__()
        try:
            state_files = list(state_dir.glob("*.json"))
            assert len(state_files) == 1, (
                f"Expected one canonical placeholder state file, got {state_files}"
            )
            state_payload = json.loads(state_files[0].read_text(encoding="utf-8"))
            assert state_payload["managed"] is True
            assert len(state_payload["leases"]) == 2

            # Release A while B is STILL active!
            cm_a.__exit__(None, None, None)
            assert shared_codex.is_dir(), (
                "Releasing ancestor-base lease A deleted shared placeholder still leased by B!"
            )

            # B builds --ro-bind (NEVER --ro-bind-try) for the still-alive placeholder!
            argv_b = linux_backend.build_argv(
                SandboxCommandSpec(
                    command="echo hi",
                    cwd=nested,
                    profile=profile_b,
                    require_existing_read_only_paths=True,
                )
            )
            assert "--ro-bind-try" not in argv_b
            codex_idx = argv_b.index(str(shared_codex.resolve()))
            assert argv_b[codex_idx - 1] == "--ro-bind"
        finally:
            cm_b.__exit__(None, None, None)
    except BaseException:
        cm_a.__exit__(None, None, None)
        raise

    # After B also releases, shared placeholder is removed cleanly and nested dir stays.
    assert not shared_codex.exists()
    assert nested.is_dir()
    assert list(state_dir.glob("*.json")) == []


def test_u2_linux_placeholders_ignore_different_tmpdir_temp_tmp_envs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_u2_tmpdir"
    workspace.mkdir()
    codex_dir = workspace / ".codex"
    tmp_a = tmp_path / "tmp_a"
    tmp_b = tmp_path / "tmp_b"
    tmp_a.mkdir()
    tmp_b.mkdir()

    monkeypatch.delenv("CODEX_SANDBOX_PLACEHOLDER_STATE_DIR", raising=False)
    if os.name == "nt":
        stable_localappdata = tmp_path / "stable_localappdata"
        stable_localappdata.mkdir()
        monkeypatch.setenv("LOCALAPPDATA", str(stable_localappdata))

    # Process A runs with TMPDIR/TEMP/TMP pointing to tmp_a.
    for var in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(var, str(tmp_a))
    root_a = _resolve_placeholder_state_root()
    assert not str(root_a).startswith(str(tmp_a))

    cm_a = _coordinated_read_only_placeholders([workspace], [".codex"])
    cm_a.__enter__()
    try:
        assert codex_dir.is_dir()

        # Process B runs with completely different TMPDIR/TEMP/TMP pointing to tmp_b.
        for var in ("TMPDIR", "TEMP", "TMP"):
            monkeypatch.setenv(var, str(tmp_b))
        root_b = _resolve_placeholder_state_root()
        assert root_a == root_b, f"State root drifted across TMPDIR values: {root_a} vs {root_b}"
        assert not str(root_b).startswith(str(tmp_b))

        cm_b = _coordinated_read_only_placeholders([workspace], [".codex"])
        cm_b.__enter__()
        try:
            # Release A while B is active -> placeholder MUST remain alive!
            cm_a.__exit__(None, None, None)
            assert codex_dir.is_dir(), (
                "Releasing A deleted placeholder despite B holding lease under different TMPDIR!"
            )
        finally:
            cm_b.__exit__(None, None, None)
    except BaseException:
        cm_a.__exit__(None, None, None)
        raise

    assert not codex_dir.exists()


async def test_u4_wildcard_writable_root_materializes_placeholders_and_emits_ro_bind_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_u4_wildcard"
    (workspace / "existing").mkdir(parents=True)
    abs_missing = (tmp_path / "abs_u4_missing" / ".codex").resolve()
    expected_rel_codex = (workspace / ".codex").resolve()
    assert not expected_rel_codex.exists()
    assert not abs_missing.exists()

    state_dir = tmp_path / "u4_state"
    monkeypatch.setenv("CODEX_SANDBOX_PLACEHOLDER_STATE_DIR", str(state_dir))

    backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))

    seen_argvs: list[list[str]] = []
    existed_at_spawn: list[tuple[bool, bool]] = []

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
        del command, cwd, env, timeout_seconds, max_output_bytes, on_stdout, on_stderr
        assert argv is not None
        seen_argvs.append(list(argv))
        existed_at_spawn.append((expected_rel_codex.is_dir(), abs_missing.is_dir()))
        return CommandResult(exit_code=0, stdout="ok", stderr="", timed_out=False)

    monkeypatch.setattr(sandbox_mod, "run_command_bounded", _fake_run)

    profile = PermissionProfile(
        name="u4-wildcard",
        writable_roots=["*"],
        readable_roots=[],
        read_only_paths=["existing/../.codex", str(abs_missing)],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    res = await execute_sandboxed_command(
        "echo wildcard",
        cwd=workspace,
        config=cfg,
        profile=profile,
        backend=backend,
    )
    assert res.exit_code == 0
    assert existed_at_spawn == [(True, True)], (
        "Wildcard writable_roots=['*'] MUST materialize missing relative and absolute placeholders!"
    )

    argv = seen_argvs[0]
    assert "--ro-bind-try" not in argv, f"Unexpected --ro-bind-try in wildcard argv: {argv}"
    rel_idx = argv.index(str(expected_rel_codex))
    assert argv[rel_idx - 1] == "--ro-bind"
    abs_idx = argv.index(str(abs_missing))
    assert argv[abs_idx - 1] == "--ro-bind"

    # Both placeholders cleaned up after teardown.
    assert not expected_rel_codex.exists()
    assert not abs_missing.exists()

    # Fail-closed when uncreatable (parent is a regular file) -> zero spawn!
    blocking_file = workspace / "blocking_file"
    blocking_file.write_text("not a dir\n", encoding="utf-8")
    uncreatable_profile = profile.model_copy(
        update={"read_only_paths": ["blocking_file/.codex"]}
    )
    with pytest.raises(SandboxUnavailableError, match="Failed to prepare read-only placeholder"):
        await execute_sandboxed_command(
            "echo must-not-run",
            cwd=workspace,
            config=cfg,
            profile=uncreatable_profile,
            backend=backend,
        )
    assert len(seen_argvs) == 1

    # Direct build_argv with require_existing_read_only_paths=True fails closed on missing target.
    with pytest.raises(SandboxUnavailableError, match="--ro-bind-try"):
        backend.build_argv(
            SandboxCommandSpec(
                command="echo hi",
                cwd=workspace,
                profile=profile,
                require_existing_read_only_paths=True,
            )
        )


def test_u6_descendant_rw_regrade_ordering_across_linux_macos_windows(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws_u6"
    external = tmp_path / "external"
    nested = external / "nested"
    deep = nested / "deep"
    sealed = deep / "sealed"
    deep_git = deep / ".git"
    workspace.mkdir()
    sealed.mkdir(parents=True)
    deep_git.mkdir()
    deep_env = deep / ".env"
    deep_env.write_text("SECRET=1\n", encoding="utf-8")

    fake_win_exe = tmp_path / "codex-win-sandbox.exe"
    fake_win_exe.write_bytes(b"MZ")

    profile = PermissionProfile(
        name="u6-regrade",
        writable_roots=[str(workspace.resolve()), str(external.resolve()), str(deep.resolve())],
        readable_roots=[str(nested.resolve()), str(sealed.resolve())],
        read_only_paths=[".git", str(nested.resolve()), str(sealed.resolve())],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    spec = SandboxCommandSpec(command="echo u6", cwd=workspace, profile=profile)

    # 1. Linux bwrap: depth-sorted --bind external -> --ro-bind nested -> --bind deep ->
    #    --ro-bind sealed (and deep/.git after deep, /dev/null .env after all mounts).
    linux_argv = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap").build_argv(spec)

    def _find_pair(argv: list[str], flag: str, path: Path) -> int:
        target = str(path.resolve())
        for i in range(len(argv) - 2):
            if argv[i] == flag and argv[i + 1] == target and argv[i + 2] == target:
                return i
        raise AssertionError(f"Expected ({flag}, {target}) in {argv}")

    idx_ext = _find_pair(linux_argv, "--bind", external)
    idx_nested = _find_pair(linux_argv, "--ro-bind", nested)
    idx_deep = _find_pair(linux_argv, "--bind", deep)
    idx_sealed = _find_pair(linux_argv, "--ro-bind", sealed)
    idx_deep_git = _find_pair(linux_argv, "--ro-bind", deep_git)
    assert idx_ext < idx_nested < idx_deep < idx_sealed
    assert idx_deep < idx_deep_git
    env_idx = linux_argv.index(str(deep_env.resolve()))
    assert linux_argv[env_idx - 2 : env_idx] == ["--ro-bind", "/dev/null"]
    assert idx_sealed < env_idx

    # 2. macOS Seatbelt: depth-sorted allow/deny file-write* rules (last rule wins in SBPL).
    macos_sbpl = MacOSSeatbeltSandboxBackend(
        sandbox_exec_path="/usr/bin/sandbox-exec"
    ).build_profile(spec)

    def _sbpl_path(path: Path) -> str:
        return os.path.realpath(path).replace("\\", "\\\\")

    r_ext = f'(allow file-write* (subpath "{_sbpl_path(external)}"))'
    r_nested = f'(deny file-write* (subpath "{_sbpl_path(nested)}"))'
    r_deep = f'(allow file-write* (subpath "{_sbpl_path(deep)}"))'
    r_sealed = f'(deny file-write* (subpath "{_sbpl_path(sealed)}"))'
    r_deep_git = f'(deny file-write* (subpath "{_sbpl_path(deep_git)}"))'
    r_deep_env = f'(deny file-read* file-write* (literal "{_sbpl_path(deep_env)}"))'
    for rule in (r_ext, r_nested, r_deep, r_sealed, r_deep_git, r_deep_env):
        assert rule in macos_sbpl, f"Missing rule {rule} in:\n{macos_sbpl}"
    assert (
        macos_sbpl.index(r_ext)
        < macos_sbpl.index(r_nested)
        < macos_sbpl.index(r_deep)
        < macos_sbpl.index(r_sealed)
        < macos_sbpl.index(r_deep_env)
    )
    assert macos_sbpl.index(r_deep) < macos_sbpl.index(r_deep_git) < macos_sbpl.index(r_deep_env)

    # 3. Windows AppContainer: passes all four paths to codex-win-sandbox.exe for depth sorting.
    win_argv = WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)
    win_rw = [win_argv[i + 1] for i, tok in enumerate(win_argv) if tok == "--writable-root"]
    win_ro = [win_argv[i + 1] for i, tok in enumerate(win_argv) if tok == "--read-only-path"]
    assert str(external.resolve()) in win_rw
    assert str(deep.resolve()) in win_rw
    assert str(nested.resolve()) in win_ro
    assert str(sealed.resolve()) in win_ro


def test_u7_posix_backslash_consistency_and_windows_ntfs_junction_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_u7"
    workspace.mkdir()

    # Part 1: OS-consistent segment splitting: POSIX treats ONLY '/' as separator while
    # Windows treats both '\\' and '/' as separators, and validation + path construction
    # share the exact same segments.
    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "posix")
        assert _split_os_relative_segments(r"existing\..\.codex") == [r"existing\..\.codex"]
        assert _split_os_relative_segments("existing/../.codex") == ["existing", "..", ".codex"]

        # Verify symlink walk and candidate construction inspect identical POSIX segments
        # (never splitting backslash into a separate `escape_link` segment on POSIX).
        inspected: list[str] = []

        def _record_link_check(path: Path) -> bool:
            inspected.append(path.name)
            return False

        mp.setattr(sandbox_mod, "_is_symlink_or_reparse_point", _record_link_check)
        _walk_and_validate_relative_path(
            workspace,
            _split_os_relative_segments(r"escape_link\..\.codex"),
            [workspace],
            r"escape_link\..\.codex",
        )
        assert "escape_link" not in inspected

        if sys.platform != "win32":
            resolved = _resolve_in_root_read_only_paths(
                [r"existing\..\.codex"],
                [workspace],
                [workspace],
            )
            assert resolved == [(workspace / r"existing\..\.codex").resolve()]
            _bases, targets = _resolve_placeholder_targets([workspace], [r"existing\..\.codex"])
            assert targets == [(workspace.resolve(), [r"existing\..\.codex"])]

    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "nt")
        assert _split_os_relative_segments(r"existing\..\.codex") == ["existing", "..", ".codex"]

    # Part 2: On Windows, real NTFS junction (`mklink /J`) escaping granted roots MUST fail closed.
    if sys.platform == "win32":
        outside_dir = tmp_path / "u7_outside"
        outside_dir.mkdir()
        junction = workspace / "escape"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside_dir)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"mklink /J failed: {proc.stdout} {proc.stderr}"
        try:
            assert _is_symlink_or_reparse_point(junction) is True

            fake_win_exe = tmp_path / "codex-win-sandbox.exe"
            fake_win_exe.write_bytes(b"MZ")

            for ro_entry in ("escape/.codex", "escape/../.codex"):
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    _resolve_in_root_read_only_paths([ro_entry], [workspace], [workspace])
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    _resolve_placeholder_targets([workspace], [ro_entry])

                profile = PermissionProfile(
                    name="u7-junction",
                    writable_roots=[str(workspace.resolve())],
                    readable_roots=[],
                    read_only_paths=[ro_entry],
                    denied_globs=[],
                    network=NetworkPolicy(enabled=False),
                )
                spec = SandboxCommandSpec(command="echo hi", cwd=workspace, profile=profile)
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap").build_argv(spec)
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    MacOSSeatbeltSandboxBackend(
                        sandbox_exec_path="/usr/bin/sandbox-exec"
                    ).build_profile(spec)
        finally:
            if junction.exists():
                junction.rmdir()


async def test_u8_drain_stream_and_execute_sandboxed_preserve_status_past_max_output_bytes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Part 1: Direct run_command_bounded with 4 KiB noisy stderr (no trailing newline) +
    #         leading-newline CODEX_SANDBOX_STATUS line + tiny max_output_bytes=32.
    noisy_script = (
        "import sys; "
        "sys.stderr.write('E' * 4096); "
        "sys.stderr.write('\\nCODEX_SANDBOX_STATUS:{\"exit_code\":124,\"timed_out\":true,"
        "\"lock_timed_out\":false,\"status_file_error\":\"unwritable\"}\\n'); "
        "sys.stderr.flush(); "
        "sys.exit(124)"
    )
    preserved: list[bytes] = []
    direct_res = await run_command_bounded(
        "",
        cwd=tmp_path,
        argv=[sys.executable, "-c", noisy_script],
        max_output_bytes=32,
        preserved_stderr_prefixes=(b"CODEX_SANDBOX_STATUS:",),
        preserved_stderr_lines=preserved,
    )
    assert direct_res.exit_code == 124
    assert direct_res.stderr_truncated is True
    assert "CODEX_SANDBOX_STATUS:" not in direct_res.stderr
    assert len(preserved) == 1
    assert preserved[0].startswith(b"CODEX_SANDBOX_STATUS:")
    assert _read_windows_status_timed_out(
        tmp_path / "missing.json",
        stderr_text=direct_res.stderr,
        preserved_status_lines=preserved,
    ) is True

    # Part 2: End-to-end through execute_sandboxed_command with WindowsRustSandboxBackend,
    #         real run_command_bounded streaming, max_output_bytes=32, and missing status file.
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    monkeypatch.setattr(backend, "enforces_isolation", lambda _profile=None: (True, "ok"))
    monkeypatch.setattr(
        backend,
        "build_argv",
        lambda _spec: [sys.executable, "-c", noisy_script],
    )

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    res = await execute_sandboxed_command(
        "sleep 10",
        cwd=tmp_path,
        config=cfg,
        timeout_seconds=1.0,
        max_output_bytes=32,
        backend=backend,
    )
    assert res.exit_code == 124
    assert res.stderr_truncated is True
    assert res.timed_out is True, (
        f"Expected timed_out=True via streaming preserved status line past truncation: {res}"
    )
