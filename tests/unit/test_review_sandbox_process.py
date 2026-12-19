"""Regression tests for Wave 1: native sandbox (F4/F5/H2/C1), process tree (H11), proxy."""

from __future__ import annotations

import asyncio
import contextlib
import errno
import inspect
import json
import logging
import os
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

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
    _atomic_write_json_durable,
    _authorize_manifest_original_path,
    _cleanup_placeholder_dirs,
    _compute_windows_lock_timeout_ms,
    _coordinated_read_only_placeholders,
    _fsync_directory_durable,
    _inspect_reparse_point,
    _is_pid_alive,
    _is_symlink_or_reparse_point,
    _list_quarantine_roots_checked,
    _load_quarantine_manifest_checked,
    _load_quarantine_roots_checked,
    _load_single_placeholder_state,
    _load_single_placeholder_state_checked,
    _make_pending_disposal_record,
    _parse_atomic_temp_pid,
    _placeholder_state_files,
    _prepare_quarantine_dir,
    _prepare_read_only_placeholders,
    _query_dir_identity,
    _query_dir_identity_checked,
    _read_windows_status,
    _read_windows_status_timed_out,
    _reconcile_stale_temp_files,
    _recover_windows_acl_journal,
    _register_quarantine_root,
    _remove_quarantine_manifest_checked,
    _rename_noreplace,
    _resolve_in_root_read_only_paths,
    _resolve_placeholder_state_root,
    _resolve_placeholder_targets,
    _resolve_system_python_posix,
    _save_single_placeholder_state,
    _select_same_fs_quarantine_dir,
    _split_os_relative_segments,
    _sweep_stale_placeholder_states,
    _try_remove_managed_placeholder,
    _try_remove_managed_placeholder_posix_claim,
    _upsert_pending_disposal,
    _walk_and_validate_relative_path,
    _write_quarantine_manifest,
    execute_sandboxed_command,
    materialize_denied_globs,
    prune_quarantined_placeholders,
    recover_quarantined_placeholders,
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

        def _record_link_check(path: Path) -> str:
            inspected.append(path.name)
            return "missing"

        mp.setattr(sandbox_mod, "_inspect_reparse_point", _record_link_check)
        _walk_and_validate_relative_path(
            workspace,
            _split_os_relative_segments(r"escape_link\..\.codex"),
            [workspace],
            r"escape_link\..\.codex",
        )
        assert "escape_link" not in inspected
        assert len(inspected) == 1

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


# ---------------------------------------------------------------------------
# 9. Fifth Review Fixes: U2a, U2b, U7
# ---------------------------------------------------------------------------


def test_u2a_placeholder_cleanup_blocks_replacement_toctou_windows_and_posix(
    tmp_path: Path,
) -> None:
    # Part 1a: Pre-replaced POSIX target leaves replacement in place and returns "replaced".
    pre_rep_target = tmp_path / "u2a_posix_prereplaced"
    pre_rep_target.mkdir()
    pre_orig_id = _query_dir_identity(pre_rep_target)
    assert pre_orig_id is not None
    pre_rep_target.rmdir()
    pre_rep_target.mkdir()
    pre_rep_id = _query_dir_identity(pre_rep_target)
    assert pre_rep_id is not None and pre_rep_id != pre_orig_id
    posix_qdir = tmp_path / "u2a_posix_quarantine"
    assert (
        _try_remove_managed_placeholder_posix_claim(
            pre_rep_target,
            pre_orig_id,
            quarantine_dir=posix_qdir,
        )
        == "replaced"
    )
    assert pre_rep_target.is_dir() and _query_dir_identity(pre_rep_target) == pre_rep_id

    # Part 1b: Post-precheck / post-claim identity mismatch MUST NOT move an unverified entry
    # back into the workspace (P8-2 verified-only rollback): retains in quarantine as
    # "rollback_failed" with durable manifest!
    posix_target = tmp_path / "u2a_posix_target"
    posix_target.mkdir()
    orig_id = _query_dir_identity(posix_target)
    assert orig_id is not None

    replacement_created = False
    replacement_id: list[int] | None = None

    def _replace_after_precheck(path: Path) -> None:
        nonlocal replacement_created, replacement_id
        path.rmdir()
        path.mkdir()
        replacement_id = _query_dir_identity(path)
        replacement_created = True

    posix_qdir_mismatch = tmp_path / "u2a_posix_quarantine_mismatch"
    status = _try_remove_managed_placeholder_posix_claim(
        posix_target,
        orig_id,
        quarantine_dir=posix_qdir_mismatch,
        _after_precheck_hook=_replace_after_precheck,
    )
    assert replacement_created is True
    assert replacement_id is not None and replacement_id != orig_id
    assert status == "rollback_failed"
    assert not posix_target.exists(), "Unverified replacement must NEVER be moved back to workspace"
    mismatch_manifests = list(posix_qdir_mismatch.glob("*.json"))
    assert len(mismatch_manifests) == 1
    assert json.loads(mismatch_manifests[0].read_text(encoding="utf-8"))["phase"] == (
        "rollback_failed"
    )

    # Part 2: POSIX verified-identity non-empty rollback preserves directory + files (both
    # pre-existing non-empty AND file added after pre-check before claim).
    nonempty_dir = tmp_path / "u2a_posix_nonempty"
    nonempty_dir.mkdir()
    sentinel = nonempty_dir / "keep.txt"
    sentinel.write_text("must-survive\n", encoding="utf-8")
    nonempty_id = _query_dir_identity(nonempty_dir)
    assert nonempty_id is not None

    status_nonempty = _try_remove_managed_placeholder_posix_claim(
        nonempty_dir,
        nonempty_id,
        quarantine_dir=posix_qdir,
    )
    assert status_nonempty == "not_empty"
    assert nonempty_dir.is_dir()
    assert sentinel.read_text(encoding="utf-8") == "must-survive\n"

    late_nonempty_dir = tmp_path / "u2a_posix_late_nonempty"
    late_nonempty_dir.mkdir()
    late_id = _query_dir_identity(late_nonempty_dir)
    assert late_id is not None
    posix_qdir_late = tmp_path / "u2a_posix_quarantine_late"

    def _add_file_after_precheck(path: Path) -> None:
        (path / "late.txt").write_text("late-survive\n", encoding="utf-8")

    status_late_nonempty = _try_remove_managed_placeholder_posix_claim(
        late_nonempty_dir,
        late_id,
        quarantine_dir=posix_qdir_late,
        _after_precheck_hook=_add_file_after_precheck,
    )
    assert status_late_nonempty == "rollback_failed"
    assert not late_nonempty_dir.exists()
    late_manifests = list(posix_qdir_late.glob("*.json"))
    assert len(late_manifests) == 1
    late_manifest = json.loads(late_manifests[0].read_text(encoding="utf-8"))
    assert late_manifest["phase"] == "rollback_failed"
    late_qentry = Path(late_manifest["quarantine_path"])
    assert late_qentry.is_dir() and _query_dir_identity(late_qentry) == late_id
    assert (late_qentry / "late.txt").read_text(encoding="utf-8") == "late-survive\n"
    assert not list(tmp_path.glob(".codex-placeholder-reap-*"))
    assert not posix_qdir.exists() or list(posix_qdir.iterdir()) == []

    # Part 3: Normal empty removal quarantines without rmdir and returns "quarantined";
    # missing returns "not_found".
    clean_dir = tmp_path / "u2a_posix_clean"
    clean_dir.mkdir()
    clean_id = _query_dir_identity(clean_dir)
    assert clean_id is not None
    assert (
        _try_remove_managed_placeholder_posix_claim(
            clean_dir,
            clean_id,
            quarantine_dir=posix_qdir,
        )
        == "quarantined"
    )
    assert not clean_dir.exists()
    q_meta_files = list(posix_qdir.glob("*.json"))
    assert len(q_meta_files) == 1
    assert (
        _try_remove_managed_placeholder_posix_claim(
            clean_dir,
            clean_id,
            quarantine_dir=posix_qdir,
        )
        == "not_found"
    )

    # Part 4: Windows handle-based verify-and-delete blocks interposition after handle
    # verification because the handle excludes FILE_SHARE_DELETE.
    if os.name == "nt":
        win_target = tmp_path / "u2a_win_target"
        win_target.mkdir()
        win_id = _query_dir_identity(win_target)
        assert win_id is not None
        win_state: dict[str, object] = {
            "path": str(win_target),
            "managed": True,
            "identity": win_id,
            "leases": [],
        }

        attacker_errors: list[BaseException] = []

        def _attack_while_handle_held(path: Path) -> None:
            try:
                path.rmdir()
            except OSError as exc:
                attacker_errors.append(exc)
            try:
                os.rename(path, tmp_path / "u2a_win_stolen")
            except OSError as exc:
                attacker_errors.append(exc)

        win_status = _try_remove_managed_placeholder(
            win_target,
            win_state,
            _before_delete_hook=_attack_while_handle_held,
        )
        assert len(attacker_errors) == 2, (
            f"Expected both rmdir and rename to be blocked while verified handle held; "
            f"got {attacker_errors}"
        )
        assert win_status == "removed"
        assert not win_target.exists()
        assert not (tmp_path / "u2a_win_stolen").exists()

        # Pre-replaced directory on Windows returns "replaced" with ZERO mutation.
        win_rep = tmp_path / "u2a_win_replaced"
        win_rep.mkdir()
        stale_id = _query_dir_identity(win_rep)
        assert stale_id is not None
        win_rep.rmdir()
        win_rep.mkdir()
        fresh_id = _query_dir_identity(win_rep)
        assert fresh_id is not None and fresh_id != stale_id
        rep_status = _try_remove_managed_placeholder(
            win_rep,
            {
                "path": str(win_rep),
                "managed": True,
                "identity": stale_id,
                "leases": [],
            },
        )
        assert rep_status == "replaced"
        assert win_rep.is_dir()
        assert _query_dir_identity(win_rep) == fresh_id

        # Non-empty directory on Windows returns "not_empty" and preserves contents.
        win_ne = tmp_path / "u2a_win_nonempty"
        win_ne.mkdir()
        (win_ne / "child.txt").write_text("ok\n", encoding="utf-8")
        win_ne_id = _query_dir_identity(win_ne)
        assert win_ne_id is not None
        assert (
            _try_remove_managed_placeholder(
                win_ne,
                {
                    "path": str(win_ne),
                    "managed": True,
                    "identity": win_ne_id,
                    "leases": [],
                },
            )
            == "not_empty"
        )
        assert (win_ne / "child.txt").is_file()


def test_u2b_cross_base_managed_intermediate_parent_preserved_and_swept(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws_u2b"
    workspace.mkdir()
    new_parent = workspace / "new-parent"
    leaf_codex = new_parent / ".codex"
    state_dir = tmp_path / "u2b_state"
    # Critical U2b condition: `new-parent` does NOT pre-exist!
    assert not new_parent.exists()
    assert not leaf_codex.exists()

    cm_a = _coordinated_read_only_placeholders(
        [workspace],
        ["new-parent/.codex"],
        state_dir=state_dir,
    )
    cm_b = _coordinated_read_only_placeholders(
        [new_parent],
        [".codex"],
        state_dir=state_dir,
    )

    cm_a.__enter__()
    try:
        assert new_parent.is_dir()
        assert leaf_codex.is_dir()
        cm_b.__enter__()
        try:
            # Both active: new-parent + .codex exist, 2 state files.
            assert new_parent.is_dir()
            assert leaf_codex.is_dir()
            assert len(list(state_dir.glob("*.json"))) == 2

            # Release A while B is still active!
            cm_a.__exit__(None, None, None)
            assert new_parent.is_dir()
            assert leaf_codex.is_dir()
            state_files_after_a = list(state_dir.glob("*.json"))
            assert len(state_files_after_a) == 2, (
                f"Expected managed parent state to be preserved on ENOTEMPTY; "
                f"got {state_files_after_a}"
            )
            _p_lock, p_state_path = _placeholder_state_files(state_dir, new_parent.resolve())
            parent_payload = json.loads(p_state_path.read_text(encoding="utf-8"))
            assert parent_payload["managed"] is True
            assert parent_payload["leases"] == []

            _c_lock, c_state_path = _placeholder_state_files(state_dir, leaf_codex.resolve())
            leaf_payload = json.loads(c_state_path.read_text(encoding="utf-8"))
            assert leaf_payload["managed"] is True
            assert len(leaf_payload["leases"]) == 1
        finally:
            cm_b.__exit__(None, None, None)
    except BaseException:
        cm_a.__exit__(None, None, None)
        raise

    # After B releases: both `.codex` AND managed intermediate `new-parent` are cleanly deleted!
    assert not leaf_codex.exists(), "leaf_exists must be False after B releases"
    assert not new_parent.exists(), "parent_leaked must be False after B releases"
    assert list(state_dir.glob("*.json")) == []

    # Also verify deepest-first sweep preserves non-empty managed parent state, then reaps it
    # once children are cleared.
    deep_parent = workspace / "sweep-parent"
    deep_child = deep_parent / "sweep-child"
    deep_child.mkdir(parents=True)
    p_id = _query_dir_identity(deep_parent)
    c_id = _query_dir_identity(deep_child)
    assert p_id is not None and c_id is not None
    _, dp_state = _placeholder_state_files(state_dir, deep_parent.resolve())
    _, dc_state = _placeholder_state_files(state_dir, deep_child.resolve())
    dp_state.write_text(
        json.dumps(
            {
                "path": str(deep_parent.resolve()),
                "managed": True,
                "identity": p_id,
                "leases": [],
            }
        ),
        encoding="utf-8",
    )
    dc_state.write_text(
        json.dumps(
            {
                "path": str(deep_child.resolve()),
                "managed": True,
                "identity": c_id,
                "leases": [[999_999_999, "dead"]],
            }
        ),
        encoding="utf-8",
    )
    _sweep_stale_placeholder_states(state_dir)
    assert not deep_child.exists()
    assert not deep_parent.exists()
    assert list(state_dir.glob("*.json")) == []


def test_u7_absolute_lexical_in_root_junction_and_lstat_oserror_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Part 1: _is_symlink_or_reparse_point fails closed (True) on unexpected OSError
    # (e.g. PermissionError) and returns False on FileNotFoundError / NotADirectoryError.
    missing = tmp_path / "definitely_missing_u7"
    assert _is_symlink_or_reparse_point(missing) is False

    real_file = tmp_path / "regular_file_u7.txt"
    real_file.write_text("hello\n", encoding="utf-8")
    assert _is_symlink_or_reparse_point(real_file) is False
    assert _is_symlink_or_reparse_point(real_file / "child") is False

    target_dir = tmp_path / "unreadable_dir_u7"
    target_dir.mkdir()
    orig_lstat = os.lstat

    def _perm_error_lstat(path: object, *args: object, **kwargs: object) -> os.stat_result:
        if Path(str(path)) == target_dir:
            raise PermissionError("access denied inspecting reparse attributes")
        return orig_lstat(str(path), *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "lstat", _perm_error_lstat)
    assert _is_symlink_or_reparse_point(target_dir) is True
    monkeypatch.undo()

    # Part 2: On Windows, real NTFS junction `workspace/escape -> outside` with ABSOLUTE
    # lexical in-root paths MUST fail closed in BOTH `_resolve_in_root_read_only_paths` AND
    # `_resolve_placeholder_targets` (and all backends), while explicit external paths are
    # cleanly filtered per H2.
    if sys.platform == "win32":
        workspace = tmp_path / "ws_u7_abs"
        workspace.mkdir()
        outside = tmp_path / "outside_u7_abs"
        outside.mkdir()
        junction = workspace / "escape"
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"mklink /J failed: {proc.stdout} {proc.stderr}"
        try:
            abs_cases = (
                str(workspace / "escape" / ".codex"),
                str(workspace.resolve() / "escape" / ".codex"),
                str(workspace / "escape" / ".." / ".codex"),
                str(workspace / "escape"),
            )
            fake_win_exe = tmp_path / "codex-win-sandbox.exe"
            fake_win_exe.write_bytes(b"MZ")

            for abs_ro in abs_cases:
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    _resolve_in_root_read_only_paths([abs_ro], [workspace], [workspace])
                with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                    _resolve_placeholder_targets([workspace], [abs_ro])

                profile = PermissionProfile(
                    name="u7-abs-junction",
                    writable_roots=[str(workspace.resolve())],
                    readable_roots=[],
                    read_only_paths=[abs_ro],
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

            # Explicit external absolute path (does NOT traverse an in-root junction) is still
            # silently filtered out per H2.
            explicit_external = str((outside / ".codex").resolve())
            assert (
                _resolve_in_root_read_only_paths([explicit_external], [workspace], [workspace])
                == []
            )
            _bases, ph_targets = _resolve_placeholder_targets([workspace], [explicit_external])
            assert ph_targets == []
        finally:
            if junction.exists():
                junction.rmdir()


# ---------------------------------------------------------------------------
# 10. Sixth Review Fixes: V2, V3, V5, V6
# ---------------------------------------------------------------------------


def test_v2_posix_claim_postclaim_interposition_preserves_replacement_and_quarantines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Part 1: Direct post-claim interposition right after post-claim identity verification.
    # An attacker moves the verified original out of `quarantine_entry` and creates a brand-new
    # empty replacement directory at `quarantine_entry`. Because we NEVER call rmdir() on the
    # mutable graveyard name, the replacement MUST survive!
    ws = tmp_path / "ws_v2"
    ws.mkdir()
    target = ws / ".codex"
    target.mkdir()
    qdir = tmp_path / "v2_quarantine"
    orig_id = _query_dir_identity(target)
    assert orig_id is not None

    hidden_orig = tmp_path / "v2_hidden_original"
    captured_qentry: list[Path] = []
    replacement_id: list[int] | None = None

    def _swap_after_postclaim(quarantine_entry: Path) -> None:
        nonlocal replacement_id
        captured_qentry.append(quarantine_entry)
        assert _query_dir_identity(quarantine_entry) == orig_id
        os.rename(quarantine_entry, hidden_orig)
        quarantine_entry.mkdir()
        replacement_id = _query_dir_identity(quarantine_entry)

    status = _try_remove_managed_placeholder_posix_claim(
        target,
        orig_id,
        quarantine_dir=qdir,
        _after_postclaim_hook=_swap_after_postclaim,
    )
    assert status == "quarantined"
    assert not target.exists(), "Original workspace placeholder must be removed from workspace"
    assert len(captured_qentry) == 1
    qentry = captured_qentry[0]
    assert replacement_id is not None and replacement_id != orig_id
    assert qentry.is_dir(), "graveyard_replacement_survived must be True!"
    assert _query_dir_identity(qentry) == replacement_id
    assert hidden_orig.is_dir() and _query_dir_identity(hidden_orig) == orig_id

    meta_file = qdir / f"{qentry.name}.json"
    assert meta_file.is_file(), "Durable quarantine metadata record must exist"
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    assert meta["original_path"] == str(target)
    assert meta["quarantine_path"] == str(qentry)
    assert meta["identity"] == orig_id

    # Part 2: Coordinated cross-base parent+leaf cleanup through the POSIX claim/quarantine path
    # removes both leaf and managed parent from workspace with zero remaining lease state files
    # and durable quarantine metadata in `state_dir/quarantine`.
    ws2 = tmp_path / "ws_v2_coord"
    ws2.mkdir()
    new_parent = ws2 / "new-parent"
    leaf = new_parent / ".codex"
    state_dir = tmp_path / "v2_coord_state"

    def _force_posix_remove(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        return _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            quarantine_dir=quarantine_dir,
        )

    monkeypatch.setattr(sandbox_mod, "_try_remove_managed_placeholder", _force_posix_remove)
    cm_a = _coordinated_read_only_placeholders([ws2], ["new-parent/.codex"], state_dir=state_dir)
    cm_b = _coordinated_read_only_placeholders([new_parent], [".codex"], state_dir=state_dir)
    cm_a.__enter__()
    try:
        cm_b.__enter__()
        try:
            cm_a.__exit__(None, None, None)
            assert new_parent.is_dir() and leaf.is_dir()
            assert len(list(state_dir.glob("*.json"))) == 2
        finally:
            cm_b.__exit__(None, None, None)
    except BaseException:
        cm_a.__exit__(None, None, None)
        raise

    assert not leaf.exists(), "leaf_exists must be False"
    assert not new_parent.exists(), "parent_leaked must be False"
    assert list(state_dir.glob("*.json")) == [], "Active lease state files must be 0"
    assert len(list((state_dir / "quarantine").glob("*.json"))) == 2


def test_v3_rollback_collision_and_injected_oserror_preserve_durable_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Part 1: Direct `_rename_noreplace` refuses to overwrite an existing destination directory.
    nr_src = tmp_path / "nr_src"
    nr_dst = tmp_path / "nr_dst"
    nr_src.mkdir()
    _rename_noreplace(nr_src, nr_dst)
    assert not nr_src.exists() and nr_dst.is_dir()

    nr_src2 = tmp_path / "nr_src2"
    nr_src2.mkdir()
    (nr_dst / "keep.txt").write_text("intact\n", encoding="utf-8")
    with pytest.raises(FileExistsError):
        _rename_noreplace(nr_src2, nr_dst)
    assert nr_src2.is_dir(), "Source must remain untouched when _rename_noreplace collides"
    assert (nr_dst / "keep.txt").read_text(encoding="utf-8") == "intact\n"

    with pytest.raises(FileNotFoundError):
        _rename_noreplace(tmp_path / "definitely_missing_nr", tmp_path / "nr_other")

    # Part 2: Destination collision during verified-identity non-empty rollback
    # (direct + coordinated cleanup).
    # Pre-check passes on original dir; hook writes a file into `target` (preserving its verified
    # original identity); right after claim moves our non-empty original -> graveyard, a brand-new
    # empty directory (`colliding_dir`) is created at `target` BEFORE rollback runs.
    # `_rename_noreplace` MUST refuse to overwrite `colliding_dir`, return "rollback_failed",
    # record graveyard in durable state, and coordinated cleanup MUST preserve the state file.
    ws_coll = tmp_path / "ws_v3_collision"
    ws_coll.mkdir()
    state_dir_coll = tmp_path / "v3_coll_state"
    codex_coll = ws_coll / ".codex"

    orig_rename_noreplace = sandbox_mod._rename_noreplace
    recorded_statuses: list[str] = []
    colliding_id: list[int] | None = None
    claimed_orig_id: list[int] | None = None
    captured_graveyard: list[Path] = []
    collision_triggered = False

    def _populate_after_precheck(path: Path) -> None:
        nonlocal claimed_orig_id
        (path / "late.txt").write_text("keep\n", encoding="utf-8")
        claimed_orig_id = _query_dir_identity(path)

    def _rename_with_collision(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal colliding_id, collision_triggered
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if not collision_triggered and not codex_coll.exists():
            # Claim just moved our non-empty original out of `codex_coll`; create colliding target!
            collision_triggered = True
            captured_graveyard.append(
                dst if dst.is_absolute() else (state_dir_coll / "quarantine" / dst.name)
            )
            codex_coll.mkdir()
            colliding_id = _query_dir_identity(codex_coll)

    def _coordinated_posix_wrapper(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            quarantine_dir=quarantine_dir,
            _after_precheck_hook=_populate_after_precheck if not collision_triggered else None,
        )
        recorded_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders(
            [ws_coll],
            [".codex"],
            state_dir=state_dir_coll,
        ),
    ):
        assert codex_coll.is_dir()
        mp.setattr(sandbox_mod, "_rename_noreplace", _rename_with_collision)
        mp.setattr(
            sandbox_mod,
            "_try_remove_managed_placeholder",
            _coordinated_posix_wrapper,
        )

    assert recorded_statuses[0] == "rollback_failed", (
        f"Expected rollback_failed on rollback destination collision, got {recorded_statuses}"
    )
    assert colliding_id is not None and claimed_orig_id is not None
    assert codex_coll.is_dir(), "new_target_survived must be True!"
    assert _query_dir_identity(codex_coll) == colliding_id
    assert len(captured_graveyard) == 1
    graveyard_path = captured_graveyard[0]
    assert graveyard_path.is_dir()
    assert _query_dir_identity(graveyard_path) == claimed_orig_id
    assert (graveyard_path / "late.txt").read_text(encoding="utf-8") == "keep\n"

    _, coll_state_path = _placeholder_state_files(state_dir_coll, codex_coll.resolve())
    assert coll_state_path.is_file(), (
        "Coordinated cleanup MUST preserve state file on rollback_failed!"
    )
    saved_coll_state = _load_single_placeholder_state(coll_state_path)
    assert saved_coll_state is not None
    assert saved_coll_state["managed"] is True
    assert saved_coll_state["leases"] == []
    assert saved_coll_state.get("quarantined_graveyards") == [str(graveyard_path)]
    assert saved_coll_state.get("last_graveyard") == str(graveyard_path)

    # A subsequent stale-state sweep must ALSO preserve the durable graveyard tracking state.
    _sweep_stale_placeholder_states(state_dir_coll)
    assert coll_state_path.is_file()
    assert codex_coll.is_dir() and _query_dir_identity(codex_coll) == colliding_id

    # Part 3: Injected rollback OSError (`PermissionError`) during verified-identity non-empty
    # rollback (direct + coordinated).
    ws_err = tmp_path / "ws_v3_oserror"
    ws_err.mkdir()
    state_dir_err = tmp_path / "v3_oserror_state"
    codex_err = ws_err / ".codex"
    rename_calls = 0
    err_statuses: list[str] = []
    err_graveyards: list[Path] = []

    def _populate_err_precheck(path: Path) -> None:
        (path / "late.txt").write_text("keep\n", encoding="utf-8")

    def _rename_fail_on_rollback(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal rename_calls
        rename_calls += 1
        if rename_calls == 1:
            orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
            err_graveyards.append(
                dst if dst.is_absolute() else (state_dir_err / "quarantine" / dst.name)
            )
            return
        raise PermissionError("injected rollback failure")

    def _coordinated_err_wrapper(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            quarantine_dir=quarantine_dir,
            _after_precheck_hook=_populate_err_precheck if rename_calls == 0 else None,
        )
        err_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders(
            [ws_err],
            [".codex"],
            state_dir=state_dir_err,
        ),
    ):
        assert codex_err.is_dir()
        mp.setattr(sandbox_mod, "_rename_noreplace", _rename_fail_on_rollback)
        mp.setattr(
            sandbox_mod,
            "_try_remove_managed_placeholder",
            _coordinated_err_wrapper,
        )

    assert rename_calls == 1, (
        "Expected ONLY the initial claim rename and ZERO post-claim mutable-name rollback attempts!"
    )
    assert err_statuses[0] == "rollback_failed", (
        f"Expected rollback_failed on post-claim non-empty retention, got {err_statuses}"
    )
    assert len(err_graveyards) == 1 and err_graveyards[0].is_dir()
    _, err_state_path = _placeholder_state_files(state_dir_err, codex_err.resolve())
    assert err_state_path.is_file(), (
        "Coordinated cleanup MUST preserve state file on injected rollback PermissionError!"
    )
    saved_err_state = _load_single_placeholder_state(err_state_path)
    assert saved_err_state is not None
    assert saved_err_state["leases"] == []
    assert saved_err_state.get("quarantined_graveyards") == [str(err_graveyards[0])]
    assert saved_err_state.get("last_graveyard") == str(err_graveyards[0])


@pytest.mark.skipif(os.name != "nt", reason="Windows-only Win32 handle delete-sharing semantics")
def test_v5_windows_external_delete_handle_defers_removal_and_preserves_state(
    tmp_path: Path,
) -> None:
    import ctypes

    workspace = tmp_path / "ws_v5"
    workspace.mkdir()
    state_dir = tmp_path / "v5_state"
    codex_dir = workspace / ".codex"

    kernel32 = sandbox_mod._get_win32_kernel32()
    assert kernel32 is not None
    invalid_handle = ctypes.c_void_p(-1).value
    ext_handle = None

    cm = _coordinated_read_only_placeholders([workspace], [".codex"], state_dir=state_dir)
    cm.__enter__()
    try:
        assert codex_dir.is_dir()
        orig_id = _query_dir_identity(codex_dir)
        assert orig_id is not None
        _, state_path = _placeholder_state_files(state_dir, codex_dir.resolve())
        assert state_path.is_file()

        # Open an external Win32 handle with DELETE + FILE_SHARE_READ|WRITE|DELETE,
        # which could cancel delete-pending if cleanup used a FILE_SHARE_DELETE fallback.
        ext_handle = kernel32.CreateFileW(
            sandbox_mod._win32_path_str(codex_dir),
            sandbox_mod._WIN_DELETE | sandbox_mod._WIN_FILE_READ_ATTRIBUTES,
            (
                sandbox_mod._WIN_FILE_SHARE_READ
                | sandbox_mod._WIN_FILE_SHARE_WRITE
                | sandbox_mod._WIN_FILE_SHARE_DELETE
            ),
            None,
            sandbox_mod._WIN_OPEN_EXISTING,
            (
                sandbox_mod._WIN_FILE_FLAG_BACKUP_SEMANTICS
                | sandbox_mod._WIN_FILE_FLAG_OPEN_REPARSE_POINT
            ),
            None,
        )
        assert ext_handle and ext_handle != invalid_handle

        # Direct removal MUST fail closed with retryable "error" (NOT "removed"!).
        loaded_before = _load_single_placeholder_state(state_path)
        assert loaded_before is not None
        direct_status = _try_remove_managed_placeholder(codex_dir, loaded_before)
        assert direct_status == "error", (
            f"Expected retryable 'error' while external DELETE handle is open; got {direct_status}"
        )

        # Coordinated release MUST preserve the directory and unleased state file on disk.
        cm.__exit__(None, None, None)

        assert codex_dir.is_dir(), "Directory must survive while external DELETE handle is held"
        assert _query_dir_identity(codex_dir) == orig_id
        # Verify delete-pending was NOT set: opening a fresh probe handle must succeed.
        probe_handle = kernel32.CreateFileW(
            sandbox_mod._win32_path_str(codex_dir),
            sandbox_mod._WIN_FILE_READ_ATTRIBUTES,
            (
                sandbox_mod._WIN_FILE_SHARE_READ
                | sandbox_mod._WIN_FILE_SHARE_WRITE
                | sandbox_mod._WIN_FILE_SHARE_DELETE
            ),
            None,
            sandbox_mod._WIN_OPEN_EXISTING,
            (
                sandbox_mod._WIN_FILE_FLAG_BACKUP_SEMANTICS
                | sandbox_mod._WIN_FILE_FLAG_OPEN_REPARSE_POINT
            ),
            None,
        )
        assert probe_handle and probe_handle != invalid_handle, (
            "Delete-pending must NOT have been set on placeholder while external handle open"
        )
        kernel32.CloseHandle(probe_handle)

        assert state_path.is_file(), (
            "state_exists must be True while external DELETE handle blocks irrevocable deletion"
        )
        preserved_state = _load_single_placeholder_state(state_path)
        assert preserved_state is not None
        assert preserved_state["managed"] is True
        assert preserved_state["leases"] == []
    except BaseException:
        if ext_handle and ext_handle != invalid_handle:
            kernel32.CloseHandle(ext_handle)
            ext_handle = None
        cm.__exit__(None, None, None)
        raise
    finally:
        if ext_handle and ext_handle != invalid_handle:
            kernel32.CloseHandle(ext_handle)

    # Once the external handle closes, sweep irrevocably deletes the directory and removes state.
    _sweep_stale_placeholder_states(state_dir)
    assert not codex_dir.exists(), "Directory must be irrevocably deleted after handle closes"
    assert not state_path.exists(), "state_exists must be False after irrevocable deletion"


def test_v6_inspection_oserror_fails_closed_in_resolvers_and_backends(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_v6"
    ordinary = workspace / "ordinary"
    ordinary.mkdir(parents=True)
    fake_win_exe = tmp_path / "codex-win-sandbox.exe"
    fake_win_exe.write_bytes(b"MZ")

    ordinary_norm = os.path.normcase(str(ordinary.resolve()))
    orig_is_symlink = Path.is_symlink
    orig_lstat = os.lstat

    def _matches_ordinary(candidate: Path | str) -> bool:
        return os.path.normcase(os.path.abspath(str(candidate))) == ordinary_norm

    def _inject_is_symlink_perm_error(self: Path) -> bool:
        if _matches_ordinary(self):
            raise PermissionError("injected is_symlink PermissionError")
        return orig_is_symlink(self)

    def _inject_lstat_perm_error(
        path: object, *args: object, **kwargs: object
    ) -> os.stat_result:
        if _matches_ordinary(str(path)):
            raise PermissionError("injected lstat PermissionError")
        return orig_lstat(str(path), *args, **kwargs)  # type: ignore[arg-type]

    for mode_name, target_obj, attr_name, replacement in (
        ("Path.is_symlink", Path, "is_symlink", _inject_is_symlink_perm_error),
        ("os.lstat", os, "lstat", _inject_lstat_perm_error),
    ):
        with monkeypatch.context() as mp:
            mp.setattr(target_obj, attr_name, replacement)

            # Confirm Path.resolve() STILL succeeds on `ordinary` and `ordinary/.codex`!
            assert (ordinary / ".codex").resolve().parent == ordinary.resolve()

            # Low-level inspection helper raises immediately; legacy bool wrapper stays True.
            with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                _inspect_reparse_point(ordinary)
            assert _is_symlink_or_reparse_point(ordinary) is True

            for ro_entry in ("ordinary/.codex", str(ordinary / ".codex")):
                with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                    _resolve_in_root_read_only_paths([ro_entry], [workspace], [workspace])
                with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                    _resolve_placeholder_targets([workspace], [ro_entry])

                profile = PermissionProfile(
                    name=f"v6-{mode_name}",
                    writable_roots=[str(workspace.resolve())],
                    readable_roots=[],
                    read_only_paths=[ro_entry],
                    denied_globs=[],
                    network=NetworkPolicy(enabled=False),
                )
                spec = SandboxCommandSpec(command="echo hi", cwd=workspace, profile=profile)
                with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                    LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap").build_argv(spec)
                with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                    WindowsRustSandboxBackend(binary_path=fake_win_exe).build_argv(spec)
                with pytest.raises(SandboxUnavailableError, match="Failed to inspect path"):
                    MacOSSeatbeltSandboxBackend(
                        sandbox_exec_path="/usr/bin/sandbox-exec"
                    ).build_profile(spec)


# ---------------------------------------------------------------------------
# 11. Seventh Review Fixes: N1, N2, N3, N4
# ---------------------------------------------------------------------------


def test_n4_transient_identity_inspection_oserror_returns_error_and_preserves_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_n4"
    workspace.mkdir()
    codex_dir = workspace / ".codex"

    # Sanity-check structured _query_dir_identity_checked classifications.
    assert _query_dir_identity_checked(workspace / "missing_dir") == ("missing", None)
    regular_file = workspace / "not_a_dir.txt"
    regular_file.write_text("file\n", encoding="utf-8")
    assert _query_dir_identity_checked(regular_file) == ("not_dir_or_reparse", None)

    orig_is_symlink = Path.is_symlink
    orig_lstat = os.lstat

    for mode_name, target_obj, attr_name in (
        ("Path.is_symlink", Path, "is_symlink"),
        ("os.lstat", os, "lstat"),
    ):
        ws_case = tmp_path / f"ws_n4_{mode_name.replace('.', '_')}"
        ws_case.mkdir()
        st_case = tmp_path / f"state_n4_{mode_name.replace('.', '_')}"
        target = ws_case / ".codex"

        cm = _coordinated_read_only_placeholders([ws_case], [".codex"], state_dir=st_case)
        cm.__enter__()
        try:
            assert target.is_dir()
            orig_id = _query_dir_identity(target)
            assert orig_id is not None
            _, state_path = _placeholder_state_files(st_case, target.resolve())
            assert state_path.is_file()
            target_norm = os.path.normcase(str(target.resolve()))

            def _matches_target(
                candidate: Path | str,
                expected_norm: str = target_norm,
            ) -> bool:
                return os.path.normcase(os.path.abspath(str(candidate))) == expected_norm

            def _perm_is_symlink(self: Path) -> bool:
                if _matches_target(self):
                    raise PermissionError("injected transient is_symlink PermissionError")
                return orig_is_symlink(self)

            def _perm_lstat(
                p: object, *args: object, **kwargs: object
            ) -> os.stat_result:
                if _matches_target(str(p)):
                    raise PermissionError("injected transient lstat PermissionError")
                return orig_lstat(str(p), *args, **kwargs)  # type: ignore[arg-type]

            fault_fn = _perm_is_symlink if attr_name == "is_symlink" else _perm_lstat

            with monkeypatch.context() as mp:
                mp.setattr(target_obj, attr_name, fault_fn)

                # 1. Native _query_dir_identity_checked classifies transient error as "error".
                assert _query_dir_identity_checked(target) == ("error", None)

                # 2. POSIX-like identity helper path also classifies transient error as "error".
                with mp.context() as mp_posix:
                    mp_posix.setattr(os, "name", "posix")
                    assert _query_dir_identity_checked(target) == ("error", None)

                # 3. Direct POSIX claim removal returns "error" (NEVER "replaced"!).
                posix_status = _try_remove_managed_placeholder_posix_claim(
                    target,
                    orig_id,
                    quarantine_dir=st_case / "quarantine",
                    state_root=st_case,
                )
                assert posix_status == "error", (
                    f"Expected 'error' on transient {mode_name} PermissionError, got {posix_status}"
                )

                # 4. Coordinated release (native path) ALSO returns "error" and PRESERVES state!
                cm.__exit__(None, None, None)

                assert target.is_dir(), "Placeholder directory must be preserved on transient error"
                assert state_path.is_file(), (
                    f"Managed state MUST be preserved on transient {mode_name} PermissionError!"
                )
                preserved = _load_single_placeholder_state(state_path)
                assert preserved is not None
                assert preserved["managed"] is True
                assert preserved["leases"] == []
        except BaseException:
            cm.__exit__(None, None, None)
            raise

        # Once the transient inspection error clears, directory identity is intact and sweep
        # cleanly removes both placeholder and managed state file.
        assert _query_dir_identity(target) == orig_id
        _sweep_stale_placeholder_states(st_case)
        assert not target.exists()
        assert not state_path.exists()

    assert not codex_dir.exists()


def test_n2_post_claim_disappearance_returns_rollback_failed_and_preserves_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws_n2"
    workspace.mkdir()
    state_dir = tmp_path / "n2_state"
    codex_dir = workspace / ".codex"
    hidden_stolen = tmp_path / "n2_stolen_after_claim"

    orig_rename_noreplace = sandbox_mod._rename_noreplace
    stolen_triggered = False
    captured_qentry: list[Path] = []
    captured_statuses: list[str] = []
    orig_id_box: list[list[int]] = []

    def _steal_right_after_claim(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal stolen_triggered
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        if not stolen_triggered and not codex_dir.exists():
            stolen_triggered = True
            qentry = dst if dst.is_absolute() else (state_dir / "quarantine" / dst.name)
            captured_qentry.append(qentry)
            # External process moves the claimed entry away before post-claim open/scandir!
            os.rename(qentry, hidden_stolen)

    def _coordinated_posix_n2(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
        )
        captured_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders([workspace], [".codex"], state_dir=state_dir),
    ):
        assert codex_dir.is_dir()
        oid = _query_dir_identity(codex_dir)
        assert oid is not None
        orig_id_box.append(oid)
        mp.setattr(sandbox_mod, "_rename_noreplace", _steal_right_after_claim)
        mp.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coordinated_posix_n2)

    assert stolen_triggered is True
    assert captured_statuses[0] == "rollback_failed", (
        f"Post-claim disappearance MUST return 'rollback_failed' (not 'not_found'), "
        f"got {captured_statuses}"
    )
    assert not codex_dir.exists()
    assert hidden_stolen.is_dir()
    assert _query_dir_identity(hidden_stolen) == orig_id_box[0]
    assert len(captured_qentry) == 1
    qentry = captured_qentry[0]

    # Durable lease state MUST be preserved on disk with graveyard tracking.
    _, state_path = _placeholder_state_files(state_dir, codex_dir.resolve())
    assert state_path.is_file(), "Post-claim disappearance must NEVER delete managed state file!"
    saved_state = _load_single_placeholder_state(state_path)
    assert saved_state is not None
    assert saved_state["managed"] is True
    assert saved_state["leases"] == []
    assert saved_state.get("quarantined_graveyards") == [str(qentry)]
    assert saved_state.get("last_graveyard") == str(qentry)

    # Write-ahead manifest MUST be updated to phase="disappeared_after_claim" and preserved.
    manifest_path = qentry.parent / f"{qentry.name}.json"
    assert manifest_path.is_file()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["phase"] == "disappeared_after_claim"
    assert manifest["quarantine_path"] == str(qentry)
    assert manifest["identity"] == orig_id_box[0]

    # Subsequent recovery/sweep and maintenance pruning MUST preserve failed tracking records!
    _sweep_stale_placeholder_states(state_dir)
    assert state_path.is_file()
    assert manifest_path.is_file()
    prune_report = prune_quarantined_placeholders(state_dir, min_age_seconds=0.0)
    assert prune_report["pruned"] == 0
    assert prune_report["skipped_phase"] == 1
    assert manifest_path.is_file()


def test_n3_exdev_falls_back_to_same_fs_quarantine_and_registers_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_rename_noreplace = sandbox_mod._rename_noreplace

    # Part 1: Injected EXDEV on default `state_dir/quarantine` falls back to `$HOME/.cache/...`.
    fake_home = tmp_path / "n3_home"
    fake_home.mkdir()
    ws1 = tmp_path / "n3_ws_home"
    ws1.mkdir()
    target1 = ws1 / ".codex"
    target1.mkdir()
    id1 = _query_dir_identity(target1)
    assert id1 is not None
    state_dir1 = tmp_path / "n3_state_1"
    default_qdir1 = state_dir1 / "quarantine"
    exdev_hits_1 = 0

    def _exdev_on_default_1(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal exdev_hits_1
        dst_str = os.path.normcase(str(dst))
        default_prefix = os.path.normcase(str(default_qdir1))
        if dst_str.startswith(default_prefix) or (
            dst_dir_fd is not None and exdev_hits_1 == 0
        ):
            exdev_hits_1 += 1
            raise OSError(errno.EXDEV, "Invalid cross-device link", str(src))
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    with monkeypatch.context() as mp:
        mp.setenv("HOME", str(fake_home))
        mp.setattr(sandbox_mod, "_rename_noreplace", _exdev_on_default_1)
        status1 = _try_remove_managed_placeholder_posix_claim(
            target1,
            id1,
            state_root=state_dir1,
            quarantine_dir=default_qdir1,
            forbidden_roots=[ws1],
        )

    assert exdev_hits_1 == 1
    assert status1 == "quarantined"
    assert not target1.exists(), "Workspace placeholder must be removed after EXDEV fallback"
    assert list(default_qdir1.glob("*.json")) == [], (
        "Unused pending_claim manifest in EXDEV default quarantine must be cleaned up"
    )

    roots_file1 = state_dir1 / "quarantine_roots.json"
    assert roots_file1.is_file(), "Non-default same-fs quarantine root must be registered"
    roots_data1 = json.loads(roots_file1.read_text(encoding="utf-8"))
    assert len(roots_data1["roots"]) == 1
    fallback_qdir1 = Path(roots_data1["roots"][0])
    assert str(fallback_qdir1).startswith(str(fake_home / ".cache"))
    manifests1 = list(fallback_qdir1.glob("*.json"))
    assert len(manifests1) == 1
    m1 = json.loads(manifests1[0].read_text(encoding="utf-8"))
    assert m1["phase"] == "verified_quarantined"
    assert m1["identity"] == id1
    assert Path(m1["quarantine_path"]).is_dir()

    # Maintenance pruning discovers the registered non-default root via quarantine_roots.json.
    prune1 = prune_quarantined_placeholders(
        state_dir1,
        min_age_seconds=0.0,
        allow_posix_rmdir=True,
    )
    assert prune1["pruned"] == 1
    assert not Path(m1["quarantine_path"]).exists()
    assert not manifests1[0].exists()

    # Part 2: When `$HOME` is unavailable/unusable, EXDEV falls back to a strict ancestor above
    # `workspace` (keeping `workspace` itself clean!) and registers it in `quarantine_roots.json`.
    blocked_home_file = tmp_path / "n3_home_is_file"
    blocked_home_file.write_text("not a dir\n", encoding="utf-8")
    mount_container = tmp_path / "n3_mount_parent"
    ws2 = mount_container / "workspace"
    ws2.mkdir(parents=True)
    target2 = ws2 / ".codex"
    target2.mkdir()
    id2 = _query_dir_identity(target2)
    assert id2 is not None
    state_dir2 = tmp_path / "n3_state_2"
    default_qdir2 = state_dir2 / "quarantine"
    exdev_hits_2 = 0

    def _exdev_on_default_2(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal exdev_hits_2
        dst_str = os.path.normcase(str(dst))
        default_prefix = os.path.normcase(str(default_qdir2))
        if dst_str.startswith(default_prefix) or (
            dst_dir_fd is not None and exdev_hits_2 == 0
        ):
            exdev_hits_2 += 1
            raise OSError(errno.EXDEV, "Invalid cross-device link", str(src))
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    with monkeypatch.context() as mp:
        mp.setenv("HOME", str(blocked_home_file))
        mp.setattr(sandbox_mod, "_rename_noreplace", _exdev_on_default_2)
        status2 = _try_remove_managed_placeholder_posix_claim(
            target2,
            id2,
            state_root=state_dir2,
            quarantine_dir=default_qdir2,
            forbidden_roots=[ws2],
        )

    assert exdev_hits_2 == 1
    assert status2 == "quarantined"
    assert not target2.exists()
    assert list(ws2.iterdir()) == [], "Workspace itself must remain clean when parent is writable"
    roots_data2 = json.loads((state_dir2 / "quarantine_roots.json").read_text(encoding="utf-8"))
    fallback_qdir2 = Path(roots_data2["roots"][0])
    assert fallback_qdir2.parent == mount_container
    assert len(list(fallback_qdir2.glob("*.json"))) == 1

    # Direct helper check: _select_same_fs_quarantine_dir skips excluded dir.
    selected_again = _select_same_fs_quarantine_dir(
        ws2 / ".agents",
        state_dir2,
        exclude_dirs={default_qdir2},
        forbidden_roots=[ws2],
    )
    assert selected_again is not None
    assert selected_again != default_qdir2

    prune2 = prune_quarantined_placeholders(
        state_dir2,
        min_age_seconds=0.0,
        allow_posix_rmdir=True,
    )
    assert prune2["pruned"] == 1


def test_n1_write_ahead_claim_recovery_real_subprocess_crashes_and_maintenance_pruning(
    tmp_path: Path,
) -> None:
    def _run_crash_child(
        *,
        workspace: Path,
        state_dir: Path,
        crash_point: str,
    ) -> subprocess.CompletedProcess[str]:
        child_code = (
            "import json, os, sys\n"
            "from pathlib import Path\n"
            "from codex_core.sandbox import (\n"
            "    _placeholder_state_files,\n"
            "    _query_dir_identity,\n"
            "    _save_single_placeholder_state,\n"
            "    _try_remove_managed_placeholder_posix_claim,\n"
            ")\n"
            "ws = Path(sys.argv[1])\n"
            "state_dir = Path(sys.argv[2])\n"
            "crash_point = sys.argv[3]\n"
            "target = (ws / '.codex').resolve()\n"
            "target.mkdir(parents=True, exist_ok=True)\n"
            "ident = _query_dir_identity(target)\n"
            "assert ident is not None\n"
            "_, state_path = _placeholder_state_files(state_dir, target)\n"
            "state = {\n"
            "    'path': str(target),\n"
            "    'managed': True,\n"
            "    'identity': ident,\n"
            "    'leases': [[os.getpid(), 'crash-lease']],\n"
            "    'forbidden_roots': [str(ws.resolve())],\n"
            "}\n"
            "_save_single_placeholder_state(state_path, state)\n"
            "def _die(mpath: Path, qentry: Path) -> None:\n"
            "    print(json.dumps({\n"
            "        'pid': os.getpid(),\n"
            "        'state_path': str(state_path),\n"
            "        'manifest_path': str(mpath),\n"
            "        'quarantine_entry': str(qentry),\n"
            "        'identity': ident,\n"
            "    }), flush=True)\n"
            "    os._exit(99)\n"
            "kwargs = {\n"
            "    'state': state,\n"
            "    'state_root': state_dir,\n"
            "    'state_path': state_path,\n"
            "    'quarantine_dir': state_dir / 'quarantine',\n"
            "}\n"
            "if crash_point == 'pre_claim':\n"
            "    kwargs['_after_write_ahead_hook'] = _die\n"
            "elif crash_point == 'post_claim':\n"
            "    kwargs['_after_claim_hook'] = _die\n"
            "elif crash_point == 'post_manifest':\n"
            "    kwargs['_after_manifest_verified_hook'] = _die\n"
            "_try_remove_managed_placeholder_posix_claim(target, ident, **kwargs)\n"
        )
        return subprocess.run(
            [sys.executable, "-c", child_code, str(workspace), str(state_dir), crash_point],
            capture_output=True,
            text=True,
            check=False,
            timeout=30.0,
        )

    # 1. Pre-claim crash: os._exit(99) AFTER write-ahead pending_claim manifest, BEFORE rename.
    ws_pre = tmp_path / "ws_n1_pre_claim"
    ws_pre.mkdir()
    st_pre = tmp_path / "st_n1_pre_claim"
    proc_pre = _run_crash_child(workspace=ws_pre, state_dir=st_pre, crash_point="pre_claim")
    assert proc_pre.returncode == 99, f"stderr={proc_pre.stderr!r}"
    info_pre = json.loads(proc_pre.stdout.strip())
    target_pre = (ws_pre / ".codex").resolve()
    manifest_pre = Path(info_pre["manifest_path"])
    state_pre = Path(info_pre["state_path"])
    qentry_pre = Path(info_pre["quarantine_entry"])

    assert target_pre.is_dir(), "Original placeholder must still be in workspace before rename"
    assert not qentry_pre.exists()
    assert manifest_pre.is_file()
    assert json.loads(manifest_pre.read_text(encoding="utf-8"))["phase"] == "pending_claim"
    assert state_pre.is_file()
    assert "pending_claim" in json.loads(state_pre.read_text(encoding="utf-8"))

    _sweep_stale_placeholder_states(st_pre)
    assert not manifest_pre.exists(), "Stale pending_claim manifest must be cleaned up on restart"
    assert not target_pre.exists(), "Original placeholder must be reaped by stale lease sweep"
    assert not state_pre.exists(), "Dead lease state file must be cleaned up"

    # 2. Post-claim / pre-final-manifest crash: os._exit(99) right AFTER rename, BEFORE
    #    phase="verified_quarantined" manifest update.
    ws_post = tmp_path / "ws_n1_post_claim"
    ws_post.mkdir()
    st_post = tmp_path / "st_n1_post_claim"
    proc_post = _run_crash_child(workspace=ws_post, state_dir=st_post, crash_point="post_claim")
    assert proc_post.returncode == 99, f"stderr={proc_post.stderr!r}"
    info_post = json.loads(proc_post.stdout.strip())
    target_post = (ws_post / ".codex").resolve()
    manifest_post = Path(info_post["manifest_path"])
    state_post = Path(info_post["state_path"])
    qentry_post = Path(info_post["quarantine_entry"])

    assert not target_post.exists(), "Target was already claimed before child crashed"
    assert qentry_post.is_dir(), "Claimed dir must exist in quarantine"
    assert manifest_post.is_file(), "Write-ahead pending_claim manifest prevents untracked orphan!"
    m_post_before = json.loads(manifest_post.read_text(encoding="utf-8"))
    assert m_post_before["phase"] == "pending_claim"
    assert m_post_before["pid"] == info_post["pid"]

    rec_post = recover_quarantined_placeholders(st_post)
    assert rec_post["promoted"] == 1
    if os.name == "nt":
        assert rec_post["disposed"] == 1
        assert not qentry_post.exists()
        assert not manifest_post.exists()
    else:
        assert rec_post["retained_quarantined"] == 1
        assert qentry_post.is_dir()
        assert json.loads(manifest_post.read_text(encoding="utf-8"))["phase"] == (
            "verified_quarantined"
        )

    _sweep_stale_placeholder_states(st_post)
    assert not state_post.exists()
    if os.name != "nt":
        default_post = prune_quarantined_placeholders(st_post, min_age_seconds=0.0)
        assert default_post["skipped_policy"] == 1
        assert default_post["pruned"] == 0
        assert qentry_post.is_dir()
        prune_post = prune_quarantined_placeholders(
            st_post,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert prune_post["pruned"] == 1
        assert not qentry_post.exists()
        assert not manifest_post.exists()

    # 3. Post-manifest crash: os._exit(99) AFTER phase="verified_quarantined" manifest written,
    #    BEFORE lease state file deleted.
    ws_final = tmp_path / "ws_n1_post_manifest"
    ws_final.mkdir()
    st_final = tmp_path / "st_n1_post_manifest"
    proc_final = _run_crash_child(
        workspace=ws_final,
        state_dir=st_final,
        crash_point="post_manifest",
    )
    assert proc_final.returncode == 99, f"stderr={proc_final.stderr!r}"
    info_final = json.loads(proc_final.stdout.strip())
    target_final = (ws_final / ".codex").resolve()
    manifest_final = Path(info_final["manifest_path"])
    state_final = Path(info_final["state_path"])
    qentry_final = Path(info_final["quarantine_entry"])

    assert not target_final.exists()
    assert state_final.is_file()
    assert qentry_final.is_dir()
    assert manifest_final.is_file()
    assert json.loads(manifest_final.read_text(encoding="utf-8"))["phase"] == (
        "verified_quarantined"
    )

    # Verify age filtering and explicit maintenance pruning before/after sweep.
    age_skip = prune_quarantined_placeholders(st_final, min_age_seconds=9999.0)
    assert age_skip["skipped_age"] == 1
    assert age_skip["pruned"] == 0
    assert qentry_final.is_dir()

    if os.name != "nt":
        # Automatic sweep on POSIX cleans lease state while retaining verified_quarantined
        # (never running check-then-rmdir automatically).
        _sweep_stale_placeholder_states(st_final)
        assert not state_final.exists()
        assert qentry_final.is_dir()
        assert manifest_final.is_file()
        default_final = prune_quarantined_placeholders(st_final, min_age_seconds=0.0)
        assert default_final["skipped_policy"] == 1
        assert default_final["pruned"] == 0
        # Explicit offline operator maintenance pruning disposes the quarantined entry + manifest.
        pruned_final = prune_quarantined_placeholders(
            st_final,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert pruned_final["pruned"] == 1
        assert not qentry_final.exists()
        assert not manifest_final.exists()
    else:
        # On Windows, verify explicit maintenance pruning disposes the verified_quarantined entry
        # + manifest cleanly, and restart sweep cleans up the stale lease state.
        pruned_final = prune_quarantined_placeholders(st_final, min_age_seconds=0.0)
        assert pruned_final["pruned"] == 1
        assert not qentry_final.exists()
        assert not manifest_final.exists()
        _sweep_stale_placeholder_states(st_final)
        assert not state_final.exists()

    # 4. Recovery on authorized non-empty pending_claim from dead PID retains durably in
    #    quarantine as phase="rollback_failed" without mutable-name rollback (P9-1/P9-2), plus
    #    pruning refuses identity-mismatched directories.
    #    Prepare qdir_rb with private 0o700 permissions via _prepare_quarantine_dir() so POSIX
    #    root-privacy validation accepts it (Review 8 Section 7).
    st_rb = tmp_path / "st_n1_recovery_rb"
    qdir_rb = _prepare_quarantine_dir(st_rb / "quarantine")
    ws_rb = tmp_path / "ws_n1_rb"
    ws_rb.mkdir()
    orig_rb = (ws_rb / ".codex").resolve()
    qentry_rb = qdir_rb / "reap-dead-nonempty"
    qentry_rb.mkdir()
    (qentry_rb / "user_file.txt").write_text("keep\n", encoding="utf-8")
    rb_id = _query_dir_identity(qentry_rb)
    assert rb_id is not None
    m_rb = qdir_rb / "reap-dead-nonempty.json"
    _, state_rb_path = _placeholder_state_files(st_rb, orig_rb)
    _atomic_write_json_durable(
        state_rb_path,
        {
            "path": str(orig_rb),
            "managed": True,
            "identity": rb_id,
            "leases": [[999_999_999, "dead-rb"]],
            "forbidden_roots": [str(ws_rb.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry_rb),
                "manifest_path": str(m_rb),
            },
        },
    )
    m_rb.write_text(
        json.dumps(
            {
                "phase": "pending_claim",
                "original_path": str(orig_rb),
                "quarantine_path": str(qentry_rb),
                "identity": rb_id,
                "pid": 999_999_999,
                "created_at": 1.0,
            }
        ),
        encoding="utf-8",
    )
    rb_report = recover_quarantined_placeholders(st_rb)
    assert rb_report["rolled_back"] == 0
    assert rb_report["retained_failed"] == 1
    assert not orig_rb.exists()
    assert qentry_rb.is_dir() and (qentry_rb / "user_file.txt").read_text(encoding="utf-8") == (
        "keep\n"
    )
    assert m_rb.is_file()
    assert json.loads(m_rb.read_text(encoding="utf-8"))["phase"] == "rollback_failed"
    saved_rb_state = _load_single_placeholder_state(state_rb_path)
    assert saved_rb_state is not None
    assert saved_rb_state.get("quarantined_graveyards") == [str(qentry_rb)]

    # Pruning MUST skip an identity-mismatched directory in quarantine.
    qentry_mismatch = qdir_rb / "reap-mismatch"
    qentry_mismatch.mkdir()
    real_id = _query_dir_identity(qentry_mismatch)
    assert real_id is not None
    m_mismatch = qdir_rb / "reap-mismatch.json"
    m_mismatch.write_text(
        json.dumps(
            {
                "phase": "verified_quarantined",
                "original_path": str(tmp_path / "unused"),
                "quarantine_path": str(qentry_mismatch),
                "identity": [real_id[0], real_id[1] + 123456],
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            }
        ),
        encoding="utf-8",
    )
    mismatch_prune = prune_quarantined_placeholders(
        st_rb,
        min_age_seconds=0.0,
        allow_posix_rmdir=True,
    )
    assert mismatch_prune["skipped_mismatch"] == 1
    assert mismatch_prune["pruned"] == 0
    assert qentry_mismatch.is_dir(), "Identity-mismatched directory must NEVER be pruned!"


# ---------------------------------------------------------------------------
# 12. Eighth Review Fixes: P8-1..P8-8
# ---------------------------------------------------------------------------


def _spawn_postclaim_crash_child(workspace: Path, state_dir: Path) -> dict[str, object]:
    """Spawn a real child that claims ``workspace/.codex`` and exits via ``os._exit(99)``."""
    child_code = (
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "from codex_core.sandbox import (\n"
        "    _placeholder_state_files,\n"
        "    _query_dir_identity,\n"
        "    _save_single_placeholder_state,\n"
        "    _try_remove_managed_placeholder_posix_claim,\n"
        ")\n"
        "ws = Path(sys.argv[1]).resolve()\n"
        "state_dir = Path(sys.argv[2])\n"
        "target = (ws / '.codex').resolve()\n"
        "target.mkdir(parents=True, exist_ok=True)\n"
        "ident = _query_dir_identity(target)\n"
        "assert ident is not None\n"
        "_, state_path = _placeholder_state_files(state_dir, target)\n"
        "state = {\n"
        "    'path': str(target),\n"
        "    'managed': True,\n"
        "    'identity': ident,\n"
        "    'leases': [[os.getpid(), 'p8-crash-lease']],\n"
        "    'forbidden_roots': [str(ws)],\n"
        "}\n"
        "_save_single_placeholder_state(state_path, state)\n"
        "def _die_after_claim(mpath: Path, qentry: Path) -> None:\n"
        "    print(json.dumps({\n"
        "        'pid': os.getpid(),\n"
        "        'target': str(target),\n"
        "        'state_path': str(state_path),\n"
        "        'manifest_path': str(mpath),\n"
        "        'quarantine_entry': str(qentry),\n"
        "        'identity': ident,\n"
        "    }), flush=True)\n"
        "    os._exit(99)\n"
        "_try_remove_managed_placeholder_posix_claim(\n"
        "    target,\n"
        "    ident,\n"
        "    state=state,\n"
        "    state_root=state_dir,\n"
        "    state_path=state_path,\n"
        "    quarantine_dir=state_dir / 'quarantine',\n"
        "    forbidden_roots=[ws],\n"
        "    _after_claim_hook=_die_after_claim,\n"
        ")\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", child_code, str(workspace), str(state_dir)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30.0,
    )
    assert proc.returncode == 99, f"Expected exit 99, got {proc.returncode}: {proc.stderr!r}"
    payload = json.loads(proc.stdout.strip())
    assert isinstance(payload, dict)
    return payload


def test_p8_1_restart_recovery_preserves_disappeared_after_claim_manifest_and_state(
    tmp_path: Path,
) -> None:
    # 1. Real child crashes via os._exit(99) AFTER claiming placeholder into quarantine, and
    #    claimed quarantine entry is moved away before restart recovery runs.
    ws = tmp_path / "ws_p8_1"
    ws.mkdir()
    state_dir = tmp_path / "st_p8_1"
    info = _spawn_postclaim_crash_child(ws, state_dir)

    target = Path(str(info["target"]))
    state_path = Path(str(info["state_path"]))
    manifest_path = Path(str(info["manifest_path"]))
    qentry = Path(str(info["quarantine_entry"]))
    orig_id = info["identity"]

    assert not target.exists()
    assert qentry.is_dir()
    hidden_original = tmp_path / "p8_1_hidden_original"
    os.rename(qentry, hidden_original)
    assert not qentry.exists()
    assert _query_dir_identity(hidden_original) == orig_id

    rec = recover_quarantined_placeholders(state_dir)
    assert rec["cleaned_stale_pending"] == 0, (
        "Disappeared post-claim entry MUST NOT be misclassified as a pre-claim crash!"
    )
    assert rec["retained_failed"] == 1
    assert manifest_path.is_file(), "manifest_exists MUST remain True on post-claim disappearance!"
    updated_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert updated_manifest["phase"] == "disappeared_after_claim"

    _sweep_stale_placeholder_states(state_dir)
    assert manifest_path.is_file(), "Subsequent sweep MUST retain disappeared_after_claim manifest!"
    assert state_path.is_file(), "state_exists MUST remain True on post-claim disappearance!"
    saved_state = _load_single_placeholder_state(state_path)
    assert saved_state is not None
    assert saved_state["leases"] == []
    assert saved_state.get("quarantined_graveyards") == [str(qentry)]
    assert _query_dir_identity(hidden_original) == orig_id

    # 2. Belt-and-suspenders: even if both quarantine entry AND manifest vanished externally
    #    after claim while original_path is gone, _sync_failed_pending_claim preserves state!
    ws2 = tmp_path / "ws_p8_1_belt"
    ws2.mkdir()
    state_dir2 = tmp_path / "st_p8_1_belt"
    info2 = _spawn_postclaim_crash_child(ws2, state_dir2)
    state_path2 = Path(str(info2["state_path"]))
    manifest_path2 = Path(str(info2["manifest_path"]))
    qentry2 = Path(str(info2["quarantine_entry"]))

    os.rename(qentry2, tmp_path / "p8_1_hidden_belt")
    manifest_path2.unlink()
    _sweep_stale_placeholder_states(state_dir2)
    assert state_path2.is_file(), (
        "Belt-and-suspenders must retain lease state when manifest vanished after claim!"
    )
    saved_state2 = _load_single_placeholder_state(state_path2)
    assert saved_state2 is not None
    assert saved_state2.get("quarantined_graveyards") == [str(qentry2)]


def test_p8_2_verified_only_rollback_blocks_foreign_replacement_in_direct_and_recovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Part A: Direct / coordinated post-claim identity mismatch MUST NEVER move a foreign
    # replacement directory from quarantine back into the workspace!
    ws_direct = tmp_path / "ws_p8_2_direct"
    ws_direct.mkdir()
    st_direct = tmp_path / "st_p8_2_direct"
    codex_direct = ws_direct / ".codex"
    hidden_direct = tmp_path / "p8_2_hidden_direct"
    foreign_ids: list[list[int]] = []
    captured_qentries: list[Path] = []
    direct_statuses: list[str] = []

    def _swap_in_quarantine_after_claim(_mpath: Path, qentry: Path) -> None:
        captured_qentries.append(qentry)
        os.rename(qentry, hidden_direct)
        qentry.mkdir()
        (qentry / "attacker.txt").write_text("foreign\n", encoding="utf-8")
        fid = _query_dir_identity(qentry)
        assert fid is not None
        foreign_ids.append(fid)

    def _coordinated_posix_p8_2(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            _after_claim_hook=_swap_in_quarantine_after_claim if not captured_qentries else None,
        )
        direct_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders([ws_direct], [".codex"], state_dir=st_direct),
    ):
        orig_direct_id = _query_dir_identity(codex_direct)
        assert orig_direct_id is not None
        mp.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coordinated_posix_p8_2)

    assert direct_statuses[0] == "rollback_failed", (
        f"Expected 'rollback_failed' (NEVER 'replaced') on post-claim mismatch; "
        f"got {direct_statuses}"
    )
    assert not codex_direct.exists(), "Foreign replacement MUST NOT be moved into workspace!"
    qentry_direct = captured_qentries[0]
    assert qentry_direct.is_dir()
    assert _query_dir_identity(qentry_direct) == foreign_ids[0]
    assert _query_dir_identity(hidden_direct) == orig_direct_id

    m_direct_path = qentry_direct.parent / f"{qentry_direct.name}.json"
    assert m_direct_path.is_file()
    m_direct = json.loads(m_direct_path.read_text(encoding="utf-8"))
    assert m_direct["phase"] == "rollback_failed"
    assert m_direct["error"] == "post-claim identity or type mismatch"
    _, st_direct_path = _placeholder_state_files(st_direct, codex_direct.resolve())
    assert st_direct_path.is_file()

    # Part B: Dead-PID pending_claim restart recovery MUST ALSO refuse to roll back an
    # identity-mismatched directory into the workspace!
    ws_rec = tmp_path / "ws_p8_2_rec"
    ws_rec.mkdir()
    st_rec = tmp_path / "st_p8_2_rec"
    info_rec = _spawn_postclaim_crash_child(ws_rec, st_rec)
    target_rec = Path(str(info_rec["target"]))
    state_rec = Path(str(info_rec["state_path"]))
    manifest_rec = Path(str(info_rec["manifest_path"]))
    qentry_rec = Path(str(info_rec["quarantine_entry"]))
    orig_rec_id = info_rec["identity"]

    hidden_rec = tmp_path / "p8_2_hidden_rec"
    os.rename(qentry_rec, hidden_rec)
    qentry_rec.mkdir()
    (qentry_rec / "foreign_rec.txt").write_text("do-not-adopt\n", encoding="utf-8")
    foreign_rec_id = _query_dir_identity(qentry_rec)
    assert foreign_rec_id is not None and foreign_rec_id != orig_rec_id

    rec_report = recover_quarantined_placeholders(st_rec)
    assert rec_report["rolled_back"] == 0, "Foreign replacement MUST NEVER be rolled back!"
    assert rec_report["retained_failed"] == 1
    assert not target_rec.exists(), "Workspace original_path must stay free of foreign replacement!"
    assert qentry_rec.is_dir() and _query_dir_identity(qentry_rec) == foreign_rec_id
    assert manifest_rec.is_file()
    m_rec_after = json.loads(manifest_rec.read_text(encoding="utf-8"))
    assert m_rec_after["phase"] == "rollback_failed"
    assert m_rec_after["error"] == "post-claim identity or type mismatch"

    _sweep_stale_placeholder_states(st_rec)
    assert not target_rec.exists()
    assert state_rec.is_file(), "Lease state tracking MUST be preserved on recovery mismatch!"


def test_p8_3_mandatory_durable_root_registration_fails_closed_before_claim(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_rename_noreplace = sandbox_mod._rename_noreplace
    orig_register_root = sandbox_mod._register_quarantine_root
    orig_os_stat = os.stat
    fake_home = tmp_path / "p8_3_home"
    fake_home.mkdir()
    mount_parent = tmp_path / "p8_3_mount"
    ws = mount_parent / "workspace"
    ws.mkdir(parents=True)
    st_dir = tmp_path / "p8_3_state"
    default_qdir = st_dir / "quarantine"
    codex_dir = ws / ".codex"
    captured_statuses: list[str] = []
    exdev_rename_attempts = 0
    nondefault_register_attempts: list[Path] = []
    tmp_parent_norm = os.path.normcase(str(tmp_path.parent.resolve()))

    class _DiffMountStat:
        def __init__(self, real_st: os.stat_result) -> None:
            self._real = real_st
            self.st_dev = int(real_st.st_dev) ^ 0x4000_0001

        def __getattr__(self, name: str) -> object:
            return getattr(self._real, name)

    def _bounded_stat(path: object, *args: object, **kwargs: object) -> object:
        real_st = orig_os_stat(path, *args, **kwargs)  # type: ignore[arg-type]
        if isinstance(path, (str, os.PathLike)) and (
            os.path.normcase(str(path)) == tmp_parent_norm
        ):
            return _DiffMountStat(real_st)
        return real_st

    def _exdev_on_default(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal exdev_rename_attempts
        dst_norm = os.path.normcase(str(dst))
        def_norm = os.path.normcase(str(default_qdir))
        if dst_norm.startswith(def_norm) or dst_dir_fd is not None:
            exdev_rename_attempts += 1
            raise OSError(errno.EXDEV, "Simulated cross-device EXDEV", str(src))
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def _fail_register_nondefault(state_root: Path, quarantine_dir: Path) -> None:
        default_candidate = state_root / "quarantine"
        if os.path.normcase(str(quarantine_dir.resolve())) == os.path.normcase(
            str(default_candidate.resolve())
        ):
            orig_register_root(state_root, quarantine_dir)
            return
        nondefault_register_attempts.append(quarantine_dir)
        raise OSError(errno.ENOSPC, "Simulated non-default quarantine_roots.json write failure")

    def _coordinated_posix_p8_3(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        forbidden_roots: tuple[Path, ...] = (),
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            forbidden_roots=forbidden_roots,
        )
        captured_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders([ws], [".codex"], state_dir=st_dir),
    ):
        orig_id = _query_dir_identity(codex_dir)
        assert orig_id is not None
        mp.setenv("HOME", str(fake_home))
        mp.setattr(os, "stat", _bounded_stat)
        mp.setattr(sandbox_mod, "_rename_noreplace", _exdev_on_default)
        mp.setattr(sandbox_mod, "_register_quarantine_root", _fail_register_nondefault)
        mp.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coordinated_posix_p8_3)

        # Single direct claim call: default qdir no-op registration succeeds, claim hits
        # EXDEV once (exdev_rename_attempts == 1), fallback non-default registration fails,
        # and cleanup aborts fail-closed with "error" without second rename!
        single_st = _try_remove_managed_placeholder_posix_claim(
            codex_dir,
            orig_id,
            state_root=st_dir,
            quarantine_dir=default_qdir,
            forbidden_roots=[ws],
        )
        assert single_st == "error"
        assert exdev_rename_attempts == 1, (
            f"Expected exactly 1 cross-device EXDEV rename attempt on single claim call, "
            f"got {exdev_rename_attempts}"
        )
        assert len(nondefault_register_attempts) >= 1
        exdev_rename_attempts = 0
        nondefault_register_attempts.clear()

    # Coordinated context exit runs _release_all() (1 EXDEV attempt) and
    # _sweep_stale_placeholder_states() (1 EXDEV attempt on preserved state) -> 1 per call!
    assert len(captured_statuses) == 2
    assert exdev_rename_attempts == len(captured_statuses), (
        f"Expected exactly 1 EXDEV rename attempt per cleanup call ({len(captured_statuses)}), "
        f"got {exdev_rename_attempts}"
    )
    assert len(nondefault_register_attempts) >= 1, (
        "Expected fallback selector to attempt non-default quarantine root registration after EXDEV"
    )
    assert list(default_qdir.glob("*.json")) == []
    assert captured_statuses == ["error", "error"], (
        f"Registration failure MUST fail closed with 'error', got {captured_statuses}"
    )
    assert codex_dir.is_dir() and _query_dir_identity(codex_dir) == orig_id, (
        "Placeholder MUST remain in workspace when fallback root registration fails!"
    )
    _, state_path = _placeholder_state_files(st_dir, codex_dir.resolve())
    assert state_path.is_file(), "Managed lease state MUST be preserved on registration error!"
    assert not (st_dir / "quarantine_roots.json").exists()

    # Direct selector check MUST also return None when non-default root registration fails.
    with monkeypatch.context() as mp_sel:
        mp_sel.setenv("HOME", str(fake_home))
        mp_sel.setattr(os, "stat", _bounded_stat)
        mp_sel.setattr(sandbox_mod, "_register_quarantine_root", _fail_register_nondefault)
        assert (
            _select_same_fs_quarantine_dir(
                codex_dir,
                st_dir,
                exclude_dirs={default_qdir},
                forbidden_roots=[ws],
            )
            is None
        )

    # Also verify direct _try_remove_managed_placeholder_posix_claim with explicit non-default
    # quarantine_dir refuses to write pending_claim or rename when registration raises OSError.
    explicit_nondefault_qdir = tmp_path / "p8_3_explicit_nondefault_qdir"
    with monkeypatch.context() as mp2:
        mp2.setattr(sandbox_mod, "_register_quarantine_root", _fail_register_nondefault)
        direct_st = _try_remove_managed_placeholder_posix_claim(
            codex_dir,
            orig_id,
            state_root=st_dir,
            quarantine_dir=explicit_nondefault_qdir,
        )
    assert direct_st == "error"
    assert codex_dir.is_dir()
    assert list(explicit_nondefault_qdir.glob("*.json")) == []

    # Real filesystem registration OSError (quarantine_roots.json occupied by a directory):
    st_real_err = tmp_path / "p8_3_real_eisdir_state"
    (st_real_err / "quarantine_roots.json").mkdir(parents=True)
    with monkeypatch.context() as mp3:
        mp3.setenv("HOME", str(fake_home))
        mp3.setattr(os, "stat", _bounded_stat)
        assert (
            _select_same_fs_quarantine_dir(
                codex_dir,
                st_real_err,
                exclude_dirs={st_real_err / "quarantine"},
                forbidden_roots=[ws],
            )
            is None
        )
        real_st = _try_remove_managed_placeholder_posix_claim(
            codex_dir,
            orig_id,
            state_root=st_real_err,
            quarantine_dir=explicit_nondefault_qdir,
        )
    assert real_st == "error"
    assert codex_dir.is_dir()
    assert list(explicit_nondefault_qdir.glob("*.json")) == []


def test_p8_4_recovery_and_pruning_enforce_containment_stem_and_posix_root_privacy(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    st_dir = tmp_path / "st_p8_4"
    qdir = _prepare_quarantine_dir(st_dir / "quarantine")

    # 1. Out-of-root `verified_quarantined` manifest pointing to external empty directory.
    outside_empty = tmp_path / "p8_4_outside_empty"
    outside_empty.mkdir()
    out_empty_id = _query_dir_identity(outside_empty)
    assert out_empty_id is not None
    m_out_verified = qdir / "p8_4_outside_empty.json"
    m_out_verified.write_text(
        json.dumps(
            {
                "phase": "verified_quarantined",
                "original_path": str(tmp_path / "orig_v"),
                "quarantine_path": str(outside_empty),
                "identity": out_empty_id,
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            }
        ),
        encoding="utf-8",
    )

    # 2. Out-of-root `pending_claim` manifest pointing to external non-empty directory.
    outside_nonempty = tmp_path / "p8_4_outside_nonempty"
    outside_nonempty.mkdir()
    (outside_nonempty / "data.txt").write_text("external\n", encoding="utf-8")
    out_ne_id = _query_dir_identity(outside_nonempty)
    assert out_ne_id is not None
    orig_target = tmp_path / "p8_4_should_never_appear"
    m_out_pending = qdir / "p8_4_outside_nonempty.json"
    m_out_pending.write_text(
        json.dumps(
            {
                "phase": "pending_claim",
                "original_path": str(orig_target),
                "quarantine_path": str(outside_nonempty),
                "identity": out_ne_id,
                "pid": 999_999_999,
                "created_at": 1.0,
            }
        ),
        encoding="utf-8",
    )

    # 3. In-root stem mismatch (`wrong_stem.json` -> `qdir / actual_entry`).
    inroot_entry = qdir / "actual_entry"
    inroot_entry.mkdir()
    inroot_id = _query_dir_identity(inroot_entry)
    assert inroot_id is not None
    m_stem_mismatch = qdir / "wrong_stem.json"
    m_stem_mismatch.write_text(
        json.dumps(
            {
                "phase": "verified_quarantined",
                "original_path": str(tmp_path / "orig_stem"),
                "quarantine_path": str(inroot_entry),
                "identity": inroot_id,
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            }
        ),
        encoding="utf-8",
    )

    # 4. Unnormalized `..` path segment inside manifest.
    dotdot_entry = qdir / "dotdot_entry"
    dotdot_entry.mkdir()
    dotdot_id = _query_dir_identity(dotdot_entry)
    assert dotdot_id is not None
    m_dotdot = qdir / "dotdot_entry.json"
    m_dotdot.write_text(
        json.dumps(
            {
                "phase": "verified_quarantined",
                "original_path": str(tmp_path / "orig_dotdot"),
                "quarantine_path": f"{qdir}{os.sep}..{os.sep}{qdir.name}{os.sep}dotdot_entry",
                "identity": dotdot_id,
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            }
        ),
        encoding="utf-8",
    )

    rec = recover_quarantined_placeholders(st_dir)
    assert rec["errors"] == 4, f"Expected 4 containment/stem errors in recovery, got {rec}"
    assert rec["disposed"] == 0
    assert rec["rolled_back"] == 0
    assert outside_empty.is_dir(), "External empty directory MUST NEVER be disposed by recovery!"
    assert outside_nonempty.is_dir(), "External non-empty directory MUST NEVER be moved!"
    assert not orig_target.exists()
    assert inroot_entry.is_dir()
    assert dotdot_entry.is_dir()
    for mfile in (m_out_verified, m_out_pending, m_stem_mismatch, m_dotdot):
        assert mfile.is_file(), f"Invalid manifest {mfile} must not be unlinked"

    pr = prune_quarantined_placeholders(st_dir, min_age_seconds=0.0, allow_posix_rmdir=True)
    assert pr["skipped_mismatch"] == 4, f"Expected 4 containment mismatches in prune, got {pr}"
    assert pr["pruned"] == 0
    assert outside_empty.is_dir()
    assert inroot_entry.is_dir()
    assert dotdot_entry.is_dir()

    # 5. POSIX non-0o700 quarantine root MUST be rejected by BOTH recovery AND pruning!
    st_badmode = tmp_path / "st_p8_4_badmode"
    qdir_badmode = st_badmode / "quarantine"
    qdir_badmode.mkdir(parents=True)
    if os.name != "nt":
        os.chmod(qdir_badmode, 0o755)
        rec_bad = recover_quarantined_placeholders(st_badmode)
        prune_bad = prune_quarantined_placeholders(
            st_badmode,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert rec_bad["errors"] == 1 and rec_bad["scanned"] == 0
        assert prune_bad["errors"] == 1 and prune_bad["scanned"] == 0
    else:
        orig_lstat = os.lstat
        qdir_norm = os.path.normcase(str(qdir_badmode))

        class _FakePosixMode755:
            def __init__(self, real_st: os.stat_result) -> None:
                self._real = real_st
                self.st_mode = stat.S_IFDIR | 0o755
                self.st_uid = 1000
                self.st_dev = real_st.st_dev
                self.st_ino = real_st.st_ino
                self.st_file_attributes = getattr(real_st, "st_file_attributes", 0)

            def __getattr__(self, name: str) -> object:
                return getattr(self._real, name)

        def _fake_lstat(path: object, *args: object, **kwargs: object) -> object:
            real = orig_lstat(path, *args, **kwargs)  # type: ignore[arg-type]
            if os.path.normcase(str(path)) == qdir_norm:
                return _FakePosixMode755(real)
            return real

        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "posix")
            mp.setattr(os, "getuid", lambda: 1000, raising=False)
            mp.setattr(os, "lstat", _fake_lstat)
            rec_bad = recover_quarantined_placeholders(st_badmode)
            prune_bad = prune_quarantined_placeholders(
                st_badmode,
                min_age_seconds=0.0,
                allow_posix_rmdir=False,
            )
        assert rec_bad["errors"] == 1 and rec_bad["scanned"] == 0
        assert prune_bad["errors"] == 1 and prune_bad["scanned"] == 0


def test_p8_5_prune_defaults_to_allow_posix_rmdir_false_and_docs_state_offline_only(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sig = inspect.signature(prune_quarantined_placeholders)
    assert sig.parameters["allow_posix_rmdir"].default is False

    st_dir = tmp_path / "st_p8_5"
    qdir = _prepare_quarantine_dir(st_dir / "quarantine")
    qentry = qdir / "reap-p8-5"
    qentry.mkdir()
    entry_id = _query_dir_identity(qentry)
    assert entry_id is not None
    mpath = qdir / "reap-p8-5.json"
    mpath.write_text(
        json.dumps(
            {
                "phase": "verified_quarantined",
                "original_path": str(tmp_path / "ws_p8_5" / ".codex"),
                "quarantine_path": str(qentry),
                "identity": entry_id,
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            }
        ),
        encoding="utf-8",
    )

    if os.name != "nt":
        report = prune_quarantined_placeholders(st_dir, min_age_seconds=0.0)
    else:
        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "posix")
            report = prune_quarantined_placeholders(st_dir, min_age_seconds=0.0)

    assert report["scanned"] == 1
    assert report["skipped_policy"] == 1
    assert report["pruned"] == 0
    assert qentry.is_dir()
    assert mpath.is_file()

    repo_root = Path(__file__).resolve().parents[2]
    sec_doc = (repo_root / "docs" / "security.md").read_text(encoding="utf-8")
    assert "allow_posix_rmdir=False" in sec_doc
    assert "frmdir" in sec_doc
    assert "offline operator maintenance" in sec_doc.lower()


def test_p8_6_same_fs_quarantine_strictly_outside_writable_workspace_roots(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mount_root = tmp_path / "p8_6_mount"
    workspace = mount_root / "workspace"
    nested_dir = workspace / "a" / "b"
    nested_dir.mkdir(parents=True)
    target = nested_dir / ".codex"
    target.mkdir()
    target_id = _query_dir_identity(target)
    assert target_id is not None

    # Even if $HOME were inside the writable workspace, $HOME/.cache MUST be rejected too!
    in_ws_home = workspace / "home_in_ws"
    (in_ws_home / ".cache").mkdir(parents=True)
    st_dir = tmp_path / "p8_6_state"
    default_qdir = st_dir / "quarantine"

    with monkeypatch.context() as mp:
        mp.setenv("HOME", str(in_ws_home))
        selected = _select_same_fs_quarantine_dir(
            target,
            st_dir,
            exclude_dirs={default_qdir},
            forbidden_roots=[workspace],
        )

    assert selected is not None
    assert selected.parent == mount_root, (
        f"Expected quarantine root strictly above workspace at {mount_root}, got {selected}"
    )
    with pytest.raises(ValueError):
        selected.resolve().relative_to(workspace.resolve())
    assert not list((workspace / "a").glob(".codex-py-quarantine-*"))
    assert not list(workspace.glob(".codex-py-quarantine-*"))
    assert not list((in_ws_home / ".cache").glob("codex-py-placeholder-quarantine-*"))

    # Coordinated lifecycle persists `forbidden_roots` in lease state JSON and chooses out-of-ws
    # quarantine on EXDEV; when NO outside same-fs root is allowed, fails closed with "error".
    orig_rename_noreplace = sandbox_mod._rename_noreplace
    st_blocked = tmp_path / "p8_6_state_blocked"
    def_blocked = st_blocked / "quarantine"

    # Forbidding the mount anchor itself leaves NO writable same-fs ancestor outside
    # forbidden_roots -> returns None without creating any directory outside tmp_path!
    with monkeypatch.context() as mp_block:
        mp_block.setenv("HOME", str(in_ws_home))
        assert (
            _select_same_fs_quarantine_dir(
                target,
                st_blocked,
                exclude_dirs={def_blocked},
                forbidden_roots=[Path(tmp_path.anchor)],
            )
            is None
        )

    ws_coord = mount_root / "ws_coord"
    (ws_coord / "a" / "b").mkdir(parents=True)
    coord_leaf = ws_coord / "a" / "b" / ".codex"
    st_coord = tmp_path / "p8_6_state_coord"
    def_coord = st_coord / "quarantine"

    def _exdev_coord(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        if os.path.normcase(str(dst)).startswith(os.path.normcase(str(def_coord))) or (
            dst_dir_fd is not None and not (st_coord / "quarantine_roots.json").exists()
        ):
            raise OSError(errno.EXDEV, "Simulated EXDEV", str(src))
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def _coord_posix_p8_6(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        forbidden_roots: tuple[Path, ...] = (),
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        return _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            forbidden_roots=forbidden_roots,
        )

    with (
        monkeypatch.context() as mp2,
        _coordinated_read_only_placeholders([ws_coord], ["a/b/.codex"], state_dir=st_coord),
    ):
        assert coord_leaf.is_dir()
        _, leaf_state_path = _placeholder_state_files(st_coord, coord_leaf.resolve())
        loaded_leaf_state = _load_single_placeholder_state(leaf_state_path)
        assert loaded_leaf_state is not None
        assert loaded_leaf_state.get("forbidden_roots") == [str(ws_coord.resolve())]
        mp2.setenv("HOME", str(ws_coord / "home_inside"))
        mp2.setattr(sandbox_mod, "_rename_noreplace", _exdev_coord)
        mp2.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coord_posix_p8_6)

    assert not coord_leaf.exists()
    roots_coord = json.loads((st_coord / "quarantine_roots.json").read_text(encoding="utf-8"))
    for qroot_str in roots_coord["roots"]:
        with pytest.raises(ValueError):
            Path(qroot_str).resolve().relative_to(ws_coord.resolve())


def test_p8_7_transient_manifest_read_oserror_preserves_pending_claim_and_lease_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Direct structured classification check.
    assert _load_quarantine_manifest_checked(tmp_path / "missing_p8_7.json") == ("missing", None)
    corrupt = tmp_path / "corrupt_p8_7.json"
    corrupt.write_text("{not-json", encoding="utf-8")
    assert _load_quarantine_manifest_checked(corrupt) == ("invalid", None)

    # 2. Real post-claim crash + transient PermissionError reading manifest during sweep MUST
    #    preserve pending_claim and lease state on disk!
    ws = tmp_path / "ws_p8_7"
    ws.mkdir()
    st_dir = tmp_path / "st_p8_7"
    info = _spawn_postclaim_crash_child(ws, st_dir)

    state_path = Path(str(info["state_path"]))
    manifest_path = Path(str(info["manifest_path"]))
    qentry = Path(str(info["quarantine_entry"]))
    manifest_norm = os.path.normcase(str(manifest_path))
    orig_read_text = Path.read_text

    def _perm_error_on_manifest(self: Path, *args: object, **kwargs: object) -> str:
        if os.path.normcase(str(self)) == manifest_norm:
            raise PermissionError(errno.EACCES, "Transient manifest read PermissionError")
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_text", _perm_error_on_manifest)
        assert _load_quarantine_manifest_checked(manifest_path) == ("error", None)
        _sweep_stale_placeholder_states(st_dir)

    assert state_path.is_file(), (
        "state_exists MUST be True after transient manifest read PermissionError!"
    )
    preserved_state = _load_single_placeholder_state(state_path)
    assert preserved_state is not None
    assert isinstance(preserved_state.get("pending_claim"), dict), (
        "pending_claim MUST be retained in lease state across transient manifest read failure!"
    )
    assert manifest_path.is_file()
    assert qentry.is_dir()

    # Once the transient PermissionError clears, recovery + sweep succeeds cleanly.
    _sweep_stale_placeholder_states(st_dir)
    assert not state_path.exists()


def test_p8_8_durable_atomic_json_fsync_and_stale_temp_reconciliation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fsync_fds: list[int] = []
    orig_fsync = os.fsync

    def _track_fsync(fd: int) -> None:
        fsync_fds.append(fd)
        with contextlib.suppress(OSError):
            orig_fsync(fd)

    target_json = tmp_path / "p8_8_dir" / "record.json"
    with monkeypatch.context() as mp:
        mp.setattr(os, "fsync", _track_fsync)
        _atomic_write_json_durable(target_json, {"durable": True, "version": 8})

    assert len(fsync_fds) >= 1, "Expected os.fsync to be called on temp file before os.replace"
    assert json.loads(target_json.read_text(encoding="utf-8")) == {"durable": True, "version": 8}
    assert list(target_json.parent.glob("*.tmp")) == []
    assert list(target_json.parent.glob(".*.tmp")) == []

    # Verify POSIX directory fsync branch is also invoked when os.name != 'nt'.
    if os.name == "nt":
        posix_fsync_calls = 0
        opened_dirs: list[str] = []
        orig_open = os.open

        parent_norm = os.path.normcase(str(target_json.parent))

        def _fake_open(path: str, flags: int, mode: int = 0o777) -> int:
            if os.path.normcase(str(path)) == parent_norm:
                opened_dirs.append(path)
                return 424242
            return orig_open(path, flags, mode)

        orig_close = os.close

        def _fake_close(fd: int) -> None:
            if fd == 424242:
                return
            orig_close(fd)

        def _fake_fsync(fd: int) -> None:
            nonlocal posix_fsync_calls
            posix_fsync_calls += 1
            if fd != 424242:
                orig_fsync(fd)

        with monkeypatch.context() as mp2:
            mp2.setattr(os, "name", "posix")
            mp2.setattr(os, "open", _fake_open)
            mp2.setattr(os, "close", _fake_close)
            mp2.setattr(os, "fsync", _fake_fsync)
            _atomic_write_json_durable(target_json, {"posix_dir_sync": True})

        assert opened_dirs == [str(target_json.parent)]
        assert posix_fsync_calls == 2, "Expected both file fsync and parent directory fsync!"

    # Stale `.tmp` reconciliation: dead-PID temp files in state_root and qdir are removed, while
    # live-PID temp files are NEVER touched!
    st_dir = tmp_path / "st_p8_8_reconcile"
    qdir = _prepare_quarantine_dir(st_dir / "quarantine")
    live_pid = os.getpid()
    dead_pid = 999_999_999

    dead_state_tmp = st_dir / f".abc.json.{dead_pid}.1a2b3c4d.tmp"
    dead_legacy_tmp = st_dir / f"quarantine_roots.json.{dead_pid}.deadbeef.tmp"
    live_state_tmp = st_dir / f".abc.json.{live_pid}.1a2b3c4d.tmp"
    dead_q_tmp = qdir / f".reap-1.json.{dead_pid}.cafebabe.tmp"
    live_q_tmp = qdir / f".reap-2.json.{live_pid}.87654321.tmp"
    unrelated_tmp = qdir / "keep_non_matching.tmp"

    for p in (
        dead_state_tmp,
        dead_legacy_tmp,
        live_state_tmp,
        dead_q_tmp,
        live_q_tmp,
        unrelated_tmp,
    ):
        p.write_text("staging\n", encoding="utf-8")

    _sweep_stale_placeholder_states(st_dir)

    assert not dead_state_tmp.exists(), "Dead-PID temp file in state_root must be cleaned up!"
    assert not dead_legacy_tmp.exists(), "Dead-PID legacy temp file in state_root must be cleaned!"
    assert not dead_q_tmp.exists(), "Dead-PID temp file in quarantine dir must be cleaned up!"
    assert live_state_tmp.is_file(), "Live-PID temp file in state_root MUST be preserved!"
    assert live_q_tmp.is_file(), "Live-PID temp file in quarantine dir MUST be preserved!"
    assert unrelated_tmp.is_file(), "Non-matching .tmp filename must not be unlinked!"
    assert _reconcile_stale_temp_files(qdir) == 0


# ---------------------------------------------------------------------------
# 13. Ninth Review Fixes: P9-1..P9-4
# ---------------------------------------------------------------------------


def test_p9_1_post_verification_substitution_never_rolled_back_into_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Subcase A: Direct claim — verified placeholder becomes non-empty before post-claim check,
    # passes expected identity verification, and a concurrent writer substitutes a foreign
    # directory at `quarantine_entry` right AFTER post-claim inspection.
    ws_direct = tmp_path / "ws_p9_1_direct"
    ws_direct.mkdir()
    st_direct = tmp_path / "st_p9_1_direct"
    codex_direct = ws_direct / ".codex"
    hidden_direct = tmp_path / "p9_1_hidden_direct"
    orig_rename_noreplace = sandbox_mod._rename_noreplace
    rename_calls_direct = 0
    captured_qentries: list[Path] = []
    foreign_ids: list[list[int]] = []
    direct_statuses: list[str] = []

    def _count_rename_direct(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal rename_calls_direct
        rename_calls_direct += 1
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def _make_nonempty_after_precheck(path: Path) -> None:
        (path / "verified_marker.txt").write_text("original_payload\n", encoding="utf-8")

    def _substitute_after_postclaim_verification(qentry: Path) -> None:
        captured_qentries.append(qentry)
        os.rename(qentry, hidden_direct)
        qentry.mkdir()
        (qentry / "foreign.txt").write_text("attacker_replacement\n", encoding="utf-8")
        fid = _query_dir_identity(qentry)
        assert fid is not None
        foreign_ids.append(fid)

    def _coordinated_posix_p9_1(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        forbidden_roots: tuple[Path, ...] = (),
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            forbidden_roots=forbidden_roots,
            _after_precheck_hook=(
                _make_nonempty_after_precheck if not captured_qentries else None
            ),
            _after_postclaim_hook=(
                _substitute_after_postclaim_verification if not captured_qentries else None
            ),
        )
        direct_statuses.append(st)
        return st

    with (
        monkeypatch.context() as mp,
        _coordinated_read_only_placeholders([ws_direct], [".codex"], state_dir=st_direct),
    ):
        orig_direct_id = _query_dir_identity(codex_direct)
        assert orig_direct_id is not None
        mp.setattr(sandbox_mod, "_rename_noreplace", _count_rename_direct)
        mp.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coordinated_posix_p9_1)

    assert direct_statuses[0] == "rollback_failed", (
        f"Post-claim non-empty MUST retain as 'rollback_failed', got {direct_statuses}"
    )
    assert rename_calls_direct == 1, (
        f"Expected strictly 1 claim rename and ZERO post-claim rollback renames, "
        f"got {rename_calls_direct}"
    )
    assert not codex_direct.exists(), "Foreign replacement MUST NEVER be adopted into workspace!"
    qentry_direct = captured_qentries[0]
    assert qentry_direct.is_dir() and _query_dir_identity(qentry_direct) == foreign_ids[0]
    assert (qentry_direct / "foreign.txt").is_file()
    assert hidden_direct.is_dir() and _query_dir_identity(hidden_direct) == orig_direct_id
    assert (hidden_direct / "verified_marker.txt").read_text(encoding="utf-8") == (
        "original_payload\n"
    )
    m_direct_path = qentry_direct.parent / f"{qentry_direct.name}.json"
    assert m_direct_path.is_file(), "Manifest MUST survive when retained as rollback_failed!"
    m_direct = json.loads(m_direct_path.read_text(encoding="utf-8"))
    assert m_direct["phase"] == "rollback_failed"
    _, st_direct_path = _placeholder_state_files(st_direct, codex_direct.resolve())
    assert st_direct_path.is_file(), "Lease state MUST survive on rollback_failed!"
    saved_direct = _load_single_placeholder_state(st_direct_path)
    assert saved_direct is not None
    assert saved_direct.get("quarantined_graveyards") == [str(qentry_direct)]
    assert "pending_claim" not in saved_direct

    # Subcase B: Restart recovery — dead-PID `pending_claim` has matching non-empty verified entry
    # and an external writer substitutes a foreign directory right AFTER post-claim inspection!
    ws_rec = tmp_path / "ws_p9_1_rec"
    ws_rec.mkdir()
    st_rec = tmp_path / "st_p9_1_rec"
    info_rec = _spawn_postclaim_crash_child(ws_rec, st_rec)
    target_rec = Path(str(info_rec["target"]))
    state_rec = Path(str(info_rec["state_path"]))
    manifest_rec = Path(str(info_rec["manifest_path"]))
    qentry_rec = Path(str(info_rec["quarantine_entry"]))
    orig_rec_id = info_rec["identity"]
    (qentry_rec / "rec_marker.txt").write_text("verified_rec_payload\n", encoding="utf-8")
    hidden_rec = tmp_path / "p9_1_hidden_rec"
    rec_substituted = False
    foreign_rec_ids: list[list[int]] = []

    def _do_rec_substitution() -> None:
        nonlocal rec_substituted
        if rec_substituted:
            return
        rec_substituted = True
        os.rename(qentry_rec, hidden_rec)
        qentry_rec.mkdir()
        (qentry_rec / "foreign_rec.txt").write_text("do_not_adopt_rec\n", encoding="utf-8")
        fid = _query_dir_identity(qentry_rec)
        assert fid is not None
        foreign_rec_ids.append(fid)

    orig_inspect_dir_fd = sandbox_mod._inspect_quarantine_entry_via_dir_fd
    orig_scandir = os.scandir
    qentry_rec_norm = os.path.normcase(str(qentry_rec))

    def _interpose_inspect_dir_fd(
        qdir_fd: int,
        entry_name: str,
        qpath: Path,
        expected_id: list[int],
    ) -> tuple[sandbox_mod.DirIdentityStatus, list[int] | None, bool | None]:
        res = orig_inspect_dir_fd(qdir_fd, entry_name, qpath, expected_id)
        if os.path.normcase(str(qpath)) == qentry_rec_norm and res[2] is True:
            _do_rec_substitution()
        return res

    class _ScandirAfterExitSwap:
        def __init__(self, inner: Any, trigger: bool) -> None:
            self._inner = inner
            self._trigger = trigger

        def __enter__(self) -> Any:
            return self._inner.__enter__()

        def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> Any:
            out = self._inner.__exit__(exc_type, exc, tb)
            if self._trigger and exc_type is None:
                _do_rec_substitution()
            return out

        def __iter__(self) -> Any:
            return iter(self._inner)

    def _interpose_scandir(path: Any = ".") -> Any:
        inner = orig_scandir(path)
        trigger = isinstance(path, (str, os.PathLike)) and (
            os.path.normcase(str(path)) == qentry_rec_norm
        )
        return _ScandirAfterExitSwap(inner, trigger)

    rename_calls_rec = 0

    def _forbid_rec_rename(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal rename_calls_rec
        rename_calls_rec += 1
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    with monkeypatch.context() as mp_rec:
        mp_rec.setattr(
            sandbox_mod,
            "_inspect_quarantine_entry_via_dir_fd",
            _interpose_inspect_dir_fd,
        )
        mp_rec.setattr(os, "scandir", _interpose_scandir)
        mp_rec.setattr(sandbox_mod, "_rename_noreplace", _forbid_rec_rename)
        rec_report = recover_quarantined_placeholders(st_rec)

    assert rec_substituted is True
    assert rename_calls_rec == 0, "Recovery MUST NEVER call _rename_noreplace on non-empty entry!"
    assert rec_report["rolled_back"] == 0
    assert rec_report["retained_failed"] == 1
    assert not target_rec.exists(), "Foreign replacement MUST NOT be created at original_path!"
    assert qentry_rec.is_dir() and _query_dir_identity(qentry_rec) == foreign_rec_ids[0]
    assert hidden_rec.is_dir() and _query_dir_identity(hidden_rec) == orig_rec_id
    assert (hidden_rec / "rec_marker.txt").read_text(encoding="utf-8") == "verified_rec_payload\n"
    assert manifest_rec.is_file(), "Manifest MUST survive in quarantine!"
    m_rec_after = json.loads(manifest_rec.read_text(encoding="utf-8"))
    assert m_rec_after["phase"] == "rollback_failed"

    _sweep_stale_placeholder_states(st_rec)
    assert not target_rec.exists()
    assert manifest_rec.is_file()
    assert state_rec.is_file()
    saved_rec = _load_single_placeholder_state(state_rec)
    assert saved_rec is not None
    assert saved_rec.get("quarantined_graveyards") == [str(qentry_rec)]


def test_p9_2_unlinked_or_external_original_path_rejected_by_recovery(
    tmp_path: Path,
) -> None:
    # 1. Valid in-root pending_claim manifest with matching non-empty entry pointing to an
    #    unrelated external `original_path` (NO matching lease state in state_root).
    st_dir1 = tmp_path / "st_p9_2_unlinked"
    qdir1 = _prepare_quarantine_dir(st_dir1 / "quarantine")
    qentry1 = qdir1 / "reap-unlinked-dest"
    qentry1.mkdir()
    (qentry1 / "marker.txt").write_text("do_not_move\n", encoding="utf-8")
    id1 = _query_dir_identity(qentry1)
    assert id1 is not None

    external_dest = tmp_path / "p9_2_external_arbitrary_destination"
    manifest1 = qdir1 / "reap-unlinked-dest.json"
    _write_quarantine_manifest(
        manifest1,
        {
            "phase": "pending_claim",
            "original_path": str(external_dest),
            "quarantine_path": str(qentry1),
            "identity": id1,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )
    assert not _authorize_manifest_original_path(st_dir1, manifest1, external_dest, qentry1, id1)

    rec1 = recover_quarantined_placeholders(st_dir1)
    assert rec1["rolled_back"] == 0
    assert rec1["cleaned_stale_pending"] == 0
    assert rec1["retained_failed"] == 0
    assert rec1["errors"] == 1
    assert not external_dest.exists(), "External destination MUST NOT be created!"
    assert qentry1.is_dir(), "Quarantine entry MUST survive untouched!"
    assert manifest1.is_file(), "Manifest MUST survive for inspection!"
    assert json.loads(manifest1.read_text(encoding="utf-8"))["phase"] == "pending_claim"

    # 2. Forged/corrupted lease state whose `original_path` lies OUTSIDE persisted
    #    `forbidden_roots` (writable workspace roots).
    st_dir2 = tmp_path / "st_p9_2_outside_roots"
    qdir2 = _prepare_quarantine_dir(st_dir2 / "quarantine")
    ws_real = tmp_path / "p9_2_real_workspace"
    ws_real.mkdir()
    outside_parent = tmp_path / "p9_2_outside_parent"
    outside_parent.mkdir()
    outside_orig = (outside_parent / ".codex").resolve()

    qentry2 = qdir2 / "reap-outside-roots"
    qentry2.mkdir()
    (qentry2 / "marker2.txt").write_text("stay\n", encoding="utf-8")
    id2 = _query_dir_identity(qentry2)
    assert id2 is not None
    manifest2 = qdir2 / "reap-outside-roots.json"
    _, state_path2 = _placeholder_state_files(st_dir2, outside_orig)
    _atomic_write_json_durable(
        state_path2,
        {
            "path": str(outside_orig),
            "managed": True,
            "identity": id2,
            "leases": [[999_999_999, "dead"]],
            "forbidden_roots": [str(ws_real.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry2),
                "manifest_path": str(manifest2),
            },
        },
    )
    _write_quarantine_manifest(
        manifest2,
        {
            "phase": "pending_claim",
            "original_path": str(outside_orig),
            "quarantine_path": str(qentry2),
            "identity": id2,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )
    assert not _authorize_manifest_original_path(st_dir2, manifest2, outside_orig, qentry2, id2)

    rec2 = recover_quarantined_placeholders(st_dir2)
    assert rec2["errors"] == 1
    assert rec2["rolled_back"] == 0
    assert not outside_orig.exists()
    assert qentry2.is_dir()
    assert manifest2.is_file()

    # 3. Missing `qentry` with forged `original_path` pointing to an existing external directory
    #    whose identity matches `expected_id` (no lease state) MUST NOT delete manifest as stale!
    st_dir3 = tmp_path / "st_p9_2_stale_forge"
    qdir3 = _prepare_quarantine_dir(st_dir3 / "quarantine")
    existing_external = tmp_path / "p9_2_existing_external_dir"
    existing_external.mkdir()
    ext_id = _query_dir_identity(existing_external)
    assert ext_id is not None
    missing_qentry3 = qdir3 / "reap-missing-forged"
    manifest3 = qdir3 / "reap-missing-forged.json"
    _write_quarantine_manifest(
        manifest3,
        {
            "phase": "pending_claim",
            "original_path": str(existing_external),
            "quarantine_path": str(missing_qentry3),
            "identity": ext_id,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )
    rec3 = recover_quarantined_placeholders(st_dir3)
    assert rec3["cleaned_stale_pending"] == 0
    assert rec3["errors"] == 1
    assert manifest3.is_file()


def test_p9_3_legacy_state_without_forbidden_roots_fails_closed_on_exdev(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    mount_root = tmp_path / "p9_3_mount"
    workspace = mount_root / "workspace"
    nested_dir = workspace / "a" / "b"
    nested_dir.mkdir(parents=True)
    target = nested_dir / ".codex"
    target.mkdir()
    target_id = _query_dir_identity(target)
    assert target_id is not None

    st_dir = tmp_path / "p9_3_state"
    default_qdir = st_dir / "quarantine"

    # 1. Direct selector calls without concrete `forbidden_roots` (legacy/no-root) OR with
    #    `has_wildcard_root=True` MUST fail closed (`None`) before any non-default selection,
    #    even when `HOME` points directly at `workspace`!
    with monkeypatch.context() as mp_sel:
        mp_sel.setenv("HOME", str(workspace))
        mp_sel.setenv("USERPROFILE", str(workspace))
        assert (
            _select_same_fs_quarantine_dir(
                target,
                st_dir,
                exclude_dirs={default_qdir},
                forbidden_roots=(),
            )
            is None
        )
        assert (
            _select_same_fs_quarantine_dir(
                target,
                st_dir,
                exclude_dirs={default_qdir},
                forbidden_roots=[workspace],
                has_wildcard_root=True,
            )
            is None
        )

    assert not (workspace / ".cache").exists(), (
        "Legacy/no-root selector MUST NEVER create <workspace>/.cache quarantine!"
    )
    assert not list(mount_root.rglob(".codex-py-quarantine-*"))
    assert not list(mount_root.rglob("codex-py-placeholder-quarantine-*"))

    # 2. End-to-end legacy state JSON (missing `forbidden_roots`) under EXDEV fails closed with
    #    "error", preserving `target` and the legacy state file with ZERO directories created
    #    inside `<workspace>` or `<workspace>/.cache`!
    _, state_path = _placeholder_state_files(st_dir, target.resolve())
    _atomic_write_json_durable(
        state_path,
        {
            "path": str(target.resolve()),
            "managed": True,
            "identity": target_id,
            "leases": [[999_999_999, "legacy-dead-lease"]],
        },
    )
    loaded_legacy = _load_single_placeholder_state(state_path)
    assert loaded_legacy is not None and "forbidden_roots" not in loaded_legacy

    orig_rename_noreplace = sandbox_mod._rename_noreplace
    exdev_attempts = 0
    sweep_statuses: list[str] = []

    def _exdev_on_default_qdir(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal exdev_attempts
        if os.path.normcase(str(dst)).startswith(os.path.normcase(str(default_qdir))) or (
            dst_dir_fd is not None
        ):
            exdev_attempts += 1
            raise OSError(errno.EXDEV, "Simulated EXDEV on legacy state", str(src))
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def _force_posix_legacy(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        forbidden_roots: tuple[Path, ...] = (),
        has_wildcard_root: bool = False,
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            forbidden_roots=forbidden_roots,
            has_wildcard_root=has_wildcard_root,
        )
        sweep_statuses.append(st)
        return st

    with monkeypatch.context() as mp_sweep:
        mp_sweep.setenv("HOME", str(workspace))
        mp_sweep.setenv("USERPROFILE", str(workspace))
        mp_sweep.setattr(sandbox_mod, "_rename_noreplace", _exdev_on_default_qdir)
        mp_sweep.setattr(sandbox_mod, "_try_remove_managed_placeholder", _force_posix_legacy)
        _sweep_stale_placeholder_states(st_dir)

    assert exdev_attempts == 1
    assert sweep_statuses == ["error"]
    assert target.is_dir() and _query_dir_identity(target) == target_id, (
        "Legacy placeholder MUST remain intact when EXDEV cannot verify workspace boundary!"
    )
    assert state_path.is_file(), "Legacy lease state MUST be preserved on fail-closed EXDEV!"
    assert not (st_dir / "quarantine_roots.json").exists()
    assert not (workspace / ".cache").exists()
    assert not list(mount_root.rglob(".codex-py-quarantine-*"))
    assert not list(mount_root.rglob("codex-py-placeholder-quarantine-*"))


def test_p9_4_directory_fsync_eio_propagates_while_einval_allowlisted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    orig_fsync = os.fsync
    orig_open = os.open
    orig_close = os.close
    is_windows_host = os.name == "nt"

    def _run_posix_dir_fsync_case(
        target_file: Path,
        payload: dict[str, object],
        dir_fsync_exc: OSError | None,
    ) -> int:
        """Execute `_atomic_write_json_durable` through the POSIX directory-fsync path."""
        fsync_calls = 0
        parent_norm = os.path.normcase(str(target_file.parent))
        synthetic_dir_fd = 737373

        def _open_hook(path: str, flags: int, mode: int = 0o777) -> int:
            if is_windows_host and os.path.normcase(str(path)) == parent_norm:
                return synthetic_dir_fd
            return orig_open(path, flags, mode)

        def _close_hook(fd: int) -> None:
            if is_windows_host and fd == synthetic_dir_fd:
                return
            orig_close(fd)

        def _fsync_hook(fd: int) -> None:
            nonlocal fsync_calls
            fsync_calls += 1
            if fsync_calls == 1:
                orig_fsync(fd)
                return
            if dir_fsync_exc is not None:
                raise dir_fsync_exc
            if not (is_windows_host and fd == synthetic_dir_fd):
                orig_fsync(fd)

        with monkeypatch.context() as mp:
            if is_windows_host:
                mp.setattr(os, "name", "posix")
                mp.setattr(os, "open", _open_hook)
                mp.setattr(os, "close", _close_hook)
            mp.setattr(os, "fsync", _fsync_hook)
            _atomic_write_json_durable(target_file, payload)
        return fsync_calls

    # Subcase A1: Real file fsync succeeds, POSIX directory fsync raises EIO -> MUST propagate!
    eio_json = tmp_path / "p9_4_dir_eio" / "manifest.json"
    with pytest.raises(OSError) as exc_info_a:
        _run_posix_dir_fsync_case(
            eio_json,
            {"phase": "pending_claim"},
            OSError(errno.EIO, "Simulated directory fsync I/O error"),
        )
    assert exc_info_a.value.errno == errno.EIO

    # Subcase A2: On Windows, verify real NTFS `_fsync_directory_durable` succeeds AND injected
    # Win32 `FlushFileBuffers` `ERROR_IO_DEVICE` (1117) raises `OSError(errno.EIO)`, while
    # `ERROR_INVALID_FUNCTION` (1) / `ERROR_NOT_SUPPORTED` (50) are allowlisted.
    if os.name == "nt":
        import ctypes

        win_dir = tmp_path / "p9_4_win_ntfs_dir"
        win_dir.mkdir()
        _fsync_directory_durable(win_dir)

        kernel32 = sandbox_mod._get_win32_kernel32()
        assert kernel32 is not None
        orig_flush = kernel32.FlushFileBuffers

        def _flush_io_device(_handle: object) -> int:
            ctypes.set_last_error(sandbox_mod._WIN_ERROR_IO_DEVICE)
            return 0

        def _flush_not_supported(_handle: object) -> int:
            ctypes.set_last_error(sandbox_mod._WIN_ERROR_NOT_SUPPORTED)
            return 0

        with monkeypatch.context() as mp_win_err:
            mp_win_err.setattr(kernel32, "FlushFileBuffers", _flush_io_device)
            with pytest.raises(OSError) as win_eio:
                _atomic_write_json_durable(win_dir / "win_eio.json", {"win": False})
            assert win_eio.value.errno == errno.EIO
        kernel32.FlushFileBuffers = orig_flush

        with monkeypatch.context() as mp_win_ok:
            mp_win_ok.setattr(kernel32, "FlushFileBuffers", _flush_not_supported)
            _atomic_write_json_durable(win_dir / "win_allowlisted.json", {"win": True})
        kernel32.FlushFileBuffers = orig_flush
        assert json.loads((win_dir / "win_allowlisted.json").read_text(encoding="utf-8")) == {
            "win": True
        }

    # Subcase A3: End-to-end claim aborts with "error" BEFORE `_rename_noreplace` when directory
    # durability flush raises `OSError(errno.EIO)`, preserving placeholder & managed lease state!
    ws_claim = tmp_path / "p9_4_ws_claim"
    ws_claim.mkdir()
    st_claim = tmp_path / "p9_4_st_claim"
    codex_claim = ws_claim / ".codex"
    orig_rename_noreplace = sandbox_mod._rename_noreplace
    claim_renames = 0
    claim_statuses: list[str] = []

    def _track_claim_rename(
        src: Path,
        dst: Path,
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
    ) -> None:
        nonlocal claim_renames
        claim_renames += 1
        orig_rename_noreplace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)

    def _dir_flush_eio(directory: Path) -> None:
        raise OSError(errno.EIO, "Injected directory metadata flush EIO", str(directory))

    def _coord_posix_p9_4(
        path: Path,
        state: dict[str, object],
        *,
        quarantine_dir: Path | None = None,
        state_root: Path | None = None,
        state_path: Path | None = None,
        forbidden_roots: tuple[Path, ...] = (),
        **_kwargs: object,
    ) -> str:
        exp = state.get("identity")
        assert isinstance(exp, list)
        st = _try_remove_managed_placeholder_posix_claim(
            path,
            [int(exp[0]), int(exp[1])],
            state=state,
            state_root=state_root,
            state_path=state_path,
            quarantine_dir=quarantine_dir,
            forbidden_roots=forbidden_roots,
        )
        claim_statuses.append(st)
        return st

    cm = _coordinated_read_only_placeholders([ws_claim], [".codex"], state_dir=st_claim)
    cm.__enter__()
    try:
        claim_orig_id = _query_dir_identity(codex_claim)
        assert claim_orig_id is not None
        _, claim_state_path = _placeholder_state_files(st_claim, codex_claim.resolve())
        assert claim_state_path.is_file()
        with monkeypatch.context() as mp_claim:
            mp_claim.setattr(sandbox_mod, "_rename_noreplace", _track_claim_rename)
            mp_claim.setattr(sandbox_mod, "_fsync_directory_durable", _dir_flush_eio)
            mp_claim.setattr(sandbox_mod, "_try_remove_managed_placeholder", _coord_posix_p9_4)
            # Note: saving lease state on release also calls _atomic_write_json_durable, while
            # the existing on-disk lease state file remains intact!
            cm.__exit__(None, None, None)
    except BaseException:
        cm.__exit__(None, None, None)
        raise

    assert claim_statuses == ["error", "error"]
    assert claim_renames == 0, "Claim rename MUST NOT run when pending_claim dir fsync fails!"
    assert codex_claim.is_dir() and _query_dir_identity(codex_claim) == claim_orig_id
    assert claim_state_path.is_file(), "Existing durable lease state MUST survive dir fsync EIO!"

    # Subcase B: File `fsync` raises `OSError(errno.EIO)` -> raises `OSError(EIO)`, unlinks temp
    # file, and leaves target untouched!
    file_eio_target = tmp_path / "p9_4_file_eio" / "state.json"

    def _file_fsync_eio(_fd: int) -> None:
        raise OSError(errno.EIO, "Simulated file fsync I/O error")

    with monkeypatch.context() as mp_file_eio:
        mp_file_eio.setattr(os, "fsync", _file_fsync_eio)
        with pytest.raises(OSError) as exc_info_b:
            _atomic_write_json_durable(file_eio_target, {"never_written": True})
    assert exc_info_b.value.errno == errno.EIO
    assert not file_eio_target.exists(), "Target file MUST NOT exist when file fsync fails!"
    assert list(file_eio_target.parent.glob("*.tmp")) == []
    assert list(file_eio_target.parent.glob(".*.tmp")) == []

    # Subcase C: Unsupported-filesystem `OSError(errno.EINVAL)` on directory `fsync` is
    # allowlisted cleanly, whereas `EROFS` (read-only remount on error) MUST propagate!
    einval_target = tmp_path / "p9_4_dir_einval" / "ok.json"
    calls_c = _run_posix_dir_fsync_case(
        einval_target,
        {"allowlisted": "EINVAL"},
        OSError(errno.EINVAL, "Invalid argument on pseudo-fs directory fsync"),
    )
    assert calls_c == 2
    assert json.loads(einval_target.read_text(encoding="utf-8")) == {"allowlisted": "EINVAL"}

    erofs_target = tmp_path / "p9_4_dir_erofs" / "ro.json"
    with pytest.raises(OSError) as exc_info_erofs:
        _run_posix_dir_fsync_case(
            erofs_target,
            {"erofs": True},
            OSError(errno.EROFS, "Read-only file system"),
        )
    assert exc_info_erofs.value.errno == errno.EROFS


# ---------------------------------------------------------------------------
# 14. Tenth Review Fixes: P10-1..P10-3
# ---------------------------------------------------------------------------


def test_p10_1_windows_directory_flush_access_denied_propagates_permission_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import ctypes

    target_dir = tmp_path / "p10_1_dir"
    target_dir.mkdir()
    invalid_handle = ctypes.c_void_p(-1).value
    closed_handles: list[object] = []

    def _make_fake_kernel32(
        *,
        create_err: int | None = None,
        flush_err: int | None = None,
    ) -> tuple[object, list[int]]:
        last_err = [0]

        class _FakeKernel32:
            def CreateFileW(self, *_args: object) -> object:
                if create_err is not None:
                    last_err[0] = create_err
                    return invalid_handle
                last_err[0] = 0
                return 0x1234

            def FlushFileBuffers(self, _handle: object) -> int:
                if flush_err is not None:
                    last_err[0] = flush_err
                    return 0
                last_err[0] = 0
                return 1

            def CloseHandle(self, handle: object) -> int:
                closed_handles.append(handle)
                return 1

        return (_FakeKernel32(), last_err)

    # 1. CreateFileW ERROR_ACCESS_DENIED (5) -> PermissionError(errno.EACCES).
    fake_k32, err_box = _make_fake_kernel32(create_err=sandbox_mod._WIN_ERROR_ACCESS_DENIED)
    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "nt")
        mp.setattr(sandbox_mod, "_get_win32_kernel32", lambda: fake_k32)
        mp.setattr(sandbox_mod, "_win32_last_error", lambda: err_box[0])
        with pytest.raises(PermissionError) as exc_create:
            _fsync_directory_durable(target_dir)
    assert exc_create.value.errno == errno.EACCES
    if sys.platform == "win32":
        assert exc_create.value.winerror == sandbox_mod._WIN_ERROR_ACCESS_DENIED

    # 2. FlushFileBuffers ERROR_ACCESS_DENIED (5) -> PermissionError(errno.EACCES), handle closed.
    closed_handles.clear()
    fake_k32, err_box = _make_fake_kernel32(flush_err=sandbox_mod._WIN_ERROR_ACCESS_DENIED)
    with monkeypatch.context() as mp:
        mp.setattr(os, "name", "nt")
        mp.setattr(sandbox_mod, "_get_win32_kernel32", lambda: fake_k32)
        mp.setattr(sandbox_mod, "_win32_last_error", lambda: err_box[0])
        with pytest.raises(PermissionError) as exc_flush:
            _atomic_write_json_durable(target_dir / "flush_denied.json", {"denied": True})
    assert exc_flush.value.errno == errno.EACCES
    assert closed_handles == [0x1234]
    if sys.platform == "win32":
        assert exc_flush.value.winerror == sandbox_mod._WIN_ERROR_ACCESS_DENIED

    # 3. ERROR_INVALID_FUNCTION (1) and ERROR_NOT_SUPPORTED (50) remain allowlisted for both
    #    CreateFileW and FlushFileBuffers.
    for allowed_err in (
        sandbox_mod._WIN_ERROR_INVALID_FUNCTION,
        sandbox_mod._WIN_ERROR_NOT_SUPPORTED,
    ):
        fk_c, eb_c = _make_fake_kernel32(create_err=allowed_err)
        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "nt")
            mp.setattr(sandbox_mod, "_get_win32_kernel32", lambda _k=fk_c: _k)
            mp.setattr(sandbox_mod, "_win32_last_error", lambda _b=eb_c: _b[0])
            _fsync_directory_durable(target_dir)

        closed_handles.clear()
        fk_f, eb_f = _make_fake_kernel32(flush_err=allowed_err)
        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "nt")
            mp.setattr(sandbox_mod, "_get_win32_kernel32", lambda _k=fk_f: _k)
            mp.setattr(sandbox_mod, "_win32_last_error", lambda _b=eb_f: _b[0])
            _fsync_directory_durable(target_dir)
        assert closed_handles == [0x1234]

    # 4. On real Windows NTFS, also exercise real kernel32 handles + ctypes.set_last_error(5).
    if os.name == "nt":
        _fsync_directory_durable(target_dir)
        real_k32 = sandbox_mod._get_win32_kernel32()
        assert real_k32 is not None

        class _RealHandleFlushDeniedWrapper:
            def CreateFileW(self, *args: object) -> object:
                return real_k32.CreateFileW(*args)

            def FlushFileBuffers(self, _handle: object) -> int:
                ctypes.set_last_error(sandbox_mod._WIN_ERROR_ACCESS_DENIED)
                return 0

            def CloseHandle(self, handle: object) -> int:
                return int(real_k32.CloseHandle(handle))

        class _RealCreateDeniedWrapper:
            def CreateFileW(self, *_args: object) -> object:
                ctypes.set_last_error(sandbox_mod._WIN_ERROR_ACCESS_DENIED)
                return invalid_handle

            def FlushFileBuffers(self, handle: object) -> int:
                return int(real_k32.FlushFileBuffers(handle))

            def CloseHandle(self, handle: object) -> int:
                return int(real_k32.CloseHandle(handle))

        with monkeypatch.context() as mp_win:
            mp_win.setattr(
                sandbox_mod,
                "_get_win32_kernel32",
                lambda: _RealHandleFlushDeniedWrapper(),
            )
            with pytest.raises(PermissionError) as real_flush_exc:
                _fsync_directory_durable(target_dir)
        assert real_flush_exc.value.errno == errno.EACCES
        assert real_flush_exc.value.winerror == sandbox_mod._WIN_ERROR_ACCESS_DENIED

        with monkeypatch.context() as mp_win2:
            mp_win2.setattr(
                sandbox_mod,
                "_get_win32_kernel32",
                lambda: _RealCreateDeniedWrapper(),
            )
            with pytest.raises(PermissionError) as real_create_exc:
                _fsync_directory_durable(target_dir)
        assert real_create_exc.value.errno == errno.EACCES
        assert real_create_exc.value.winerror == sandbox_mod._WIN_ERROR_ACCESS_DENIED


def test_p10_2_malformed_legacy_and_wildcard_forbidden_roots_rejected_in_authorization(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "p10_2_ws"
    ws.mkdir()
    outside_parent = tmp_path / "p10_2_outside"
    outside_parent.mkdir()

    def _run_case(
        name: str,
        *,
        orig_path: Path,
        extra_state_fields: dict[str, object],
        expect_loader_none: bool,
    ) -> None:
        st_dir = tmp_path / f"st_p10_2_{name}"
        qdir = _prepare_quarantine_dir(st_dir / "quarantine")
        qentry = qdir / f"reap-{name}"
        qentry.mkdir()
        (qentry / "marker.txt").write_text("keep\n", encoding="utf-8")
        entry_id = _query_dir_identity(qentry)
        assert entry_id is not None
        manifest_path = qdir / f"reap-{name}.json"

        _, state_path = _placeholder_state_files(st_dir, orig_path)
        state_payload: dict[str, object] = {
            "path": str(orig_path),
            "managed": True,
            "identity": entry_id,
            "leases": [[999_999_999, f"dead-{name}"]],
            "pending_claim": {
                "quarantine_path": str(qentry),
                "manifest_path": str(manifest_path),
            },
        }
        state_payload.update(extra_state_fields)
        _atomic_write_json_durable(state_path, state_payload)
        _write_quarantine_manifest(
            manifest_path,
            {
                "phase": "pending_claim",
                "original_path": str(orig_path),
                "quarantine_path": str(qentry),
                "identity": entry_id,
                "pid": 999_999_999,
                "created_at": 1.0,
            },
        )

        loaded = _load_single_placeholder_state(state_path)
        if expect_loader_none:
            assert loaded is None, f"Case {name!r}: malformed state MUST be rejected by loader!"
        else:
            assert loaded is not None, f"Case {name!r}: expected valid state load!"

        assert not _authorize_manifest_original_path(
            st_dir,
            manifest_path,
            orig_path,
            qentry,
            entry_id,
        ), f"Case {name!r}: authorization MUST fail closed!"

        report = recover_quarantined_placeholders(st_dir)
        assert report["errors"] >= 1, f"Case {name!r}: expected errors >= 1, got {report}"
        assert report["rolled_back"] == 0
        assert report["retained_failed"] == 0
        assert report["promoted"] == 0
        assert report["cleaned_stale_pending"] == 0
        assert not orig_path.exists()
        assert qentry.is_dir()
        assert manifest_path.is_file()
        assert json.loads(manifest_path.read_text(encoding="utf-8"))["phase"] == "pending_claim"

    # Malformed `forbidden_roots` variants (both external and in-workspace original_path).
    _run_case(
        "not_a_list",
        orig_path=(outside_parent / ".codex_not_a_list").resolve(),
        extra_state_fields={"forbidden_roots": "not-a-list"},
        expect_loader_none=True,
    )
    _run_case(
        "non_str_elem",
        orig_path=(outside_parent / ".codex_non_str").resolve(),
        extra_state_fields={"forbidden_roots": [123]},
        expect_loader_none=True,
    )
    _run_case(
        "relative_elem",
        orig_path=(ws / ".codex_relative").resolve(),
        extra_state_fields={"forbidden_roots": ["relative/path"]},
        expect_loader_none=True,
    )
    _run_case(
        "empty_elem",
        orig_path=(ws / ".codex_empty_elem").resolve(),
        extra_state_fields={"forbidden_roots": [""]},
        expect_loader_none=True,
    )
    _run_case(
        "nul_elem",
        orig_path=(ws / ".codex_nul_elem").resolve(),
        extra_state_fields={"forbidden_roots": [f"{ws.resolve()}\x00evil"]},
        expect_loader_none=True,
    )
    _run_case(
        "null_forbidden_roots",
        orig_path=(ws / ".codex_null_roots").resolve(),
        extra_state_fields={"forbidden_roots": None},
        expect_loader_none=True,
    )

    # Other malformed optional lease-state fields must also be rejected instead of dropped.
    _run_case(
        "bad_graveyards_type",
        orig_path=(ws / ".codex_bad_gy").resolve(),
        extra_state_fields={
            "forbidden_roots": [str(ws.resolve())],
            "quarantined_graveyards": "not-a-list",
        },
        expect_loader_none=True,
    )
    _run_case(
        "bad_graveyards_elem",
        orig_path=(ws / ".codex_bad_gy_elem").resolve(),
        extra_state_fields={
            "forbidden_roots": [str(ws.resolve())],
            "quarantined_graveyards": [123],
        },
        expect_loader_none=True,
    )
    _run_case(
        "bad_last_graveyard",
        orig_path=(ws / ".codex_bad_last_gy").resolve(),
        extra_state_fields={
            "forbidden_roots": [str(ws.resolve())],
            "last_graveyard": "",
        },
        expect_loader_none=True,
    )
    _run_case(
        "bad_pending_claim",
        orig_path=(ws / ".codex_bad_pc").resolve(),
        extra_state_fields={
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {"quarantine_path": "", "manifest_path": ""},
        },
        expect_loader_none=True,
    )

    # Legacy lease state missing `forbidden_roots` -> loads cleanly, fails authorization closed.
    _run_case(
        "legacy_missing_roots",
        orig_path=(ws / ".codex_legacy").resolve(),
        extra_state_fields={},
        expect_loader_none=False,
    )

    # Wildcard writable state (both without and with concrete roots) -> fails authorization closed.
    _run_case(
        "wildcard_only",
        orig_path=(ws / ".codex_wildcard").resolve(),
        extra_state_fields={"wildcard_writable": True},
        expect_loader_none=False,
    )
    _run_case(
        "wildcard_with_roots",
        orig_path=(ws / ".codex_wildcard_roots").resolve(),
        extra_state_fields={
            "wildcard_writable": True,
            "forbidden_roots": [str(ws.resolve())],
        },
        expect_loader_none=False,
    )

    # Positive control: valid concrete `forbidden_roots` without wildcard authorizes cleanly.
    st_ok = tmp_path / "st_p10_2_ok"
    qdir_ok = _prepare_quarantine_dir(st_ok / "quarantine")
    qentry_ok = qdir_ok / "reap-ok"
    qentry_ok.mkdir()
    ok_id = _query_dir_identity(qentry_ok)
    assert ok_id is not None
    orig_ok = (ws / ".codex_ok").resolve()
    m_ok = qdir_ok / "reap-ok.json"
    _, state_ok_path = _placeholder_state_files(st_ok, orig_ok)
    _atomic_write_json_durable(
        state_ok_path,
        {
            "path": str(orig_ok),
            "managed": True,
            "identity": ok_id,
            "leases": [[999_999_999, "dead-ok"]],
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry_ok),
                "manifest_path": str(m_ok),
            },
        },
    )
    assert _authorize_manifest_original_path(st_ok, m_ok, orig_ok, qentry_ok, ok_id) is True


def test_p10_3_corrupt_or_unreadable_quarantine_roots_registry_fails_closed_without_overwrite(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_root = tmp_path / "st_p10_3"
    q1 = _prepare_quarantine_dir(tmp_path / "p10_3_q1")
    q2 = _prepare_quarantine_dir(tmp_path / "p10_3_q2")
    roots_path = state_root / "quarantine_roots.json"

    # Initial valid registration of q1.
    _register_quarantine_root(state_root, q1)
    assert _load_quarantine_roots_checked(roots_path) == ("ok", [str(q1)])
    listed_ok, failed_ok = _list_quarantine_roots_checked(state_root)
    assert failed_ok is False
    assert q1 in listed_ok

    # 1. Corrupt JSON in quarantine_roots.json MUST fail closed WITHOUT overwriting!
    roots_path.write_text("{corrupt", encoding="utf-8")
    assert _load_quarantine_roots_checked(roots_path) == ("invalid", [])
    listed_corrupt, failed_corrupt = _list_quarantine_roots_checked(state_root)
    assert failed_corrupt is True
    assert listed_corrupt == [state_root / "quarantine"]

    with pytest.raises(OSError) as exc_corrupt:
        _register_quarantine_root(state_root, q2)
    assert exc_corrupt.value.errno == errno.EIO
    assert roots_path.read_text(encoding="utf-8") == "{corrupt", (
        "Corrupt quarantine_roots.json MUST NOT be overwritten with [q2]!"
    )
    rec_corrupt = recover_quarantined_placeholders(state_root)
    prune_corrupt = prune_quarantined_placeholders(state_root, min_age_seconds=0.0)
    assert rec_corrupt["errors"] >= 1
    assert prune_corrupt["errors"] >= 1

    # 2. Invalid schema variants MUST also fail closed WITHOUT overwriting!
    for bad_payload in (
        {"roots": "bad"},
        {"roots": [123]},
        {"roots": ["relative/quarantine"]},
        {"roots": [f"{q1}\x00bad"]},
    ):
        bad_text = json.dumps(bad_payload)
        roots_path.write_text(bad_text, encoding="utf-8")
        assert _load_quarantine_roots_checked(roots_path) == ("invalid", [])
        with pytest.raises(OSError):
            _register_quarantine_root(state_root, q2)
        assert roots_path.read_text(encoding="utf-8") == bad_text, (
            f"Invalid schema {bad_payload!r} MUST NOT be overwritten!"
        )
        assert recover_quarantined_placeholders(state_root)["errors"] >= 1
        assert prune_quarantined_placeholders(state_root, min_age_seconds=0.0)["errors"] >= 1

    # 3. Transient PermissionError reading quarantine_roots.json MUST fail closed WITHOUT
    #    overwriting the valid on-disk registry!
    valid_q1_text = json.dumps({"roots": [str(q1)]}, sort_keys=True)
    roots_path.write_text(valid_q1_text, encoding="utf-8")
    roots_norm = os.path.normcase(str(roots_path))
    orig_read_text = Path.read_text

    def _perm_err_on_roots(self: Path, *args: object, **kwargs: object) -> str:
        if os.path.normcase(str(self)) == roots_norm:
            raise PermissionError(errno.EACCES, "Simulated unreadable quarantine_roots.json")
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_text", _perm_err_on_roots)
        assert _load_quarantine_roots_checked(roots_path) == ("error", [])
        with pytest.raises(OSError) as exc_unreadable:
            _register_quarantine_root(state_root, q2)
        assert exc_unreadable.value.errno == errno.EIO
        assert recover_quarantined_placeholders(state_root)["errors"] >= 1
        assert prune_quarantined_placeholders(state_root, min_age_seconds=0.0)["errors"] >= 1

    # On-disk registry MUST still contain q1 intact after the transient read error clears.
    assert roots_path.read_text(encoding="utf-8") == valid_q1_text

    # 4. Once restored/readable with [q1], registering q2 retains BOTH q1 and q2!
    _register_quarantine_root(state_root, q2)
    status_final, roots_final = _load_quarantine_roots_checked(roots_path)
    assert status_final == "ok"
    assert roots_final == [str(q1), str(q2)]
    listed_final, failed_final = _list_quarantine_roots_checked(state_root)
    assert failed_final is False
    assert q1 in listed_final and q2 in listed_final
    assert recover_quarantined_placeholders(state_root)["errors"] == 0
    assert prune_quarantined_placeholders(state_root, min_age_seconds=0.0)["errors"] == 0


def test_p11_1_strict_lease_and_manifest_schema_rejects_malformed_fields_without_mutation(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "p11_1_ws"
    ws.mkdir()

    # 1. Malformed lease entries MUST reject the entire lease state (never normalize to leases=[]),
    #    and sweep/recovery MUST perform zero mutation on both the directory and state JSON.
    bad_lease_cases: dict[str, list[object]] = {
        "mixed_junk": [["not-a-pid", "bad"], [1], None],
        "bool_pid": [[True, "tok"]],
        "zero_pid": [[0, "tok"]],
        "negative_pid": [[-7, "tok"]],
        "empty_token": [[999_999_999, ""]],
        "non_str_token": [[999_999_999, None]],
        "nul_token": [[999_999_999, "bad\x00tok"]],
        "valid_plus_malformed": [[999_999_999, "valid-dead"], ["not-a-pid", "bad"]],
        "extra_tuple_item": [[999_999_999, "tok", "extra"]],
    }
    for name, bad_leases in bad_lease_cases.items():
        st_dir = tmp_path / f"st_p11_1_lease_{name}"
        target = (ws / f".codex_lease_{name}").resolve()
        target.mkdir()
        target_id = _query_dir_identity(target)
        assert target_id is not None

        _, state_path = _placeholder_state_files(st_dir, target)
        state_payload: dict[str, object] = {
            "path": str(target),
            "managed": True,
            "identity": target_id,
            "leases": bad_leases,
            "forbidden_roots": [str(ws.resolve())],
        }
        _atomic_write_json_durable(state_path, state_payload)
        bytes_before = state_path.read_bytes()

        assert _load_single_placeholder_state(state_path) is None, (
            f"Lease case {name!r} MUST be rejected instead of normalized to leases=[]!"
        )
        _sweep_stale_placeholder_states(st_dir)
        assert target.is_dir(), f"Lease case {name!r}: sweep MUST NOT remove target dir!"
        assert state_path.read_bytes() == bytes_before, (
            f"Lease case {name!r}: sweep MUST NOT mutate or delete malformed state JSON!"
        )

    # 2. Malformed manifest fields (present wrong-typed phase, pid, timestamps, error) MUST be
    #    rejected as ("invalid", None) and cause zero mutation in recovery and pruning.
    bad_manifest_cases: dict[str, dict[str, object]] = {
        "phase_int": {"phase": 123},
        "phase_none": {"phase": None},
        "phase_empty": {"phase": ""},
        "phase_bool": {"phase": True},
        "phase_unknown": {"phase": "bogus_phase"},
        "pid_str": {"phase": "pending_claim", "pid": "not-an-integer"},
        "pid_none": {"phase": "pending_claim", "pid": None},
        "pid_bool": {"phase": "pending_claim", "pid": True},
        "pid_float": {"phase": "pending_claim", "pid": 1.5},
        "pid_zero": {"phase": "pending_claim", "pid": 0},
        "pid_negative": {"phase": "pending_claim", "pid": -42},
        "created_at_str": {"phase": "verified_quarantined", "created_at": "yesterday"},
        "created_at_bool": {"phase": "verified_quarantined", "created_at": True},
        "created_at_none": {"phase": "verified_quarantined", "created_at": None},
        "verified_at_str": {"phase": "verified_quarantined", "verified_at": "bad"},
        "updated_at_bool": {"phase": "rollback_failed", "updated_at": False},
        "error_int": {"phase": "rollback_failed", "error": 404},
        "error_empty": {"phase": "rollback_failed", "error": ""},
        "error_none": {"phase": "rollback_failed", "error": None},
    }
    for name, overrides in bad_manifest_cases.items():
        st_dir = tmp_path / f"st_p11_1_man_{name}"
        qdir = _prepare_quarantine_dir(st_dir / "quarantine")
        qentry = qdir / f"reap-{name}"
        qentry.mkdir()
        qentry_id = _query_dir_identity(qentry)
        assert qentry_id is not None

        orig_path = (ws / f".codex_man_{name}").resolve()
        manifest_path = qdir / f"reap-{name}.json"
        _, state_path = _placeholder_state_files(st_dir, orig_path)
        _atomic_write_json_durable(
            state_path,
            {
                "path": str(orig_path),
                "managed": True,
                "identity": qentry_id,
                "leases": [[999_999_999, f"dead-{name}"]],
                "forbidden_roots": [str(ws.resolve())],
                "pending_claim": {
                    "quarantine_path": str(qentry),
                    "manifest_path": str(manifest_path),
                },
            },
        )
        state_bytes_before = state_path.read_bytes()

        manifest_payload: dict[str, object] = {
            "original_path": str(orig_path),
            "quarantine_path": str(qentry),
            "identity": qentry_id,
        }
        manifest_payload.update(overrides)
        _write_quarantine_manifest(manifest_path, manifest_payload)
        manifest_bytes_before = manifest_path.read_bytes()

        assert _load_quarantine_manifest_checked(manifest_path) == ("invalid", None), (
            f"Manifest case {name!r} MUST be rejected as invalid!"
        )

        rec = recover_quarantined_placeholders(st_dir)
        assert rec["errors"] >= 1, f"Manifest case {name!r}: recovery expected errors>=1, got {rec}"
        assert rec["scanned"] == 0
        assert rec["promoted"] == 0
        assert rec["disposed"] == 0
        assert rec["cleaned_stale_pending"] == 0
        assert rec["retained_quarantined"] == 0

        pr = prune_quarantined_placeholders(
            st_dir,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert pr["errors"] >= 1, f"Manifest case {name!r}: prune expected errors>=1, got {pr}"
        assert pr["scanned"] == 0
        assert pr["pruned"] == 0

        assert qentry.is_dir(), f"Manifest case {name!r}: qentry MUST remain untouched!"
        assert manifest_path.read_bytes() == manifest_bytes_before
        assert state_path.read_bytes() == state_bytes_before

    # Non-finite JSON timestamps (NaN / Infinity accepted by Python json.loads) MUST be rejected.
    st_nan = tmp_path / "st_p11_1_man_nan"
    qdir_nan = _prepare_quarantine_dir(st_nan / "quarantine")
    qentry_nan = qdir_nan / "reap-nan"
    qentry_nan.mkdir()
    nan_id = _query_dir_identity(qentry_nan)
    assert nan_id is not None
    man_nan = qdir_nan / "reap-nan.json"
    man_nan.write_text(
        (
            '{"phase":"verified_quarantined","original_path":'
            + json.dumps(str((ws / ".codex_nan").resolve()))
            + ',"quarantine_path":'
            + json.dumps(str(qentry_nan))
            + ',"identity":'
            + json.dumps(nan_id)
            + ',"created_at":NaN}'
        ),
        encoding="utf-8",
    )
    assert _load_quarantine_manifest_checked(man_nan) == ("invalid", None)

    # 3. Absent optional fields (phase, pid, timestamps, error) remain backward-compatible.
    st_compat = tmp_path / "st_p11_1_compat"
    qdir_compat = _prepare_quarantine_dir(st_compat / "quarantine")
    qentry_compat = qdir_compat / "reap-compat"
    qentry_compat.mkdir()
    compat_id = _query_dir_identity(qentry_compat)
    assert compat_id is not None
    man_compat = qdir_compat / "reap-compat.json"
    _write_quarantine_manifest(
        man_compat,
        {
            "original_path": str((ws / ".codex_compat").resolve()),
            "quarantine_path": str(qentry_compat),
            "identity": compat_id,
        },
    )
    compat_status, compat_loaded = _load_quarantine_manifest_checked(man_compat)
    assert compat_status == "ok"
    assert compat_loaded is not None
    assert compat_loaded["phase"] == "verified_quarantined"
    assert "pid" not in compat_loaded
    assert "created_at" not in compat_loaded


def test_p11_2_manifest_unlink_errors_report_errors_preserve_pending_claim_and_allow_rediscovery(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p11_2_ws"
    ws.mkdir()
    orig_unlink = Path.unlink

    # 1. Recovery stale pending_claim cleanup: PermissionError on manifest.unlink() MUST increment
    #    errors, NOT increment cleaned_stale_pending, and MUST keep pending_claim in lease state.
    st_rec = tmp_path / "st_p11_2_rec"
    qdir_rec = _prepare_quarantine_dir(st_rec / "quarantine")
    orig_rec = (ws / ".codex_rec").resolve()
    orig_rec.mkdir()
    orig_rec_id = _query_dir_identity(orig_rec)
    assert orig_rec_id is not None
    qentry_rec = qdir_rec / "reap-rec-stale"
    man_rec = qdir_rec / "reap-rec-stale.json"
    _, state_rec_path = _placeholder_state_files(st_rec, orig_rec)
    _atomic_write_json_durable(
        state_rec_path,
        {
            "path": str(orig_rec),
            "managed": True,
            "identity": orig_rec_id,
            "leases": [[999_999_999, "dead-rec"]],
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry_rec),
                "manifest_path": str(man_rec),
            },
        },
    )
    _write_quarantine_manifest(
        man_rec,
        {
            "phase": "pending_claim",
            "original_path": str(orig_rec),
            "quarantine_path": str(qentry_rec),
            "identity": orig_rec_id,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )

    man_rec_norm = os.path.normcase(str(man_rec))

    def _fail_rec_unlink(self: Path, missing_ok: bool = False) -> None:
        if os.path.normcase(str(self)) == man_rec_norm:
            raise PermissionError(errno.EACCES, "Simulated manifest unlink denied", str(self))
        orig_unlink(self, missing_ok=missing_ok)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _fail_rec_unlink)
        rep_rec_fail = recover_quarantined_placeholders(st_rec)

    assert rep_rec_fail["cleaned_stale_pending"] == 0
    assert rep_rec_fail["errors"] == 1
    assert man_rec.is_file(), "Manifest MUST still exist after PermissionError"
    saved_rec_after_fail = _load_single_placeholder_state(state_rec_path)
    assert saved_rec_after_fail is not None
    assert "pending_claim" in saved_rec_after_fail, (
        "pending_claim MUST NOT be cleared when manifest unlink failed!"
    )

    # Once unlink error clears, the next recovery run cleanly removes manifest and pending_claim.
    rep_rec_ok = recover_quarantined_placeholders(st_rec)
    assert rep_rec_ok["cleaned_stale_pending"] == 1
    assert rep_rec_ok["errors"] == 0
    assert not man_rec.exists()
    saved_rec_after_ok = _load_single_placeholder_state(state_rec_path)
    assert saved_rec_after_ok is not None
    assert "pending_claim" not in saved_rec_after_ok

    # 2. FileNotFoundError during manifest.unlink() MUST be treated as already removed (success).
    st_enoent = tmp_path / "st_p11_2_enoent"
    qdir_enoent = _prepare_quarantine_dir(st_enoent / "quarantine")
    orig_enoent = (ws / ".codex_enoent").resolve()
    orig_enoent.mkdir()
    orig_enoent_id = _query_dir_identity(orig_enoent)
    assert orig_enoent_id is not None
    qentry_enoent = qdir_enoent / "reap-enoent"
    man_enoent = qdir_enoent / "reap-enoent.json"
    _, state_enoent_path = _placeholder_state_files(st_enoent, orig_enoent)
    _atomic_write_json_durable(
        state_enoent_path,
        {
            "path": str(orig_enoent),
            "managed": True,
            "identity": orig_enoent_id,
            "leases": [[999_999_999, "dead-enoent"]],
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry_enoent),
                "manifest_path": str(man_enoent),
            },
        },
    )
    _write_quarantine_manifest(
        man_enoent,
        {
            "phase": "pending_claim",
            "original_path": str(orig_enoent),
            "quarantine_path": str(qentry_enoent),
            "identity": orig_enoent_id,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )
    man_enoent_norm = os.path.normcase(str(man_enoent))

    def _enoent_unlink(self: Path, missing_ok: bool = False) -> None:
        if os.path.normcase(str(self)) == man_enoent_norm:
            orig_unlink(self, missing_ok=True)
            raise FileNotFoundError(errno.ENOENT, "Already unlinked concurrently", str(self))
        orig_unlink(self, missing_ok=missing_ok)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _enoent_unlink)
        rep_enoent = recover_quarantined_placeholders(st_enoent)

    assert rep_enoent["cleaned_stale_pending"] == 1
    assert rep_enoent["errors"] == 0
    saved_enoent = _load_single_placeholder_state(state_enoent_path)
    assert saved_enoent is not None
    assert "pending_claim" not in saved_enoent

    # 3. Pruning entry-deleted / manifest-retained partial progress (both POSIX and Windows):
    #    entry is deleted, manifest unlink raises PermissionError -> pruned=0, errors=1,
    #    manifest and pending_claim retained; next run rediscovers stale manifest and succeeds.
    st_pr = tmp_path / "st_p11_2_prune"
    qdir_pr = _prepare_quarantine_dir(st_pr / "quarantine")
    qentry_pr = qdir_pr / "reap-prune-partial"
    qentry_pr.mkdir()
    qentry_pr_id = _query_dir_identity(qentry_pr)
    assert qentry_pr_id is not None
    orig_pr = (ws / ".codex_prune").resolve()
    man_pr = qdir_pr / "reap-prune-partial.json"
    _, state_pr_path = _placeholder_state_files(st_pr, orig_pr)
    _atomic_write_json_durable(
        state_pr_path,
        {
            "path": str(orig_pr),
            "managed": True,
            "identity": qentry_pr_id,
            "leases": [],
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {
                "quarantine_path": str(qentry_pr),
                "manifest_path": str(man_pr),
            },
        },
    )
    _write_quarantine_manifest(
        man_pr,
        {
            "phase": "verified_quarantined",
            "original_path": str(orig_pr),
            "quarantine_path": str(qentry_pr),
            "identity": qentry_pr_id,
            "pid": 999_999_999,
            "created_at": 1.0,
            "verified_at": 1.0,
        },
    )
    man_pr_norm = os.path.normcase(str(man_pr))

    def _fail_pr_unlink(self: Path, missing_ok: bool = False) -> None:
        if os.path.normcase(str(self)) == man_pr_norm:
            raise PermissionError(errno.EACCES, "Simulated prune manifest unlink denied", str(self))
        orig_unlink(self, missing_ok=missing_ok)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _fail_pr_unlink)
        rep_pr_fail = prune_quarantined_placeholders(
            st_pr,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )

    assert not qentry_pr.exists(), "Quarantine entry should have been removed (partial progress)"
    assert man_pr.is_file(), "Manifest MUST remain after unlink PermissionError"
    assert rep_pr_fail["pruned"] == 0, "Partial progress MUST NOT be reported as clean pruned=1"
    assert rep_pr_fail["errors"] == 1
    saved_pr_fail = _load_single_placeholder_state(state_pr_path)
    assert saved_pr_fail is not None
    assert "pending_claim" in saved_pr_fail

    # Next prune run rediscovers the retained manifest whose entry is already gone and cleans up.
    rep_pr_retry = prune_quarantined_placeholders(
        st_pr,
        min_age_seconds=0.0,
        allow_posix_rmdir=True,
    )
    assert rep_pr_retry["pruned"] == 1
    assert rep_pr_retry["errors"] == 0
    assert not man_pr.exists()
    saved_pr_retry = _load_single_placeholder_state(state_pr_path)
    assert saved_pr_retry is not None
    assert "pending_claim" not in saved_pr_retry

    # 4. On Windows, verified_quarantined recovery disposal MUST also fail cleanly on unlink error
    #    and succeed on rediscovery without clearing pending_claim prematurely.
    if os.name == "nt":
        st_win = tmp_path / "st_p11_2_win_rec"
        qdir_win = _prepare_quarantine_dir(st_win / "quarantine")
        qentry_win = qdir_win / "reap-win-disp"
        qentry_win.mkdir()
        qentry_win_id = _query_dir_identity(qentry_win)
        assert qentry_win_id is not None
        orig_win = (ws / ".codex_win_disp").resolve()
        man_win = qdir_win / "reap-win-disp.json"
        _, state_win_path = _placeholder_state_files(st_win, orig_win)
        _atomic_write_json_durable(
            state_win_path,
            {
                "path": str(orig_win),
                "managed": True,
                "identity": qentry_win_id,
                "leases": [],
                "forbidden_roots": [str(ws.resolve())],
                "pending_claim": {
                    "quarantine_path": str(qentry_win),
                    "manifest_path": str(man_win),
                },
            },
        )
        _write_quarantine_manifest(
            man_win,
            {
                "phase": "verified_quarantined",
                "original_path": str(orig_win),
                "quarantine_path": str(qentry_win),
                "identity": qentry_win_id,
                "pid": 999_999_999,
                "created_at": 1.0,
                "verified_at": 1.0,
            },
        )
        man_win_norm = os.path.normcase(str(man_win))

        def _fail_win_unlink(self: Path, missing_ok: bool = False) -> None:
            if os.path.normcase(str(self)) == man_win_norm:
                raise PermissionError(errno.EACCES, "Simulated win recovery unlink", str(self))
            orig_unlink(self, missing_ok=missing_ok)

        with monkeypatch.context() as mp:
            mp.setattr(Path, "unlink", _fail_win_unlink)
            rep_win_fail = recover_quarantined_placeholders(st_win)

        assert not qentry_win.exists()
        assert man_win.is_file()
        assert rep_win_fail["disposed"] == 0
        assert rep_win_fail["errors"] == 1
        saved_win_fail = _load_single_placeholder_state(state_win_path)
        assert saved_win_fail is not None
        assert "pending_claim" in saved_win_fail

        rep_win_retry = recover_quarantined_placeholders(st_win)
        assert rep_win_retry["disposed"] == 1
        assert rep_win_retry["errors"] == 0
        assert not man_win.exists()
        saved_win_retry = _load_single_placeholder_state(state_win_path)
        assert saved_win_retry is not None
        assert "pending_claim" not in saved_win_retry


def test_p12_1_oversized_timestamps_and_pids_rejected_without_overflow_or_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p12_1_ws"
    ws.mkdir()

    # 1. Oversized manifest timestamps (10**1000, -10**1000, and 10**5000 > int-str limit) MUST
    #    return ("invalid", None) without raising OverflowError/ValueError, with errors>=1 and 0
    #    mutation in recovery and pruning.
    ts_raw_values = {
        "pos_overflow": "1" + "0" * 1000,
        "neg_overflow": "-1" + "0" * 1000,
        "exceeds_str_digits": "9" * 5000,
    }
    for ts_key in ("created_at", "verified_at", "updated_at"):
        for tag, raw_num in ts_raw_values.items():
            st_dir = tmp_path / f"st_p12_1_{ts_key}_{tag}"
            qdir = _prepare_quarantine_dir(st_dir / "quarantine")
            qentry = qdir / f"reap-{ts_key}-{tag}"
            qentry.mkdir()
            qid = _query_dir_identity(qentry)
            assert qid is not None
            orig_p = (ws / f".codex_{ts_key}_{tag}").resolve()
            mpath = qdir / f"reap-{ts_key}-{tag}.json"
            raw_json = (
                '{"phase":"verified_quarantined","original_path":'
                + json.dumps(str(orig_p))
                + ',"quarantine_path":'
                + json.dumps(str(qentry))
                + ',"identity":'
                + json.dumps(qid)
                + f',"{ts_key}":{raw_num}'
                + "}"
            )
            mpath.write_text(raw_json, encoding="utf-8")
            mbytes = mpath.read_bytes()

            assert _load_quarantine_manifest_checked(mpath) == ("invalid", None)
            rec = recover_quarantined_placeholders(st_dir)
            pr = prune_quarantined_placeholders(
                st_dir,
                min_age_seconds=0.0,
                allow_posix_rmdir=True,
            )
            assert rec["errors"] >= 1 and rec["scanned"] == 0
            assert pr["errors"] >= 1 and pr["scanned"] == 0 and pr["pruned"] == 0
            assert qentry.is_dir()
            assert mpath.read_bytes() == mbytes

    # 2. Oversized manifest PIDs MUST be rejected before liveness (errors>=1, zero mutation).
    for tag, raw_pid in (
        ("above_i32", str(0x8000_0000)),
        ("u64_overflow", str(10**20)),
        ("huge_int", "1" + "0" * 1000),
    ):
        st_dir = tmp_path / f"st_p12_1_mpid_{tag}"
        qdir = _prepare_quarantine_dir(st_dir / "quarantine")
        qentry = qdir / f"reap-mpid-{tag}"
        qentry.mkdir()
        qid = _query_dir_identity(qentry)
        assert qid is not None
        orig_p = (ws / f".codex_mpid_{tag}").resolve()
        mpath = qdir / f"reap-mpid-{tag}.json"
        mpath.write_text(
            (
                '{"phase":"pending_claim","original_path":'
                + json.dumps(str(orig_p))
                + ',"quarantine_path":'
                + json.dumps(str(qentry))
                + ',"identity":'
                + json.dumps(qid)
                + f',"pid":{raw_pid}'
                + "}"
            ),
            encoding="utf-8",
        )
        mbytes = mpath.read_bytes()
        assert _load_quarantine_manifest_checked(mpath) == ("invalid", None)
        rec = recover_quarantined_placeholders(st_dir)
        assert rec["errors"] >= 1 and rec["scanned"] == 0
        assert qentry.is_dir() and mpath.read_bytes() == mbytes

    # 3. Oversized lease PIDs MUST reject entire lease state and leave target/state untouched.
    for tag, bad_pid in (
        ("above_i32", 0x8000_0000),
        ("u64_overflow", 10**20),
        ("huge_int", 10**1000),
    ):
        st_dir = tmp_path / f"st_p12_1_lpid_{tag}"
        target = (ws / f".codex_lpid_{tag}").resolve()
        target.mkdir()
        tid = _query_dir_identity(target)
        assert tid is not None
        _, state_path = _placeholder_state_files(st_dir, target)
        _atomic_write_json_durable(
            state_path,
            {
                "path": str(target),
                "managed": True,
                "identity": tid,
                "leases": [[bad_pid, "oversized-lease"]],
                "forbidden_roots": [str(ws.resolve())],
            },
        )
        sbytes = state_path.read_bytes()
        assert _load_single_placeholder_state(state_path) is None
        _sweep_stale_placeholder_states(st_dir)
        assert target.is_dir()
        assert state_path.read_bytes() == sbytes

    # 4. Oversized atomic temp-file PIDs MUST NOT crash or be treated as dead.
    assert _parse_atomic_temp_pid(".state." + "9" * 5000 + ".deadbeef.tmp") is None
    assert _parse_atomic_temp_pid(f".state.{0x8000_0000}.deadbeef.tmp") is None

    # 5. Defensive _is_pid_alive: out-of-range / OverflowError MUST NEVER be classified as dead.
    assert _is_pid_alive(0x8000_0000) is True
    assert _is_pid_alive(10**30) is True
    if sys.platform != "win32":
        with monkeypatch.context() as mp:
            mp.setattr(os, "kill", lambda _pid, _sig: (_ for _ in ()).throw(OverflowError("big")))
            assert _is_pid_alive(999_999_999) is True


def test_p12_2_save_single_placeholder_state_validates_whole_state_before_write_or_unlink(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "p12_2_ws"
    ws.mkdir()
    target = (ws / ".codex_p12_2").resolve()
    target.mkdir()
    tid = _query_dir_identity(target)
    assert tid is not None
    st_dir = tmp_path / "st_p12_2"
    _, state_path = _placeholder_state_files(st_dir, target)

    valid_state: dict[str, object] = {
        "path": str(target),
        "managed": True,
        "identity": tid,
        "leases": [[1, "valid"]],
        "forbidden_roots": [str(ws.resolve())],
    }
    _save_single_placeholder_state(state_path, valid_state)
    valid_bytes = state_path.read_bytes()
    assert _load_single_placeholder_state(state_path) is not None

    bad_states: list[tuple[str, dict[str, object], bool]] = [
        ("bool_pid_lease", {**valid_state, "leases": [[True, "invalid"]]}, False),
        ("str_pid_lease", {**valid_state, "leases": [["not-a-pid", "bad"]]}, False),
        ("oversized_pid_lease", {**valid_state, "leases": [[0x8000_0000, "big"]]}, False),
        ("empty_token_lease", {**valid_state, "leases": [[1, ""]]}, False),
        ("short_tuple_lease", {**valid_state, "leases": [[1]]}, False),
        ("none_entry_lease", {**valid_state, "leases": [None]}, False),
        (
            "empty_leases_with_bad_roots_must_not_unlink",
            {**valid_state, "leases": [], "forbidden_roots": ["relative/bad"]},
            False,
        ),
        (
            "empty_leases_with_relative_path_must_not_unlink",
            {**valid_state, "leases": [], "path": "relative/path"},
            False,
        ),
        ("bad_managed_type", {**valid_state, "managed": "yes"}, True),
        ("negative_identity", {**valid_state, "identity": [-1, 2]}, True),
        (
            "bad_pending_claim",
            {**valid_state, "pending_claim": {"quarantine_path": "", "manifest_path": ""}},
            True,
        ),
        ("bad_wildcard", {**valid_state, "wildcard_writable": "true"}, True),
        ("bad_graveyards", {**valid_state, "quarantined_graveyards": [123]}, True),
        ("bad_last_graveyard", {**valid_state, "last_graveyard": ""}, True),
    ]
    for name, bad_payload, allow_empty in bad_states:
        with pytest.raises(OSError) as exc_info:
            _save_single_placeholder_state(
                state_path,
                bad_payload,
                allow_empty_leases=allow_empty,
            )
        assert exc_info.value.errno == errno.EINVAL, f"Case {name!r}: expected EINVAL"
        assert state_path.is_file(), f"Case {name!r}: valid state file MUST NOT be unlinked!"
        assert state_path.read_bytes() == valid_bytes, (
            f"Case {name!r}: valid state bytes MUST be preserved!"
        )
        assert _load_single_placeholder_state(state_path) is not None


def test_p12_3_two_fault_manifest_removal_all_sites_converge_without_phantom_graveyards(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p12_3_ws"
    ws.mkdir()
    orig_unlink = Path.unlink
    orig_fsync_dir = sandbox_mod._fsync_directory_durable

    # 0. Direct unit check of 3-way ManifestRemoveStatus return values.
    qdir_unit = _prepare_quarantine_dir(tmp_path / "p12_3_unit_q")
    m_missing = qdir_unit / "missing.json"
    assert _remove_quarantine_manifest_checked(m_missing) == "removed"

    m_unlink_err = qdir_unit / "unlink_err.json"
    m_unlink_err.write_text("{}", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(
            Path,
            "unlink",
            lambda self, missing_ok=False: (_ for _ in ()).throw(
                PermissionError(errno.EACCES, "denied", str(self))
            )
            if os.path.normcase(str(self)) == os.path.normcase(str(m_unlink_err))
            else orig_unlink(self, missing_ok=missing_ok),
        )
        assert _remove_quarantine_manifest_checked(m_unlink_err) == "unlink_error"
    assert m_unlink_err.is_file()

    m_fsync_err = qdir_unit / "fsync_err.json"
    m_fsync_err.write_text("{}", encoding="utf-8")
    with monkeypatch.context() as mp:
        mp.setattr(
            sandbox_mod,
            "_fsync_directory_durable",
            lambda d: (_ for _ in ()).throw(OSError(errno.EIO, "fsync boom", str(d)))
            if os.path.normcase(str(d)) == os.path.normcase(str(qdir_unit))
            else orig_fsync_dir(d),
        )
        assert _remove_quarantine_manifest_checked(m_fsync_err) == "fsync_error"
    assert not m_fsync_err.exists()

    def _assert_no_phantom_graveyards(state_path: Path) -> None:
        if not state_path.is_file():
            return
        loaded = _load_single_placeholder_state(state_path)
        assert loaded is not None
        assert "pending_claim" not in loaded
        assert "quarantined_graveyards" not in loaded
        assert "last_graveyard" not in loaded

    def _inject_qdir_fault(
        mp: pytest.MonkeyPatch,
        fault: str,
        target_manifest: Path,
        target_qdir: Path,
    ) -> None:
        if fault == "unlink_error":
            m_norm = os.path.normcase(str(target_manifest))

            def _fail_unlink(self: Path, missing_ok: bool = False) -> None:
                if os.path.normcase(str(self)) == m_norm:
                    raise PermissionError(errno.EACCES, "unlink denied", str(self))
                orig_unlink(self, missing_ok=missing_ok)

            mp.setattr(Path, "unlink", _fail_unlink)
        else:
            q_norm = os.path.normcase(str(target_qdir))

            def _fail_fsync(directory: Path) -> None:
                if os.path.normcase(str(directory)) == q_norm:
                    raise OSError(errno.EIO, "qdir fsync failed", str(directory))
                orig_fsync_dir(directory)

            mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_fsync)

    # Site 1: _clear_unused_pending_claim (pre-claim FileNotFoundError AND EXDEV).
    for fault in ("unlink_error", "fsync_error"):
        # 1a. Pre-claim FileNotFoundError during _rename_noreplace.
        st_s1a = tmp_path / f"st_p12_3_s1a_{fault}"
        qdir_s1a = _prepare_quarantine_dir(st_s1a / "quarantine")
        orig_s1a = (ws / f".codex_s1a_{fault}").resolve()
        orig_s1a.mkdir()
        id_s1a = _query_dir_identity(orig_s1a)
        assert id_s1a is not None
        _, sp_s1a = _placeholder_state_files(st_s1a, orig_s1a)
        state_s1a: dict[str, object] = {
            "path": str(orig_s1a),
            "managed": True,
            "identity": id_s1a,
            "leases": [[999_999_999, f"dead-s1a-{fault}"]],
            "forbidden_roots": [str(ws.resolve())],
        }
        _save_single_placeholder_state(sp_s1a, state_s1a)
        seen_manifest: list[Path] = []

        def _vanish_hook(
            mpath: Path,
            _qentry: Path,
            _orig: Path = orig_s1a,
            _seen: list[Path] = seen_manifest,
        ) -> None:
            _seen.append(mpath)
            _orig.rmdir()

        q_norm = os.path.normcase(str(qdir_s1a))
        with monkeypatch.context() as mp:
            if fault == "unlink_error":
                mp.setattr(
                    Path,
                    "unlink",
                    lambda self, missing_ok=False, _qn=q_norm: (_ for _ in ()).throw(
                        PermissionError(errno.EACCES, "unlink denied", str(self))
                    )
                    if os.path.normcase(str(self.parent)) == _qn and self.suffix == ".json"
                    else orig_unlink(self, missing_ok=missing_ok),
                )
            else:
                fsync_calls = [0]

                def _fail_second_qdir_fsync(
                    directory: Path,
                    _qn: str = q_norm,
                    _calls: list[int] = fsync_calls,
                ) -> None:
                    if os.path.normcase(str(directory)) == _qn:
                        _calls[0] += 1
                        if _calls[0] >= 2:
                            raise OSError(errno.EIO, "post-unlink fsync failed", str(directory))
                    orig_fsync_dir(directory)

                mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_second_qdir_fsync)

            res_s1a = _try_remove_managed_placeholder_posix_claim(
                orig_s1a,
                id_s1a,
                state=state_s1a,
                state_root=st_s1a,
                state_path=sp_s1a,
                quarantine_dir=qdir_s1a,
                forbidden_roots=[ws.resolve()],
                _after_write_ahead_hook=_vanish_hook,
            )

        assert res_s1a == "error"
        assert len(seen_manifest) == 1
        if fault == "unlink_error":
            assert seen_manifest[0].is_file()
            assert "pending_claim" in state_s1a
        else:
            assert not seen_manifest[0].exists()
            assert "pending_claim" not in state_s1a
            _sweep_stale_placeholder_states(st_s1a)
            _assert_no_phantom_graveyards(sp_s1a)

        # 1b. EXDEV unused-claim cleanup + subsequent retry convergence.
        st_s1b = tmp_path / f"st_p12_3_s1b_{fault}"
        qdir_s1b = _prepare_quarantine_dir(st_s1b / "quarantine")
        orig_s1b = (ws / f".codex_s1b_{fault}").resolve()
        orig_s1b.mkdir()
        id_s1b = _query_dir_identity(orig_s1b)
        assert id_s1b is not None
        _, sp_s1b = _placeholder_state_files(st_s1b, orig_s1b)
        state_s1b: dict[str, object] = {
            "path": str(orig_s1b),
            "managed": True,
            "identity": id_s1b,
            "leases": [[999_999_999, f"dead-s1b-{fault}"]],
            "forbidden_roots": [str(ws.resolve())],
        }
        _save_single_placeholder_state(sp_s1b, state_s1b)
        q_norm_b = os.path.normcase(str(qdir_s1b))
        with monkeypatch.context() as mp:
            mp.setattr(
                sandbox_mod,
                "_rename_noreplace",
                lambda *_args, **_kwargs: (_ for _ in ()).throw(
                    OSError(errno.EXDEV, "cross-device")
                ),
            )
            if fault == "unlink_error":
                mp.setattr(
                    Path,
                    "unlink",
                    lambda self, missing_ok=False, _qn=q_norm_b: (_ for _ in ()).throw(
                        PermissionError(errno.EACCES, "unlink denied", str(self))
                    )
                    if os.path.normcase(str(self.parent)) == _qn and self.suffix == ".json"
                    else orig_unlink(self, missing_ok=missing_ok),
                )
            else:
                fsync_calls_b = [0]

                def _fail_second_b(
                    directory: Path,
                    _qn: str = q_norm_b,
                    _calls: list[int] = fsync_calls_b,
                ) -> None:
                    if os.path.normcase(str(directory)) == _qn:
                        _calls[0] += 1
                        if _calls[0] >= 2:
                            raise OSError(errno.EIO, "post-unlink fsync failed", str(directory))
                    orig_fsync_dir(directory)

                mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_second_b)

            res_s1b = _try_remove_managed_placeholder_posix_claim(
                orig_s1b,
                id_s1b,
                state=state_s1b,
                state_root=st_s1b,
                state_path=sp_s1b,
                quarantine_dir=qdir_s1b,
                forbidden_roots=[ws.resolve()],
            )

        assert res_s1b == "error"
        assert orig_s1b.is_dir()
        if fault == "unlink_error":
            retained_manifests = list(qdir_s1b.glob("*.json"))
            assert len(retained_manifests) == 1
            assert "pending_claim" in state_s1b
            # Simulate process exit so restart recovery reconciles the retained manifest.
            m_data = json.loads(retained_manifests[0].read_text(encoding="utf-8"))
            m_data["pid"] = 999_999_999
            _write_quarantine_manifest(retained_manifests[0], m_data)
            rec_s1b = recover_quarantined_placeholders(st_s1b)
            assert rec_s1b["cleaned_stale_pending"] == 1 and rec_s1b["errors"] == 0
            _assert_no_phantom_graveyards(sp_s1b)
        else:
            assert not list(qdir_s1b.glob("*.json"))
            assert "pending_claim" not in state_s1b
            loaded_s1b = _load_single_placeholder_state(sp_s1b)
            assert loaded_s1b is not None and "pending_claim" not in loaded_s1b
            # Full sweep converges cleanly without phantom graveyards!
            _sweep_stale_placeholder_states(st_s1b)
            _assert_no_phantom_graveyards(sp_s1b)

    # Site 2: recover_quarantined_placeholders stale pending_claim (pre-claim crash).
    for fault in ("unlink_error", "fsync_error"):
        st_s2 = tmp_path / f"st_p12_3_s2_{fault}"
        qdir_s2 = _prepare_quarantine_dir(st_s2 / "quarantine")
        orig_s2 = (ws / f".codex_s2_{fault}").resolve()
        orig_s2.mkdir()
        id_s2 = _query_dir_identity(orig_s2)
        assert id_s2 is not None
        qentry_s2 = qdir_s2 / f"reap-s2-{fault}"
        man_s2 = qdir_s2 / f"reap-s2-{fault}.json"
        _, sp_s2 = _placeholder_state_files(st_s2, orig_s2)
        _save_single_placeholder_state(
            sp_s2,
            {
                "path": str(orig_s2),
                "managed": True,
                "identity": id_s2,
                "leases": [[999_999_999, f"dead-s2-{fault}"]],
                "forbidden_roots": [str(ws.resolve())],
                "pending_claim": {
                    "quarantine_path": str(qentry_s2),
                    "manifest_path": str(man_s2),
                },
            },
        )
        _write_quarantine_manifest(
            man_s2,
            {
                "phase": "pending_claim",
                "original_path": str(orig_s2),
                "quarantine_path": str(qentry_s2),
                "identity": id_s2,
                "pid": 999_999_999,
                "created_at": 1.0,
            },
        )
        with monkeypatch.context() as mp:
            _inject_qdir_fault(mp, fault, man_s2, qdir_s2)
            rep1 = recover_quarantined_placeholders(st_s2)
        assert rep1["cleaned_stale_pending"] == 0 and rep1["errors"] == 1
        if fault == "unlink_error":
            assert man_s2.is_file()
            st_after1 = _load_single_placeholder_state(sp_s2)
            assert st_after1 is not None and "pending_claim" in st_after1
            rep2 = recover_quarantined_placeholders(st_s2)
            assert rep2["cleaned_stale_pending"] == 1 and rep2["errors"] == 0
            assert not man_s2.exists()
            _assert_no_phantom_graveyards(sp_s2)
        else:
            assert not man_s2.exists()
            _assert_no_phantom_graveyards(sp_s2)
            rep2 = recover_quarantined_placeholders(st_s2)
            assert rep2["scanned"] == 1 and rep2["cleaned_stale_pending"] == 1
            assert rep2["errors"] == 0
            rep3 = recover_quarantined_placeholders(st_s2)
            assert rep3["scanned"] == 0 and rep3["cleaned_stale_pending"] == 0
            assert rep3["errors"] == 0
            _sweep_stale_placeholder_states(st_s2)
            _assert_no_phantom_graveyards(sp_s2)

    # Sites 3 & 4 (Windows recovery) + Site 5 (Windows prune) OR Sites 6 & 7 (POSIX prune):
    # Test both entry-present (rmdir / Win32 delete) and entry-missing (FileNotFoundError) paths!
    for entry_present in (True, False):
        for fault in ("unlink_error", "fsync_error"):
            tag = f"pr_{'present' if entry_present else 'missing'}_{fault}"
            st_pr = tmp_path / f"st_p12_3_{tag}"
            qdir_pr = _prepare_quarantine_dir(st_pr / "quarantine")
            qentry_pr = qdir_pr / f"reap-{tag}"
            qentry_pr.mkdir()
            id_pr = _query_dir_identity(qentry_pr)
            assert id_pr is not None
            if not entry_present:
                qentry_pr.rmdir()
            orig_pr = (ws / f".codex_{tag}").resolve()
            man_pr = qdir_pr / f"reap-{tag}.json"
            _, sp_pr = _placeholder_state_files(st_pr, orig_pr)
            _save_single_placeholder_state(
                sp_pr,
                {
                    "path": str(orig_pr),
                    "managed": True,
                    "identity": id_pr,
                    "leases": [],
                    "forbidden_roots": [str(ws.resolve())],
                    "pending_claim": {
                        "quarantine_path": str(qentry_pr),
                        "manifest_path": str(man_pr),
                    },
                },
                allow_empty_leases=True,
            )
            _write_quarantine_manifest(
                man_pr,
                {
                    "phase": "verified_quarantined",
                    "original_path": str(orig_pr),
                    "quarantine_path": str(qentry_pr),
                    "identity": id_pr,
                    "pid": 999_999_999,
                    "created_at": 1.0,
                    "verified_at": 1.0,
                },
            )
            with monkeypatch.context() as mp:
                _inject_qdir_fault(mp, fault, man_pr, qdir_pr)
                rep1 = prune_quarantined_placeholders(
                    st_pr,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
            assert not qentry_pr.exists()
            assert rep1["pruned"] == 0 and rep1["errors"] == 1
            if fault == "unlink_error":
                assert man_pr.is_file()
                st_a1 = _load_single_placeholder_state(sp_pr)
                assert st_a1 is not None and "pending_claim" in st_a1
                rep2 = prune_quarantined_placeholders(
                    st_pr,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
                assert rep2["pruned"] == 1 and rep2["errors"] == 0
                assert not man_pr.exists()
                _assert_no_phantom_graveyards(sp_pr)
            else:
                assert not man_pr.exists()
                _assert_no_phantom_graveyards(sp_pr)
                rep2 = prune_quarantined_placeholders(
                    st_pr,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
                assert rep2["scanned"] == 1 and rep2["pruned"] == 1 and rep2["errors"] == 0
                rep3 = prune_quarantined_placeholders(
                    st_pr,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
                assert rep3["scanned"] == 0 and rep3["pruned"] == 0 and rep3["errors"] == 0
                _sweep_stale_placeholder_states(st_pr)
                _assert_no_phantom_graveyards(sp_pr)

    # Sites 3 & 4 (Windows recovery: pending_claim -> verified_quarantined -> disposed,
    # and verified_quarantined -> disposed).
    if os.name == "nt":
        for init_phase in ("pending_claim", "verified_quarantined"):
            for fault in ("unlink_error", "fsync_error"):
                tag = f"winrec_{init_phase}_{fault}"
                st_w = tmp_path / f"st_p12_3_{tag}"
                qdir_w = _prepare_quarantine_dir(st_w / "quarantine")
                qentry_w = qdir_w / f"reap-{tag}"
                qentry_w.mkdir()
                id_w = _query_dir_identity(qentry_w)
                assert id_w is not None
                orig_w = (ws / f".codex_{tag}").resolve()
                man_w = qdir_w / f"reap-{tag}.json"
                _, sp_w = _placeholder_state_files(st_w, orig_w)
                _save_single_placeholder_state(
                    sp_w,
                    {
                        "path": str(orig_w),
                        "managed": True,
                        "identity": id_w,
                        "leases": [],
                        "forbidden_roots": [str(ws.resolve())],
                        "pending_claim": {
                            "quarantine_path": str(qentry_w),
                            "manifest_path": str(man_w),
                        },
                    },
                    allow_empty_leases=True,
                )
                _write_quarantine_manifest(
                    man_w,
                    {
                        "phase": init_phase,
                        "original_path": str(orig_w),
                        "quarantine_path": str(qentry_w),
                        "identity": id_w,
                        "pid": 999_999_999,
                        "created_at": 1.0,
                        **(
                            {"verified_at": 1.0}
                            if init_phase == "verified_quarantined"
                            else {}
                        ),
                    },
                )
                with monkeypatch.context() as mp:
                    if fault == "fsync_error" and init_phase == "pending_claim":
                        q_norm_w = os.path.normcase(str(qdir_w))
                        w_calls = [0]

                        def _fail_after_promote(
                            directory: Path,
                            _qn: str = q_norm_w,
                            _calls: list[int] = w_calls,
                        ) -> None:
                            if os.path.normcase(str(directory)) == _qn:
                                _calls[0] += 1
                                if _calls[0] >= 2:
                                    raise OSError(errno.EIO, "post-unlink fsync", str(directory))
                            orig_fsync_dir(directory)

                        mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_after_promote)
                    else:
                        _inject_qdir_fault(mp, fault, man_w, qdir_w)
                    rep1 = recover_quarantined_placeholders(st_w)

                assert not qentry_w.exists()
                assert rep1["disposed"] == 0 and rep1["errors"] == 1
                if fault == "unlink_error":
                    assert man_w.is_file()
                    st_a1 = _load_single_placeholder_state(sp_w)
                    assert st_a1 is not None and "pending_claim" in st_a1
                    rep2 = recover_quarantined_placeholders(st_w)
                    assert rep2["disposed"] == 1 and rep2["errors"] == 0
                    assert not man_w.exists()
                    _assert_no_phantom_graveyards(sp_w)
                else:
                    assert not man_w.exists()
                    _assert_no_phantom_graveyards(sp_w)
                    rep2 = recover_quarantined_placeholders(st_w)
                    assert rep2["scanned"] == 1 and rep2["disposed"] == 1 and rep2["errors"] == 0
                    rep3 = recover_quarantined_placeholders(st_w)
                    assert rep3["scanned"] == 0 and rep3["disposed"] == 0 and rep3["errors"] == 0
                    _sweep_stale_placeholder_states(st_w)
                    _assert_no_phantom_graveyards(sp_w)


def test_p13_1_pending_disposal_tracking_converges_after_state_save_and_compound_faults(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p13_1_ws"
    ws.mkdir()
    orig_save_state = sandbox_mod._save_single_placeholder_state
    orig_fsync_dir = sandbox_mod._fsync_directory_durable

    def _assert_clean_state_no_phantom(state_path: Path, st_dir: Path) -> None:
        assert not (st_dir / "pending_disposals.state").exists()
        if not state_path.is_file():
            return
        loaded = _load_single_placeholder_state(state_path)
        assert loaded is not None
        assert "pending_claim" not in loaded
        assert "quarantined_graveyards" not in loaded
        assert "last_graveyard" not in loaded

    def _inject_state_fault(
        mp: pytest.MonkeyPatch,
        mode: str,
        target_state_path: Path,
        target_state_root: Path,
        *,
        skip_initial_fsyncs: int = 0,
    ) -> None:
        sp_norm = os.path.normcase(str(target_state_path))
        sr_norm = os.path.normcase(str(target_state_root))
        if mode == "pre_replace":

            def _fail_clear_save(
                state_path: Path,
                state: dict[str, object] | None,
                *,
                allow_empty_leases: bool = False,
            ) -> None:
                if (
                    os.path.normcase(str(state_path)) == sp_norm
                    and state is not None
                    and "pending_claim" not in state
                ):
                    raise OSError(
                        errno.EIO,
                        "Simulated pre-replace state save EIO",
                        str(state_path),
                    )
                orig_save_state(state_path, state, allow_empty_leases=allow_empty_leases)

            mp.setattr(sandbox_mod, "_save_single_placeholder_state", _fail_clear_save)
        else:
            seen = [0]

            def _fail_post_replace_state_dir_fsync(directory: Path) -> None:
                if os.path.normcase(str(directory)) == sr_norm:
                    seen[0] += 1
                    if seen[0] > skip_initial_fsyncs:
                        raise OSError(
                            errno.EIO,
                            "Simulated post-replace state dir fsync EIO",
                            str(directory),
                        )
                orig_fsync_dir(directory)

            mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_post_replace_state_dir_fsync)

    # Site 1: _clear_unused_pending_claim (both pre-claim FileNotFoundError and EXDEV) under
    # pre-replace EIO and post-replace state-dir-fsync EIO: verify ZERO in-memory/on-disk
    # divergence, standalone retry convergence, and zero phantom graveyards.
    for trigger in ("enoent", "exdev"):
        for fault_mode in ("pre_replace", "post_replace_fsync"):
            tag = f"s1_{trigger}_{fault_mode}"
            st_dir = tmp_path / f"st_p13_1_{tag}"
            qdir = _prepare_quarantine_dir(st_dir / "quarantine")
            orig_p = (ws / f".codex_{tag}").resolve()
            orig_p.mkdir()
            oid = _query_dir_identity(orig_p)
            assert oid is not None
            _, sp = _placeholder_state_files(st_dir, orig_p)
            caller_state: dict[str, object] = {
                "path": str(orig_p),
                "managed": True,
                "identity": oid,
                "leases": [[999_999_999, f"dead-{tag}"]],
                "forbidden_roots": [str(ws.resolve())],
            }
            _save_single_placeholder_state(sp, caller_state)

            def _vanish(_mp: Path, _qe: Path, _orig: Path = orig_p) -> None:
                _orig.rmdir()

            with monkeypatch.context() as mp:
                if trigger == "exdev":
                    mp.setattr(
                        sandbox_mod,
                        "_rename_noreplace",
                        lambda *_a, **_kw: (_ for _ in ()).throw(
                            OSError(errno.EXDEV, "cross-device")
                        ),
                    )
                # Write-ahead saves state (1 state_root fsync) + _upsert_pending_disposal (1 more)
                # -> post-replace state-clear fsync is the 3rd state_root fsync!
                _inject_state_fault(mp, fault_mode, sp, st_dir, skip_initial_fsyncs=2)
                res = _try_remove_managed_placeholder_posix_claim(
                    orig_p,
                    oid,
                    state=caller_state,
                    state_root=st_dir,
                    state_path=sp,
                    quarantine_dir=qdir,
                    forbidden_roots=[ws.resolve()],
                    _after_write_ahead_hook=_vanish if trigger == "enoent" else None,
                )

            assert res == "error", f"{tag}: expected 'error', got {res!r}"
            assert not list(qdir.glob("*.json")), f"{tag}: manifest should already be unlinked"
            assert (st_dir / "pending_disposals.state").is_file()
            disk_after1 = _load_single_placeholder_state(sp)
            assert disk_after1 is not None
            # Crucial P13-1 invariant: caller-owned in-memory dict MUST match on-disk state!
            assert ("pending_claim" in caller_state) == ("pending_claim" in disk_after1), (
                f"{tag}: in-memory/on-disk divergence!"
            )
            if fault_mode == "pre_replace":
                assert "pending_claim" in caller_state
                assert "pending_claim" in disk_after1
            else:
                assert "pending_claim" not in caller_state
                assert "pending_claim" not in disk_after1

            # Standalone recovery retry converges cleanly and removes pending_disposals.state.
            rep_retry = recover_quarantined_placeholders(st_dir)
            assert rep_retry["scanned"] == 1
            assert rep_retry["cleaned_stale_pending"] == 1
            assert rep_retry["errors"] == 0
            _assert_clean_state_no_phantom(sp, st_dir)
            _sweep_stale_placeholder_states(st_dir)
            _assert_clean_state_no_phantom(sp, st_dir)

    # Site 2: recover_quarantined_placeholders stale pending_claim (pre-claim crash).
    for fault_mode in ("pre_replace", "post_replace_fsync"):
        tag = f"s2_{fault_mode}"
        st_dir = tmp_path / f"st_p13_1_{tag}"
        qdir = _prepare_quarantine_dir(st_dir / "quarantine")
        orig_p = (ws / f".codex_{tag}").resolve()
        orig_p.mkdir()
        oid = _query_dir_identity(orig_p)
        assert oid is not None
        qentry = qdir / f"reap-{tag}"
        man = qdir / f"reap-{tag}.json"
        _, sp = _placeholder_state_files(st_dir, orig_p)
        _save_single_placeholder_state(
            sp,
            {
                "path": str(orig_p),
                "managed": True,
                "identity": oid,
                "leases": [[999_999_999, f"dead-{tag}"]],
                "forbidden_roots": [str(ws.resolve())],
                "pending_claim": {"quarantine_path": str(qentry), "manifest_path": str(man)},
            },
        )
        _write_quarantine_manifest(
            man,
            {
                "phase": "pending_claim",
                "original_path": str(orig_p),
                "quarantine_path": str(qentry),
                "identity": oid,
                "pid": 999_999_999,
                "created_at": 1.0,
            },
        )
        with monkeypatch.context() as mp:
            # 1st state_root fsync = _upsert_pending_disposal; 2nd = state save post-replace!
            _inject_state_fault(mp, fault_mode, sp, st_dir, skip_initial_fsyncs=1)
            rep1 = recover_quarantined_placeholders(st_dir)
        assert rep1["cleaned_stale_pending"] == 0 and rep1["errors"] >= 1
        assert not man.exists()
        assert (st_dir / "pending_disposals.state").is_file()

        rep2 = recover_quarantined_placeholders(st_dir)
        assert rep2["scanned"] == 1 and rep2["cleaned_stale_pending"] == 1 and rep2["errors"] == 0
        _assert_clean_state_no_phantom(sp, st_dir)
        rep3 = recover_quarantined_placeholders(st_dir)
        assert rep3["scanned"] == 0 and rep3["cleaned_stale_pending"] == 0 and rep3["errors"] == 0
        _sweep_stale_placeholder_states(st_dir)
        _assert_clean_state_no_phantom(sp, st_dir)

    # Sites 5/6/7: prune_quarantined_placeholders (entry present & entry missing) under BOTH
    # pre-replace EIO (exact Linux reproducer) and post-replace state-dir-fsync EIO!
    for entry_present in (True, False):
        for fault_mode in ("pre_replace", "post_replace_fsync"):
            tag = f"pr_{'present' if entry_present else 'missing'}_{fault_mode}"
            st_dir = tmp_path / f"st_p13_1_{tag}"
            qdir = _prepare_quarantine_dir(st_dir / "quarantine")
            qentry = qdir / f"reap-{tag}"
            qentry.mkdir()
            qid = _query_dir_identity(qentry)
            assert qid is not None
            if not entry_present:
                qentry.rmdir()
            orig_p = (ws / f".codex_{tag}").resolve()
            man = qdir / f"reap-{tag}.json"
            _, sp = _placeholder_state_files(st_dir, orig_p)
            _save_single_placeholder_state(
                sp,
                {
                    "path": str(orig_p),
                    "managed": True,
                    "identity": qid,
                    "leases": [],
                    "forbidden_roots": [str(ws.resolve())],
                    "pending_claim": {"quarantine_path": str(qentry), "manifest_path": str(man)},
                },
                allow_empty_leases=True,
            )
            _write_quarantine_manifest(
                man,
                {
                    "phase": "verified_quarantined",
                    "original_path": str(orig_p),
                    "quarantine_path": str(qentry),
                    "identity": qid,
                    "pid": 999_999_999,
                    "created_at": 1.0,
                    "verified_at": 1.0,
                },
            )
            with monkeypatch.context() as mp:
                _inject_state_fault(mp, fault_mode, sp, st_dir, skip_initial_fsyncs=1)
                rep1 = prune_quarantined_placeholders(
                    st_dir,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
            assert rep1["scanned"] == 1 and rep1["pruned"] == 0 and rep1["errors"] >= 1
            assert not qentry.exists() and not man.exists()
            assert (st_dir / "pending_disposals.state").is_file()

            rep2 = prune_quarantined_placeholders(
                st_dir,
                min_age_seconds=0.0,
                allow_posix_rmdir=True,
            )
            assert rep2["scanned"] == 1 and rep2["pruned"] == 1 and rep2["errors"] == 0
            _assert_clean_state_no_phantom(sp, st_dir)
            rep3 = prune_quarantined_placeholders(
                st_dir,
                min_age_seconds=0.0,
                allow_posix_rmdir=True,
            )
            assert rep3["scanned"] == 0 and rep3["pruned"] == 0 and rep3["errors"] == 0
            _sweep_stale_placeholder_states(st_dir)
            _assert_clean_state_no_phantom(sp, st_dir)

    # Sites 3 & 4 (Windows recovery): compound fault (post-unlink qdir fsync EIO + EACCES save)
    # AND post-replace state-dir-fsync EIO!
    if os.name == "nt":
        for init_phase in ("pending_claim", "verified_quarantined"):
            for fault_mode in ("compound_qdir_and_eacces", "post_replace_fsync"):
                tag = f"winrec_{init_phase}_{fault_mode}"
                st_dir = tmp_path / f"st_p13_1_{tag}"
                qdir = _prepare_quarantine_dir(st_dir / "quarantine")
                qentry = qdir / f"reap-{tag}"
                qentry.mkdir()
                qid = _query_dir_identity(qentry)
                assert qid is not None
                orig_p = (ws / f".codex_{tag}").resolve()
                man = qdir / f"reap-{tag}.json"
                _, sp = _placeholder_state_files(st_dir, orig_p)
                _save_single_placeholder_state(
                    sp,
                    {
                        "path": str(orig_p),
                        "managed": True,
                        "identity": qid,
                        "leases": [],
                        "forbidden_roots": [str(ws.resolve())],
                        "pending_claim": {
                            "quarantine_path": str(qentry),
                            "manifest_path": str(man),
                        },
                    },
                    allow_empty_leases=True,
                )
                _write_quarantine_manifest(
                    man,
                    {
                        "phase": init_phase,
                        "original_path": str(orig_p),
                        "quarantine_path": str(qentry),
                        "identity": qid,
                        "pid": 999_999_999,
                        "created_at": 1.0,
                        **({"verified_at": 1.0} if init_phase == "verified_quarantined" else {}),
                    },
                )
                with monkeypatch.context() as mp:
                    if fault_mode == "compound_qdir_and_eacces":
                        q_norm = os.path.normcase(str(qdir))
                        sp_norm = os.path.normcase(str(sp))
                        q_calls = [0]
                        skip_q = 1 if init_phase == "pending_claim" else 0

                        def _fail_qdir(
                            directory: Path,
                            _qn: str = q_norm,
                            _qc: list[int] = q_calls,
                            _sq: int = skip_q,
                        ) -> None:
                            if os.path.normcase(str(directory)) == _qn:
                                _qc[0] += 1
                                if _qc[0] > _sq:
                                    raise OSError(errno.EIO, "compound qdir fsync", str(directory))
                            orig_fsync_dir(directory)

                        def _fail_state_eacces(
                            state_path: Path,
                            state: dict[str, object] | None,
                            *,
                            allow_empty_leases: bool = False,
                            _sn: str = sp_norm,
                        ) -> None:
                            if (
                                os.path.normcase(str(state_path)) == _sn
                                and state is not None
                                and "pending_claim" not in state
                            ):
                                raise PermissionError(errno.EACCES, "state save denied")
                            orig_save_state(
                                state_path,
                                state,
                                allow_empty_leases=allow_empty_leases,
                            )

                        mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_qdir)
                        mp.setattr(
                            sandbox_mod,
                            "_save_single_placeholder_state",
                            _fail_state_eacces,
                        )
                    else:
                        _inject_state_fault(
                            mp,
                            "post_replace_fsync",
                            sp,
                            st_dir,
                            skip_initial_fsyncs=1,
                        )
                    rep1 = recover_quarantined_placeholders(st_dir)

                assert not qentry.exists() and not man.exists()
                assert rep1["disposed"] == 0 and rep1["errors"] >= 1
                assert (st_dir / "pending_disposals.state").is_file()

                rep2 = recover_quarantined_placeholders(st_dir)
                assert rep2["scanned"] == 1 and rep2["disposed"] == 1 and rep2["errors"] == 0
                _assert_clean_state_no_phantom(sp, st_dir)
                rep3 = recover_quarantined_placeholders(st_dir)
                assert rep3["scanned"] == 0 and rep3["disposed"] == 0 and rep3["errors"] == 0
                _sweep_stale_placeholder_states(st_dir)
                _assert_clean_state_no_phantom(sp, st_dir)

    # Corrupt pending_disposals.state MUST fail closed without being overwritten.
    st_corrupt = tmp_path / "st_p13_1_corrupt_disp"
    st_corrupt.mkdir()
    disp_corrupt = st_corrupt / "pending_disposals.state"
    disp_corrupt.write_text("{corrupt", encoding="utf-8")
    assert recover_quarantined_placeholders(st_corrupt)["errors"] >= 1
    assert prune_quarantined_placeholders(st_corrupt, min_age_seconds=0.0)["errors"] >= 1
    assert disp_corrupt.read_text(encoding="utf-8") == "{corrupt"


def test_p13_2_enoent_manifest_unlink_flushes_parent_directory_and_reports_fsync_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p13_2_ws"
    ws.mkdir()
    orig_unlink = Path.unlink
    orig_fsync_dir = sandbox_mod._fsync_directory_durable

    # 1. Direct helper: FileNotFoundError MUST STILL invoke _fsync_directory_durable(parent)!
    qdir = _prepare_quarantine_dir(tmp_path / "p13_2_qdir")
    missing_man = qdir / "already_gone.json"
    fsync_calls: list[Path] = []

    def _spy_fsync(directory: Path) -> None:
        fsync_calls.append(directory)
        orig_fsync_dir(directory)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_fsync_directory_durable", _spy_fsync)
        assert _remove_quarantine_manifest_checked(missing_man) == "removed"
    assert len(fsync_calls) == 1
    assert os.path.normcase(str(fsync_calls[0])) == os.path.normcase(str(qdir))

    # 2. Direct helper: FileNotFoundError + parent dir flush failure MUST return "fsync_error"!
    fail_calls: list[Path] = []

    def _fail_fsync(directory: Path) -> None:
        fail_calls.append(directory)
        raise OSError(errno.EIO, "ENOENT flush failed", str(directory))

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_fsync)
        assert _remove_quarantine_manifest_checked(missing_man) == "fsync_error"
    assert len(fail_calls) == 1

    # 3. End-to-end recovery: concurrent ENOENT on manifest.unlink() + qdir flush failure ->
    #    errors=1, cleaned_stale_pending=0 on Run 1; clean retry convergence on Run 2!
    st_rec = tmp_path / "st_p13_2_rec"
    qdir_rec = _prepare_quarantine_dir(st_rec / "quarantine")
    orig_rec = (ws / ".codex_p13_2").resolve()
    orig_rec.mkdir()
    oid_rec = _query_dir_identity(orig_rec)
    assert oid_rec is not None
    qentry_rec = qdir_rec / "reap-p13-2"
    man_rec = qdir_rec / "reap-p13-2.json"
    _, sp_rec = _placeholder_state_files(st_rec, orig_rec)
    _save_single_placeholder_state(
        sp_rec,
        {
            "path": str(orig_rec),
            "managed": True,
            "identity": oid_rec,
            "leases": [[999_999_999, "dead-p13-2"]],
            "forbidden_roots": [str(ws.resolve())],
            "pending_claim": {"quarantine_path": str(qentry_rec), "manifest_path": str(man_rec)},
        },
    )
    _write_quarantine_manifest(
        man_rec,
        {
            "phase": "pending_claim",
            "original_path": str(orig_rec),
            "quarantine_path": str(qentry_rec),
            "identity": oid_rec,
            "pid": 999_999_999,
            "created_at": 1.0,
        },
    )
    man_norm = os.path.normcase(str(man_rec))
    qdir_norm = os.path.normcase(str(qdir_rec))

    def _enoent_unlink(self: Path, missing_ok: bool = False) -> None:
        if os.path.normcase(str(self)) == man_norm:
            orig_unlink(self, missing_ok=True)
            raise FileNotFoundError(errno.ENOENT, "concurrently unlinked", str(self))
        orig_unlink(self, missing_ok=missing_ok)

    def _fail_qdir_flush(directory: Path) -> None:
        if os.path.normcase(str(directory)) == qdir_norm:
            raise OSError(errno.EIO, "dir flush failed after ENOENT", str(directory))
        orig_fsync_dir(directory)

    with monkeypatch.context() as mp:
        mp.setattr(Path, "unlink", _enoent_unlink)
        mp.setattr(sandbox_mod, "_fsync_directory_durable", _fail_qdir_flush)
        rep1 = recover_quarantined_placeholders(st_rec)

    assert rep1["cleaned_stale_pending"] == 0 and rep1["errors"] == 1
    assert not man_rec.exists()
    assert (st_rec / "pending_disposals.state").is_file()
    saved1 = _load_single_placeholder_state(sp_rec)
    assert saved1 is not None and "pending_claim" not in saved1

    rep2 = recover_quarantined_placeholders(st_rec)
    assert rep2["scanned"] == 1 and rep2["cleaned_stale_pending"] == 1 and rep2["errors"] == 0
    assert not (st_rec / "pending_disposals.state").exists()


def test_p13_3_orphaned_malformed_lease_states_surface_warnings_and_errors_without_mutation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    ws = tmp_path / "p13_3_ws"
    ws.mkdir()

    # Checked loader distinguishes missing / invalid / error cleanly.
    missing_path = tmp_path / "does_not_exist.json"
    assert _load_single_placeholder_state_checked(missing_path) == ("missing", None)

    for tag, raw_content in (
        (
            "oversized_pid",
            lambda t, tid: json.dumps(
                {
                    "path": str(t),
                    "managed": True,
                    "identity": tid,
                    "leases": [[0x8000_0000, "oversized"]],
                    "forbidden_roots": [str(ws.resolve())],
                }
            ),
        ),
        (
            "malformed_lease_entry",
            lambda t, tid: json.dumps(
                {
                    "path": str(t),
                    "managed": True,
                    "identity": tid,
                    "leases": [["not-a-pid", "bad"]],
                    "forbidden_roots": [str(ws.resolve())],
                }
            ),
        ),
        ("corrupt_json", lambda _t, _tid: "{corrupt"),
    ):
        st_dir = tmp_path / f"st_p13_3_{tag}"
        st_dir.mkdir()
        target = (ws / f".codex_p13_3_{tag}").resolve()
        target.mkdir()
        tid = _query_dir_identity(target)
        assert tid is not None
        _, sp = _placeholder_state_files(st_dir, target)
        sp.write_text(raw_content(target, tid), encoding="utf-8")
        bytes_before = sp.read_bytes()

        assert _load_single_placeholder_state_checked(sp) == ("invalid", None)

        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="codex_core.sandbox"):
            rec = recover_quarantined_placeholders(st_dir)
        assert rec["errors"] >= 1, f"{tag}: recovery must report orphaned malformed state"
        assert any(sp.name in r.getMessage() for r in caplog.records)

        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="codex_core.sandbox"):
            pr = prune_quarantined_placeholders(st_dir, min_age_seconds=0.0)
        assert pr["errors"] >= 1, f"{tag}: pruning must report orphaned malformed state"
        assert any(sp.name in r.getMessage() for r in caplog.records)

        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="codex_core.sandbox"):
            _sweep_stale_placeholder_states(st_dir)
        assert any(sp.name in r.getMessage() for r in caplog.records)
        assert target.is_dir(), f"{tag}: target directory MUST NOT be removed"
        assert sp.read_bytes() == bytes_before, f"{tag}: state bytes MUST NOT be mutated"

    # Transient read PermissionError -> ("error", None) distinct from ("invalid", None).
    st_err = tmp_path / "st_p13_3_perm"
    st_err.mkdir()
    target_err = (ws / ".codex_p13_3_perm").resolve()
    target_err.mkdir()
    tid_err = _query_dir_identity(target_err)
    assert tid_err is not None
    _, sp_err = _placeholder_state_files(st_err, target_err)
    _save_single_placeholder_state(
        sp_err,
        {
            "path": str(target_err),
            "managed": True,
            "identity": tid_err,
            "leases": [[999_999_999, "dead"]],
            "forbidden_roots": [str(ws.resolve())],
        },
    )
    sp_err_norm = os.path.normcase(str(sp_err))
    orig_read_text = Path.read_text

    def _deny_read(self: Path, *args: object, **kwargs: object) -> str:
        if os.path.normcase(str(self)) == sp_err_norm:
            raise PermissionError(errno.EACCES, "unreadable state")
        return orig_read_text(self, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as mp:
        mp.setattr(Path, "read_text", _deny_read)
        assert _load_single_placeholder_state_checked(sp_err) == ("error", None)
        assert recover_quarantined_placeholders(st_err)["errors"] >= 1
        assert prune_quarantined_placeholders(st_err, min_age_seconds=0.0)["errors"] >= 1


def test_p14_1_concurrent_pending_disposal_retries_count_single_winner_and_never_resurrect(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p14_1_ws"
    ws.mkdir()
    orig_clear = sandbox_mod._clear_disposed_pending_claim

    def _seed_pending_disposal(
        name: str,
        *,
        kind: str,
    ) -> tuple[Path, Path, Path, Path]:
        st_dir = tmp_path / f"st_p14_1_{name}"
        qdir = _prepare_quarantine_dir(st_dir / "quarantine")
        qentry = qdir / f"reap-{name}"
        man = qdir / f"reap-{name}.json"
        orig_p = (ws / f".codex_{name}").resolve()
        orig_p.mkdir()
        oid = _query_dir_identity(orig_p)
        assert oid is not None
        if kind == "pruned":
            orig_p.rmdir()
        _, sp = _placeholder_state_files(st_dir, orig_p)
        _save_single_placeholder_state(
            sp,
            {
                "path": str(orig_p),
                "managed": True,
                "identity": oid,
                "leases": [],
                "forbidden_roots": [str(ws.resolve())],
                "pending_claim": {"quarantine_path": str(qentry), "manifest_path": str(man)},
            },
            allow_empty_leases=True,
        )
        rec = _make_pending_disposal_record(
            orig_p,
            qentry,
            man,
            kind=kind,
            needs_state_dir_flush=True,
        )
        _upsert_pending_disposal(st_dir, rec)
        return (st_dir, sp, orig_p, man)

    # 1. Two concurrent threads retrying ONE durable "pruned" disposal record MUST count total
    #    pruned==1 and scanned==1 (atomic completion winner, zero double-counting).
    st_pr, sp_pr, _, _ = _seed_pending_disposal("prune_race", kind="pruned")
    barrier_pr = threading.Barrier(2, timeout=10.0)

    def _barrier_clear_pr(*args: Any, **kwargs: Any) -> bool:
        barrier_pr.wait()
        return orig_clear(*args, **kwargs)

    reports_pr: list[dict[str, int]] = []
    errors_pr: list[BaseException] = []

    def _run_prune_worker() -> None:
        try:
            reports_pr.append(
                prune_quarantined_placeholders(
                    st_pr,
                    min_age_seconds=0.0,
                    allow_posix_rmdir=True,
                )
            )
        except BaseException as exc:  # pragma: no cover
            errors_pr.append(exc)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_clear_disposed_pending_claim", _barrier_clear_pr)
        t1 = threading.Thread(target=_run_prune_worker)
        t2 = threading.Thread(target=_run_prune_worker)
        t1.start()
        t2.start()
        t1.join(timeout=15.0)
        t2.join(timeout=15.0)

    assert not errors_pr
    assert len(reports_pr) == 2
    assert sum(r["pruned"] for r in reports_pr) == 1, f"Double-counted pruned: {reports_pr}"
    assert sum(r["scanned"] for r in reports_pr) == 1, f"Double-counted scanned: {reports_pr}"
    assert sum(r["errors"] for r in reports_pr) == 0
    assert not (st_pr / "pending_disposals.state").exists()
    loaded_pr = _load_single_placeholder_state(sp_pr)
    assert loaded_pr is not None and "pending_claim" not in loaded_pr

    # 2. Same atomic single-winner guarantee for concurrent recovery retries.
    st_rec, sp_rec, _, _ = _seed_pending_disposal("recover_race", kind="cleaned_stale_pending")
    barrier_rec = threading.Barrier(2, timeout=10.0)

    def _barrier_clear_rec(*args: Any, **kwargs: Any) -> bool:
        barrier_rec.wait()
        return orig_clear(*args, **kwargs)

    reports_rec: list[dict[str, int]] = []

    def _run_recover_worker() -> None:
        reports_rec.append(recover_quarantined_placeholders(st_rec))

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_clear_disposed_pending_claim", _barrier_clear_rec)
        t1 = threading.Thread(target=_run_recover_worker)
        t2 = threading.Thread(target=_run_recover_worker)
        t1.start()
        t2.start()
        t1.join(timeout=15.0)
        t2.join(timeout=15.0)

    assert len(reports_rec) == 2
    assert sum(r["cleaned_stale_pending"] for r in reports_rec) == 1
    assert sum(r["scanned"] for r in reports_rec) == 1
    assert sum(r["errors"] for r in reports_rec) == 0
    assert not (st_rec / "pending_disposals.state").exists()
    loaded_rec = _load_single_placeholder_state(sp_rec)
    assert loaded_rec is not None and "pending_claim" not in loaded_rec

    # 3. Concurrent retry where BOTH threads fail -> tracking preserved, subsequent retry succeeds!
    st_both_fail, sp_bf, _, _ = _seed_pending_disposal("both_fail", kind="pruned")
    barrier_bf = threading.Barrier(2, timeout=10.0)

    def _both_fail_clear(*_args: Any, **_kwargs: Any) -> bool:
        barrier_bf.wait()
        return False

    reports_bf: list[dict[str, int]] = []
    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_clear_disposed_pending_claim", _both_fail_clear)
        t1 = threading.Thread(
            target=lambda: reports_bf.append(
                prune_quarantined_placeholders(st_both_fail, min_age_seconds=0.0)
            )
        )
        t2 = threading.Thread(
            target=lambda: reports_bf.append(
                prune_quarantined_placeholders(st_both_fail, min_age_seconds=0.0)
            )
        )
        t1.start()
        t2.start()
        t1.join(timeout=15.0)
        t2.join(timeout=15.0)

    assert sum(r["pruned"] for r in reports_bf) == 0
    assert all(r["errors"] >= 1 for r in reports_bf)
    assert (st_both_fail / "pending_disposals.state").is_file()
    rep_after_bf = prune_quarantined_placeholders(st_both_fail, min_age_seconds=0.0)
    assert rep_after_bf["scanned"] == 1 and rep_after_bf["pruned"] == 1
    assert rep_after_bf["errors"] == 0
    assert not (st_both_fail / "pending_disposals.state").exists()
    loaded_bf = _load_single_placeholder_state(sp_bf)
    assert loaded_bf is not None and "pending_claim" not in loaded_bf

    # 4. Concurrent retry where Worker A fails AFTER Worker B already won and removed the record:
    #    Worker A MUST NOT resurrect the completed record in pending_disposals.state!
    st_res, _sp_res, _, _ = _seed_pending_disposal("no_resurrect", kind="pruned")
    barrier_nr = threading.Barrier(2, timeout=10.0)
    winner_done = threading.Event()
    worker_idx = [0]
    idx_lock = threading.Lock()

    def _one_wins_one_fails(*args: Any, **kwargs: Any) -> bool:
        with idx_lock:
            my_idx = worker_idx[0]
            worker_idx[0] += 1
        barrier_nr.wait()
        if my_idx == 0:
            res = orig_clear(*args, **kwargs)
            return res
        winner_done.wait(timeout=10.0)
        return False

    orig_complete_disp = sandbox_mod._complete_pending_disposal

    def _signal_after_complete(state_root: Path, manifest_path: Path) -> str:
        status = orig_complete_disp(state_root, manifest_path)
        if status in ("completed", "completed_flush_error"):
            winner_done.set()
        return status

    reports_nr: list[dict[str, int]] = []
    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_clear_disposed_pending_claim", _one_wins_one_fails)
        mp.setattr(sandbox_mod, "_complete_pending_disposal", _signal_after_complete)
        t1 = threading.Thread(
            target=lambda: reports_nr.append(
                prune_quarantined_placeholders(st_res, min_age_seconds=0.0)
            )
        )
        t2 = threading.Thread(
            target=lambda: reports_nr.append(
                prune_quarantined_placeholders(st_res, min_age_seconds=0.0)
            )
        )
        t1.start()
        t2.start()
        t1.join(timeout=15.0)
        t2.join(timeout=15.0)

    assert sum(r["pruned"] for r in reports_nr) == 1
    assert not (st_res / "pending_disposals.state").exists(), (
        "Failing concurrent retry MUST NOT resurrect an already-completed disposal record!"
    )
    steady_nr = prune_quarantined_placeholders(st_res, min_age_seconds=0.0)
    assert steady_nr["scanned"] == 0 and steady_nr["pruned"] == 0 and steady_nr["errors"] == 0


def test_p14_2_post_replace_write_ahead_and_readback_failure_reconciles_disk_and_retains_tracking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ws = tmp_path / "p14_2_ws"
    ws.mkdir()
    orig_save_state = sandbox_mod._save_single_placeholder_state
    orig_load_checked = sandbox_mod._load_single_placeholder_state_checked

    # 1. Exact 14th-review reproducer: write-ahead state save performs real atomic replace THEN
    #    raises EIO (post-replace failure), next checked readback fails ONCE, then unused-claim
    #    cleanup runs without further faults -> MUST reconcile disk state directly regardless of
    #    in-memory key absence so disk_pending==False, memory_pending==False, tracking==False.
    st1 = tmp_path / "st_p14_2_oneshot"
    qdir1 = _prepare_quarantine_dir(st1 / "quarantine")
    orig1 = (ws / ".codex_p14_2_oneshot").resolve()
    orig1.mkdir()
    oid1 = _query_dir_identity(orig1)
    assert oid1 is not None
    _, sp1 = _placeholder_state_files(st1, orig1)
    caller1: dict[str, object] = {
        "path": str(orig1),
        "managed": True,
        "identity": oid1,
        "leases": [[999_999_999, "dead-p14-2-oneshot"]],
        "forbidden_roots": [str(ws.resolve())],
    }
    _save_single_placeholder_state(sp1, caller1)

    sp1_norm = os.path.normcase(str(sp1))
    save_fired1 = [False]
    read_failed1 = [False]

    def _post_replace_write_ahead_eio1(
        state_path: Path,
        state: dict[str, object] | None,
        *,
        allow_empty_leases: bool = False,
    ) -> None:
        orig_save_state(state_path, state, allow_empty_leases=allow_empty_leases)
        if (
            not save_fired1[0]
            and os.path.normcase(str(state_path)) == sp1_norm
            and state is not None
            and "pending_claim" in state
        ):
            save_fired1[0] = True
            raise OSError(errno.EIO, "Post-replace write-ahead EIO", str(state_path))

    def _oneshot_read_err1(state_path: Path) -> tuple[str, dict[str, object] | None]:
        if (
            save_fired1[0]
            and not read_failed1[0]
            and os.path.normcase(str(state_path)) == sp1_norm
        ):
            read_failed1[0] = True
            return ("error", None)
        return orig_load_checked(state_path)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_save_single_placeholder_state", _post_replace_write_ahead_eio1)
        mp.setattr(sandbox_mod, "_load_single_placeholder_state_checked", _oneshot_read_err1)
        res1 = _try_remove_managed_placeholder_posix_claim(
            orig1,
            oid1,
            state=caller1,
            state_root=st1,
            state_path=sp1,
            quarantine_dir=qdir1,
            forbidden_roots=[ws.resolve()],
        )

    assert res1 == "error"
    assert save_fired1[0] and read_failed1[0]
    assert not list(qdir1.glob("*.json"))
    disk1 = _load_single_placeholder_state(sp1)
    assert disk1 is not None
    assert "pending_claim" not in disk1, "Disk pending_claim MUST be reconciled despite read fault!"
    assert "pending_claim" not in caller1
    assert not (st1 / "pending_disposals.state").exists()

    # 2. Persistent readback failure across BOTH write-ahead catch AND unused-claim cleanup:
    #    reconciliation cannot be proved -> MUST retain pending_disposals.state fail-closed so
    #    standalone recovery retry discovers and clears disk pending_claim cleanly!
    st2 = tmp_path / "st_p14_2_persist"
    qdir2 = _prepare_quarantine_dir(st2 / "quarantine")
    orig2 = (ws / ".codex_p14_2_persist").resolve()
    orig2.mkdir()
    oid2 = _query_dir_identity(orig2)
    assert oid2 is not None
    _, sp2 = _placeholder_state_files(st2, orig2)
    caller2: dict[str, object] = {
        "path": str(orig2),
        "managed": True,
        "identity": oid2,
        "leases": [[999_999_999, "dead-p14-2-persist"]],
        "forbidden_roots": [str(ws.resolve())],
    }
    _save_single_placeholder_state(sp2, caller2)

    sp2_norm = os.path.normcase(str(sp2))
    save_fired2 = [False]

    def _post_replace_write_ahead_eio2(
        state_path: Path,
        state: dict[str, object] | None,
        *,
        allow_empty_leases: bool = False,
    ) -> None:
        orig_save_state(state_path, state, allow_empty_leases=allow_empty_leases)
        if (
            not save_fired2[0]
            and os.path.normcase(str(state_path)) == sp2_norm
            and state is not None
            and "pending_claim" in state
        ):
            save_fired2[0] = True
            raise OSError(errno.EIO, "Post-replace write-ahead EIO", str(state_path))

    def _persistent_read_err2(state_path: Path) -> tuple[str, dict[str, object] | None]:
        if save_fired2[0] and os.path.normcase(str(state_path)) == sp2_norm:
            return ("error", None)
        return orig_load_checked(state_path)

    with monkeypatch.context() as mp:
        mp.setattr(sandbox_mod, "_save_single_placeholder_state", _post_replace_write_ahead_eio2)
        mp.setattr(sandbox_mod, "_load_single_placeholder_state_checked", _persistent_read_err2)
        res2 = _try_remove_managed_placeholder_posix_claim(
            orig2,
            oid2,
            state=caller2,
            state_root=st2,
            state_path=sp2,
            quarantine_dir=qdir2,
            forbidden_roots=[ws.resolve()],
        )

    assert res2 == "error"
    assert not list(qdir2.glob("*.json"))
    disk2_before_retry = _load_single_placeholder_state(sp2)
    assert disk2_before_retry is not None and "pending_claim" in disk2_before_retry
    assert (st2 / "pending_disposals.state").is_file(), (
        "Durable pending_disposals.state MUST be retained when state readback fails!"
    )

    # Standalone recovery retry (even if original_path disappeared externally!) clears disk
    # pending_claim cleanly without creating any phantom graveyard.
    orig2.rmdir()
    rep2 = recover_quarantined_placeholders(st2)
    assert rep2["scanned"] == 1 and rep2["cleaned_stale_pending"] == 1 and rep2["errors"] == 0
    assert not (st2 / "pending_disposals.state").exists()
    disk2_after = _load_single_placeholder_state(sp2)
    assert disk2_after is not None
    assert "pending_claim" not in disk2_after
    assert "quarantined_graveyards" not in disk2_after
    _sweep_stale_placeholder_states(st2)
    assert not sp2.exists()

    # 3. EXDEV unused-claim branch with post-replace clear EIO + failed readback:
    #    MUST retain pending_disposals.state and converge cleanly on standalone retry!
    st3 = tmp_path / "st_p14_2_exdev"
    qdir3 = _prepare_quarantine_dir(st3 / "quarantine")
    orig3 = (ws / ".codex_p14_2_exdev").resolve()
    orig3.mkdir()
    oid3 = _query_dir_identity(orig3)
    assert oid3 is not None
    _, sp3 = _placeholder_state_files(st3, orig3)
    caller3: dict[str, object] = {
        "path": str(orig3),
        "managed": True,
        "identity": oid3,
        "leases": [[999_999_999, "dead-p14-2-exdev"]],
        "forbidden_roots": [str(ws.resolve())],
    }
    _save_single_placeholder_state(sp3, caller3)
    sp3_norm = os.path.normcase(str(sp3))
    clear_fired3 = [False]

    def _post_replace_clear_eio3(
        state_path: Path,
        state: dict[str, object] | None,
        *,
        allow_empty_leases: bool = False,
    ) -> None:
        orig_save_state(state_path, state, allow_empty_leases=allow_empty_leases)
        if (
            not clear_fired3[0]
            and os.path.normcase(str(state_path)) == sp3_norm
            and state is not None
            and "pending_claim" not in state
        ):
            clear_fired3[0] = True
            raise OSError(errno.EIO, "Post-replace clear EIO", str(state_path))

    def _read_err_after_clear3(state_path: Path) -> tuple[str, dict[str, object] | None]:
        if clear_fired3[0] and os.path.normcase(str(state_path)) == sp3_norm:
            return ("error", None)
        return orig_load_checked(state_path)

    with monkeypatch.context() as mp:
        mp.setattr(
            sandbox_mod,
            "_rename_noreplace",
            lambda *_a, **_kw: (_ for _ in ()).throw(OSError(errno.EXDEV, "cross-device")),
        )
        mp.setattr(sandbox_mod, "_save_single_placeholder_state", _post_replace_clear_eio3)
        mp.setattr(sandbox_mod, "_load_single_placeholder_state_checked", _read_err_after_clear3)
        res3 = _try_remove_managed_placeholder_posix_claim(
            orig3,
            oid3,
            state=caller3,
            state_root=st3,
            state_path=sp3,
            quarantine_dir=qdir3,
            forbidden_roots=[ws.resolve()],
        )

    assert res3 == "error"
    assert clear_fired3[0]
    assert orig3.is_dir()
    assert not list(qdir3.glob("*.json"))
    assert (st3 / "pending_disposals.state").is_file()
    rep3 = recover_quarantined_placeholders(st3)
    assert rep3["scanned"] == 1 and rep3["cleaned_stale_pending"] == 1 and rep3["errors"] == 0
    assert not (st3 / "pending_disposals.state").exists()
    disk3_after = _load_single_placeholder_state(sp3)
    assert disk3_after is not None and "pending_claim" not in disk3_after
    assert "quarantined_graveyards" not in disk3_after
