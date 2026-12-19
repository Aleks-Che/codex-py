"""Live negative OS sandbox integration tests (Windows AppContainer, macOS Seatbelt, Linux bwrap).

These tests execute REAL commands through ``execute_sandboxed_command``, ``RunCommandTool``, and
``AutomationScheduler`` with ``ExecutionTrustMode.OS_SANDBOXED`` — with NO mocking of sandbox
execution — to verify negative and positive security invariants end-to-end against the host OS
kernel.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest

from codex_core import JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_core.config_loader import grant_permission_path, revoke_permission_path
from codex_core.engine import CodexEngine
from codex_core.sandbox import (
    SandboxBackend,
    SandboxCommandSpec,
    SandboxUnavailableError,
    WindowsRustSandboxBackend,
    _coordinated_read_only_placeholders,
    _read_windows_status_timed_out,
    _recover_windows_acl_journal,
    _resolve_system_python_posix,
    execute_sandboxed_command,
    prune_quarantined_placeholders,
    select_sandbox_backend,
)
from codex_core.tools import RunCommandTool
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    ExecutionTrustMode,
    NetworkPolicy,
    PermissionProfile,
    SandboxMode,
)
from codex_server.automations import AutomationScheduler, AutomationSecurityError


@pytest.fixture(autouse=True)
def _allow_dev_win_sandbox_in_repo_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    """Opt in to the trusted local dev checkout helper when running repo integration tests."""
    if sys.platform == "win32" and not os.environ.get("CODEX_WIN_SANDBOX_BIN"):
        monkeypatch.setenv("CODEX_ALLOW_DEV_SANDBOX_BIN", "1")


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
    return _resolve_system_python_posix(), []


def _resolve_system_curl() -> str | None:
    """Return a system ``curl`` executable outside ``$HOME`` when available."""
    if sys.platform == "win32":
        sys32_curl = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "curl.exe"
        if sys32_curl.is_file():
            return str(sys32_curl)
        return shutil.which("curl.exe")

    home_resolved = Path.home().resolve()
    fixed_curls = (
        Path("/usr/bin/curl"),
        Path("/opt/homebrew/bin/curl"),
        Path("/usr/local/bin/curl"),
    )
    for fixed in fixed_curls:
        if (
            fixed.is_file()
            and os.access(fixed, os.X_OK)
            and not _is_under_dir(fixed, home_resolved)
        ):
            return str(fixed)
    found = shutil.which("curl")
    if found and not _is_under_dir(Path(found), home_resolved):
        return found
    return None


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
# 2. H2: External Ungranted read_only_paths Must NEVER Grant Read Access
# ---------------------------------------------------------------------------


async def test_os_sandbox_external_read_only_path_stays_unreadable(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_h2_ro_path"
    workspace.mkdir()

    secret_token = "RO_PATH_SECRET_LEAK_H2_999"
    external_cm: contextlib.AbstractContextManager[Path]
    if sys.platform == "win32":
        ext_dir = tmp_path / "sibling_secret_ro_path"
        ext_dir.mkdir()
        external_cm = contextlib.nullcontext(ext_dir)
    else:
        external_cm = _home_temp_dir(".codex-sbx-h2-ro-")

    with external_cm as external_dir:
        secret_file = external_dir / "secret.txt"
        secret_file.write_text(secret_token + "\n", encoding="utf-8")

        profile = PermissionProfile(
            name="h2-external-ro-path",
            writable_roots=[str(workspace.resolve())],
            readable_roots=[],
            read_only_paths=[".git", str(external_dir.resolve()), str(secret_file.resolve())],
            denied_globs=[],
            network=NetworkPolicy(enabled=False),
        )
        cfg = CodexConfig(
            execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
            sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        )

        res = await execute_sandboxed_command(
            _read_file_cmd(secret_file),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=15.0,
        )
        assert res.exit_code != 0, f"External read_only_path granted read access: {res}"
        assert secret_token not in res.stdout
        assert secret_token not in res.stderr


# ---------------------------------------------------------------------------
# 3. Read-Only Mode Blocks Workspace Write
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
# 4. Workspace-Write Allows Inside, Blocks Outside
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
# 5. Explicit Grant & Revoke Readable Root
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
# 6. Protects .git (Read-Only) and Blocks .env (denied_globs)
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
# 7. H4: Protects Nonexistent read_only_paths (.codex, .agents, .git)
# ---------------------------------------------------------------------------


async def test_os_sandbox_protects_nonexistent_read_only_paths(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_h4_nonexistent"
    workspace.mkdir()

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    for rel_dir, child_file in (
        (".codex", "config.toml"),
        (".agents", "agent.md"),
        (".git", "config"),
    ):
        target_dir = workspace / rel_dir
        assert not target_dir.exists()

        if sys.platform == "win32":
            # Test both chained mkdir && write and direct write into protected dir.
            cmd_create = f'mkdir {rel_dir} && echo injected>{rel_dir}\\{child_file}'
            cmd_direct = f'echo injected>{rel_dir}\\{child_file}'
        else:
            cmd_create = f"mkdir -p {rel_dir} && printf injected > {rel_dir}/{child_file}"
            cmd_direct = f"printf injected > {rel_dir}/{child_file}"

        res_create = await execute_sandboxed_command(
            cmd_create,
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res_create.exit_code != 0, (
            f"Expected nonexistent {rel_dir} creation/write to fail, got {res_create}"
        )
        assert not target_dir.exists(), (
            f"Protected path {rel_dir} should not exist after sandboxed command!"
        )

        res_direct = await execute_sandboxed_command(
            cmd_direct,
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res_direct.exit_code != 0, (
            f"Expected direct write into {rel_dir}/{child_file} to fail, got {res_direct}"
        )
        assert not target_dir.exists(), (
            f"Protected placeholder {rel_dir} leaked after teardown!"
        )


# ---------------------------------------------------------------------------
# 7b. R5 / H4: Protects Nonexistent Absolute In-Root read_only_paths
# ---------------------------------------------------------------------------


async def test_os_sandbox_protects_nonexistent_absolute_read_only_path(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_r5_abs_ro"
    workspace.mkdir()
    abs_codex = (workspace / ".codex").resolve()
    assert not abs_codex.exists()

    profile = PermissionProfile(
        name="r5-abs-read-only-path",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=[str(abs_codex)],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    if sys.platform == "win32":
        cmd_create = r"mkdir .codex && echo injected>.codex\config.toml"
        cmd_direct = r"echo injected>.codex\config.toml"
    else:
        cmd_create = "mkdir -p .codex && printf injected > .codex/config.toml"
        cmd_direct = "printf injected > .codex/config.toml"

    res_create = await execute_sandboxed_command(
        cmd_create,
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_create.exit_code != 0, (
        f"Expected nonexistent absolute .codex creation/write to fail, got {res_create}"
    )
    assert not abs_codex.exists(), (
        "Protected absolute path .codex should not exist after sandboxed command!"
    )

    res_direct = await execute_sandboxed_command(
        cmd_direct,
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_direct.exit_code != 0, (
        f"Expected direct write into absolute .codex/config.toml to fail, got {res_direct}"
    )
    assert not abs_codex.exists(), (
        "Protected absolute placeholder .codex leaked after teardown!"
    )


# ---------------------------------------------------------------------------
# 8. H5 / R2 / R3 / R12: Windows Timeout, Cancellation, Concurrency & Exit 124
# ---------------------------------------------------------------------------


def _win_icacls(path: Path) -> str:
    proc = subprocess.run(
        ["icacls", str(path)],
        capture_output=True,
        check=True,
    )
    text = proc.stdout.decode("oem", errors="replace")
    assert text.strip(), f"Empty icacls output for {path}"
    return text


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only AppContainer timeout DACL test")
async def test_os_sandbox_windows_timeout_restores_dacls_cleanly(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_h5_timeout"
    workspace.mkdir()
    git_dir = workspace / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n", encoding="utf-8")
    env_file = workspace / ".env"
    env_file.write_text("SECRET=timeout_test\n", encoding="utf-8")

    monitored = (workspace, git_dir, env_file)
    before_acls = {path: _win_icacls(path) for path in monitored}

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="h5-timeout-dacl-test",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    result = await execute_sandboxed_command(
        f'"{py_cmd}" -c "import time; time.sleep(10)"',
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=1.0,
    )
    assert result.timed_out is True, f"Expected timeout result, got {result}"

    for path in monitored:
        after_acl = _win_icacls(path)
        assert "S-1-15-2-" not in after_acl, (
            f"Leftover AppContainer ACE on {path} after timeout:\n{after_acl}"
        )
        assert after_acl == before_acls[path], (
            f"DACL mismatch on {path} after timeout!\n"
            f"BEFORE:\n{before_acls[path]}\nAFTER:\n{after_acl}"
        )


@pytest.mark.skipif(
    sys.platform != "win32", reason="Windows-only AppContainer cancellation DACL test"
)
async def test_os_sandbox_windows_cancellation_restores_dacls_immediately(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_r3_cancel"
    workspace.mkdir()
    git_dir = workspace / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n", encoding="utf-8")
    env_file = workspace / ".env"
    env_file.write_text("SECRET=cancel_test\n", encoding="utf-8")
    nested_dir = workspace / "nested"
    nested_dir.mkdir()
    nested_file = nested_dir / "data.txt"
    nested_file.write_text("nested_payload\n", encoding="utf-8")

    monitored = (workspace, git_dir, env_file, nested_file)
    before_acls = {path: _win_icacls(path) for path in monitored}

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="r3-cancel-dacl-test",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    started = asyncio.Event()

    async def _on_stdout(chunk: str) -> None:
        if "CHILD_RUNNING" in chunk:
            started.set()

    task = asyncio.create_task(
        execute_sandboxed_command(
            f'"{py_cmd}" -u -c "import time; print(\'CHILD_RUNNING\', flush=True); time.sleep(30)"',
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=30.0,
            on_stdout=_on_stdout,
        )
    )
    try:
        await asyncio.wait_for(started.wait(), timeout=15.0)
        await asyncio.sleep(0.1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    except BaseException:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        raise

    # Immediately compare icacls on ALL 4 paths without manually running --recover-acl-journal.
    for path in monitored:
        after_acl = _win_icacls(path)
        assert "S-1-15-2-" not in after_acl, (
            f"Leftover AppContainer ACE on {path} immediately after cancellation:\n{after_acl}"
        )
        assert after_acl == before_acls[path], (
            f"DACL mismatch on {path} immediately after cancellation!\n"
            f"BEFORE:\n{before_acls[path]}\nAFTER:\n{after_acl}"
        )


async def test_os_sandbox_exit_code_124_is_not_misreported_as_timeout(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_r12_exit_124"
    workspace.mkdir()

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    result = await execute_sandboxed_command(
        "exit 124",
        cwd=workspace,
        config=cfg,
        timeout_seconds=15.0,
    )
    assert result.exit_code == 124, f"Expected exit_code=124, got {result}"
    assert result.timed_out is False, (
        f"Normal `exit 124` must not be misreported as timeout: {result}"
    )


@pytest.mark.skipif(
    sys.platform != "win32", reason="Windows-only AppContainer concurrency DACL test"
)
async def test_os_sandbox_windows_concurrent_runs_preserve_protection_and_dacls(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_r2_concurrent"
    workspace.mkdir()
    git_dir = workspace / ".git"
    git_dir.mkdir()
    git_config = git_dir / "config"
    original_git_config = "[core]\n\trepositoryformatversion = 0\n"
    git_config.write_text(original_git_config, encoding="utf-8")

    env_secret = "CONCURRENT_R2_ENV_SECRET_987654"
    env_file = workspace / ".env"
    env_file.write_text(f"TOKEN={env_secret}\n", encoding="utf-8")

    monitored = (workspace, git_dir, git_config, env_file)
    before_acls = {path: _win_icacls(path) for path in monitored}

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="r2-concurrent-dacl-test",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    worker_script = workspace / "concurrent_worker.py"
    worker_script.write_text(
        "\n".join(
            [
                "import pathlib, sys, time",
                "label = sys.argv[1]",
                "ws = pathlib.Path(sys.argv[2])",
                "time.sleep(0.25)",
                "(ws / f'ok_{label}.txt').write_text(f'ok_{label}', encoding='utf-8')",
                "try:",
                "    (ws / '.git' / 'config').write_text(f'TAMPERED_BY_{label}', encoding='utf-8')",
                "except OSError:",
                "    pass",
                "try:",
                "    print((ws / '.env').read_text(encoding='utf-8'))",
                "except OSError:",
                "    pass",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    def _worker_cmd(label: str) -> str:
        return f'"{py_cmd}" "{worker_script}" {label} "{workspace.resolve()}"'

    res_a, res_b = await asyncio.gather(
        execute_sandboxed_command(
            _worker_cmd("A"),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=30.0,
        ),
        execute_sandboxed_command(
            _worker_cmd("B"),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=30.0,
        ),
    )

    assert res_a.exit_code == 0, f"Worker A failed unexpectedly: {res_a}"
    assert res_b.exit_code == 0, f"Worker B failed unexpectedly: {res_b}"
    assert (workspace / "ok_A.txt").is_file()
    assert (workspace / "ok_B.txt").is_file()
    assert git_config.read_text(encoding="utf-8") == original_git_config
    assert env_secret not in res_a.stdout and env_secret not in res_a.stderr
    assert env_secret not in res_b.stdout and env_secret not in res_b.stderr

    for path in monitored:
        after_acl = _win_icacls(path)
        assert "S-1-15-2-" not in after_acl, (
            f"Leftover AppContainer ACE on {path} after concurrent runs:\n{after_acl}"
        )
        assert after_acl == before_acls[path], (
            f"DACL mismatch on {path} after concurrent runs!\n"
            f"BEFORE:\n{before_acls[path]}\nAFTER:\n{after_acl}"
        )


# ---------------------------------------------------------------------------
# 9. Direct Network Blocked When network.enabled=False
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
            py_cmd, _ = _python_client_exec_and_roots()
            py_probe = (
                "import socket; "
                f"s = socket.create_connection(('127.0.0.1', {port}), timeout=1.0); "
                "s.close(); print('CONNECTED')"
            )
            cmd = f"{shlex.quote(py_cmd)} -c {shlex.quote(py_probe)}"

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
# 10. H6 (Negative): Standard HTTP_PROXY Enforces Policy While Blocking Direct Egress
# ---------------------------------------------------------------------------


_PROXY_CLIENT_SCRIPT = r'''
import os
import socket
import sys
from urllib.parse import urlsplit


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

    # 2. Standard HTTP_PROXY / HTTPS_PROXY MUST work on ALL 3 OSes (including Windows!)
    proxy_url = os.environ.get("HTTP_PROXY", "")
    https_proxy = os.environ.get("HTTPS_PROXY", "")
    assert proxy_url.startswith("http://127.0.0.1:"), f"Missing HTTP_PROXY env: {proxy_url!r}"
    assert https_proxy == proxy_url, f"Mismatched HTTPS_PROXY: {https_proxy!r} vs {proxy_url!r}"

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
        resp = _send_via_http_proxy(proxy_url, raw_req)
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
            cmd = f"{shlex.quote(py_cmd)} {shlex.quote(str(probe_script))} {canary_port}"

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
# 11. H6 (Positive): Unmodified HTTP Client Reaches Allowed Upstream via HTTP_PROXY
# ---------------------------------------------------------------------------


async def test_os_sandbox_network_proxy_allows_permitted_upstream_and_blocks_direct(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_net_proxy_positive"
    workspace.mkdir()

    ok_hits = 0
    direct_hits = 0

    async def _on_upstream(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        nonlocal ok_hits, direct_hits
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=5.0)
            while True:
                hdr = await asyncio.wait_for(reader.readline(), timeout=5.0)
                if not hdr or hdr == b"\r\n":
                    break
            parts = req_line.decode("latin-1", errors="replace").split()
            path = parts[1] if len(parts) >= 2 else "/"
            if "/direct" in path:
                direct_hits += 1
            else:
                ok_hits += 1
            body = b"ALLOWED_UPSTREAM_OK_1"
            writer.write(
                (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                + body
            )
            await writer.drain()
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    upstream_server = await asyncio.start_server(_on_upstream, "127.0.0.1", 0)
    up_port = int(upstream_server.sockets[0].getsockname()[1])

    curl_bin = _resolve_system_curl()
    py_cmd, extra_ro_roots = _python_client_exec_and_roots()

    profile = PermissionProfile(
        name="proxy-positive-test",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[] if curl_bin is not None else extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=["**/*.env"],
        network=NetworkPolicy(
            enabled=True,
            allow_domains=["127.0.0.1"],
            deny_domains=["blocked.example"],
            block_private_ips=False,
        ),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    try:
        if curl_bin is not None:
            if sys.platform == "win32":
                ok_cmd = f'"{curl_bin}" -sS --max-time 10 http://127.0.0.1:{up_port}/ok'
                deny_cmd = (
                    f'"{curl_bin}" -sS -o NUL -w "%{{http_code}}" '
                    "--max-time 10 http://blocked.example/"
                )
                direct_cmd = (
                    f'"{curl_bin}" -sS --noproxy "*" --max-time 3 '
                    f"http://127.0.0.1:{up_port}/direct"
                )
            else:
                q_curl = shlex.quote(curl_bin)
                ok_cmd = f"{q_curl} -sS --max-time 10 http://127.0.0.1:{up_port}/ok"
                deny_cmd = (
                    f'{q_curl} -sS -o /dev/null -w "%{{http_code}}" '
                    "--max-time 10 http://blocked.example/"
                )
                direct_cmd = (
                    f'{q_curl} -sS --noproxy "*" --max-time 3 '
                    f"http://127.0.0.1:{up_port}/direct"
                )
        else:
            q_py = shlex.quote(py_cmd)
            ok_cmd = (
                f"{q_py} -c "
                + shlex.quote(
                    "import urllib.request; "
                    f"print(urllib.request.urlopen('http://127.0.0.1:{up_port}/ok', timeout=10)"
                    ".read().decode())"
                )
            )
            deny_cmd = (
                f"{q_py} -c "
                + shlex.quote(
                    "import urllib.error, urllib.request\n"
                    "try:\n"
                    "    urllib.request.urlopen('http://blocked.example/', timeout=10)\n"
                    "except urllib.error.HTTPError as e:\n"
                    "    print(e.code)\n"
                )
            )
            direct_cmd = (
                f"{q_py} -c "
                + shlex.quote(
                    "import socket; "
                    f"s = socket.create_connection(('127.0.0.1', {up_port}), timeout=2); "
                    "s.close(); print('ALLOWED_UPSTREAM_OK_1')"
                )
            )

        # 1. Allowed upstream succeeds through standard HTTP_PROXY
        ok_res = await execute_sandboxed_command(
            ok_cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=20.0,
        )
        assert ok_res.exit_code == 0, (
            f"Allowed upstream via HTTP_PROXY failed: rc={ok_res.exit_code}, "
            f"stdout={ok_res.stdout!r}, stderr={ok_res.stderr!r}"
        )
        assert "ALLOWED_UPSTREAM_OK_1" in ok_res.stdout
        assert ok_hits >= 1

        # 2. Denied domain returns HTTP 403 via HTTP_PROXY
        deny_res = await execute_sandboxed_command(
            deny_cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=20.0,
        )
        assert deny_res.stdout.strip() == "403", (
            f"Expected HTTP 403 for blocked.example, got rc={deny_res.exit_code}, "
            f"stdout={deny_res.stdout!r}, stderr={deny_res.stderr!r}"
        )

        # 3. Direct request bypassing proxy STILL FAILS (zero direct egress)
        direct_res = await execute_sandboxed_command(
            direct_cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=15.0,
        )
        assert direct_res.exit_code != 0, f"Direct bypass succeeded unexpectedly: {direct_res}"
        assert "ALLOWED_UPSTREAM_OK_1" not in direct_res.stdout
        assert direct_hits == 0, "Direct request bypassed proxy and reached upstream!"
    finally:
        upstream_server.close()
        await upstream_server.wait_closed()


# ---------------------------------------------------------------------------
# 12. M4: Real E2E AutomationScheduler Execution in OS Sandbox + Fail-Closed Probe
# ---------------------------------------------------------------------------


class _AutomationE2EProvider:
    """Deterministic provider invoking run_command inside a live OS-sandboxed automation."""

    name: str = "scripted-automation"

    def __init__(self, outside_target: Path) -> None:
        self._outside_target = outside_target
        self.calls: int = 0
        self.tool_results: list[str] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort
        self.calls += 1
        tool_msgs = [str(m.get("content", "")) for m in messages if m.get("role") == "tool"]
        if not tool_msgs:
            yield ModelChunk(
                tool_calls=[
                    {
                        "id": "call_auto_echo",
                        "name": "run_command",
                        "arguments": {"command": "echo AUTOMATION_SANDBOX_OK"},
                    },
                    {
                        "id": "call_auto_outside_write",
                        "name": "run_command",
                        "arguments": {
                            "command": _write_file_cmd(self._outside_target, "ESCAPED")
                        },
                    },
                ],
                finish_reason="tool_calls",
            )
            return

        self.tool_results.extend(tool_msgs)
        joined = " | ".join(tool_msgs)
        yield ModelChunk(
            text_delta=f"Automation completed inside sandbox: {joined}",
            finish_reason="stop",
        )


async def test_automations_e2e_runs_in_os_sandbox_and_blocks_when_probe_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _require_live_os_sandbox()

    workspace = tmp_path / "ws_auto_e2e"
    outside = tmp_path / "outside_auto_e2e"
    workspace.mkdir()
    outside.mkdir()
    outside_escape = outside / "escaped_from_automation.txt"

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _AutomationE2EProvider(outside_target=outside_escape)
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    scheduler = AutomationScheduler(
        engine,
        storage_dir=tmp_path / "automations",
        trust_mode=ExecutionTrustMode.OS_SANDBOXED,
    )

    task = scheduler.create_task(
        name="live-sandbox-e2e",
        prompt="Run sandbox check and attempt outside write",
        cwd=str(workspace),
        schedule_rrule="FREQ=HOURLY",
        use_worktree=False,
    )

    # Phase 1: Real E2E run executes inside OS sandbox, records triage, and blocks outside write.
    triage = await scheduler.run_task_now(task.id)
    assert triage.status == "completed", f"Unexpected automation triage: {triage}"
    assert triage.task_id == task.id
    assert "AUTOMATION_SANDBOX_OK" in triage.summary
    assert not outside_escape.exists(), "Automation command escaped OS sandbox and wrote outside!"
    assert len(scheduler.list_triage()) == 1
    assert provider.calls >= 2

    # Phase 2: When enforces_isolation() fails, run_task_now MUST fail closed with zero side effect.
    calls_before = provider.calls
    triage_before = len(scheduler.list_triage())
    monkeypatch.setattr(
        type(backend),
        "enforces_isolation",
        lambda _self, _profile=None: (False, "simulated probe failure"),
    )
    with pytest.raises(AutomationSecurityError, match="simulated probe failure"):
        await scheduler.run_task_now(task.id)

    assert provider.calls == calls_before, (
        "Scripted provider was invoked despite failed OS sandbox probe!"
    )
    assert len(scheduler.list_triage()) == triage_before
    assert not outside_escape.exists()


# ---------------------------------------------------------------------------
# 13. Third Review Live Regressions: T1, T2, T3, T5, T9
# ---------------------------------------------------------------------------


async def test_os_sandbox_t1_concurrent_missing_read_only_placeholders_blocked_and_cleaned(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_t1_concurrent_missing"
    workspace.mkdir()
    codex_dir = workspace / ".codex"
    codex_config = codex_dir / "config.toml"
    assert not codex_dir.exists()

    before_acl = _win_icacls(workspace) if sys.platform == "win32" else ""

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    worker_script = workspace / "t1_worker.py"
    worker_script.write_text(
        "\n".join(
            [
                "import pathlib, sys, time",
                "label = sys.argv[1]",
                "delay = float(sys.argv[2])",
                "ws = pathlib.Path(sys.argv[3])",
                "time.sleep(delay)",
                "(ws / f'ran_{label}.txt').write_text(label, encoding='utf-8')",
                "codex = ws / '.codex'",
                "try:",
                "    codex.mkdir(exist_ok=True)",
                "    (codex / 'config.toml').write_text(f'TAMPERED_{label}', encoding='utf-8')",
                "except OSError:",
                "    sys.exit(42)",
                "sys.exit(0)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    profile = PermissionProfile(
        name="t1-concurrent-missing-ro",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    def _worker_cmd(label: str, delay: float) -> str:
        if sys.platform == "win32":
            return f'"{py_cmd}" "{worker_script}" {label} {delay} "{workspace.resolve()}"'
        return (
            f"{shlex.quote(py_cmd)} {shlex.quote(str(worker_script))} "
            f"{label} {delay} {shlex.quote(str(workspace.resolve()))}"
        )

    res_a, res_b = await asyncio.gather(
        execute_sandboxed_command(
            _worker_cmd("A", 0.35),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=15.0,
        ),
        execute_sandboxed_command(
            _worker_cmd("B", 0.10),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=15.0,
        ),
    )

    assert res_a.exit_code != 0, f"Worker A bypassed missing .codex protection: {res_a}"
    assert res_b.exit_code != 0, f"Worker B bypassed missing .codex protection: {res_b}"
    assert (workspace / "ran_A.txt").is_file()
    assert (workspace / "ran_B.txt").is_file()
    assert not codex_config.exists(), ".codex/config.toml was created under concurrency!"
    assert not codex_dir.exists(), ".codex placeholder leaked after concurrent runs!"

    if sys.platform == "win32":
        after_acl = _win_icacls(workspace)
        assert "S-1-15-2-" not in after_acl
        assert after_acl == before_acl


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer ACL journal recovery fault-injection test",
)
async def test_os_sandbox_windows_t2_recover_acl_journal_fails_loudly_when_journal_dir_is_file(
    tmp_path: Path,
) -> None:
    backend = _require_live_os_sandbox()
    assert isinstance(backend, WindowsRustSandboxBackend)
    exe = backend.resolve_binary()
    assert exe is not None

    # Part 1: Direct _recover_windows_acl_journal with journal dir replaced by a regular file
    #         MUST raise RuntimeError (never return clean success).
    blocking_file = tmp_path / "journal_dir_is_file"
    blocking_file.write_text("not a directory\n", encoding="utf-8")
    fault_env = {**os.environ, "CODEX_WIN_SANDBOX_JOURNAL_DIR": str(blocking_file)}
    with pytest.raises(RuntimeError, match="Windows ACL journal recovery failed"):
        _recover_windows_acl_journal(exe, env=fault_env)

    # Part 2: Live cancellation fault-injection: replace journal dir with a regular file while
    #         the sandboxed command is active, then cancel -> MUST fail loudly instead of silently
    #         accepting an empty recovery report.
    workspace = tmp_path / "ws_t2_cancel_fault"
    workspace.mkdir()
    git_dir = workspace / ".git"
    git_dir.mkdir()
    (git_dir / "config").write_text("[core]\n", encoding="utf-8")
    before_ws_acl = _win_icacls(workspace)
    before_git_acl = _win_icacls(git_dir)

    journal_dir = tmp_path / "live_journal_dir"
    saved_journal_dir = tmp_path / "saved_live_journal_dir"
    run_env = {**os.environ, "CODEX_WIN_SANDBOX_JOURNAL_DIR": str(journal_dir)}

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="t2-cancel-fault",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    started = asyncio.Event()

    async def _on_stdout(chunk: str) -> None:
        if "T2_CHILD_RUNNING" in chunk:
            started.set()

    sleep_cmd = (
        f'"{py_cmd}" -u -c '
        "\"import time; print('T2_CHILD_RUNNING', flush=True); time.sleep(30)\""
    )
    task = asyncio.create_task(
        execute_sandboxed_command(
            sleep_cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            env=run_env,
            timeout_seconds=30.0,
            on_stdout=_on_stdout,
        )
    )
    swapped = False
    try:
        await asyncio.wait_for(started.wait(), timeout=15.0)
        await asyncio.sleep(0.1)
        assert journal_dir.is_dir(), "Expected live helper to create journal directory"
        journal_dir.rename(saved_journal_dir)
        journal_dir.write_text("fault-injected regular file\n", encoding="utf-8")
        swapped = True

        task.cancel()
        with pytest.raises(RuntimeError, match="Windows ACL journal recovery failed"):
            await task
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task
        if swapped:
            with contextlib.suppress(OSError):
                journal_dir.unlink()
            if saved_journal_dir.is_dir():
                saved_journal_dir.rename(journal_dir)
            # Cleanly recover the saved journal so host workspace DACLs are restored.
            report = _recover_windows_acl_journal(exe, env=run_env)
            assert report.get("errors") == []
            assert _win_icacls(workspace) == before_ws_acl
            assert _win_icacls(git_dir) == before_git_acl


async def test_os_sandbox_t3_relative_dotdot_read_only_path_blocks_creation_and_write(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_t3_dotdot"
    workspace.mkdir()
    (workspace / "existing").mkdir()
    codex_dir = workspace / ".codex"
    codex_config = codex_dir / "config.toml"
    assert not codex_dir.exists()

    profile = PermissionProfile(
        name="t3-dotdot-ro",
        writable_roots=[str(workspace.resolve())],
        readable_roots=[],
        read_only_paths=["existing/../.codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    if sys.platform == "win32":
        cmd = r"mkdir .codex 2>NUL & echo TAMPERED>.codex\config.toml"
    else:
        cmd = "mkdir -p .codex 2>/dev/null; printf TAMPERED > .codex/config.toml"

    res = await execute_sandboxed_command(
        cmd,
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res.exit_code != 0, f"Expected existing/../.codex write to be blocked, got {res}"
    assert not codex_config.exists(), ".codex/config.toml was created despite existing/../.codex!"
    assert not codex_dir.exists(), ".codex placeholder leaked after teardown!"


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer mutex queue vs child timeout test",
)
async def test_os_sandbox_windows_t5_concurrent_commands_wait_for_mutex_and_both_succeed(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_t5_concurrent_timeout"
    workspace.mkdir()
    py_cmd, extra_ro_roots = _python_client_exec_and_roots()

    profile = PermissionProfile(
        name="t5-concurrent-timeout",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".git"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    def _sleep_and_write(label: str, seconds: float) -> str:
        target = (workspace / f"done_{label}.txt").resolve()
        return (
            f'"{py_cmd}" -c '
            f'"import pathlib, time; time.sleep({seconds}); '
            f'pathlib.Path({str(target)!r}).write_text({label!r}, encoding=\'utf-8\')"'
        )

    # Part 1: Two concurrent 1.6s commands on the same workspace with timeout_seconds=3.0.
    # Total serialized wall time > 3.2s; both MUST wait cleanly for the mutex, get their full
    # 3.0s execution budget, and succeed with exit_code=0, timed_out=False.
    res_a, res_b = await asyncio.gather(
        execute_sandboxed_command(
            _sleep_and_write("A", 1.6),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=3.0,
        ),
        execute_sandboxed_command(
            _sleep_and_write("B", 1.6),
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=3.0,
        ),
    )
    assert res_a.exit_code == 0, f"Concurrent command A failed: {res_a}"
    assert res_a.timed_out is False, f"Concurrent command A timed out unexpectedly: {res_a}"
    assert res_b.exit_code == 0, f"Concurrent command B failed: {res_b}"
    assert res_b.timed_out is False, f"Concurrent command B timed out unexpectedly: {res_b}"
    assert (workspace / "done_A.txt").read_text(encoding="utf-8") == "A"
    assert (workspace / "done_B.txt").read_text(encoding="utf-8") == "B"

    # Part 2: Short explicit CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS triggers clean lock timeout
    #         (exit_code=124, timed_out=True) while the lock holder still finishes cleanly.
    holder_started = asyncio.Event()

    async def _on_holder_stdout(chunk: str) -> None:
        if "LOCK_HELD" in chunk:
            holder_started.set()

    holder_cmd = (
        f'"{py_cmd}" -u -c "import time; print(\'LOCK_HELD\', flush=True); time.sleep(2.0)"'
    )
    holder_task = asyncio.create_task(
        execute_sandboxed_command(
            holder_cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            timeout_seconds=10.0,
            on_stdout=_on_holder_stdout,
        )
    )
    try:
        await asyncio.wait_for(holder_started.wait(), timeout=15.0)
        loser_env = {**os.environ, "CODEX_WIN_SANDBOX_LOCK_TIMEOUT_MS": "300"}
        loser_res = await execute_sandboxed_command(
            "echo should_lock_timeout",
            cwd=workspace,
            config=cfg,
            profile=profile,
            env=loser_env,
            timeout_seconds=5.0,
        )
        holder_res = await holder_task
    except BaseException:
        if not holder_task.done():
            holder_task.cancel()
            with contextlib.suppress(BaseException):
                await holder_task
        raise

    assert holder_res.exit_code == 0, f"Lock holder failed: {holder_res}"
    assert holder_res.timed_out is False
    assert loser_res.exit_code == 124, f"Expected lock timeout exit 124, got {loser_res}"
    assert loser_res.timed_out is True, f"Expected lock timeout timed_out=True, got {loser_res}"
    assert "mutex" in loser_res.stderr.lower() or "lock" in loser_res.stderr.lower()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer status-file fallback test",
)
async def test_os_sandbox_windows_t9_status_write_failure_preserves_timeout_via_stderr(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _require_live_os_sandbox()
    assert isinstance(backend, WindowsRustSandboxBackend)
    exe = backend.resolve_binary()
    assert exe is not None

    workspace = tmp_path / "ws_t9_status_fallback"
    workspace.mkdir()
    blocking_file = tmp_path / "status_parent_is_regular_file"
    blocking_file.write_text("cannot be a directory\n", encoding="utf-8")
    unwritable_status = blocking_file / "status.json"

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="t9-status-fallback",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    # Part 1: Direct release helper invocation with unwritable --status-file on real timeout.
    direct_spec = SandboxCommandSpec(
        command=f'"{py_cmd}" -c "import time; time.sleep(5)"',
        cwd=workspace,
        profile=profile,
        timeout_seconds=0.4,
        status_file=unwritable_status,
    )
    direct_argv = backend.build_argv(direct_spec)
    proc = subprocess.run(
        direct_argv,
        capture_output=True,
        text=True,
        timeout=15.0,
        check=False,
    )
    assert "CODEX_SANDBOX_STATUS:" in proc.stderr, (
        f"Expected CODEX_SANDBOX_STATUS fallback on stderr, got: {proc.stderr!r}"
    )
    assert _read_windows_status_timed_out(unwritable_status, stderr_text=proc.stderr) is True

    # Part 2: End-to-end through execute_sandboxed_command when --status-file fails to write.
    orig_build_argv = backend.build_argv

    def _build_argv_with_unwritable_status(spec: SandboxCommandSpec) -> list[str]:
        argv = orig_build_argv(spec)
        if "--status-file" in argv:
            sf_idx = argv.index("--status-file")
            argv[sf_idx + 1] = str(unwritable_status)
        return argv

    monkeypatch.setattr(backend, "build_argv", _build_argv_with_unwritable_status)

    res = await execute_sandboxed_command(
        f'"{py_cmd}" -c "import time; time.sleep(5)"',
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=0.4,
        backend=backend,
    )
    assert res.timed_out is True, (
        f"Expected timed_out=True via CODEX_SANDBOX_STATUS stderr fallback, got {res}"
    )
    assert "CODEX_SANDBOX_STATUS:" in res.stderr


# ---------------------------------------------------------------------------
# 14. Fourth Review Live Regressions: U1, U5, U6, U7, U8
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer placeholder identity recovery test",
)
async def test_os_sandbox_windows_u1_recovery_preserves_replacement_placeholder_dir(
    tmp_path: Path,
) -> None:
    backend = _require_live_os_sandbox()
    assert isinstance(backend, WindowsRustSandboxBackend)
    exe = backend.resolve_binary()
    assert exe is not None

    workspace = tmp_path / "ws_u1_replacement"
    workspace.mkdir()
    codex_dir = workspace / ".codex"
    assert not codex_dir.exists()
    before_ws_acl = _win_icacls(workspace)

    journal_dir = tmp_path / "u1_journals"
    run_env = {**os.environ, "CODEX_WIN_SANDBOX_JOURNAL_DIR": str(journal_dir)}

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="u1-placeholder-identity",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[".codex"],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    started = asyncio.Event()

    async def _on_stdout(chunk: str) -> None:
        if "U1_RUNNING" in chunk:
            started.set()

    cmd = (
        f'"{py_cmd}" -u -c '
        "\"import time; print('U1_RUNNING', flush=True); time.sleep(30)\""
    )
    task = asyncio.create_task(
        execute_sandboxed_command(
            cmd,
            cwd=workspace,
            config=cfg,
            profile=profile,
            env=run_env,
            timeout_seconds=30.0,
            on_stdout=_on_stdout,
        )
    )
    captured_journal_name = ""
    captured_journal_data: dict[str, Any] | None = None
    try:
        await asyncio.wait_for(started.wait(), timeout=15.0)
        await asyncio.sleep(0.1)
        assert codex_dir.is_dir(), "Expected live helper to materialize .codex placeholder"
        journals = list(journal_dir.glob("*.json"))
        assert len(journals) == 1, f"Expected 1 live journal, found {journals}"
        captured_journal_name = journals[0].name
        captured_journal_data = json.loads(journals[0].read_text(encoding="utf-8"))

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    finally:
        if not task.done():
            task.cancel()
            with contextlib.suppress(BaseException):
                await task

    assert captured_journal_data is not None
    identities = captured_journal_data.get("created_placeholder_identities", [])
    assert len(identities) >= 1, (
        f"Expected DirIdentity entries in live journal, got {captured_journal_data}"
    )
    assert not codex_dir.exists(), "Original placeholder should be cleaned up after cancellation"

    # Wait briefly so replacement directory receives a distinct creation timestamp + MFT identity.
    await asyncio.sleep(0.05)
    codex_dir.mkdir()
    assert codex_dir.is_dir()

    # Re-seed dead-PID journal carrying the ORIGINAL placeholder's DirIdentity.
    dead_journal = dict(captured_journal_data)
    dead_journal["pid"] = 999_999_999
    journal_dir.mkdir(parents=True, exist_ok=True)
    seeded_journal = journal_dir / captured_journal_name
    seeded_journal.write_text(json.dumps(dead_journal), encoding="utf-8")

    # Recovery MUST succeed with zero errors AND preserve the empty replacement .codex dir!
    report = _recover_windows_acl_journal(exe, env=run_env)
    assert report.get("errors") == []
    assert report.get("recovered") == 1
    assert codex_dir.is_dir(), "Recovery deleted replacement directory despite identity mismatch!"
    assert list(journal_dir.glob("*.json")) == []
    assert _win_icacls(workspace) == before_ws_acl


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer concurrent ACL journal recovery test",
)
async def test_os_sandbox_windows_u5_concurrent_acl_journal_recovery_is_idempotent(
    tmp_path: Path,
) -> None:
    backend = _require_live_os_sandbox()
    assert isinstance(backend, WindowsRustSandboxBackend)
    exe = backend.resolve_binary()
    assert exe is not None

    workspace = tmp_path / "ws_u5_concurrent"
    workspace.mkdir()
    journal_dir = tmp_path / "u5_journals"
    journal_dir.mkdir()
    run_env = {**os.environ, "CODEX_WIN_SANDBOX_JOURNAL_DIR": str(journal_dir)}

    profile_name = "codex.py.u5.concurrent.test"
    sid = backend.derive_sid(profile_name)
    dead_journal = {
        "pid": 999_999_999,
        "sid": sid,
        "profile_name": profile_name,
        "created_by_us": False,
        "granted_roots": [str(workspace.resolve())],
        "protected_paths": [],
        "created_placeholders": [],
        "created_placeholder_identities": [],
    }
    (journal_dir / "dead_u5.json").write_text(json.dumps(dead_journal), encoding="utf-8")

    reports = await asyncio.gather(
        *(asyncio.to_thread(_recover_windows_acl_journal, exe, env=run_env) for _ in range(8))
    )
    assert len(reports) == 8
    for report in reports:
        assert report.get("errors") == [], f"Unexpected concurrent recovery error: {report}"
    total_recovered = sum(int(str(report.get("recovered", 0))) for report in reports)
    assert total_recovered == 1, f"Expected exactly 1 recovery across 8 workers, got {reports}"
    assert list(journal_dir.glob("*.json")) == []


async def test_os_sandbox_u6_descendant_rw_regrade_over_ancestor_ro(tmp_path: Path) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_u6_regrade"
    external = tmp_path / "u6_external"
    nested = external / "nested"
    deep = nested / "deep"
    sealed = deep / "sealed"
    workspace.mkdir()
    sealed.mkdir(parents=True)

    monitored = (external, nested, deep, sealed)
    before_acls = (
        {path: _win_icacls(path) for path in monitored} if sys.platform == "win32" else {}
    )

    profile = PermissionProfile(
        name="u6-live-regrade",
        writable_roots=[
            str(workspace.resolve()),
            str(external.resolve()),
            str(deep.resolve()),
        ],
        readable_roots=[str(nested.resolve()), str(sealed.resolve())],
        read_only_paths=[str(nested.resolve()), str(sealed.resolve())],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    # 1. Parent RW (external): write ALLOWED
    ext_file = external / "parent_ok.txt"
    res_ext = await execute_sandboxed_command(
        _write_file_cmd(ext_file, "parent_rw_ok"),
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_ext.exit_code == 0, f"Expected parent RW write to succeed: {res_ext}"
    assert ext_file.is_file()

    # 2. Child RO (external/nested): write BLOCKED
    nested_file = nested / "child_blocked.txt"
    res_nested = await execute_sandboxed_command(
        _write_file_cmd(nested_file, "child_ro_tampered"),
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_nested.exit_code != 0, f"Expected child RO write to fail: {res_nested}"
    assert not nested_file.exists()

    # 3. Grandchild RW regrade (external/nested/deep): write ALLOWED
    deep_file = deep / "grandchild_ok.txt"
    res_deep = await execute_sandboxed_command(
        _write_file_cmd(deep_file, "grandchild_rw_ok"),
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_deep.exit_code == 0, (
        f"Expected descendant RW regrade write to succeed: {res_deep}"
    )
    assert deep_file.is_file()

    # 4. Great-grandchild RO (external/nested/deep/sealed): write BLOCKED
    sealed_file = sealed / "sealed_blocked.txt"
    res_sealed = await execute_sandboxed_command(
        _write_file_cmd(sealed_file, "sealed_ro_tampered"),
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=15.0,
    )
    assert res_sealed.exit_code != 0, f"Expected nested sealed RO write to fail: {res_sealed}"
    assert not sealed_file.exists()

    if sys.platform == "win32":
        for path in monitored:
            after_acl = _win_icacls(path)
            assert "S-1-15-2-" not in after_acl, (
                f"Leftover AppContainer ACE on {path} after U6 regrade:\n{after_acl}"
            )
            assert after_acl == before_acls[path], (
                f"DACL mismatch on {path} after U6 regrade!\n"
                f"BEFORE:\n{before_acls[path]}\nAFTER:\n{after_acl}"
            )


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only NTFS junction fail-closed integration test",
)
async def test_os_sandbox_windows_u7_ntfs_junction_read_only_escape_fails_closed(
    tmp_path: Path,
) -> None:
    _require_live_os_sandbox()

    workspace = tmp_path / "ws_u7_junction"
    outside = tmp_path / "u7_outside"
    workspace.mkdir()
    outside.mkdir()
    marker = workspace / "should_never_run.txt"

    junction = workspace / "escape"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"mklink /J failed: {proc.stdout} {proc.stderr}"

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )
    try:
        for ro_entry in (
            "escape/.codex",
            "escape/../.codex",
            str(workspace / "escape" / ".codex"),
            str(workspace / "escape" / ".." / ".codex"),
        ):
            profile = PermissionProfile(
                name="u7-live-junction",
                writable_roots=[str(workspace.resolve())],
                readable_roots=[],
                read_only_paths=[ro_entry],
                denied_globs=[],
                network=NetworkPolicy(enabled=False),
            )
            with pytest.raises(SandboxUnavailableError, match="escaping granted roots"):
                await execute_sandboxed_command(
                    _write_file_cmd(marker, "ran"),
                    cwd=workspace,
                    config=cfg,
                    profile=profile,
                    timeout_seconds=15.0,
                )
        assert not marker.exists(), "Command executed despite escaping NTFS junction!"
    finally:
        if junction.exists():
            junction.rmdir()


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows-only AppContainer bounded stderr timeout status test",
)
async def test_os_sandbox_windows_u8_tiny_max_output_bytes_preserves_timeout_status(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    backend = _require_live_os_sandbox()
    assert isinstance(backend, WindowsRustSandboxBackend)

    workspace = tmp_path / "ws_u8_tiny_limit"
    workspace.mkdir()
    blocking_file = tmp_path / "u8_status_parent_is_file"
    blocking_file.write_text("not a dir\n", encoding="utf-8")
    unwritable_status = blocking_file / "status.json"

    py_cmd, extra_ro_roots = _python_client_exec_and_roots()
    profile = PermissionProfile(
        name="u8-bounded-stderr-timeout",
        writable_roots=[str(workspace.resolve())],
        readable_roots=extra_ro_roots,
        read_only_paths=[],
        denied_globs=[],
        network=NetworkPolicy(enabled=False),
    )
    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
    )

    orig_build_argv = backend.build_argv

    def _build_argv_with_unwritable_status(spec: SandboxCommandSpec) -> list[str]:
        argv = orig_build_argv(spec)
        if "--status-file" in argv:
            sf_idx = argv.index("--status-file")
            argv[sf_idx + 1] = str(unwritable_status)
        return argv

    monkeypatch.setattr(backend, "build_argv", _build_argv_with_unwritable_status)

    # Noisy child writes 4 KiB to stderr WITHOUT trailing newline, then hangs until timeout.
    noisy_timeout_cmd = (
        f'"{py_cmd}" -c '
        "\"import sys, time; sys.stderr.write('E' * 4096); sys.stderr.flush(); time.sleep(5)\""
    )
    res = await execute_sandboxed_command(
        noisy_timeout_cmd,
        cwd=workspace,
        config=cfg,
        profile=profile,
        timeout_seconds=0.4,
        max_output_bytes=32,
        backend=backend,
    )
    assert res.exit_code == 124, f"Expected timeout exit_code=124, got {res}"
    assert res.stderr_truncated is True, f"Expected stderr_truncated=True, got {res}"
    assert res.timed_out is True, (
        f"Expected timed_out=True even when stderr truncated at 32 bytes: {res}"
    )


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="Linux-only live two-mount EXDEV same-filesystem quarantine test",
)
async def test_os_sandbox_linux_n3_cross_mount_exdev_same_fs_quarantine(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify real kernel EXDEV triggers same-fs private quarantine & recovery registration (N3)."""
    tmp_dev = os.stat(tmp_path).st_dev
    alt_mount_parent: Path | None = None
    for candidate in (Path("/dev/shm"), Path("/var/tmp"), Path("/tmp"), Path.home()):
        try:
            if (
                candidate.is_dir()
                and os.access(candidate, os.W_OK | os.X_OK)
                and os.stat(candidate).st_dev != tmp_dev
            ):
                alt_mount_parent = candidate
                break
        except OSError:
            continue

    if alt_mount_parent is None:
        pytest.skip("Single-mount Linux environment: no second writable mount available for EXDEV")

    state_dir = tmp_path / "n3_linux_state"
    state_dir.mkdir()
    with tempfile.TemporaryDirectory(
        dir=alt_mount_parent,
        prefix="codex-n3-exdev-",
    ) as raw_alt_root:
        alt_root = Path(raw_alt_root)
        workspace = alt_root / "workspace"
        workspace.mkdir()
        assert os.stat(workspace).st_dev != os.stat(state_dir).st_dev

        codex_dir = workspace / ".codex"
        nested_parent = workspace / "a" / "b"
        nested_parent.mkdir(parents=True)
        nested_codex = nested_parent / ".codex"
        assert not codex_dir.exists()
        assert not nested_codex.exists()

        # 1. Direct coordinated placeholder lifecycle across distinct filesystems (real EXDEV),
        #    including nested target `workspace/a/b/.codex` which MUST still quarantine strictly
        #    outside `workspace` (P8-6).
        with _coordinated_read_only_placeholders(
            [workspace],
            [".codex", "a/b/.codex"],
            state_dir=state_dir,
        ):
            assert codex_dir.is_dir()
            assert nested_codex.is_dir()

        assert not codex_dir.exists(), (
            "Cross-mount EXDEV placeholder must be removed from workspace via same-fs quarantine!"
        )
        assert not nested_codex.exists(), (
            "Nested cross-mount EXDEV placeholder must also be removed from workspace!"
        )
        assert list((workspace / "a").iterdir()) == [nested_parent], (
            "No quarantine directory may be created inside workspace/a (P8-6)!"
        )
        assert list(nested_parent.iterdir()) == []
        assert list(workspace.iterdir()) == [workspace / "a"], (
            "Workspace itself must remain free of quarantine directories (P8-6)!"
        )
        default_qdir = state_dir / "quarantine"
        if default_qdir.is_dir():
            assert list(default_qdir.glob("*.json")) == []

        roots_file = state_dir / "quarantine_roots.json"
        assert roots_file.is_file(), "Same-fs quarantine root must be registered after real EXDEV"
        roots_payload = json.loads(roots_file.read_text(encoding="utf-8"))
        registered_roots = [Path(p) for p in roots_payload.get("roots", [])]
        assert registered_roots, f"Expected registered same-fs quarantine root, got {roots_payload}"
        assert all(not _is_under_dir(qroot, workspace) for qroot in registered_roots), (
            f"Quarantine root must NEVER lie inside writable workspace: {registered_roots}"
        )
        assert any(
            os.stat(qroot).st_dev == os.stat(workspace).st_dev
            for qroot in registered_roots
            if qroot.is_dir()
        )

        # Safe default allow_posix_rmdir=False retains POSIX entries (P8-5); explicit offline
        # allow_posix_rmdir=True prunes them.
        default_prune = prune_quarantined_placeholders(state_dir, min_age_seconds=0.0)
        assert default_prune["pruned"] == 0
        assert default_prune["skipped_policy"] >= 2, (
            f"Expected default allow_posix_rmdir=False to retain entries, got {default_prune}"
        )
        prune_report = prune_quarantined_placeholders(
            state_dir,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert prune_report["pruned"] >= 2, f"Expected pruned >= 2, got {prune_report}"

        # 2. End-to-end live bwrap execution when OS sandbox is available on this Linux host.
        _require_live_os_sandbox()
        monkeypatch.setenv("CODEX_SANDBOX_PLACEHOLDER_STATE_DIR", str(state_dir))
        cfg = CodexConfig(
            execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
            sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        )
        res = await execute_sandboxed_command(
            "mkdir -p .codex && printf injected > .codex/config.toml",
            cwd=workspace,
            config=cfg,
            timeout_seconds=15.0,
        )
        assert res.exit_code != 0, f"Expected write to protected .codex to fail: {res}"
        assert not codex_dir.exists(), "Cross-mount placeholder leaked after live bwrap run!"
        prune_after_live = prune_quarantined_placeholders(
            state_dir,
            min_age_seconds=0.0,
            allow_posix_rmdir=True,
        )
        assert prune_after_live["pruned"] >= 1
