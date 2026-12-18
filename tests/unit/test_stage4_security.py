"""Stage 4 Block A security tests: permissions, execpolicy, proxy, auto-review, sandboxes."""

from __future__ import annotations

import asyncio
import contextlib
import socket
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from codex_core.auto_review import AutoReviewGate
from codex_core.execpolicy import (
    ExecPolicyEngine,
    ExecPolicyRule,
    parse_rules_file,
    split_shell_chain,
)
from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelChunk
from codex_core.network_proxy import DomainMatcher, LocalNetworkProxy
from codex_core.permissions import (
    BUILTIN_PERMISSION_PROFILES,
    resolve_permission_profile,
    validate_permission_config,
)
from codex_core.sandbox import (
    LinuxBwrapSandboxBackend,
    MacOSSeatbeltSandboxBackend,
    SandboxCommandSpec,
    SandboxUnavailableError,
    WindowsRustSandboxBackend,
    select_sandbox_backend,
)
from codex_protocol import (
    ApprovalDecision,
    CodexConfig,
    ExecDecision,
    ExecutionTrustMode,
    NetworkPolicy,
    PermissionProfile,
    SandboxMode,
)

# ---------------------------------------------------------------------------
# 1. Permission Profiles
# ---------------------------------------------------------------------------


def test_builtin_permission_profiles_and_workspace_resolution(tmp_path: Path) -> None:
    assert set(BUILTIN_PERMISSION_PROFILES) == {
        ":read-only",
        ":workspace",
        ":danger-full-access",
    }

    ro = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.READ_ONLY),
        workspace_root=tmp_path,
    )
    assert ro.name == ":read-only"
    assert ro.writable_roots == []
    assert ro.network.enabled is False
    assert ".git" in ro.read_only_paths

    ws = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.WORKSPACE_WRITE),
        workspace_root=tmp_path,
    )
    assert ws.name == ":workspace"
    assert ws.writable_roots == [str(tmp_path.resolve())]
    assert ws.network.enabled is False
    assert {".git", ".codex", ".agents", ".aws"}.issubset(set(ws.read_only_paths))

    full = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.DANGER_FULL_ACCESS),
        workspace_root=tmp_path,
    )
    assert full.name == ":danger-full-access"
    assert full.network.enabled is True
    assert full.network.block_private_ips is False


def test_permission_profile_inheritance_merges_deterministically(tmp_path: Path) -> None:
    extra_dir = str((tmp_path / "extra").resolve())
    config = CodexConfig(
        default_permissions="ci-child",
        permissions={
            "ci-base": PermissionProfile(
                name="ci-base",
                extends=":workspace",
                description="CI base profile",
                writable_roots=[extra_dir],
                read_only_paths=["secrets"],
                denied_globs=["**/*.pem"],
                network=NetworkPolicy(
                    enabled=True,
                    allow_domains=["pypi.org"],
                    deny_domains=["evil.example"],
                ),
            ),
            "ci-child": PermissionProfile(
                name="ci-child",
                extends="ci-base",
                denied_globs=["**/*.key"],
            ),
        },
    )

    resolved = resolve_permission_profile(config, workspace_root=tmp_path)
    assert resolved.name == "ci-child"
    assert resolved.extends is None
    assert resolved.description == "CI base profile"
    assert resolved.writable_roots == [str(tmp_path.resolve()), extra_dir]
    assert resolved.read_only_paths == [".git", ".codex", ".agents", ".aws", "secrets"]
    assert resolved.denied_globs == ["**/*.env", "**/.env.*", "**/*.pem", "**/*.key"]
    # Inherited untouched from ci-base because ci-child did not override network.
    assert resolved.network.enabled is True
    assert resolved.network.allow_domains == ["pypi.org"]
    assert resolved.network.deny_domains == ["evil.example"]
    assert resolved.network.block_private_ips is True


def test_permission_profile_cycle_and_missing_parent_rejected(tmp_path: Path) -> None:
    cyclic = CodexConfig(
        permissions={
            "alpha": PermissionProfile(name="alpha", extends="beta"),
            "beta": PermissionProfile(name="beta", extends="alpha"),
        }
    )
    with pytest.raises(ValueError, match="Cycle detected"):
        resolve_permission_profile(cyclic, workspace_root=tmp_path, name="alpha")

    missing_parent = CodexConfig(
        permissions={
            "orphan": PermissionProfile(name="orphan", extends="nonexistent"),
        }
    )
    with pytest.raises(ValueError, match="unknown parent 'nonexistent'"):
        resolve_permission_profile(missing_parent, workspace_root=tmp_path, name="orphan")


def test_validate_permission_config_rejects_conflicting_legacy_sandbox_mode(
    tmp_path: Path,
) -> None:
    # Default sandbox_mode not explicitly passed -> valid.
    ok_cfg = CodexConfig(default_permissions=":read-only")
    validate_permission_config(ok_cfg)
    assert resolve_permission_profile(ok_cfg, workspace_root=tmp_path).name == ":read-only"

    # Matching explicit sandbox_mode -> valid.
    matching_cfg = CodexConfig(
        default_permissions=":read-only",
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    validate_permission_config(matching_cfg)

    # Conflicting explicit legacy sandbox_mode -> rejected.
    conflict_cfg = CodexConfig(
        default_permissions=":read-only",
        sandbox_mode=SandboxMode.DANGER_FULL_ACCESS,
    )
    with pytest.raises(ValueError, match="Conflicting permission configuration"):
        validate_permission_config(conflict_cfg)


# ---------------------------------------------------------------------------
# 2. Execpolicy Rules & Shell Chain Evaluation
# ---------------------------------------------------------------------------


def test_parse_rules_file_ast_and_rejects_code_execution() -> None:
    rules_text = """
# Comment line
prefix_rule(pattern=["git", "status"], decision="allow", justification="read-only git status")
prefix_rule(pattern=["git", ["push", "reset"]], decision="prompt", justification="mutates git")
prefix_rule(pattern=["rm", "-rf"], decision="forbidden", justification="destructive delete")
"""
    rules = parse_rules_file(rules_text)
    assert rules == [
        ExecPolicyRule(("git", "status"), ExecDecision.ALLOW, "read-only git status"),
        ExecPolicyRule(("git", "push"), ExecDecision.PROMPT, "mutates git"),
        ExecPolicyRule(("git", "reset"), ExecDecision.PROMPT, "mutates git"),
        ExecPolicyRule(("rm", "-rf"), ExecDecision.FORBIDDEN, "destructive delete"),
    ]

    with pytest.raises(ValueError):
        parse_rules_file('__import__("os").system("echo pwned")')

    with pytest.raises(ValueError):
        parse_rules_file('prefix_rule(pattern=[__import__("os").getcwd()], decision="allow")')


def test_split_shell_chain_quotes_escapes_and_unsafe_syntax() -> None:
    segments, unsafe = split_shell_chain(
        'git status && echo "a && b | c" | grep \'x; y\' ; ls \\;foo || true'
    )
    assert unsafe is False
    assert segments == [
        "git status",
        'echo "a && b | c"',
        "grep 'x; y'",
        "ls \\;foo",
        "true",
    ]

    for dangerous in [
        "echo $(whoami)",
        'echo "$(id)"',
        "echo `uname -a`",
        "diff <(ls a) <(ls b)",
        'echo "unterminated',
    ]:
        _, is_unsafe = split_shell_chain(dangerous)
        assert is_unsafe is True, f"Expected unsafe syntax for: {dangerous}"


def test_execpolicy_engine_priority_and_unsafe_elevation() -> None:
    engine = ExecPolicyEngine.from_rules_text(
        """
prefix_rule(pattern=["git", "status"], decision="allow")
prefix_rule(pattern=["echo"], decision="allow")
prefix_rule(pattern=["pytest"], decision="prompt", justification="runs test suite")
prefix_rule(pattern=["rm", "-rf"], decision="forbidden", justification="no recursive force delete")
"""
    )

    allow_v = engine.evaluate("git status && echo ok")
    assert allow_v.decision == ExecDecision.ALLOW
    assert len(allow_v.segments) == 2

    prompt_v = engine.evaluate("git status && pytest -q")
    assert prompt_v.decision == ExecDecision.PROMPT
    assert "runs test suite" in prompt_v.reason

    unmatched_v = engine.evaluate("git status | head -n 5")
    assert unmatched_v.decision == ExecDecision.PROMPT

    forbidden_v = engine.evaluate("git status && pytest && rm -rf /tmp/foo")
    assert forbidden_v.decision == ExecDecision.FORBIDDEN
    assert "no recursive force delete" in forbidden_v.reason

    env_bypass_v = engine.evaluate("FOO=1 rm -rf /tmp/foo")
    assert env_bypass_v.decision == ExecDecision.FORBIDDEN

    unsafe_allow_v = engine.evaluate("echo $(cat /etc/passwd)")
    assert unsafe_allow_v.decision == ExecDecision.PROMPT

    unsafe_forbidden_v = engine.evaluate("rm -rf $(echo /)")
    assert unsafe_forbidden_v.decision == ExecDecision.FORBIDDEN


# ---------------------------------------------------------------------------
# 3. DomainMatcher & Live LocalNetworkProxy
# ---------------------------------------------------------------------------


def test_domain_matcher_patterns_deny_precedence_and_private_ip_blocking(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    disabled = DomainMatcher(NetworkPolicy(enabled=False, allow_domains=["pypi.org"]))
    assert disabled.is_host_allowed("pypi.org")[0] is False

    policy = NetworkPolicy(
        enabled=True,
        allow_domains=["pypi.org", "*.example.com", "**.github.com"],
        deny_domains=["secret.example.com", "*.blocked.github.com"],
        block_private_ips=True,
    )
    matcher = DomainMatcher(policy)

    # Stub DNS so tests are deterministic and offline-safe.
    def _fake_getaddrinfo(
        host: str,
        port: object,
        *args: object,
        **kwargs: object,
    ) -> list[tuple[int, int, int, str, tuple[str, int]]]:
        del port, args, kwargs
        if host == "rebind.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0))]
        if host == "metadata.example.com":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    # Exact match
    assert matcher.is_host_allowed("pypi.org")[0] is True
    assert matcher.is_host_allowed("files.pypi.org")[0] is False

    # *.example.com matches subdomains without apex
    assert matcher.is_host_allowed("api.example.com")[0] is True
    assert matcher.is_host_allowed("example.com")[0] is False

    # **.github.com matches apex + subdomains
    assert matcher.is_host_allowed("github.com")[0] is True
    assert matcher.is_host_allowed("api.github.com")[0] is True
    assert matcher.is_host_allowed("a.b.github.com")[0] is True

    # deny_domains always wins over allow_domains
    assert matcher.is_host_allowed("secret.example.com")[0] is False
    assert matcher.is_host_allowed("x.blocked.github.com")[0] is False

    # Private / loopback / link-local / IPv6 IP literals blocked
    for blocked_host in [
        "127.0.0.1",
        "localhost",
        "sub.localhost",
        "10.0.0.5",
        "192.168.1.1",
        "169.254.169.254",
        "::1",
        "::ffff:127.0.0.1",
        "224.0.0.1",
    ]:
        assert matcher.is_host_allowed(blocked_host)[0] is False, blocked_host

    # DNS rebinding caught
    assert matcher.is_host_allowed("rebind.example.com")[0] is False
    assert matcher.is_host_allowed("metadata.example.com")[0] is False


async def test_local_network_proxy_blocks_loopback_and_denied_hosts() -> None:
    policy = NetworkPolicy(
        enabled=True,
        allow_domains=["pypi.org", "*.example.com"],
        deny_domains=["denied.example.com"],
        block_private_ips=True,
    )

    async with LocalNetworkProxy(policy) as proxy:
        assert proxy.url == f"http://127.0.0.1:{proxy.port}"

        for request_bytes in [
            b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n",
            b"GET http://127.0.0.1:80/secret HTTP/1.1\r\nHost: 127.0.0.1:80\r\n\r\n",
            b"CONNECT denied.example.com:443 HTTP/1.1\r\nHost: denied.example.com:443\r\n\r\n",
            b"GET http://unlisted.org/ HTTP/1.1\r\nHost: unlisted.org\r\n\r\n",
        ]:
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            try:
                writer.write(request_bytes)
                await writer.drain()
                raw_response = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                status_line = raw_response.split(b"\r\n", 1)[0]
                assert status_line == b"HTTP/1.1 403 Forbidden"
            finally:
                writer.close()
                await writer.wait_closed()


async def test_local_network_proxy_forwards_allowed_http_and_connect() -> None:
    async def _origin_handler(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            line = await reader.readline()
            if line.startswith(b"PING"):
                writer.write(b"PONG\n")
                await writer.drain()
                return
            while True:
                hdr = await reader.readline()
                if not hdr or hdr == b"\r\n":
                    break
            body = b"hello-from-origin"
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\n" + body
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
            # Plain HTTP forwarding
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
            try:
                req = (
                    f"GET http://127.0.0.1:{origin_port}/test HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(4096), timeout=5.0)
                assert b"HTTP/1.1 200 OK" in resp
                assert b"hello-from-origin" in resp
            finally:
                writer.close()
                await writer.wait_closed()

            # CONNECT tunnel forwarding
            reader2, writer2 = await asyncio.open_connection("127.0.0.1", proxy.port)
            try:
                connect_req = (
                    f"CONNECT 127.0.0.1:{origin_port} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n"
                ).encode("ascii")
                writer2.write(connect_req)
                await writer2.drain()
                established = await asyncio.wait_for(reader2.readuntil(b"\r\n\r\n"), timeout=5.0)
                assert established.startswith(b"HTTP/1.1 200 Connection Established")
                writer2.write(b"PING\n")
                await writer2.drain()
                pong = await asyncio.wait_for(reader2.readline(), timeout=5.0)
                assert pong == b"PONG\n"
            finally:
                writer2.close()
                await writer2.wait_closed()
    finally:
        origin.close()
        await origin.wait_closed()


# ---------------------------------------------------------------------------
# 4. Fail-Closed AutoReviewGate
# ---------------------------------------------------------------------------


class _FailingProvider:
    name: str = "failing"

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        raise RuntimeError("guardian backend offline")
        yield ModelChunk()  # pragma: no cover


class _SlowProvider:
    name: str = "slow"

    def __init__(self, delay_seconds: float) -> None:
        self._delay = delay_seconds

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        await asyncio.sleep(self._delay)
        yield ModelChunk(text_delta='{"decision": "accept", "reason": "too late"}')


async def _call_gate(gate: AutoReviewGate, summary: str = "run ls") -> ApprovalDecision:
    return await gate.request_approval(
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_1",
        kind="command",
        summary=summary,
        details={"command": summary},
    )


async def test_auto_review_gate_valid_accept_and_decline() -> None:
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta='{"decision": "accept", "reason": "read-only check"}')],
            [ModelChunk(text_delta='{"decision": "decline", "reason": "risky write"}')],
        ]
    )
    gate = AutoReviewGate(provider, model="guardian-1")

    assert await _call_gate(gate, "git status") == ApprovalDecision.ACCEPT
    assert gate.consecutive_denials == 0
    assert await _call_gate(gate, "rm -rf build") == ApprovalDecision.DECLINE
    assert gate.consecutive_denials == 1


async def test_auto_review_gate_fail_closed_on_malformed_json_exception_and_timeout() -> None:
    bad_json_provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta="Sure! Go ahead and run it.")],
            [ModelChunk(text_delta='{"decision": "maybe", "reason": "unsure"}')],
        ]
    )
    gate = AutoReviewGate(bad_json_provider, model="guardian-1", max_consecutive_denials=5)
    assert await _call_gate(gate) == ApprovalDecision.DECLINE
    assert await _call_gate(gate) == ApprovalDecision.DECLINE

    exc_gate = AutoReviewGate(_FailingProvider(), model="guardian-1")
    assert await _call_gate(exc_gate) == ApprovalDecision.DECLINE

    timeout_gate = AutoReviewGate(
        _SlowProvider(delay_seconds=0.5),
        model="guardian-1",
        timeout_seconds=0.05,
    )
    assert await _call_gate(timeout_gate) == ApprovalDecision.DECLINE


async def test_auto_review_gate_three_consecutive_denials_cancels_turn() -> None:
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta='{"decision": "decline", "reason": "deny 1"}')],
            [ModelChunk(text_delta="not-json-deny-2")],
            [ModelChunk(text_delta='{"decision": "accept", "reason": "resets streak"}')],
            [ModelChunk(text_delta='{"decision": "decline", "reason": "new streak 1"}')],
            [ModelChunk(text_delta='{"decision": "decline", "reason": "new streak 2"}')],
            [ModelChunk(text_delta='{"decision": "decline", "reason": "new streak 3"}')],
        ]
    )
    gate = AutoReviewGate(provider, model="guardian-1", max_consecutive_denials=3)

    assert await _call_gate(gate) == ApprovalDecision.DECLINE
    assert await _call_gate(gate) == ApprovalDecision.DECLINE
    assert await _call_gate(gate) == ApprovalDecision.ACCEPT
    assert gate.consecutive_denials == 0

    assert await _call_gate(gate) == ApprovalDecision.DECLINE
    assert await _call_gate(gate) == ApprovalDecision.DECLINE
    assert await _call_gate(gate) == ApprovalDecision.CANCEL
    assert gate.consecutive_denials == 3


# ---------------------------------------------------------------------------
# 5. OS Sandbox Backends
# ---------------------------------------------------------------------------


def test_linux_bwrap_argv_builder(tmp_path: Path) -> None:
    profile = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.WORKSPACE_WRITE),
        workspace_root=tmp_path,
    )
    enforceable_profile = profile.model_copy(
        update={"denied_globs": [], "network": NetworkPolicy(enabled=False)}
    )
    spec = SandboxCommandSpec(command="echo hi", cwd=tmp_path, profile=enforceable_profile)
    backend = LinuxBwrapSandboxBackend(bwrap_path="/usr/bin/bwrap")
    argv = backend.build_argv(spec)

    assert argv[0] == "/usr/bin/bwrap"
    assert "--die-with-parent" in argv
    assert "--unshare-pid" in argv
    assert "--unshare-net" in argv
    assert "--tmpfs" in argv
    ro_idx = argv.index("--ro-bind")
    assert argv[ro_idx : ro_idx + 3] == ["--ro-bind", "/", "/"]

    ws_str = str(tmp_path.resolve())
    bind_idx = argv.index("--bind")
    assert argv[bind_idx : bind_idx + 3] == ["--bind", ws_str, ws_str]

    for protected in (".git", ".codex", ".agents", ".aws"):
        expected = str(tmp_path.resolve() / protected)
        assert expected in argv

    assert argv[-4:] == ["--", "/bin/sh", "-c", "echo hi"]

    # When unfiltered network is enabled, --unshare-net is omitted.
    net_profile = enforceable_profile.model_copy(
        update={
            "network": NetworkPolicy(
                enabled=True,
                allow_domains=[],
                deny_domains=[],
                block_private_ips=False,
            )
        }
    )
    net_argv = backend.build_argv(
        SandboxCommandSpec(command="curl https://pypi.org", cwd=tmp_path, profile=net_profile)
    )
    assert "--unshare-net" not in net_argv

    # Valid denied_globs materialize /dev/null overlays; traversal globs and unproxied
    # domain-filtered network rules fail closed.
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    globs_argv = backend.build_argv(
        SandboxCommandSpec(command="echo hi", cwd=tmp_path, profile=profile)
    )
    assert "/dev/null" in globs_argv
    assert str(env_file.resolve()) in globs_argv

    bad_glob_profile = profile.model_copy(update={"denied_globs": ["../outside.env"]})
    with pytest.raises(SandboxUnavailableError, match="denied_globs"):
        backend.build_argv(
            SandboxCommandSpec(command="echo hi", cwd=tmp_path, profile=bad_glob_profile)
        )

    filtered_net_profile = enforceable_profile.model_copy(
        update={"network": NetworkPolicy(enabled=True, allow_domains=["pypi.org"])}
    )
    with pytest.raises(SandboxUnavailableError, match="network"):
        backend.build_argv(
            SandboxCommandSpec(
                command="curl https://pypi.org",
                cwd=tmp_path,
                profile=filtered_net_profile,
            )
        )


def test_macos_seatbelt_argv_and_sbpl_builder(tmp_path: Path) -> None:
    profile = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.WORKSPACE_WRITE),
        workspace_root=tmp_path,
    )
    enforceable_profile = profile.model_copy(
        update={"denied_globs": [], "network": NetworkPolicy(enabled=False)}
    )
    spec = SandboxCommandSpec(command="ls -la", cwd=tmp_path, profile=enforceable_profile)
    backend = MacOSSeatbeltSandboxBackend(sandbox_exec_path="/usr/bin/sandbox-exec")
    argv = backend.build_argv(spec)

    assert argv[0] == "/usr/bin/sandbox-exec"
    assert argv[1] == "-p"
    sbpl = argv[2]
    assert "(version 1)" in sbpl
    assert "(deny file-write*)" in sbpl
    assert "(allow file-write* (subpath" in sbpl
    assert "(deny network*)" in sbpl
    assert ".git" in sbpl
    assert argv[-4:] == ["--", "/bin/sh", "-c", "ls -la"]

    net_profile = enforceable_profile.model_copy(
        update={
            "network": NetworkPolicy(
                enabled=True,
                allow_domains=[],
                deny_domains=[],
                block_private_ips=False,
            )
        }
    )
    net_sbpl = backend.build_profile(
        SandboxCommandSpec(command="ls", cwd=tmp_path, profile=net_profile)
    )
    assert "(allow network*)" in net_sbpl
    assert "(deny network*)" not in net_sbpl

    # Valid denied_globs materialize literal SBPL deny rules; traversal globs and unproxied
    # domain-filtered network rules fail closed.
    env_file = tmp_path / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    globs_sbpl = backend.build_profile(
        SandboxCommandSpec(command="ls -la", cwd=tmp_path, profile=profile)
    )
    assert "file-read* file-write*" in globs_sbpl
    assert ".env" in globs_sbpl

    bad_glob_profile = profile.model_copy(update={"denied_globs": ["../outside.env"]})
    with pytest.raises(SandboxUnavailableError, match="denied_globs"):
        backend.build_argv(
            SandboxCommandSpec(command="ls -la", cwd=tmp_path, profile=bad_glob_profile)
        )

    filtered_net_profile = enforceable_profile.model_copy(
        update={"network": NetworkPolicy(enabled=True, allow_domains=["pypi.org"])}
    )
    with pytest.raises(SandboxUnavailableError, match="network"):
        backend.build_profile(
            SandboxCommandSpec(command="ls", cwd=tmp_path, profile=filtered_net_profile)
        )


def test_select_sandbox_backend_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert select_sandbox_backend(ExecutionTrustMode.TRUSTED_LOCAL_DEV) is None

    monkeypatch.setattr("shutil.which", lambda _name: None)
    monkeypatch.delenv("CODEX_WIN_SANDBOX_BIN", raising=False)
    monkeypatch.delenv("CODEX_ALLOW_DEV_SANDBOX_BIN", raising=False)

    with pytest.raises(SandboxUnavailableError):
        select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED, platform="linux")

    with pytest.raises(SandboxUnavailableError):
        select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED, platform="freebsd")

    monkeypatch.setattr(WindowsRustSandboxBackend, "resolve_binary", lambda _self: None)
    with pytest.raises(SandboxUnavailableError):
        select_sandbox_backend(ExecutionTrustMode.OS_SANDBOXED, platform="win32")


def test_windows_rust_sandbox_argv_builder(tmp_path: Path) -> None:
    fake_exe = tmp_path / "codex-win-sandbox.exe"
    fake_exe.write_bytes(b"MZ")

    profile = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.READ_ONLY),
        workspace_root=tmp_path,
    )
    spec = SandboxCommandSpec(
        command="echo hello",
        cwd=tmp_path,
        profile=profile,
        timeout_seconds=12.5,
    )
    backend = WindowsRustSandboxBackend(binary_path=fake_exe)
    assert backend.is_binary_present() is True
    assert backend.is_available() is False
    argv = backend.build_argv(spec)

    assert argv[0] == str(fake_exe)
    assert argv[1:7] == [
        "--cwd",
        str(tmp_path.resolve()),
        "--mode",
        "read-only",
        "--timeout-ms",
        "12500",
    ]
    assert "--network" in argv
    net_idx = argv.index("--network")
    assert argv[net_idx + 1] == "off"
    sep_idx = argv.index("--")
    assert argv[sep_idx + 1].lower().endswith("cmd.exe")
    assert argv[sep_idx + 2 :] == ["/d", "/s", "/c", "echo hello"]
    assert "--allow-fallback" not in argv


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only live Rust sandbox execution")
async def test_windows_rust_sandbox_live_execution(tmp_path: Path) -> None:
    backend = WindowsRustSandboxBackend()
    if not backend.is_available():
        pytest.skip("codex-win-sandbox.exe not built in workspace")

    profile = resolve_permission_profile(
        CodexConfig(sandbox_mode=SandboxMode.WORKSPACE_WRITE),
        workspace_root=tmp_path,
    )
    spec = SandboxCommandSpec(
        command="echo codex-win-sandbox-live-ok",
        cwd=tmp_path,
        profile=profile,
        timeout_seconds=15.0,
    )
    argv = backend.build_argv(spec)
    proc = await asyncio.create_subprocess_exec(
        *argv,
        cwd=str(tmp_path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=15.0)
    finally:
        transport = getattr(proc, "_transport", None)
        if transport is not None and proc.returncode is not None:
            with contextlib.suppress(Exception):
                transport.close()
    assert proc.returncode == 0, f"stderr={stderr.decode(errors='replace')}"
    assert "codex-win-sandbox-live-ok" in stdout.decode(errors="replace")
