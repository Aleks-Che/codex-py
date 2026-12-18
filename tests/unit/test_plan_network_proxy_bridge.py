"""Unit and live-bridge tests for UDS, Windows Named Pipe, and ManagedSandboxProxy."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from codex_core.network_proxy import (
    LocalNetworkProxy,
    ManagedSandboxProxy,
    NamedPipeProxyBridge,
    SandboxProxyEndpoint,
    WindowsNamedPipeProxyBridge,
    build_named_pipe_sddl,
    build_uds_proxy_shim_code,
    validate_windows_sid,
)
from codex_protocol import NetworkPolicy

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


async def _start_echo_origin() -> tuple[asyncio.Server, int]:
    """Start a minimal local HTTP origin server that returns 200 OK with the request path."""

    async def _handler(
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            req_line = await asyncio.wait_for(reader.readline(), timeout=3.0)
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=3.0)
                if not line or line in (b"\r\n", b"\n"):
                    break
            parts = req_line.decode("latin-1").strip().split()
            path = parts[1] if len(parts) >= 2 else "/"
            body = f"origin-ok:{path}".encode()
            response = (
                f"HTTP/1.1 200 OK\r\n"
                f"Content-Type: text/plain\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()

    server = await asyncio.start_server(_handler, "127.0.0.1", 0)
    port = int(server.sockets[0].getsockname()[1])
    return server, port


async def _send_tcp_request(host: str, port: int, raw_request: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(raw_request)
        await writer.drain()
        chunks: list[bytes] = []
        while True:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        writer.close()
        with contextlib.suppress(OSError):
            await writer.wait_closed()


def _win32_pipe_exchange(pipe_name: str, raw_request: bytes) -> bytes:
    """Connect synchronously to a Windows Named Pipe, send request bytes, and read until EOF."""
    assert sys.platform == "win32"
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    k32.WaitNamedPipeW.restype = wintypes.BOOL
    k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPCVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k32.WriteFile.restype = wintypes.BOOL
    k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        wintypes.LPVOID,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.LPVOID,
    ]
    k32.ReadFile.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    generic_read = 0x80000000
    generic_write = 0x40000000
    open_existing = 3
    error_pipe_busy = 231
    invalid_handle = ctypes.c_void_p(-1).value

    handle = invalid_handle
    for _ in range(10):
        handle = k32.CreateFileW(
            pipe_name,
            generic_read | generic_write,
            0,
            None,
            open_existing,
            0,
            None,
        )
        if handle != invalid_handle:
            break
        err = ctypes.get_last_error()
        if err == error_pipe_busy:
            k32.WaitNamedPipeW(pipe_name, 1000)
            continue
        raise ctypes.WinError(err)

    if handle == invalid_handle:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        written = wintypes.DWORD(0)
        ok = k32.WriteFile(
            handle,
            raw_request,
            len(raw_request),
            ctypes.byref(written),
            None,
        )
        if not ok:
            raise ctypes.WinError(ctypes.get_last_error())
        assert written.value == len(raw_request)

        buf = ctypes.create_string_buffer(8192)
        nread = wintypes.DWORD(0)
        chunks: list[bytes] = []
        while True:
            ok = k32.ReadFile(handle, buf, 8192, ctypes.byref(nread), None)
            if not ok:
                break
            if nread.value == 0:
                break
            chunks.append(buf.raw[: nread.value])
        return b"".join(chunks)
    finally:
        k32.CloseHandle(handle)


def _win32_pipe_open_idle(pipe_name: str) -> int:
    """Open a Windows Named Pipe client handle without sending data (to test clean shutdown)."""
    assert sys.platform == "win32"
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    generic_read = 0x80000000
    generic_write = 0x40000000
    open_existing = 3
    invalid_handle = ctypes.c_void_p(-1).value

    handle = k32.CreateFileW(
        pipe_name,
        generic_read | generic_write,
        0,
        None,
        open_existing,
        0,
        None,
    )
    if handle == invalid_handle:
        raise ctypes.WinError(ctypes.get_last_error())
    return int(handle)


def _win32_close_handle(handle: int) -> None:
    assert sys.platform == "win32"
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.CloseHandle(wintypes.HANDLE(handle))


# ---------------------------------------------------------------------------
# 1. ManagedSandboxProxy TCP mode
# ---------------------------------------------------------------------------


async def test_managed_sandbox_proxy_tcp_allow_deny_private_ip_and_shutdown() -> None:
    origin, origin_port = await _start_echo_origin()
    try:
        # Allowed local origin (with block_private_ips=False to test allowed pass-through).
        allow_policy = NetworkPolicy(
            enabled=True,
            allow_domains=["127.0.0.1"],
            deny_domains=["blocked.example"],
            block_private_ips=False,
        )
        async with ManagedSandboxProxy(allow_policy, transport="tcp") as endpoint:
            assert isinstance(endpoint, SandboxProxyEndpoint)
            assert endpoint.host == "127.0.0.1"
            assert endpoint.port > 0
            assert endpoint.url == f"http://127.0.0.1:{endpoint.port}"
            assert endpoint.unix_socket_path is None
            assert endpoint.pipe_name is None
            assert endpoint.proxy_env == {
                "HTTP_PROXY": endpoint.url,
                "HTTPS_PROXY": endpoint.url,
                "http_proxy": endpoint.url,
                "https_proxy": endpoint.url,
                "NO_PROXY": "",
                "no_proxy": "",
            }

            allowed_resp = await _send_tcp_request(
                endpoint.host,
                endpoint.port,
                (
                    f"GET http://127.0.0.1:{origin_port}/hello HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{origin_port}\r\n\r\n"
                ).encode("ascii"),
            )
            assert allowed_resp.startswith(b"HTTP/1.1 200 OK")
            assert b"origin-ok:/hello" in allowed_resp

            denied_resp = await _send_tcp_request(
                endpoint.host,
                endpoint.port,
                b"GET http://blocked.example/secret HTTP/1.1\r\nHost: blocked.example\r\n\r\n",
            )
            assert denied_resp.startswith(b"HTTP/1.1 403 Forbidden")

            closed_port = endpoint.port

        # Verify clean shutdown: listener must be closed.
        with pytest.raises(OSError):
            await asyncio.wait_for(asyncio.open_connection("127.0.0.1", closed_port), timeout=1.0)

        # Private IP and CGNAT blocking with block_private_ips=True.
        strict_policy = NetworkPolicy(
            enabled=True,
            allow_domains=["pypi.org"],
            deny_domains=["evil.example"],
            block_private_ips=True,
        )
        async with ManagedSandboxProxy(strict_policy, transport="tcp") as strict_ep:
            for raw_req in (
                b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n",
                b"GET http://10.0.0.1/meta HTTP/1.1\r\nHost: 10.0.0.1\r\n\r\n",
                b"GET http://100.64.0.1/cgnat HTTP/1.1\r\nHost: 100.64.0.1\r\n\r\n",
                b"CONNECT 100.127.255.254:443 HTTP/1.1\r\nHost: 100.127.255.254:443\r\n\r\n",
                b"GET http://127.0.0.1/loopback HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            ):
                resp = await _send_tcp_request(strict_ep.host, strict_ep.port, raw_req)
                assert resp.startswith(b"HTTP/1.1 403 Forbidden"), raw_req
    finally:
        origin.close()
        await origin.wait_closed()


# ---------------------------------------------------------------------------
# 2. Windows NamedPipeProxyBridge LIVE tests
# ---------------------------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only Named Pipe live bridge test")
async def test_windows_named_pipe_proxy_bridge_live_allow_deny_and_clean_shutdown() -> None:
    assert WindowsNamedPipeProxyBridge is NamedPipeProxyBridge
    origin, origin_port = await _start_echo_origin()

    appcontainer_sid = "S-1-15-2-111111-222222-333333-444444-555555-666666-777777"
    policy = NetworkPolicy(
        enabled=True,
        allow_domains=["127.0.0.1"],
        deny_domains=["denied.example"],
        block_private_ips=False,
    )

    try:
        async with (
            LocalNetworkProxy(policy) as proxy,
            NamedPipeProxyBridge(
                proxy.host,
                proxy.port,
                allowed_sid=appcontainer_sid,
            ) as bridge,
        ):
            assert bridge.pipe_name.startswith("\\\\.\\pipe\\codex-proxy-")
            assert bridge.sddl == f"D:(A;;GRGW;;;OW)(A;;GRGW;;;{appcontainer_sid})"

            # 1. Allowed request over Named Pipe -> 200 OK
            req_ok = (
                f"GET http://127.0.0.1:{origin_port}/via-pipe HTTP/1.1\r\n"
                f"Host: 127.0.0.1:{origin_port}\r\n\r\n"
            ).encode("ascii")
            resp_ok = await asyncio.wait_for(
                asyncio.to_thread(_win32_pipe_exchange, bridge.pipe_name, req_ok),
                timeout=3.0,
            )
            assert resp_ok.startswith(b"HTTP/1.1 200 OK"), resp_ok
            assert b"origin-ok:/via-pipe" in resp_ok

            # 2. Denied domain over Named Pipe -> 403 Forbidden
            req_denied = (
                b"GET http://denied.example/secret HTTP/1.1\r\n"
                b"Host: denied.example\r\n\r\n"
            )
            resp_denied = await asyncio.wait_for(
                asyncio.to_thread(_win32_pipe_exchange, bridge.pipe_name, req_denied),
                timeout=3.0,
            )
            assert resp_denied.startswith(b"HTTP/1.1 403 Forbidden"), resp_denied

            # 3. Concurrent requests across multiple Named Pipe instances
            concurrent_resps = await asyncio.wait_for(
                asyncio.gather(
                    asyncio.to_thread(_win32_pipe_exchange, bridge.pipe_name, req_ok),
                    asyncio.to_thread(_win32_pipe_exchange, bridge.pipe_name, req_ok),
                    asyncio.to_thread(_win32_pipe_exchange, bridge.pipe_name, req_denied),
                ),
                timeout=3.0,
            )
            assert concurrent_resps[0].startswith(b"HTTP/1.1 200 OK")
            assert concurrent_resps[1].startswith(b"HTTP/1.1 200 OK")
            assert concurrent_resps[2].startswith(b"HTTP/1.1 403 Forbidden")

            # 4. Open an idle client connection and verify stop() finishes within 2s watchdog!
            idle_handle = await asyncio.to_thread(_win32_pipe_open_idle, bridge.pipe_name)
            try:
                started = time.monotonic()
                await asyncio.wait_for(bridge.stop(), timeout=2.0)
                elapsed = time.monotonic() - started
                assert elapsed < 2.0
            finally:
                _win32_close_handle(idle_handle)
    finally:
        origin.close()
        await origin.wait_closed()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only ManagedSandboxProxy named_pipe")
async def test_managed_sandbox_proxy_named_pipe_enforces_private_ip_and_stops_cleanly() -> None:
    strict_policy = NetworkPolicy(
        enabled=True,
        allow_domains=["pypi.org"],
        deny_domains=["evil.example"],
        block_private_ips=True,
    )
    appcontainer_sid = "S-1-15-2-10-20-30-40-50-60-70"

    mgr = ManagedSandboxProxy(
        strict_policy,
        transport="named_pipe",
        allowed_sid=appcontainer_sid,
    )
    async with mgr as endpoint:
        assert endpoint.pipe_name is not None
        assert endpoint.pipe_name.startswith("\\\\.\\pipe\\codex-proxy-")
        assert endpoint.proxy_env["CODEX_SANDBOX_PROXY_PIPE"] == endpoint.pipe_name
        assert endpoint.proxy_env["HTTP_PROXY"] == endpoint.url
        assert endpoint.proxy_env["NO_PROXY"] == ""

        for raw_req in (
            b"GET http://evil.example/ HTTP/1.1\r\nHost: evil.example\r\n\r\n",
            b"GET http://100.64.0.1/cgnat HTTP/1.1\r\nHost: 100.64.0.1\r\n\r\n",
            b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n",
        ):
            resp = await asyncio.wait_for(
                asyncio.to_thread(_win32_pipe_exchange, endpoint.pipe_name, raw_req),
                timeout=3.0,
            )
            assert resp.startswith(b"HTTP/1.1 403 Forbidden"), raw_req

        pipe_name_after = endpoint.pipe_name

    # Shutdown completed cleanly; pipe must no longer exist.
    with pytest.raises(OSError):
        await asyncio.wait_for(
            asyncio.to_thread(_win32_pipe_open_idle, pipe_name_after),
            timeout=2.0,
        )


# ---------------------------------------------------------------------------
# 3. SDDL builder & SID validation (injection defense)
# ---------------------------------------------------------------------------


def test_proxy_sddl_builder_accepts_valid_sids_and_rejects_malformed_or_injection_sids() -> None:
    assert build_named_pipe_sddl() == "D:(A;;GRGW;;;OW)"
    valid_sids = [
        "S-1-1-0",
        "S-1-5-18",
        "S-1-5-21-3623811015-3361044348-30300820-1013",
        "S-1-15-2-1-2-3-4-5-6-7",
        "S-1-281474976710655-4294967295",
    ]
    for sid in valid_sids:
        assert validate_windows_sid(sid) == sid
        assert build_named_pipe_sddl(sid) == f"D:(A;;GRGW;;;OW)(A;;GRGW;;;{sid})"

    assert (
        build_named_pipe_sddl(
            "S-1-15-2-1-2-3",
            owner_sid="S-1-5-21-100-200-300-1001",
        )
        == "D:(A;;GRGW;;;S-1-5-21-100-200-300-1001)(A;;GRGW;;;S-1-15-2-1-2-3)"
    )

    malformed_sids = [
        "",
        " ",
        "WD",
        "AU",
        "OW",
        "S-1-5-18)(A;;GA;;;WD",
        "S-1-5-18;extra",
        "S-1-5-18 ",
        " S-1-5-18",
        "S-1-5-18\n",
        "S-2-5-18",
        "S-1-5",
        "S-1-05-18",
        "S-1-5-01",
        "S-1-5--18",
        "S-1-5-4294967296",  # > 2^32 - 1
        "S-1-281474976710656-1",  # > 2^48 - 1
        "S-1-5-" + "-".join(["1"] * 16),  # > 15 subauthorities
    ]
    for bad_sid in malformed_sids:
        with pytest.raises(ValueError):
            validate_windows_sid(bad_sid)
        with pytest.raises(ValueError):
            build_named_pipe_sddl(bad_sid)
        with pytest.raises(ValueError):
            NamedPipeProxyBridge("127.0.0.1", 8080, allowed_sid=bad_sid)

    # Also validate pipe_name rejects traversal or illegal characters.
    for bad_pipe in ("", "..\\escape", "a\\b", "a/b", "bad\x00name", "has space"):
        with pytest.raises(ValueError):
            NamedPipeProxyBridge("127.0.0.1", 8080, pipe_name=bad_pipe)


# ---------------------------------------------------------------------------
# 4. UDS proxy shim generator & UDS listener support
# ---------------------------------------------------------------------------


def test_build_uds_proxy_shim_code_compiles_and_validates_path() -> None:
    code = build_uds_proxy_shim_code("/run/codex-proxy/proxy.sock")
    compiled = compile(code, "<uds_proxy_shim>", "exec")
    assert compiled is not None
    assert "AF_UNIX" in code
    assert "HTTP_PROXY" in code
    assert "CODEX_SANDBOX_PROXY_SOCKET" in code

    # Path containing quotes / spaces must be safely escaped without breaking syntax.
    tricky = "/tmp/dir with 'quotes' and \"double\"/proxy.sock"
    tricky_code = build_uds_proxy_shim_code(tricky)
    compile(tricky_code, "<uds_proxy_shim_tricky>", "exec")
    assert repr(tricky) in tricky_code

    with pytest.raises(ValueError):
        build_uds_proxy_shim_code("")
    with pytest.raises(ValueError):
        build_uds_proxy_shim_code("/tmp/bad\x00.sock")


async def test_local_proxy_uds_lifecycle_live_or_mocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sock_dir = tmp_path / "uds_dir"
    sock_path = sock_dir / "proxy.sock"
    policy = NetworkPolicy(
        enabled=True,
        allow_domains=["127.0.0.1"],
        deny_domains=["blocked.example"],
        block_private_ips=False,
    )

    if hasattr(asyncio, "start_unix_server"):
        # Real POSIX UDS test
        sock_dir.mkdir(parents=True, exist_ok=True)
        sock_path.write_text("stale", encoding="utf-8")

        origin, origin_port = await _start_echo_origin()
        try:
            async with ManagedSandboxProxy(
                policy,
                transport="unix",
                unix_socket_path=sock_path,
            ) as endpoint:
                assert endpoint.unix_socket_path == sock_path
                assert endpoint.proxy_env["CODEX_SANDBOX_PROXY_SOCKET"] == str(sock_path)
                assert sock_path.exists()
                mode = stat.S_IMODE(os.stat(sock_path).st_mode)
                assert mode == 0o600

                open_unix: Any = getattr(asyncio, "open_unix_connection", None)
                assert open_unix is not None
                reader, writer = await open_unix(path=str(sock_path))
                try:
                    req = (
                        f"GET http://127.0.0.1:{origin_port}/uds-ok HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{origin_port}\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    resp = await asyncio.wait_for(reader.read(4096), timeout=3.0)
                    assert resp.startswith(b"HTTP/1.1 200 OK")
                    assert b"origin-ok:/uds-ok" in resp
                finally:
                    writer.close()
                    with contextlib.suppress(OSError):
                        await writer.wait_closed()

            assert not sock_path.exists()
        finally:
            origin.close()
            await origin.wait_closed()
    else:
        # Windows: verify fail-closed NotImplementedError when start_unix_server is absent.
        proxy_win = LocalNetworkProxy(policy)
        with pytest.raises(NotImplementedError):
            await proxy_win.start_unix(sock_path)

        with pytest.raises(NotImplementedError):
            async with ManagedSandboxProxy(policy, transport="unix", unix_socket_path=sock_path):
                pass

        # Mock asyncio.start_unix_server to verify stale cleanup, chmod, env, and unlink.
        closed_events: list[str] = []

        class _FakeUnixServer:
            def close(self) -> None:
                closed_events.append("close")

            async def wait_closed(self) -> None:
                closed_events.append("wait_closed")

        async def _fake_start_unix_server(
            client_cb: Any,
            *,
            path: str,
        ) -> _FakeUnixServer:
            assert callable(client_cb)
            p = Path(path)
            assert not p.exists(), "Stale socket file should have been unlinked before bind"
            p.write_bytes(b"mock-socket")
            return _FakeUnixServer()

        sock_dir.mkdir(parents=True, exist_ok=True)
        sock_path.write_text("stale-socket-file", encoding="utf-8")
        monkeypatch.setattr(asyncio, "start_unix_server", _fake_start_unix_server, raising=False)

        async with ManagedSandboxProxy(
            policy,
            transport="unix",
            unix_socket_path=sock_path,
        ) as endpoint:
            assert endpoint.unix_socket_path == sock_path
            assert endpoint.proxy_env["CODEX_SANDBOX_PROXY_SOCKET"] == str(sock_path)
            assert sock_path.exists()

        assert closed_events == ["close", "wait_closed"]
        assert not sock_path.exists()

        # Also exercise LocalNetworkProxy(unix_socket_path=...) + stop() directly.
        direct_sock = tmp_path / "direct_uds" / "direct.sock"
        direct_proxy = LocalNetworkProxy(policy, unix_socket_path=direct_sock)
        assert direct_proxy.unix_socket_path == direct_sock
        await direct_proxy.start()
        assert direct_sock.exists()
        await direct_proxy.stop()
        assert not direct_sock.exists()
