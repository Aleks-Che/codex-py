"""Domain allow/deny matcher with DNS-rebinding protection and local HTTP/CONNECT proxy."""

from __future__ import annotations

import asyncio
import contextlib
import ctypes
import ipaddress
import os
import re
import secrets
import shutil
import socket
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Literal
from urllib.parse import urlsplit

from codex_protocol import NetworkPolicy

_MAX_HEADER_BYTES = 65_536
_MAX_BODY_BYTES = 16 * 1024 * 1024
_HEADER_READ_TIMEOUT = 15.0
_BODY_READ_TIMEOUT = 15.0
_CONNECT_TIMEOUT = 15.0
_PIPE_CHUNK_SIZE = 16_384

_NON_PUBLIC_IPV4_NETWORKS: tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.IPv4Network("0.0.0.0/8"),  # Unspecified / "this host"
    ipaddress.IPv4Network("10.0.0.0/8"),  # RFC 1918 private
    ipaddress.IPv4Network("100.64.0.0/10"),  # RFC 6598 Shared Address Space (CGNAT)
    ipaddress.IPv4Network("127.0.0.0/8"),  # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),  # Link-local
    ipaddress.IPv4Network("172.16.0.0/12"),  # RFC 1918 private
    ipaddress.IPv4Network("192.0.0.0/24"),  # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),  # TEST-NET-1 documentation
    ipaddress.IPv4Network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.IPv4Network("198.18.0.0/15"),  # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),  # TEST-NET-2 documentation
    ipaddress.IPv4Network("203.0.113.0/24"),  # TEST-NET-3 documentation
    ipaddress.IPv4Network("224.0.0.0/4"),  # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),  # Reserved / broadcast
)

_NON_PUBLIC_IPV6_NETWORKS: tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.IPv6Network("::/128"),  # Unspecified
    ipaddress.IPv6Network("::1/128"),  # Loopback
    ipaddress.IPv6Network("64:ff9b::/96"),  # NAT64 well-known prefix
    ipaddress.IPv6Network("64:ff9b:1::/48"),  # NAT64 local-use
    ipaddress.IPv6Network("100::/64"),  # Discard-Only
    ipaddress.IPv6Network("2001:db8::/32"),  # Documentation
    ipaddress.IPv6Network("fc00::/7"),  # Unique local (ULA)
    ipaddress.IPv6Network("fe80::/10"),  # Link-local
    ipaddress.IPv6Network("ff00::/8"),  # Multicast
)


class _ProxyHttpError(Exception):
    """Structured HTTP error raised during request validation or body framing."""

    def __init__(self, status_code: int, status_text: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.status_text = status_text
        self.message = message


def _normalize_host(raw_host: str) -> str:
    """Strip whitespace, port suffix, IPv6 brackets, trailing dot, and lowercase."""
    host = raw_host.strip()
    if not host:
        return ""
    if host.startswith("["):
        end_bracket = host.find("]")
        if end_bracket != -1:
            host = host[1:end_bracket]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    return host.rstrip(".").lower()


def _parse_ip_literal(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return an IP address object if ``host`` is a valid IP literal, else ``None``."""
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _is_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if ``addr`` is non-global, private, CGNAT, or special-purpose."""
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return _is_non_public_ip(addr.ipv4_mapped)
        if addr.sixtofour is not None and _is_non_public_ip(addr.sixtofour):
            return True
        if addr.teredo is not None:
            teredo_server, teredo_client = addr.teredo
            if _is_non_public_ip(teredo_server) or _is_non_public_ip(teredo_client):
                return True
        if any(addr in net for net in _NON_PUBLIC_IPV6_NETWORKS):
            return True
    elif any(addr in net for net in _NON_PUBLIC_IPV4_NETWORKS):
        return True

    return bool(
        not addr.is_global
        or addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


def _matches_domain_pattern(host: str, pattern: str) -> bool:
    """Match normalized ``host`` against exact, ``*.example.com``, or ``**.example.com``."""
    pat = _normalize_host(pattern)
    if not pat:
        return False
    if pat in ("*", "**"):
        return True
    if pat.startswith("**."):
        base = pat[3:]
        if not base:
            return False
        return host == base or host.endswith(f".{base}")
    if pat.startswith("*."):
        base = pat[2:]
        if not base:
            return False
        return host != base and host.endswith(f".{base}")
    return host == pat


def _parse_authority(authority: str, default_port: int) -> tuple[str, int] | None:
    """Parse ``host[:port]`` or ``[ipv6][:port]`` authority string."""
    text = authority.strip()
    if not text:
        return None
    if text.startswith("["):
        end_bracket = text.find("]")
        if end_bracket == -1:
            return None
        host = text[1:end_bracket]
        rest = text[end_bracket + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":"):
            return None
        try:
            port = int(rest[1:])
        except ValueError:
            return None
    elif ":" in text:
        host_part, port_part = text.rsplit(":", 1)
        host = host_part
        try:
            port = int(port_part)
        except ValueError:
            return None
    else:
        host = text
        port = default_port

    if not host or not (1 <= port <= 65535):
        return None
    return host, port


class DomainMatcher:
    """Evaluates target hosts against ``NetworkPolicy`` with DNS-rebinding defense."""

    def __init__(self, policy: NetworkPolicy) -> None:
        self._policy = policy

    @property
    def policy(self) -> NetworkPolicy:
        """Return the configured ``NetworkPolicy``."""
        return self._policy

    def check_ip_allowed(self, ip_str: str) -> tuple[bool, str]:
        """Validate a resolved IP string against ``block_private_ips``."""
        addr = _parse_ip_literal(ip_str)
        if addr is None:
            return False, f"Invalid IP address '{ip_str}'."
        if self._policy.block_private_ips and _is_non_public_ip(addr):
            return (
                False,
                f"IP address '{ip_str}' is blocked by private/non-public IP policy.",
            )
        return True, "IP address allowed."

    def check_host_policy(self, host: str) -> tuple[bool, str]:
        """Check static policy rules (enabled, IP literal, deny/allow patterns) without DNS."""
        if not self._policy.enabled:
            return False, "Network access is disabled by policy."

        normalized = _normalize_host(host)
        if not normalized:
            return False, "Target host must be non-empty."

        ip_literal = _parse_ip_literal(normalized)
        if (
            ip_literal is not None
            and self._policy.block_private_ips
            and _is_non_public_ip(ip_literal)
        ):
            return (
                False,
                f"Host '{normalized}' is a private/non-public IP address.",
            )

        if self._policy.block_private_ips and (
            normalized == "localhost" or normalized.endswith(".localhost")
        ):
            return False, f"Host '{normalized}' resolves to loopback and is blocked."

        # deny_domains always takes precedence over allow_domains.
        for pattern in self._policy.deny_domains:
            if _matches_domain_pattern(normalized, pattern):
                return False, f"Host '{normalized}' is denied by rule '{pattern}'."

        if self._policy.allow_domains:
            matched_allow = any(
                _matches_domain_pattern(normalized, pattern)
                for pattern in self._policy.allow_domains
            )
            if not matched_allow:
                return (
                    False,
                    f"Host '{normalized}' is not matched by any allow_domains rule.",
                )

        return True, f"Host '{normalized}' is permitted by network policy."

    def is_host_allowed(
        self,
        host: str,
        *,
        resolved_ips: Sequence[str] | None = None,
    ) -> tuple[bool, str]:
        """Evaluate whether ``host`` is allowed, including private IP & DNS checks."""
        allowed, reason = self.check_host_policy(host)
        if not allowed:
            return False, reason

        normalized = _normalize_host(host)
        if not self._policy.block_private_ips:
            return True, reason

        if resolved_ips is not None:
            for ip_str in resolved_ips:
                ip_ok, ip_reason = self.check_ip_allowed(ip_str)
                if not ip_ok:
                    return False, f"Host '{normalized}': {ip_reason}"
            return True, reason

        if _parse_ip_literal(normalized) is not None:
            return True, reason

        # Perform synchronous DNS check to reject hostnames resolving to private IPs.
        try:
            addr_infos = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
        except OSError:
            # Offline/NXDOMAIN hostnames pass static pattern evaluation; actual proxy
            # connections enforce async DNS resolution fail-closed before connecting.
            return True, reason

        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip_str = str(sockaddr[0])
            ip_ok, ip_reason = self.check_ip_allowed(ip_str)
            if not ip_ok:
                return False, f"Host '{normalized}' resolved to blocked IP: {ip_reason}"

        return True, reason


def _parse_body_framing(headers: list[tuple[str, str]]) -> tuple[str, int]:
    """Validate RFC 9112 request body framing headers strictly.

    Returns ``("none", 0)``, ``("content-length", n)``, or ``("chunked", 0)``.
    Raises ``_ProxyHttpError`` on ambiguous, conflicting, negative, or unsupported framing.
    """
    te_values: list[str] = []
    cl_values: list[str] = []
    for name, value in headers:
        lower = name.lower()
        if lower == "transfer-encoding":
            te_values.append(value)
        elif lower == "content-length":
            cl_values.append(value)

    if te_values and cl_values:
        raise _ProxyHttpError(
            400,
            "Bad Request",
            "Conflicting Transfer-Encoding and Content-Length headers.",
        )

    if te_values:
        codings = [
            part.strip().lower()
            for raw in te_values
            for part in raw.split(",")
            if part.strip()
        ]
        if not codings:
            raise _ProxyHttpError(400, "Bad Request", "Empty Transfer-Encoding header.")
        if codings != ["chunked"]:
            if "chunked" in codings:
                raise _ProxyHttpError(
                    400,
                    "Bad Request",
                    "Invalid Transfer-Encoding header.",
                )
            raise _ProxyHttpError(
                501,
                "Not Implemented",
                f"Unsupported Transfer-Encoding: {', '.join(codings)}.",
            )
        return ("chunked", 0)

    if cl_values:
        parsed_lengths: set[int] = set()
        for raw in cl_values:
            parts = [part.strip() for part in raw.split(",")]
            if not parts or any(
                not part or not part.isascii() or not part.isdigit() for part in parts
            ):
                raise _ProxyHttpError(
                    400,
                    "Bad Request",
                    "Invalid Content-Length header.",
                )
            for part in parts:
                parsed_lengths.add(int(part))

        if len(parsed_lengths) != 1:
            raise _ProxyHttpError(
                400,
                "Bad Request",
                "Conflicting Content-Length headers.",
            )
        content_length = next(iter(parsed_lengths))
        if content_length > _MAX_BODY_BYTES:
            raise _ProxyHttpError(
                413,
                "Content Too Large",
                f"Request body exceeds maximum allowed size ({_MAX_BODY_BYTES} bytes).",
            )
        return ("content-length", content_length)

    return ("none", 0)


async def _read_fixed_body(
    reader: asyncio.StreamReader,
    content_length: int,
) -> bytes:
    """Read exactly ``content_length`` bytes with bounded timeout and strict EOF check."""
    if content_length == 0:
        return b""
    buf = bytearray()
    remaining = content_length
    while remaining > 0:
        try:
            chunk = await asyncio.wait_for(
                reader.read(min(_PIPE_CHUNK_SIZE, remaining)),
                timeout=_BODY_READ_TIMEOUT,
            )
        except TimeoutError as exc:
            raise _ProxyHttpError(
                408,
                "Request Timeout",
                "Timed out waiting for HTTP request body.",
            ) from exc
        if not chunk:
            raise _ProxyHttpError(
                400,
                "Bad Request",
                "Unexpected EOF before Content-Length bytes were received.",
            )
        buf.extend(chunk)
        remaining -= len(chunk)
    return bytes(buf)


async def _read_chunked_body(
    reader: asyncio.StreamReader,
    *,
    max_bytes: int = _MAX_BODY_BYTES,
) -> bytes:
    """Decode an HTTP/1.1 ``Transfer-Encoding: chunked`` request body strictly."""
    body = bytearray()
    while True:
        try:
            raw_size_line = await asyncio.wait_for(
                reader.readline(),
                timeout=_BODY_READ_TIMEOUT,
            )
        except TimeoutError as exc:
            raise _ProxyHttpError(
                408,
                "Request Timeout",
                "Timed out reading chunked transfer-encoding size line.",
            ) from exc

        if not raw_size_line or not raw_size_line.endswith(b"\n"):
            raise _ProxyHttpError(
                400,
                "Bad Request",
                "Truncated chunked transfer-encoding size line.",
            )
        size_token = (
            raw_size_line.decode("latin-1").rstrip("\r\n").split(";", 1)[0].strip()
        )
        if not size_token or not all(c in "0123456789abcdefABCDEF" for c in size_token):
            raise _ProxyHttpError(
                400,
                "Bad Request",
                f"Invalid chunked transfer-encoding size: {size_token!r}.",
            )
        chunk_size = int(size_token, 16)
        if chunk_size == 0:
            trailer_bytes = 0
            while True:
                try:
                    trailer = await asyncio.wait_for(
                        reader.readline(),
                        timeout=_HEADER_READ_TIMEOUT,
                    )
                except TimeoutError as exc:
                    raise _ProxyHttpError(
                        408,
                        "Request Timeout",
                        "Timed out reading chunked transfer-encoding trailer.",
                    ) from exc
                if not trailer:
                    raise _ProxyHttpError(
                        400,
                        "Bad Request",
                        "Truncated chunked transfer-encoding trailer.",
                    )
                trailer_bytes += len(trailer)
                if trailer_bytes > _MAX_HEADER_BYTES:
                    raise _ProxyHttpError(
                        400,
                        "Bad Request",
                        "Chunked transfer-encoding trailers exceed maximum allowed size.",
                    )
                if trailer in (b"\r\n", b"\n"):
                    break
            break

        if len(body) + chunk_size > max_bytes:
            raise _ProxyHttpError(
                413,
                "Content Too Large",
                f"Chunked request body exceeds maximum allowed size ({max_bytes} bytes).",
            )

        try:
            chunk_data = await asyncio.wait_for(
                reader.readexactly(chunk_size),
                timeout=_BODY_READ_TIMEOUT,
            )
            crlf = await asyncio.wait_for(
                reader.readexactly(2),
                timeout=_HEADER_READ_TIMEOUT,
            )
        except TimeoutError as exc:
            raise _ProxyHttpError(
                408,
                "Request Timeout",
                "Timed out reading chunked transfer-encoding payload.",
            ) from exc
        except asyncio.IncompleteReadError as exc:
            raise _ProxyHttpError(
                400,
                "Bad Request",
                "Truncated chunked transfer-encoding payload.",
            ) from exc

        if crlf != b"\r\n":
            raise _ProxyHttpError(
                400,
                "Bad Request",
                "Missing CRLF delimiter after chunk payload.",
            )
        body.extend(chunk_data)

    return bytes(body)


async def _send_http_error(
    writer: asyncio.StreamWriter,
    status_code: int,
    status_text: str,
    body: str,
) -> None:
    body_bytes = body.encode("utf-8", errors="replace")
    response = (
        f"HTTP/1.1 {status_code} {status_text}\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n"
        f"Content-Length: {len(body_bytes)}\r\n"
        f"Connection: close\r\n"
        f"\r\n"
    ).encode("ascii") + body_bytes
    with contextlib.suppress(OSError, ConnectionError):
        writer.write(response)
        await writer.drain()


async def _pipe_stream(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    try:
        while True:
            chunk = await reader.read(_PIPE_CHUNK_SIZE)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (OSError, ConnectionError, asyncio.CancelledError):
        pass
    finally:
        if writer.can_write_eof():
            with contextlib.suppress(OSError, RuntimeError):
                writer.write_eof()


class LocalNetworkProxy:
    """Async HTTP + ``CONNECT`` proxy enforcing ``NetworkPolicy`` and DNS rebinding checks."""

    def __init__(
        self,
        policy: NetworkPolicy,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        unix_socket_path: str | Path | None = None,
    ) -> None:
        self._policy = policy
        self._matcher = DomainMatcher(policy)
        self._host = host
        self._requested_port = port
        self._bound_port: int | None = None
        self._server: asyncio.Server | None = None
        self._unix_socket_path: Path | None = (
            Path(unix_socket_path) if unix_socket_path is not None else None
        )
        self._unix_server: asyncio.Server | None = None
        self._unix_socket_created: bool = False
        self._active_tasks: set[asyncio.Task[None]] = set()

    @property
    def host(self) -> str:
        """Return the configured bind host."""
        return self._host

    @property
    def port(self) -> int:
        """Return the bound TCP port once started."""
        if self._bound_port is None:
            raise RuntimeError("LocalNetworkProxy has not been started.")
        return self._bound_port

    @property
    def url(self) -> str:
        """Return the proxy URL (``http://<host>:<port>``) once started."""
        return f"http://{self._host}:{self.port}"

    @property
    def unix_socket_path(self) -> Path | None:
        """Return the configured Unix domain socket path, if any."""
        return self._unix_socket_path

    async def start(self) -> str:
        """Start listening for proxy requests and return ``http://<host>:<port>``."""
        if self._server is not None:
            return self.url

        self._server = await asyncio.start_server(
            self._spawn_client_handler,
            host=self._host,
            port=self._requested_port,
        )
        sockets = self._server.sockets
        if not sockets:
            await self.close()
            raise RuntimeError("LocalNetworkProxy failed to bind any listening socket.")
        sockname = sockets[0].getsockname()
        self._bound_port = int(sockname[1])

        if (
            self._unix_socket_path is not None
            and self._unix_server is None
            and hasattr(asyncio, "start_unix_server")
        ):
            try:
                await self.start_unix(self._unix_socket_path)
            except BaseException:
                await self.close()
                raise

        return self.url

    async def start_unix(self, socket_path: str | Path) -> Path:
        """Start an additional POSIX Unix domain socket listener on ``socket_path``."""
        start_unix_server: Any = getattr(asyncio, "start_unix_server", None)
        if start_unix_server is None:
            raise NotImplementedError(
                "Unix domain socket listeners are not supported on this platform."
            )

        path = Path(socket_path)
        if self._unix_server is not None:
            if self._unix_socket_path == path:
                return path
            raise RuntimeError("LocalNetworkProxy Unix socket listener is already started.")

        parent = path.parent
        parent_existed = parent.exists()
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not parent_existed:
            with contextlib.suppress(OSError):
                os.chmod(parent, 0o700)

        if path.exists() or path.is_symlink():
            if path.is_dir() and not path.is_symlink():
                raise IsADirectoryError(f"Unix socket path points to a directory: {path}")
            path.unlink()

        server: asyncio.Server = await start_unix_server(
            self._spawn_client_handler,
            path=str(path),
        )
        self._unix_server = server
        self._unix_socket_path = path
        self._unix_socket_created = True
        if path.exists():
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
        return path

    async def close(self) -> None:
        """Stop the proxy server(s), cancel in-flight connections, and clean up any UDS file."""
        server = self._server
        self._server = None
        self._bound_port = None

        unix_server = self._unix_server
        self._unix_server = None

        if server is not None:
            server.close()
        if unix_server is not None:
            unix_server.close()

        tasks = list(self._active_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._active_tasks.clear()

        if server is not None:
            await server.wait_closed()
        if unix_server is not None:
            await unix_server.wait_closed()

        if self._unix_socket_created and self._unix_socket_path is not None:
            with contextlib.suppress(OSError):
                self._unix_socket_path.unlink(missing_ok=True)
            self._unix_socket_created = False

    async def stop(self) -> None:
        """Alias for :meth:`close`."""
        await self.close()

    async def __aenter__(self) -> LocalNetworkProxy:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        del exc_type, exc, tb
        await self.close()

    def _spawn_client_handler(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        task = asyncio.create_task(self._handle_client(reader, writer))
        self._active_tasks.add(task)
        task.add_done_callback(self._active_tasks.discard)

    async def _resolve_and_authorize(
        self,
        target_host: str,
        target_port: int,
    ) -> tuple[bool, str, list[str]]:
        """Enforce static domain policy and async DNS-rebinding checks before connecting."""
        allowed, reason = self._matcher.check_host_policy(target_host)
        if not allowed:
            return False, reason, []

        normalized = _normalize_host(target_host)
        if _parse_ip_literal(normalized) is not None:
            return True, reason, [normalized]

        loop = asyncio.get_running_loop()
        try:
            addr_infos = await loop.getaddrinfo(
                normalized,
                target_port,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            return False, f"DNS resolution failed for '{normalized}': {exc}", []

        resolved_ips: list[str] = []
        seen: set[str] = set()
        for info in addr_infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            ip_str = str(sockaddr[0])
            ip_ok, ip_reason = self._matcher.check_ip_allowed(ip_str)
            if not ip_ok:
                return (
                    False,
                    f"Host '{normalized}' resolved to blocked IP: {ip_reason}",
                    [],
                )
            if ip_str not in seen:
                seen.add(ip_str)
                resolved_ips.append(ip_str)

        if not resolved_ips:
            return False, f"DNS returned no usable addresses for '{normalized}'.", []

        return True, reason, resolved_ips

    async def _open_upstream(
        self,
        resolved_ips: Sequence[str],
        port: int,
    ) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        last_error: OSError | None = None
        for ip_str in resolved_ips:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(ip_str, port),
                    timeout=_CONNECT_TIMEOUT,
                )
            except (OSError, TimeoutError) as exc:
                last_error = exc if isinstance(exc, OSError) else OSError(str(exc))
        raise last_error or OSError("Unable to connect to upstream host.")

    async def _read_request_head(
        self,
        reader: asyncio.StreamReader,
    ) -> tuple[str, list[tuple[str, str]]] | None:
        try:
            raw_request_line = await asyncio.wait_for(
                reader.readline(),
                timeout=_HEADER_READ_TIMEOUT,
            )
        except TimeoutError:
            return None

        if not raw_request_line:
            return None

        total_bytes = len(raw_request_line)
        if total_bytes > _MAX_HEADER_BYTES:
            raise ValueError("Request line exceeds maximum header size.")

        request_line = raw_request_line.decode("latin-1").rstrip("\r\n")
        headers: list[tuple[str, str]] = []

        while True:
            line = await asyncio.wait_for(reader.readline(), timeout=_HEADER_READ_TIMEOUT)
            if not line:
                break
            total_bytes += len(line)
            if total_bytes > _MAX_HEADER_BYTES:
                raise ValueError("HTTP headers exceed maximum allowed size.")
            decoded = line.decode("latin-1").rstrip("\r\n")
            if not decoded:
                break
            if ":" not in decoded:
                raise ValueError(f"Malformed HTTP header line: {decoded!r}")
            name, value = decoded.split(":", 1)
            headers.append((name.strip(), value.strip()))

        return request_line, headers

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            head = await self._read_request_head(reader)
            if head is None:
                return
            request_line, headers = head
            parts = request_line.split()
            if len(parts) != 3:
                await _send_http_error(writer, 400, "Bad Request", "Malformed HTTP request line.")
                return

            method, target, version = parts
            if method.upper() == "CONNECT":
                await self._handle_connect(reader, writer, target)
            else:
                await self._handle_http(reader, writer, method, target, version, headers)
        except _ProxyHttpError as exc:
            await _send_http_error(writer, exc.status_code, exc.status_text, exc.message)
        except ValueError as exc:
            await _send_http_error(writer, 400, "Bad Request", str(exc))
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            with contextlib.suppress(OSError, RuntimeError):
                writer.close()
                await writer.wait_closed()

    async def _handle_connect(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        target: str,
    ) -> None:
        parsed = _parse_authority(target, default_port=443)
        if parsed is None:
            await _send_http_error(writer, 400, "Bad Request", "Invalid CONNECT target.")
            return
        target_host, target_port = parsed

        allowed, reason, resolved_ips = await self._resolve_and_authorize(
            target_host,
            target_port,
        )
        if not allowed:
            await _send_http_error(writer, 403, "Forbidden", reason)
            return

        try:
            upstream_reader, upstream_writer = await self._open_upstream(
                resolved_ips,
                target_port,
            )
        except OSError as exc:
            await _send_http_error(writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}")
            return

        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
            await asyncio.gather(
                _pipe_stream(reader, upstream_writer),
                _pipe_stream(upstream_reader, writer),
                return_exceptions=True,
            )
        finally:
            with contextlib.suppress(OSError, RuntimeError):
                upstream_writer.close()
                await upstream_writer.wait_closed()

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        version: str,
        headers: list[tuple[str, str]],
    ) -> None:
        host_values = [value.strip() for name, value in headers if name.lower() == "host"]
        if len({val.lower() for val in host_values if val}) > 1:
            await _send_http_error(writer, 400, "Bad Request", "Conflicting Host headers.")
            return

        framing_mode, content_length = _parse_body_framing(headers)

        split = urlsplit(target)
        if split.scheme and split.netloc:
            parsed = _parse_authority(
                split.netloc,
                default_port=443 if split.scheme.lower() == "https" else 80,
            )
            origin_path = split.path or "/"
            if split.query:
                origin_path = f"{origin_path}?{split.query}"
        else:
            host_header = host_values[0] if host_values else ""
            parsed = _parse_authority(host_header, default_port=80)
            origin_path = target if target.startswith("/") else f"/{target}"

        if parsed is None:
            await _send_http_error(writer, 400, "Bad Request", "Missing or invalid target host.")
            return
        target_host, target_port = parsed

        allowed, reason, resolved_ips = await self._resolve_and_authorize(
            target_host,
            target_port,
        )
        if not allowed:
            await _send_http_error(writer, 403, "Forbidden", reason)
            return

        request_body = b""
        if framing_mode == "content-length":
            request_body = await _read_fixed_body(reader, content_length)
        elif framing_mode == "chunked":
            request_body = await _read_chunked_body(reader)

        try:
            upstream_reader, upstream_writer = await self._open_upstream(
                resolved_ips,
                target_port,
            )
        except OSError as exc:
            await _send_http_error(writer, 502, "Bad Gateway", f"Upstream connect failed: {exc}")
            return

        try:
            outbound_headers: list[str] = [f"{method} {origin_path} {version}"]
            has_host = False
            for name, value in headers:
                lower = name.lower()
                if lower in (
                    "proxy-connection",
                    "connection",
                    "content-length",
                    "transfer-encoding",
                ):
                    continue
                if lower == "host":
                    has_host = True
                outbound_headers.append(f"{name}: {value}")
            if not has_host:
                host_val = (
                    f"{target_host}:{target_port}" if target_port != 80 else target_host
                )
                outbound_headers.append(f"Host: {host_val}")
            if framing_mode in ("content-length", "chunked"):
                outbound_headers.append(f"Content-Length: {len(request_body)}")
            outbound_headers.append("Connection: close")
            head_bytes = ("\r\n".join(outbound_headers) + "\r\n\r\n").encode("latin-1")
            upstream_writer.write(head_bytes)
            if request_body:
                upstream_writer.write(request_body)

            await upstream_writer.drain()
            await _pipe_stream(upstream_reader, writer)
        finally:
            with contextlib.suppress(OSError, RuntimeError):
                upstream_writer.close()
                await upstream_writer.wait_closed()


# ---------------------------------------------------------------------------
# Windows Named Pipe SDDL helpers & pure-ctypes overlapped bridge
# ---------------------------------------------------------------------------

_NAMED_PIPE_PREFIX = "\\\\.\\pipe\\"
_PIPE_LEAF_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
_WINDOWS_SID_RE = re.compile(r"^S-1-(?:0|[1-9]\d{0,14})(?:-(?:0|[1-9]\d{0,9})){1,15}$")
_MAX_SID_AUTHORITY = (1 << 48) - 1
_MAX_SID_SUBAUTHORITY = (1 << 32) - 1


def validate_windows_sid(sid: str) -> str:
    """Strictly validate a Windows SID string (e.g. ``S-1-15-2-...``) to prevent SDDL injection."""
    if not isinstance(sid, str) or not _WINDOWS_SID_RE.fullmatch(sid):
        raise ValueError(f"Invalid Windows SID: {sid!r}")
    parts = sid.split("-")
    authority = int(parts[2])
    if authority > _MAX_SID_AUTHORITY:
        raise ValueError(f"Windows SID authority out of range: {sid!r}")
    for sub in parts[3:]:
        if int(sub) > _MAX_SID_SUBAUTHORITY:
            raise ValueError(f"Windows SID subauthority out of range: {sid!r}")
    return sid


def build_named_pipe_sddl(
    allowed_sid: str | None = None,
    *,
    owner_sid: str | None = None,
) -> str:
    """Build a strict SDDL DACL string for a host-to-sandbox Named Pipe.

    Grants ``GENERIC_READ | GENERIC_WRITE`` to the pipe owner (``OW`` or validated
    ``owner_sid``) and, when provided, to the validated ``allowed_sid`` (e.g. an
    AppContainer package SID ``S-1-15-2-...``).
    """
    owner_ace_sid = validate_windows_sid(owner_sid) if owner_sid is not None else "OW"
    aces = [f"(A;;GRGW;;;{owner_ace_sid})"]
    if allowed_sid is not None:
        validated = validate_windows_sid(allowed_sid)
        aces.append(f"(A;;GRGW;;;{validated})")
    return "D:" + "".join(aces)


def _normalize_pipe_name(pipe_name: str | None) -> str:
    """Normalize and validate a Windows Named Pipe path (``\\\\.\\pipe\\<name>``)."""
    if pipe_name is None:
        return f"{_NAMED_PIPE_PREFIX}codex-proxy-{secrets.token_hex(12)}"
    leaf = (
        pipe_name[len(_NAMED_PIPE_PREFIX) :]
        if pipe_name.startswith(_NAMED_PIPE_PREFIX)
        else pipe_name
    )
    if not _PIPE_LEAF_RE.fullmatch(leaf):
        raise ValueError(f"Invalid Windows named pipe name: {pipe_name!r}")
    return f"{_NAMED_PIPE_PREFIX}{leaf}"


if sys.platform == "win32":
    from ctypes import wintypes as _wt

    _PIPE_ACCESS_DUPLEX = 0x00000003
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
    _PIPE_TYPE_BYTE = 0x00000000
    _PIPE_READMODE_BYTE = 0x00000000
    _PIPE_WAIT = 0x00000000
    _PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    _PIPE_BUFFER_SIZE = 65_536
    _SDDL_REVISION_1 = 1
    _ERROR_IO_PENDING = 997
    _ERROR_PIPE_CONNECTED = 535
    _WAIT_OBJECT_0 = 0x00000000
    _INFINITE = 0xFFFFFFFF
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", _wt.DWORD),
            ("lpSecurityDescriptor", _wt.LPVOID),
            ("bInheritHandle", _wt.BOOL),
        ]

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_void_p),
            ("InternalHigh", ctypes.c_void_p),
            ("Offset", _wt.DWORD),
            ("OffsetHigh", _wt.DWORD),
            ("hEvent", _wt.HANDLE),
        ]

    class _Win32NamedPipeAPI:
        """Private ctypes bindings for overlapped Win32 Named Pipe server operations."""

        def __init__(self) -> None:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            a32 = ctypes.WinDLL("advapi32", use_last_error=True)

            a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                _wt.LPCWSTR,
                _wt.DWORD,
                ctypes.POINTER(_wt.LPVOID),
                ctypes.POINTER(_wt.ULONG),
            ]
            a32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = _wt.BOOL

            k32.LocalFree.argtypes = [_wt.HLOCAL]
            k32.LocalFree.restype = _wt.HLOCAL

            k32.CreateNamedPipeW.argtypes = [
                _wt.LPCWSTR,
                _wt.DWORD,
                _wt.DWORD,
                _wt.DWORD,
                _wt.DWORD,
                _wt.DWORD,
                _wt.DWORD,
                ctypes.POINTER(_SECURITY_ATTRIBUTES),
            ]
            k32.CreateNamedPipeW.restype = _wt.HANDLE

            k32.ConnectNamedPipe.argtypes = [_wt.HANDLE, ctypes.POINTER(_OVERLAPPED)]
            k32.ConnectNamedPipe.restype = _wt.BOOL

            k32.ReadFile.argtypes = [
                _wt.HANDLE,
                _wt.LPVOID,
                _wt.DWORD,
                ctypes.POINTER(_wt.DWORD),
                ctypes.POINTER(_OVERLAPPED),
            ]
            k32.ReadFile.restype = _wt.BOOL

            k32.WriteFile.argtypes = [
                _wt.HANDLE,
                _wt.LPCVOID,
                _wt.DWORD,
                ctypes.POINTER(_wt.DWORD),
                ctypes.POINTER(_OVERLAPPED),
            ]
            k32.WriteFile.restype = _wt.BOOL

            k32.CreateEventW.argtypes = [_wt.LPVOID, _wt.BOOL, _wt.BOOL, _wt.LPCWSTR]
            k32.CreateEventW.restype = _wt.HANDLE

            k32.SetEvent.argtypes = [_wt.HANDLE]
            k32.SetEvent.restype = _wt.BOOL

            k32.WaitForMultipleObjects.argtypes = [
                _wt.DWORD,
                ctypes.POINTER(_wt.HANDLE),
                _wt.BOOL,
                _wt.DWORD,
            ]
            k32.WaitForMultipleObjects.restype = _wt.DWORD

            k32.CancelIoEx.argtypes = [_wt.HANDLE, ctypes.POINTER(_OVERLAPPED)]
            k32.CancelIoEx.restype = _wt.BOOL

            k32.GetOverlappedResult.argtypes = [
                _wt.HANDLE,
                ctypes.POINTER(_OVERLAPPED),
                ctypes.POINTER(_wt.DWORD),
                _wt.BOOL,
            ]
            k32.GetOverlappedResult.restype = _wt.BOOL

            k32.CloseHandle.argtypes = [_wt.HANDLE]
            k32.CloseHandle.restype = _wt.BOOL

            self._k32 = k32
            self._a32 = a32

        def create_security_descriptor(self, sddl: str) -> int:
            sd_ptr = _wt.LPVOID()
            ok = self._a32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl,
                _SDDL_REVISION_1,
                ctypes.byref(sd_ptr),
                None,
            )
            if not ok or not sd_ptr.value:
                err = ctypes.get_last_error()
                raise ctypes.WinError(err)
            return int(sd_ptr.value)

        def local_free(self, ptr: int) -> None:
            if ptr:
                self._k32.LocalFree(_wt.HLOCAL(ptr))

        def create_event(
            self,
            *,
            manual_reset: bool = True,
            initial_state: bool = False,
        ) -> int:
            handle = self._k32.CreateEventW(None, manual_reset, initial_state, None)
            if not handle:
                err = ctypes.get_last_error()
                raise ctypes.WinError(err)
            return int(handle)

        def set_event(self, handle: int) -> None:
            if handle:
                self._k32.SetEvent(_wt.HANDLE(handle))

        def close_handle(self, handle: int) -> None:
            if handle and handle != _INVALID_HANDLE_VALUE:
                self._k32.CloseHandle(_wt.HANDLE(handle))

        def create_named_pipe(
            self,
            pipe_name: str,
            *,
            security_descriptor: int,
            max_instances: int,
            first_instance: bool,
        ) -> int:
            open_mode = _PIPE_ACCESS_DUPLEX | _FILE_FLAG_OVERLAPPED
            if first_instance:
                open_mode |= _FILE_FLAG_FIRST_PIPE_INSTANCE
            pipe_mode = (
                _PIPE_TYPE_BYTE
                | _PIPE_READMODE_BYTE
                | _PIPE_WAIT
                | _PIPE_REJECT_REMOTE_CLIENTS
            )
            sa = _SECURITY_ATTRIBUTES(
                ctypes.sizeof(_SECURITY_ATTRIBUTES),
                _wt.LPVOID(security_descriptor),
                False,
            )
            handle = self._k32.CreateNamedPipeW(
                pipe_name,
                open_mode,
                pipe_mode,
                max_instances,
                _PIPE_BUFFER_SIZE,
                _PIPE_BUFFER_SIZE,
                0,
                ctypes.byref(sa),
            )
            if handle is None or handle == _INVALID_HANDLE_VALUE:
                err = ctypes.get_last_error()
                raise ctypes.WinError(err)
            return int(handle)

        def connect_named_pipe(self, pipe_handle: int, stop_event: int) -> bool:
            connect_ev = self.create_event(manual_reset=True, initial_state=False)
            ov = _OVERLAPPED(hEvent=_wt.HANDLE(connect_ev))
            try:
                ok = self._k32.ConnectNamedPipe(_wt.HANDLE(pipe_handle), ctypes.byref(ov))
                if ok:
                    return True
                err = ctypes.get_last_error()
                if err == _ERROR_PIPE_CONNECTED:
                    return True
                if err != _ERROR_IO_PENDING:
                    return False

                handles = (_wt.HANDLE * 2)(_wt.HANDLE(stop_event), _wt.HANDLE(connect_ev))
                wait_rc = self._k32.WaitForMultipleObjects(2, handles, False, _INFINITE)
                transferred = _wt.DWORD(0)
                if wait_rc == _WAIT_OBJECT_0 + 1:
                    return bool(
                        self._k32.GetOverlappedResult(
                            _wt.HANDLE(pipe_handle),
                            ctypes.byref(ov),
                            ctypes.byref(transferred),
                            False,
                        )
                    )
                self._k32.CancelIoEx(_wt.HANDLE(pipe_handle), ctypes.byref(ov))
                self._k32.GetOverlappedResult(
                    _wt.HANDLE(pipe_handle),
                    ctypes.byref(ov),
                    ctypes.byref(transferred),
                    True,
                )
                return False
            finally:
                self.close_handle(connect_ev)

        def read_pipe(
            self,
            pipe_handle: int,
            max_bytes: int,
            stop_event: int,
            conn_done_event: int,
        ) -> bytes:
            buf = ctypes.create_string_buffer(max_bytes)
            nread = _wt.DWORD(0)
            io_ev = self.create_event(manual_reset=True, initial_state=False)
            ov = _OVERLAPPED(hEvent=_wt.HANDLE(io_ev))
            try:
                ok = self._k32.ReadFile(
                    _wt.HANDLE(pipe_handle),
                    buf,
                    max_bytes,
                    ctypes.byref(nread),
                    ctypes.byref(ov),
                )
                if ok:
                    return buf.raw[: nread.value]
                err = ctypes.get_last_error()
                if err != _ERROR_IO_PENDING:
                    return b""

                handles = (_wt.HANDLE * 3)(
                    _wt.HANDLE(stop_event),
                    _wt.HANDLE(conn_done_event),
                    _wt.HANDLE(io_ev),
                )
                wait_rc = self._k32.WaitForMultipleObjects(3, handles, False, _INFINITE)
                if wait_rc == _WAIT_OBJECT_0 + 2:
                    if self._k32.GetOverlappedResult(
                        _wt.HANDLE(pipe_handle),
                        ctypes.byref(ov),
                        ctypes.byref(nread),
                        False,
                    ):
                        return buf.raw[: nread.value]
                    return b""
                self._k32.CancelIoEx(_wt.HANDLE(pipe_handle), ctypes.byref(ov))
                self._k32.GetOverlappedResult(
                    _wt.HANDLE(pipe_handle),
                    ctypes.byref(ov),
                    ctypes.byref(nread),
                    True,
                )
                return b""
            finally:
                self.close_handle(io_ev)

        def write_pipe(
            self,
            pipe_handle: int,
            data: bytes,
            stop_event: int,
            conn_done_event: int,
        ) -> bool:
            offset = 0
            total = len(data)
            while offset < total:
                chunk = data[offset:]
                written = _wt.DWORD(0)
                io_ev = self.create_event(manual_reset=True, initial_state=False)
                ov = _OVERLAPPED(hEvent=_wt.HANDLE(io_ev))
                try:
                    ok = self._k32.WriteFile(
                        _wt.HANDLE(pipe_handle),
                        chunk,
                        len(chunk),
                        ctypes.byref(written),
                        ctypes.byref(ov),
                    )
                    if ok:
                        n = written.value
                    else:
                        err = ctypes.get_last_error()
                        if err != _ERROR_IO_PENDING:
                            return False
                        handles = (_wt.HANDLE * 3)(
                            _wt.HANDLE(stop_event),
                            _wt.HANDLE(conn_done_event),
                            _wt.HANDLE(io_ev),
                        )
                        wait_rc = self._k32.WaitForMultipleObjects(
                            3,
                            handles,
                            False,
                            _INFINITE,
                        )
                        if wait_rc == _WAIT_OBJECT_0 + 2:
                            if not self._k32.GetOverlappedResult(
                                _wt.HANDLE(pipe_handle),
                                ctypes.byref(ov),
                                ctypes.byref(written),
                                False,
                            ):
                                return False
                            n = written.value
                        else:
                            self._k32.CancelIoEx(_wt.HANDLE(pipe_handle), ctypes.byref(ov))
                            self._k32.GetOverlappedResult(
                                _wt.HANDLE(pipe_handle),
                                ctypes.byref(ov),
                                ctypes.byref(written),
                                True,
                            )
                            return False
                finally:
                    self.close_handle(io_ev)
                if n == 0:
                    return False
                offset += n
            return True

    _WIN32_PIPE_API: _Win32NamedPipeAPI | None = None

    def _get_win32_pipe_api() -> _Win32NamedPipeAPI:
        global _WIN32_PIPE_API
        if _WIN32_PIPE_API is None:
            _WIN32_PIPE_API = _Win32NamedPipeAPI()
        return _WIN32_PIPE_API
else:

    def _get_win32_pipe_api() -> Any:
        raise NotImplementedError("NamedPipeProxyBridge is only supported on Windows.")


class NamedPipeProxyBridge:
    """Windows Named Pipe server bridge forwarding bytes to a local ``LocalNetworkProxy``.

    On Windows, zero-capability AppContainer processes cannot open loopback TCP sockets,
    but they can open a host Named Pipe whose DACL grants ``GENERIC_READ | GENERIC_WRITE``
    to their AppContainer SID without requiring elevation.
    """

    def __init__(
        self,
        target_host: str,
        target_port: int,
        *,
        pipe_name: str | None = None,
        allowed_sid: str | None = None,
        max_instances: int = 64,
    ) -> None:
        if not (1 <= target_port <= 65535):
            raise ValueError(f"target_port must be in 1..65535, got {target_port}.")
        if not (1 <= max_instances <= 255):
            raise ValueError(f"max_instances must be in 1..255, got {max_instances}.")

        self._target_host = target_host
        self._target_port = target_port
        self._pipe_name = _normalize_pipe_name(pipe_name)
        self._allowed_sid = validate_windows_sid(allowed_sid) if allowed_sid is not None else None
        self._sddl = build_named_pipe_sddl(self._allowed_sid)
        self._max_instances = max_instances

        self._stopping = False
        self._stop_event: int = 0
        self._security_descriptor: int = 0
        self._accept_task: asyncio.Task[None] | None = None
        self._active_tasks: set[asyncio.Task[None]] = set()

    @property
    def pipe_name(self) -> str:
        """Return the full Windows Named Pipe path (``\\\\.\\pipe\\...``)."""
        return self._pipe_name

    @property
    def target_host(self) -> str:
        """Return the upstream local proxy host."""
        return self._target_host

    @property
    def target_port(self) -> int:
        """Return the upstream local proxy TCP port."""
        return self._target_port

    @property
    def allowed_sid(self) -> str | None:
        """Return the optional validated Windows SID granted pipe access."""
        return self._allowed_sid

    @property
    def sddl(self) -> str:
        """Return the SDDL security descriptor string applied to the Named Pipe."""
        return self._sddl

    async def start(self) -> str:
        """Create the Named Pipe listener and start accepting clients."""
        if sys.platform != "win32":
            raise NotImplementedError("NamedPipeProxyBridge is only supported on Windows.")
        if self._accept_task is not None:
            return self._pipe_name

        api = _get_win32_pipe_api()
        self._stopping = False
        sd = api.create_security_descriptor(self._sddl)
        stop_ev = 0
        first_pipe = 0
        try:
            stop_ev = api.create_event(manual_reset=True, initial_state=False)
            first_pipe = api.create_named_pipe(
                self._pipe_name,
                security_descriptor=sd,
                max_instances=self._max_instances,
                first_instance=True,
            )
        except BaseException:
            if first_pipe:
                api.close_handle(first_pipe)
            if stop_ev:
                api.close_handle(stop_ev)
            api.local_free(sd)
            raise

        self._security_descriptor = sd
        self._stop_event = stop_ev
        self._accept_task = asyncio.create_task(self._accept_loop(first_pipe))
        return self._pipe_name

    async def stop(self) -> None:
        """Signal shutdown, cancel pending pipe I/O cleanly, and release all Win32 handles."""
        if sys.platform != "win32":
            return

        api = _get_win32_pipe_api()
        self._stopping = True
        if self._stop_event:
            api.set_event(self._stop_event)

        accept_task = self._accept_task
        self._accept_task = None
        if accept_task is not None:
            await asyncio.gather(accept_task, return_exceptions=True)

        tasks = list(self._active_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._active_tasks.clear()

        if self._stop_event:
            api.close_handle(self._stop_event)
            self._stop_event = 0
        if self._security_descriptor:
            api.local_free(self._security_descriptor)
            self._security_descriptor = 0

    async def close(self) -> None:
        """Alias for :meth:`stop`."""
        await self.stop()

    async def __aenter__(self) -> NamedPipeProxyBridge:
        await self.start()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        del exc_type, exc, tb
        await self.stop()

    async def _accept_loop(self, first_pipe: int) -> None:
        if sys.platform != "win32":
            return

        api = _get_win32_pipe_api()
        loop = asyncio.get_running_loop()
        current_pipe = first_pipe

        while not self._stopping and current_pipe:
            fut = loop.run_in_executor(
                None,
                api.connect_named_pipe,
                current_pipe,
                self._stop_event,
            )
            try:
                connected = await asyncio.shield(fut)
            except asyncio.CancelledError:
                api.set_event(self._stop_event)
                with contextlib.suppress(Exception):
                    await fut
                api.close_handle(current_pipe)
                return

            if not connected or self._stopping:
                api.close_handle(current_pipe)
                return

            accepted_pipe = current_pipe
            current_pipe = 0

            # Pre-create the next pipe instance immediately so concurrent clients do not wait.
            if not self._stopping:
                try:
                    current_pipe = api.create_named_pipe(
                        self._pipe_name,
                        security_descriptor=self._security_descriptor,
                        max_instances=self._max_instances,
                        first_instance=False,
                    )
                except OSError:
                    current_pipe = 0

            task = asyncio.create_task(self._handle_pipe_client(accepted_pipe))
            self._active_tasks.add(task)
            task.add_done_callback(self._active_tasks.discard)

        if current_pipe:
            api.close_handle(current_pipe)

    async def _handle_pipe_client(self, pipe_handle: int) -> None:
        if sys.platform != "win32":
            return

        api = _get_win32_pipe_api()
        conn_done_event = api.create_event(manual_reset=True, initial_state=False)
        tcp_writer: asyncio.StreamWriter | None = None
        try:
            tcp_reader, connected_writer = await asyncio.wait_for(
                asyncio.open_connection(self._target_host, self._target_port),
                timeout=_CONNECT_TIMEOUT,
            )
            tcp_writer = connected_writer

            p2t = asyncio.create_task(
                self._pipe_to_tcp(pipe_handle, connected_writer, conn_done_event)
            )
            t2p = asyncio.create_task(
                self._tcp_to_pipe(pipe_handle, tcp_reader, conn_done_event)
            )
            try:
                await asyncio.gather(p2t, t2p)
            except BaseException:
                api.set_event(conn_done_event)
                p2t.cancel()
                t2p.cancel()
                await asyncio.gather(p2t, t2p, return_exceptions=True)
                raise
        except (OSError, ConnectionError, TimeoutError, asyncio.CancelledError):
            pass
        finally:
            if tcp_writer is not None:
                with contextlib.suppress(OSError, RuntimeError):
                    tcp_writer.close()
                    await tcp_writer.wait_closed()
            # Close server pipe handle without DisconnectNamedPipe so buffered response
            # bytes remain readable by the client until EOF (ERROR_BROKEN_PIPE).
            api.close_handle(pipe_handle)
            api.close_handle(conn_done_event)

    async def _pipe_to_tcp(
        self,
        pipe_handle: int,
        tcp_writer: asyncio.StreamWriter,
        conn_done_event: int,
    ) -> None:
        if sys.platform != "win32":
            return

        api = _get_win32_pipe_api()
        loop = asyncio.get_running_loop()
        try:
            while not self._stopping:
                fut = loop.run_in_executor(
                    None,
                    api.read_pipe,
                    pipe_handle,
                    _PIPE_CHUNK_SIZE,
                    self._stop_event,
                    conn_done_event,
                )
                try:
                    chunk = await asyncio.shield(fut)
                except asyncio.CancelledError:
                    api.set_event(conn_done_event)
                    with contextlib.suppress(Exception):
                        await fut
                    raise
                if not chunk:
                    break
                tcp_writer.write(chunk)
                await tcp_writer.drain()
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            if tcp_writer.can_write_eof():
                with contextlib.suppress(OSError, RuntimeError):
                    tcp_writer.write_eof()

    async def _tcp_to_pipe(
        self,
        pipe_handle: int,
        tcp_reader: asyncio.StreamReader,
        conn_done_event: int,
    ) -> None:
        if sys.platform != "win32":
            return

        api = _get_win32_pipe_api()
        loop = asyncio.get_running_loop()
        try:
            while not self._stopping:
                chunk = await tcp_reader.read(_PIPE_CHUNK_SIZE)
                if not chunk:
                    break
                fut = loop.run_in_executor(
                    None,
                    api.write_pipe,
                    pipe_handle,
                    chunk,
                    self._stop_event,
                    conn_done_event,
                )
                try:
                    wrote = await asyncio.shield(fut)
                except asyncio.CancelledError:
                    api.set_event(conn_done_event)
                    with contextlib.suppress(Exception):
                        await fut
                    raise
                if not wrote:
                    break
        except (OSError, ConnectionError, asyncio.CancelledError):
            pass
        finally:
            api.set_event(conn_done_event)


WindowsNamedPipeProxyBridge = NamedPipeProxyBridge


# ---------------------------------------------------------------------------
# ManagedSandboxProxy & POSIX in-sandbox UDS loopback shim
# ---------------------------------------------------------------------------

ProxyTransport = Literal["tcp", "unix", "named_pipe"]


@dataclass(slots=True)
class SandboxProxyEndpoint:
    """Resolved connection metadata and environment variables for a managed sandbox proxy."""

    host: str
    port: int
    url: str
    unix_socket_path: Path | None = None
    pipe_name: str | None = None
    proxy_env: dict[str, str] = field(default_factory=dict)


class ManagedSandboxProxy:
    """Async lifecycle manager for ``LocalNetworkProxy`` plus optional UDS/Named Pipe bridge."""

    def __init__(
        self,
        policy: NetworkPolicy,
        *,
        transport: ProxyTransport = "tcp",
        host: str = "127.0.0.1",
        port: int = 0,
        unix_socket_path: str | Path | None = None,
        pipe_name: str | None = None,
        allowed_sid: str | None = None,
    ) -> None:
        if transport not in ("tcp", "unix", "named_pipe"):
            raise ValueError(f"Unsupported proxy transport: {transport!r}")
        if allowed_sid is not None:
            validate_windows_sid(allowed_sid)

        self._policy = policy
        self._transport: ProxyTransport = transport
        self._host = host
        self._port = port
        self._requested_unix_socket_path: Path | None = (
            Path(unix_socket_path) if unix_socket_path is not None else None
        )
        self._requested_pipe_name = pipe_name
        self._allowed_sid = allowed_sid

        self._proxy: LocalNetworkProxy | None = None
        self._pipe_bridge: NamedPipeProxyBridge | None = None
        self._temp_socket_dir: Path | None = None
        self._endpoint: SandboxProxyEndpoint | None = None

    @property
    def endpoint(self) -> SandboxProxyEndpoint:
        """Return the active ``SandboxProxyEndpoint`` once started."""
        if self._endpoint is None:
            raise RuntimeError("ManagedSandboxProxy has not been started.")
        return self._endpoint

    @property
    def proxy(self) -> LocalNetworkProxy | None:
        """Return the underlying ``LocalNetworkProxy`` instance when active."""
        return self._proxy

    @property
    def pipe_bridge(self) -> NamedPipeProxyBridge | None:
        """Return the underlying ``NamedPipeProxyBridge`` instance when active."""
        return self._pipe_bridge

    async def start(self) -> SandboxProxyEndpoint:
        """Start the local proxy and configured transport bridge, returning endpoint metadata."""
        if self._endpoint is not None:
            return self._endpoint

        proxy = LocalNetworkProxy(
            self._policy,
            host=self._host,
            port=self._port,
        )
        self._proxy = proxy
        try:
            url = await proxy.start()
            bound_unix_path: Path | None = None
            bound_pipe_name: str | None = None

            if self._transport == "unix":
                sock_path = self._requested_unix_socket_path
                if sock_path is None:
                    tmp_dir = Path(tempfile.mkdtemp(prefix="codex-proxy-"))
                    with contextlib.suppress(OSError):
                        os.chmod(tmp_dir, 0o700)
                    self._temp_socket_dir = tmp_dir
                    sock_path = tmp_dir / "proxy.sock"
                bound_unix_path = await proxy.start_unix(sock_path)
            elif self._transport == "named_pipe":
                bridge = NamedPipeProxyBridge(
                    proxy.host,
                    proxy.port,
                    pipe_name=self._requested_pipe_name,
                    allowed_sid=self._allowed_sid,
                )
                self._pipe_bridge = bridge
                bound_pipe_name = await bridge.start()

            proxy_env: dict[str, str] = {
                "HTTP_PROXY": url,
                "HTTPS_PROXY": url,
                "http_proxy": url,
                "https_proxy": url,
                "NO_PROXY": "",
                "no_proxy": "",
            }
            if bound_unix_path is not None:
                proxy_env["CODEX_SANDBOX_PROXY_SOCKET"] = str(bound_unix_path)
            if bound_pipe_name is not None:
                proxy_env["CODEX_SANDBOX_PROXY_PIPE"] = bound_pipe_name

            self._endpoint = SandboxProxyEndpoint(
                host=proxy.host,
                port=proxy.port,
                url=url,
                unix_socket_path=bound_unix_path,
                pipe_name=bound_pipe_name,
                proxy_env=proxy_env,
            )
            return self._endpoint
        except BaseException:
            await self.stop()
            raise

    async def stop(self) -> None:
        """Stop any bridge and proxy servers and clean up temporary socket directories."""
        self._endpoint = None

        bridge = self._pipe_bridge
        self._pipe_bridge = None
        if bridge is not None:
            await bridge.stop()

        proxy = self._proxy
        self._proxy = None
        if proxy is not None:
            await proxy.close()

        tmp_dir = self._temp_socket_dir
        self._temp_socket_dir = None
        if tmp_dir is not None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    async def close(self) -> None:
        """Alias for :meth:`stop`."""
        await self.stop()

    async def __aenter__(self) -> SandboxProxyEndpoint:
        return await self.start()

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        del exc_type, exc, tb
        await self.stop()


def build_uds_proxy_shim_code(uds_path: str | Path) -> str:
    """Return compact stdlib-only Python code bridging ``127.0.0.1:<ephemeral>`` to a UDS socket.

    Intended for Linux ``bwrap --unshare-net`` sandboxes where the host ``LocalNetworkProxy``
    Unix domain socket is bind-mounted into the isolated network namespace.

    - When invoked with command argv (``python3 -c <code> <cmd> [args...]``), it binds an
      ephemeral loopback proxy listener, sets ``HTTP_PROXY``/``HTTPS_PROXY``/``NO_PROXY`` and
      ``CODEX_SANDBOX_PROXY_SOCKET`` in the child environment, runs the command, and exits with
      its return code.
    - When invoked with no argv, it prints the bound ``http://127.0.0.1:<port>`` URL and serves
      until terminated.
    """
    uds_str = str(uds_path)
    if not uds_str or "\x00" in uds_str:
        raise ValueError(f"Invalid Unix socket path for UDS proxy shim: {uds_path!r}")

    uds_literal = repr(uds_str)
    return (
        "import os, signal, socket, subprocess, sys, threading\n"
        f"UDS_PATH = {uds_literal}\n"
        "def _pump(src, dst):\n"
        "    try:\n"
        "        while True:\n"
        "            chunk = src.recv(16384)\n"
        "            if not chunk:\n"
        "                break\n"
        "            dst.sendall(chunk)\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        try:\n"
        "            dst.shutdown(socket.SHUT_WR)\n"
        "        except OSError:\n"
        "            pass\n"
        "def _handle(cli):\n"
        "    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
        "    try:\n"
        "        up.connect(UDS_PATH)\n"
        "        t = threading.Thread(target=_pump, args=(cli, up), daemon=True)\n"
        "        t.start()\n"
        "        _pump(up, cli)\n"
        "        t.join(timeout=2.0)\n"
        "    except OSError:\n"
        "        pass\n"
        "    finally:\n"
        "        for s in (cli, up):\n"
        "            try:\n"
        "                s.close()\n"
        "            except OSError:\n"
        "                pass\n"
        "def _serve(srv):\n"
        "    while True:\n"
        "        try:\n"
        "            cli, _ = srv.accept()\n"
        "        except OSError:\n"
        "            break\n"
        "        threading.Thread(target=_handle, args=(cli,), daemon=True).start()\n"
        "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
        "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
        "srv.bind(('127.0.0.1', 0))\n"
        "srv.listen(64)\n"
        "port = srv.getsockname()[1]\n"
        "proxy_url = f'http://127.0.0.1:{port}'\n"
        "threading.Thread(target=_serve, args=(srv,), daemon=True).start()\n"
        "if len(sys.argv) > 1:\n"
        "    env = os.environ.copy()\n"
        "    for k in ('HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'):\n"
        "        env[k] = proxy_url\n"
        "    env['NO_PROXY'] = ''\n"
        "    env['no_proxy'] = ''\n"
        "    env['CODEX_SANDBOX_PROXY_SOCKET'] = UDS_PATH\n"
        "    try:\n"
        "        rc = subprocess.run(sys.argv[1:], env=env, check=False).returncode\n"
        "    finally:\n"
        "        srv.close()\n"
        "    sys.exit(rc)\n"
        "else:\n"
        "    stop = threading.Event()\n"
        "    for sig in (getattr(signal, 'SIGINT', None), getattr(signal, 'SIGTERM', None)):\n"
        "        if sig is not None:\n"
        "            signal.signal(sig, lambda *_: stop.set())\n"
        "    print(proxy_url, flush=True)\n"
        "    try:\n"
        "        stop.wait()\n"
        "    finally:\n"
        "        srv.close()\n"
    )
