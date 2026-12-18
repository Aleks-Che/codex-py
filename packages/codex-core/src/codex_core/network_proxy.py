"""Domain allow/deny matcher with DNS-rebinding protection and local HTTP/CONNECT proxy."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import socket
from collections.abc import Sequence
from types import TracebackType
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
    ) -> None:
        self._policy = policy
        self._matcher = DomainMatcher(policy)
        self._host = host
        self._requested_port = port
        self._bound_port: int | None = None
        self._server: asyncio.Server | None = None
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
        return self.url

    async def close(self) -> None:
        """Stop the proxy server and cancel any in-flight connections."""
        server = self._server
        self._server = None
        self._bound_port = None

        if server is not None:
            server.close()

        tasks = list(self._active_tasks)
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._active_tasks.clear()

        if server is not None:
            await server.wait_closed()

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
