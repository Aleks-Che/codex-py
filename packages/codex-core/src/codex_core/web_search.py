"""Live web search, page reader, and in-page search tool backing the ``web-search`` skill."""

from __future__ import annotations

import asyncio
import html
import ipaddress
import json
import os
import re
import socket
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urljoin, urlparse

import httpx

from codex_core.interfaces import ToolResult
from codex_protocol import WebSearchActionType

WEB_SEARCH_SKILL_NAME = "web-search"
WEB_SEARCH_TOOL_NAME = "web_search"
WEB_SEARCH_TOOL_NAMES: frozenset[str] = frozenset({WEB_SEARCH_TOOL_NAME})

_DDG_HTML_URL = "https://html.duckduckgo.com/html/"
_DDG_LITE_URL = "https://lite.duckduckgo.com/lite/"
_DDG_INSTANT_API_URL = "https://api.duckduckgo.com/"
_TAVILY_API_URL = "https://api.tavily.com/search"
_BRAVE_API_URL = "https://api.search.brave.com/res/v1/web/search"
_WIKI_EN_API_URL = "https://en.wikipedia.org/w/api.php"
_WIKI_RU_API_URL = "https://ru.wikipedia.org/w/api.php"
_USER_AGENT = "codex-py/0.1 (+https://github.com/codex-py)"
_CYRILLIC_RE = re.compile(r"[\u0400-\u04FF]")
_HTML_TAG_RE = re.compile(r"<[^>]+>")

_DEFAULT_TIMEOUT_SECONDS = 15.0
_MAX_REDIRECTS = 5
_MAX_RESPONSE_BYTES = 512 * 1024  # 512 KiB
_DEFAULT_MAX_RESULTS = 5
_MAX_RESULTS_CAP = 10
_MAX_BATCH_QUERIES = 4
_DEFAULT_OPEN_MAX_CHARS = 12_000
_MIN_OPEN_MAX_CHARS = 500
_MAX_OPEN_MAX_CHARS = 24_000
_DEFAULT_FIND_MAX_MATCHES = 20
_PAGE_CACHE_LIMIT = 16

_BLOCKED_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".localdomain")


class WebSearchSecurityError(ValueError):
    """Raised when a target URL is blocked for safety (non-HTTP or private/local host)."""


@dataclass(slots=True)
class SearchHit:
    """Single parsed web search result."""

    title: str
    url: str
    snippet: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "title": self.title,
            "url": self.url,
            "snippet": self.snippet,
        }


@dataclass(slots=True)
class FetchedPage:
    """Extracted readable text from an opened web page."""

    url: str
    title: str
    text: str
    content_type: str = "text/html"


def _is_non_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_public_web_url(url: str, *, resolve_dns: bool = True) -> str:
    """Validate that ``url`` is an ``http``/``https`` public URL (blocking SSRF targets)."""
    cleaned = url.strip()
    if not cleaned:
        raise WebSearchSecurityError("URL must be a non-empty http(s) address.")

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        raise WebSearchSecurityError(
            f"Unsupported URL scheme '{scheme or '<none>'}': only http and https are allowed."
        )

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise WebSearchSecurityError("URL must include a valid hostname.")

    if host == "localhost" or any(host.endswith(suffix) for suffix in _BLOCKED_HOST_SUFFIXES):
        raise WebSearchSecurityError(f"Access to local/private host '{host}' is blocked.")

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if _is_non_public_ip(literal_ip):
            raise WebSearchSecurityError(f"Access to non-public IP '{host}' is blocked.")
        return cleaned

    if resolve_dns:
        try:
            infos = socket.getaddrinfo(host, parsed.port or (443 if scheme == "https" else 80))
        except OSError:
            # Let the HTTP client report DNS/network errors cleanly if resolution fails.
            return cleaned
        for info in infos:
            sockaddr = info[4]
            if not sockaddr:
                continue
            raw_ip = str(sockaddr[0]).split("%", 1)[0]
            try:
                resolved_ip = ipaddress.ip_address(raw_ip)
            except ValueError:
                continue
            if _is_non_public_ip(resolved_ip):
                raise WebSearchSecurityError(
                    f"Host '{host}' resolved to non-public IP '{raw_ip}' and is blocked."
                )

    return cleaned


def _unwrap_search_url(raw_href: str) -> str:
    """Decode DuckDuckGo redirect links (``//duckduckgo.com/l/?uddg=...``) into direct URLs."""
    href = raw_href.strip()
    if not href:
        return ""
    if href.startswith("//"):
        href = f"https:{href}"
    parsed = urlparse(href)
    if parsed.netloc.endswith("duckduckgo.com") and parsed.path.startswith("/l/"):
        qs = parse_qs(parsed.query)
        uddg_values = qs.get("uddg")
        if uddg_values and uddg_values[0]:
            return uddg_values[0].strip()
    if parsed.scheme in {"http", "https"}:
        return href
    return ""


def _normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(text)).strip()


def _normalize_domain(raw: str) -> str:
    cleaned = raw.strip().lower()
    if "://" in cleaned:
        cleaned = urlparse(cleaned).hostname or ""
    cleaned = cleaned.split("/", 1)[0].split(":", 1)[0].lstrip(".")
    return cleaned


def _url_matches_allowed_domains(url: str, allowed_domains: Sequence[str]) -> bool:
    if not allowed_domains:
        return True
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if not host:
        return False
    return any(host == domain or host.endswith(f".{domain}") for domain in allowed_domains)


class _DuckDuckGoHtmlParser(HTMLParser):
    """Parse search hits from ``https://html.duckduckgo.com/html/``."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hits: list[SearchHit] = []
        self._in_title = False
        self._in_snippet = False
        self._current_href = ""
        self._title_parts: list[str] = []
        self._snippet_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        classes = set((attr_map.get("class") or "").split())
        if tag == "a" and "result__a" in classes:
            self._in_title = True
            self._current_href = attr_map.get("href") or ""
            self._title_parts = []
        elif "result__snippet" in classes:
            self._in_snippet = True
            self._snippet_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._in_title:
            self._in_title = False
            title = _normalize_whitespace("".join(self._title_parts))
            url = _unwrap_search_url(self._current_href)
            if title and url:
                self.hits.append(SearchHit(title=title, url=url))
            self._current_href = ""
            self._title_parts = []
        elif self._in_snippet and tag in {"a", "div", "span", "td", "p"}:
            self._in_snippet = False
            snippet = _normalize_whitespace("".join(self._snippet_parts))
            if snippet and self.hits and not self.hits[-1].snippet:
                self.hits[-1].snippet = snippet
            self._snippet_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
        elif self._in_snippet:
            self._snippet_parts.append(data)


class _DuckDuckGoLiteParser(HTMLParser):
    """Fallback parser for ``https://lite.duckduckgo.com/lite/``."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hits: list[SearchHit] = []
        self._in_link = False
        self._in_snippet = False
        self._current_href = ""
        self._title_parts: list[str] = []
        self._snippet_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = dict(attrs)
        classes = set((attr_map.get("class") or "").split())
        if tag == "a" and "result-link" in classes:
            self._in_link = True
            self._current_href = attr_map.get("href") or ""
            self._title_parts = []
        elif tag == "td" and "result-snippet" in classes:
            self._in_snippet = True
            self._snippet_parts = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._in_link:
            self._in_link = False
            title = _normalize_whitespace("".join(self._title_parts))
            url = _unwrap_search_url(self._current_href)
            if title and url:
                self.hits.append(SearchHit(title=title, url=url))
            self._current_href = ""
            self._title_parts = []
        elif tag == "td" and self._in_snippet:
            self._in_snippet = False
            snippet = _normalize_whitespace("".join(self._snippet_parts))
            if snippet and self.hits and not self.hits[-1].snippet:
                self.hits[-1].snippet = snippet
            self._snippet_parts = []

    def handle_data(self, data: str) -> None:
        if self._in_link:
            self._title_parts.append(data)
        elif self._in_snippet:
            self._snippet_parts.append(data)


def parse_duckduckgo_html(raw_html: str) -> list[SearchHit]:
    """Parse search results from DuckDuckGo HTML or Lite pages."""
    html_parser = _DuckDuckGoHtmlParser()
    html_parser.feed(raw_html)
    if html_parser.hits:
        return html_parser.hits

    lite_parser = _DuckDuckGoLiteParser()
    lite_parser.feed(raw_html)
    return lite_parser.hits


class _ReadablePageParser(HTMLParser):
    """Extract clean readable text and title from an HTML document."""

    _SKIP_TAGS = frozenset({"script", "style", "noscript", "svg", "iframe", "template", "head"})
    _BLOCK_TAGS = frozenset(
        {
            "p",
            "div",
            "section",
            "article",
            "main",
            "header",
            "footer",
            "aside",
            "nav",
            "h1",
            "h2",
            "h3",
            "h4",
            "h5",
            "h6",
            "ul",
            "ol",
            "li",
            "tr",
            "blockquote",
            "pre",
            "hr",
        }
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._in_title = False
        self._in_pre = False
        self._title_parts: list[str] = []
        self._chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower == "title":
            self._in_title = True
            return
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if lower == "pre":
            self._in_pre = True
            self._chunks.append("\n```\n")
        elif lower == "br":
            self._chunks.append("\n")
        elif lower in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            level = int(lower[1])
            self._chunks.append(f"\n\n{'#' * level} ")
        elif lower == "li":
            self._chunks.append("\n- ")
        elif lower in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower == "title":
            self._in_title = False
            return
        if lower in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if lower == "pre":
            self._in_pre = False
            self._chunks.append("\n```\n")
        elif lower in self._BLOCK_TAGS:
            self._chunks.append("\n")

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self._title_parts.append(data)
            return
        if self._skip_depth > 0:
            return
        if self._in_pre:
            self._chunks.append(data)
        else:
            cleaned = re.sub(r"[ \t\r\f\v]+", " ", data)
            if cleaned:
                self._chunks.append(cleaned)

    @property
    def title(self) -> str:
        return _normalize_whitespace("".join(self._title_parts))

    def get_text(self) -> str:
        raw = "".join(self._chunks)
        lines = [line.rstrip() for line in raw.splitlines()]
        collapsed: list[str] = []
        blank_run = 0
        for line in lines:
            if not line.strip():
                blank_run += 1
                if blank_run <= 1 and collapsed:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(line.strip() if not line.startswith("    ") else line)
        return "\n".join(collapsed).strip()


def extract_readable_text(raw_text: str, *, content_type: str = "text/html") -> tuple[str, str]:
    """Return ``(title, readable_text)`` for HTML or plain-text/JSON documents."""
    ctype = content_type.lower()
    if "html" in ctype or raw_text.lstrip()[:64].lower().startswith(("<!doctype html", "<html")):
        parser = _ReadablePageParser()
        parser.feed(raw_text)
        return parser.title, parser.get_text()
    return "", raw_text.strip()


def infer_web_search_action(arguments: dict[str, Any]) -> WebSearchActionType:
    """Resolve the ``WebSearchActionType`` from explicit or implicit tool arguments."""
    raw_action = arguments.get("action")
    if isinstance(raw_action, str):
        normalized = raw_action.strip().lower()
        if normalized in {"search", "query"}:
            return WebSearchActionType.SEARCH
        if normalized in {"open", "open_page", "fetch"}:
            return WebSearchActionType.OPEN_PAGE
        if normalized in {"find", "find_in_page"}:
            return WebSearchActionType.FIND_IN_PAGE
    has_url = isinstance(arguments.get("url"), str) and bool(str(arguments.get("url")).strip())
    has_pattern = isinstance(arguments.get("pattern"), str) and bool(
        str(arguments.get("pattern")).strip()
    )
    has_query = (
        isinstance(arguments.get("query"), str) and bool(str(arguments.get("query")).strip())
    ) or (isinstance(arguments.get("queries"), list) and bool(arguments.get("queries")))
    if has_url and has_pattern:
        return WebSearchActionType.FIND_IN_PAGE
    if has_url and not has_query:
        return WebSearchActionType.OPEN_PAGE
    return WebSearchActionType.SEARCH


def format_web_search_detail(
    *,
    action: WebSearchActionType,
    query: str = "",
    queries: Sequence[str] = (),
    url: str | None = None,
    pattern: str | None = None,
) -> str:
    """Format a compact one-line summary matching original Codex ``web_search_action_detail``."""
    if action == WebSearchActionType.OPEN_PAGE:
        return (url or "").strip()
    if action == WebSearchActionType.FIND_IN_PAGE:
        pat = (pattern or "").strip()
        target = (url or "").strip()
        if pat and target:
            return f"'{pat}' in {target}"
        return pat or target
    if query.strip():
        return query.strip()
    cleaned_queries = [q.strip() for q in queries if q.strip()]
    if len(cleaned_queries) == 1:
        return cleaned_queries[0]
    if len(cleaned_queries) > 1:
        return f"{cleaned_queries[0]} (+{len(cleaned_queries) - 1} more)"
    return ""


class WebSearchTool:
    """Read-only tool for live web search, opening web pages, and searching inside pages."""

    name: str = WEB_SEARCH_TOOL_NAME
    description: str = (
        "Search the live internet, open a specific web page, or search for text inside a page. "
        "Supports action='search' (default; pass 'query' or up to 4 batched 'queries' and "
        "optional 'allowed_domains'), action='open_page' (pass 'url' and optional "
        "'start_char'/'max_chars'), and action='find_in_page' (pass 'url' and 'pattern')."
    )
    is_mutating: bool = False

    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = _MAX_RESPONSE_BYTES,
    ) -> None:
        self._http_client = http_client
        self._timeout_seconds = timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._page_cache: OrderedDict[str, FetchedPage] = OrderedDict()

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["search", "open_page", "find_in_page"],
                    "description": (
                        "Operation to run: 'search' (default), 'open_page', or 'find_in_page'."
                    ),
                },
                "query": {
                    "type": "string",
                    "description": "Search query string (for action='search').",
                },
                "queries": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional batch of up to 4 search queries (for action='search')."
                    ),
                },
                "allowed_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Optional list of domains to restrict search results "
                        "(e.g. ['docs.python.org', 'github.com'])."
                    ),
                },
                "max_results": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": _MAX_RESULTS_CAP,
                    "description": "Maximum results per query (1-10, default 5).",
                },
                "url": {
                    "type": "string",
                    "description": "Target http(s) URL (for action='open_page' or 'find_in_page').",
                },
                "pattern": {
                    "type": "string",
                    "description": "Substring or regex to find in the page (for 'find_in_page').",
                },
                "start_char": {
                    "type": "integer",
                    "minimum": 0,
                    "description": "Character offset for reading later sections of a page.",
                },
                "max_chars": {
                    "type": "integer",
                    "minimum": _MIN_OPEN_MAX_CHARS,
                    "maximum": _MAX_OPEN_MAX_CHARS,
                    "description": "Maximum characters to return from an opened page.",
                },
            },
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        del cwd  # Web search is read-only and independent of local workspace path.
        action = infer_web_search_action(arguments)
        if action == WebSearchActionType.OPEN_PAGE:
            return await self._execute_open_page(arguments)
        if action == WebSearchActionType.FIND_IN_PAGE:
            return await self._execute_find_in_page(arguments)
        return await self._execute_search(arguments)

    async def _fetch_text_bounded(
        self,
        url: str,
        *,
        method: str = "GET",
        params: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        validate_url: bool = True,
        require_ok_200: bool = False,
    ) -> tuple[str, str, str]:
        """Fetch a URL with bounded byte reading and validated redirect handling."""
        resolve_dns = self._http_client is None
        current_url = (
            validate_public_web_url(url, resolve_dns=resolve_dns) if validate_url else url
        )

        owned_client: httpx.AsyncClient | None = None
        client = self._http_client
        if client is None:
            owned_client = httpx.AsyncClient(
                timeout=httpx.Timeout(self._timeout_seconds),
                follow_redirects=False,
            )
            client = owned_client

        headers = {
            "User-Agent": _USER_AGENT,
            "Accept": "text/html,application/xhtml+xml,text/plain,application/json;q=0.9,*/*;q=0.5",
            "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
        }
        if extra_headers:
            headers.update(extra_headers)

        try:
            cur_method = method
            cur_params = params
            cur_data = data
            cur_json = json_body
            for _ in range(_MAX_REDIRECTS + 1):
                async with client.stream(
                    cur_method,
                    current_url,
                    params=cur_params,
                    data=cur_data,
                    json=cur_json,
                    headers=headers,
                    follow_redirects=False,
                ) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location", "").strip()
                        if not location:
                            raise httpx.HTTPStatusError(
                                f"Redirect ({response.status_code}) missing Location header",
                                request=response.request,
                                response=response,
                            )
                        next_url = urljoin(str(response.url), location)
                        if validate_url:
                            next_url = validate_public_web_url(next_url, resolve_dns=resolve_dns)
                        current_url = next_url
                        if response.status_code == 303 or (
                            response.status_code in {301, 302} and cur_method == "POST"
                        ):
                            cur_method = "GET"
                            cur_data = None
                            cur_json = None
                        cur_params = None
                        continue

                    if response.status_code >= 400 or (
                        require_ok_200 and response.status_code != 200
                    ):
                        raise httpx.HTTPStatusError(
                            f"HTTP {response.status_code} from '{current_url}'",
                            request=response.request,
                            response=response,
                        )

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_bytes():
                        if not chunk:
                            continue
                        remaining = self._max_response_bytes - total
                        if remaining <= 0:
                            break
                        if len(chunk) > remaining:
                            chunks.append(chunk[:remaining])
                            total += remaining
                            break
                        chunks.append(chunk)
                        total += len(chunk)

                    raw_bytes = b"".join(chunks)
                    encoding = response.encoding or "utf-8"
                    try:
                        decoded = raw_bytes.decode(encoding, errors="replace")
                    except LookupError:
                        decoded = raw_bytes.decode("utf-8", errors="replace")
                    content_type = response.headers.get("content-type", "text/html")
                    return str(response.url), content_type, decoded

            raise RuntimeError(f"Too many redirects fetching '{url}'.")
        finally:
            if owned_client is not None:
                await owned_client.aclose()

    async def _search_via_tavily(
        self,
        query: str,
        *,
        api_key: str,
        allowed_domains: list[str],
        max_results: int,
    ) -> list[SearchHit]:
        payload: dict[str, Any] = {
            "api_key": api_key,
            "query": query,
            "max_results": max_results,
        }
        if allowed_domains:
            payload["include_domains"] = allowed_domains
        _url, _ctype, body = await self._fetch_text_bounded(
            _TAVILY_API_URL,
            method="POST",
            json_body=payload,
            validate_url=False,
            require_ok_200=True,
        )
        data = json.loads(body)
        hits: list[SearchHit] = []
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            for entry in data["results"]:
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "").strip()
                title = _normalize_whitespace(str(entry.get("title") or url))
                snippet = _normalize_whitespace(str(entry.get("content") or ""))
                if url and title:
                    hits.append(SearchHit(title=title, url=url, snippet=snippet))
        return hits

    async def _search_via_brave(
        self,
        query: str,
        *,
        api_key: str,
        max_results: int,
    ) -> list[SearchHit]:
        _url, _ctype, body = await self._fetch_text_bounded(
            _BRAVE_API_URL,
            method="GET",
            params={"q": query, "count": str(max_results)},
            extra_headers={
                "X-Subscription-Token": api_key,
                "Accept": "application/json",
            },
            validate_url=False,
            require_ok_200=True,
        )
        data = json.loads(body)
        hits: list[SearchHit] = []
        web_section = data.get("web") if isinstance(data, dict) else None
        results = web_section.get("results") if isinstance(web_section, dict) else None
        if isinstance(results, list):
            for entry in results:
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "").strip()
                title = _normalize_whitespace(str(entry.get("title") or url))
                snippet = _normalize_whitespace(str(entry.get("description") or ""))
                if url and title:
                    hits.append(SearchHit(title=title, url=url, snippet=snippet))
        return hits

    async def _search_via_searxng(
        self,
        query: str,
        *,
        base_url: str,
        max_results: int,
    ) -> list[SearchHit]:
        endpoint = f"{base_url.rstrip('/')}/search"
        _url, _ctype, body = await self._fetch_text_bounded(
            endpoint,
            method="GET",
            params={"q": query, "format": "json"},
            extra_headers={"Accept": "application/json"},
            validate_url=False,
            require_ok_200=True,
        )
        data = json.loads(body)
        hits: list[SearchHit] = []
        if isinstance(data, dict) and isinstance(data.get("results"), list):
            for entry in data["results"][: max_results * 2]:
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "").strip()
                title = _normalize_whitespace(str(entry.get("title") or url))
                snippet = _normalize_whitespace(str(entry.get("content") or ""))
                if url and title:
                    hits.append(SearchHit(title=title, url=url, snippet=snippet))
        return hits

    async def _search_via_ddg_instant(self, query: str, *, max_results: int) -> list[SearchHit]:
        _url, _ctype, body = await self._fetch_text_bounded(
            _DDG_INSTANT_API_URL,
            method="GET",
            params={"q": query, "format": "json", "no_html": "1", "skip_disambig": "1"},
            extra_headers={"Accept": "application/json"},
            validate_url=False,
            require_ok_200=True,
        )
        data = json.loads(body)
        if not isinstance(data, dict):
            return []
        hits: list[SearchHit] = []
        abstract_url = str(data.get("AbstractURL") or "").strip()
        abstract_text = _normalize_whitespace(str(data.get("AbstractText") or ""))
        heading = _normalize_whitespace(str(data.get("Heading") or ""))
        if abstract_url and (heading or abstract_text):
            hits.append(
                SearchHit(
                    title=heading or abstract_url,
                    url=abstract_url,
                    snippet=abstract_text,
                )
            )
        for topic in data.get("RelatedTopics") or []:
            if not isinstance(topic, dict):
                continue
            raw_topics = topic.get("Topics")
            sub_items: list[Any] = raw_topics if isinstance(raw_topics, list) else [topic]
            for item in sub_items:
                if not isinstance(item, dict):
                    continue
                url = str(item.get("FirstURL") or "").strip()
                text = _normalize_whitespace(str(item.get("Text") or ""))
                if url and text:
                    title, _, snippet = text.partition(" - ")
                    hits.append(
                        SearchHit(
                            title=title.strip() or url,
                            url=url,
                            snippet=snippet.strip() or text,
                        )
                    )
                if len(hits) >= max_results:
                    return hits
        return hits

    async def _search_via_wikipedia(self, query: str, *, max_results: int) -> list[SearchHit]:
        is_cyrillic = _CYRILLIC_RE.search(query) is not None
        api_url = _WIKI_RU_API_URL if is_cyrillic else _WIKI_EN_API_URL
        wiki_host = "ru.wikipedia.org" if is_cyrillic else "en.wikipedia.org"
        _url, _ctype, body = await self._fetch_text_bounded(
            api_url,
            method="GET",
            params={
                "action": "query",
                "list": "search",
                "srsearch": query,
                "srlimit": str(max_results),
                "format": "json",
            },
            extra_headers={"Accept": "application/json"},
            validate_url=False,
            require_ok_200=True,
        )
        data = json.loads(body)
        query_obj = data.get("query") if isinstance(data, dict) else None
        results = query_obj.get("search") if isinstance(query_obj, dict) else None
        hits: list[SearchHit] = []
        if isinstance(results, list):
            for entry in results:
                if not isinstance(entry, dict):
                    continue
                title = _normalize_whitespace(str(entry.get("title") or ""))
                raw_snippet = str(entry.get("snippet") or "")
                snippet = _normalize_whitespace(_HTML_TAG_RE.sub("", raw_snippet))
                if title:
                    page_slug = quote(title.replace(" ", "_"), safe="")
                    hits.append(
                        SearchHit(
                            title=f"{title} — Wikipedia",
                            url=f"https://{wiki_host}/wiki/{page_slug}",
                            snippet=snippet,
                        )
                    )
        return hits

    async def _search_single_query(
        self,
        query: str,
        *,
        allowed_domains: list[str],
        max_results: int,
    ) -> list[SearchHit]:
        effective_query = query
        if allowed_domains:
            site_clauses = " OR ".join(f"site:{domain}" for domain in allowed_domains[:5])
            if len(allowed_domains) > 1:
                effective_query = f"({site_clauses}) {query}"
            else:
                effective_query = f"{site_clauses} {query}"

        hits: list[SearchHit] = []
        last_error: Exception | None = None

        # 1. Configured official search APIs (highest reliability, zero rate-limit issues).
        tavily_key = os.environ.get("TAVILY_API_KEY", "").strip()
        brave_key = os.environ.get("BRAVE_API_KEY", "").strip()
        searxng_url = os.environ.get("SEARXNG_URL", "").strip()

        if tavily_key:
            try:
                hits = await self._search_via_tavily(
                    query,
                    api_key=tavily_key,
                    allowed_domains=allowed_domains,
                    max_results=max_results,
                )
            except (httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
                last_error = exc

        if not hits and brave_key:
            try:
                hits = await self._search_via_brave(
                    effective_query,
                    api_key=brave_key,
                    max_results=max_results,
                )
            except (httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
                last_error = exc

        if not hits and searxng_url:
            try:
                hits = await self._search_via_searxng(
                    effective_query,
                    base_url=searxng_url,
                    max_results=max_results,
                )
            except (httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
                last_error = exc

        # 2. Free zero-key web search endpoints (accepting only clean HTTP 200 responses).
        if not hits:
            for endpoint in (_DDG_HTML_URL, _DDG_LITE_URL):
                try:
                    _final_url, _ctype, body = await self._fetch_text_bounded(
                        endpoint,
                        method="GET",
                        params={"q": effective_query},
                        validate_url=False,
                        require_ok_200=True,
                    )
                except (httpx.HTTPError, RuntimeError, OSError) as exc:
                    last_error = exc
                    continue

                parsed = parse_duckduckgo_html(body)
                if parsed:
                    hits = parsed
                    break

        # 3. Documented free public JSON APIs (DuckDuckGo Instant Answer & Wikipedia Search).
        if not hits:
            for json_backend in (self._search_via_ddg_instant, self._search_via_wikipedia):
                try:
                    candidate_hits = await json_backend(query, max_results=max_results)
                except (httpx.HTTPError, ValueError, RuntimeError, OSError) as exc:
                    last_error = exc
                    continue
                if candidate_hits:
                    hits = candidate_hits
                    break

        if not hits and last_error is not None:
            raise last_error

        filtered: list[SearchHit] = []
        seen_urls: set[str] = set()
        for hit in hits:
            if hit.url in seen_urls:
                continue
            if allowed_domains and not _url_matches_allowed_domains(hit.url, allowed_domains):
                continue
            seen_urls.add(hit.url)
            filtered.append(hit)
            if len(filtered) >= max_results:
                break
        return filtered

    async def _execute_search(self, arguments: dict[str, Any]) -> ToolResult:
        queries: list[str] = []
        raw_query = arguments.get("query")
        if isinstance(raw_query, str) and raw_query.strip():
            queries.append(raw_query.strip())

        raw_queries = arguments.get("queries")
        if isinstance(raw_queries, list):
            for entry in raw_queries:
                if isinstance(entry, str) and entry.strip():
                    cleaned = entry.strip()
                    if cleaned not in queries:
                        queries.append(cleaned)

        if not queries:
            return ToolResult(
                output=(
                    "Invalid arguments: provide 'query' (string) or 'queries' (list of strings)."
                ),
                is_error=True,
                metadata={"action": WebSearchActionType.SEARCH.value, "query": "", "results": []},
            )

        queries = queries[:_MAX_BATCH_QUERIES]

        raw_domains = arguments.get("allowed_domains")
        allowed_domains: list[str] = []
        if isinstance(raw_domains, list):
            for dom in raw_domains:
                if isinstance(dom, str):
                    norm = _normalize_domain(dom)
                    if norm and norm not in allowed_domains:
                        allowed_domains.append(norm)

        raw_max = arguments.get("max_results", _DEFAULT_MAX_RESULTS)
        if isinstance(raw_max, bool) or not isinstance(raw_max, int):
            max_results = _DEFAULT_MAX_RESULTS
        else:
            max_results = max(1, min(_MAX_RESULTS_CAP, raw_max))

        all_results: list[dict[str, Any]] = []
        sections: list[str] = []
        errors: list[str] = []

        tasks = [
            self._search_single_query(
                q,
                allowed_domains=allowed_domains,
                max_results=max_results,
            )
            for q in queries
        ]
        outcomes = await asyncio.gather(*tasks, return_exceptions=True)

        for q, outcome in zip(queries, outcomes, strict=True):
            if isinstance(outcome, BaseException):
                errors.append(f"Query '{q}' failed: {outcome}")
                continue
            if not outcome:
                sections.append(f"### Search: {q}\nNo results found.")
                continue
            lines = [f"### Search: {q}"]
            for idx, hit in enumerate(outcome, start=1):
                entry = hit.to_dict()
                entry["query"] = q
                all_results.append(entry)
                snippet_part = f" — {hit.snippet}" if hit.snippet else ""
                lines.append(f"{idx}. [{hit.title}]({hit.url}){snippet_part}")
            sections.append("\n".join(lines))

        detail = format_web_search_detail(
            action=WebSearchActionType.SEARCH,
            query=queries[0] if len(queries) == 1 else "",
            queries=queries,
        )

        if errors and not sections:
            return ToolResult(
                output="\n".join(errors),
                is_error=True,
                metadata={
                    "action": WebSearchActionType.SEARCH.value,
                    "query": detail,
                    "queries": queries,
                    "results": [],
                },
            )

        if errors:
            sections.append("### Warnings\n" + "\n".join(f"- {err}" for err in errors))

        return ToolResult(
            output="\n\n".join(sections),
            is_error=False,
            metadata={
                "action": WebSearchActionType.SEARCH.value,
                "query": detail,
                "queries": queries,
                "results": all_results,
            },
        )

    async def _get_or_fetch_page(self, url: str) -> FetchedPage:
        cached = self._page_cache.get(url)
        if cached is not None:
            self._page_cache.move_to_end(url)
            return cached

        final_url, content_type, body = await self._fetch_text_bounded(url, validate_url=True)
        title, text = extract_readable_text(body, content_type=content_type)
        page = FetchedPage(url=final_url, title=title, text=text, content_type=content_type)
        self._page_cache[url] = page
        if final_url != url:
            self._page_cache[final_url] = page
        while len(self._page_cache) > _PAGE_CACHE_LIMIT:
            self._page_cache.popitem(last=False)
        return page

    async def _execute_open_page(self, arguments: dict[str, Any]) -> ToolResult:
        raw_url = arguments.get("url")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return ToolResult(
                output="Invalid argument 'url': expected a non-empty http(s) URL.",
                is_error=True,
                metadata={"action": WebSearchActionType.OPEN_PAGE.value, "url": "", "results": []},
            )
        target_url = raw_url.strip()

        raw_start = arguments.get("start_char", 0)
        if isinstance(raw_start, int) and not isinstance(raw_start, bool):
            start_char = max(0, raw_start)
        else:
            start_char = 0
        raw_max = arguments.get("max_chars", _DEFAULT_OPEN_MAX_CHARS)
        if isinstance(raw_max, int) and not isinstance(raw_max, bool):
            max_chars = max(_MIN_OPEN_MAX_CHARS, min(_MAX_OPEN_MAX_CHARS, raw_max))
        else:
            max_chars = _DEFAULT_OPEN_MAX_CHARS

        try:
            page = await self._get_or_fetch_page(target_url)
        except (WebSearchSecurityError, httpx.HTTPError, RuntimeError, OSError) as exc:
            return ToolResult(
                output=f"Failed to open '{target_url}': {exc}",
                is_error=True,
                metadata={
                    "action": WebSearchActionType.OPEN_PAGE.value,
                    "query": target_url,
                    "url": target_url,
                    "results": [],
                },
            )

        total_chars = len(page.text)
        excerpt = page.text[start_char : start_char + max_chars]
        end_char = start_char + len(excerpt)
        header_title = page.title or page.url
        header = f"# {header_title}\nURL: {page.url}\n"
        if total_chars > end_char:
            header += (
                f"[Showing chars {start_char}-{end_char} of {total_chars}; "
                f"pass start_char={end_char} to read more]\n"
            )
        output = f"{header}\n{excerpt}".strip()
        snippet = excerpt[:280].replace("\n", " ").strip()

        return ToolResult(
            output=output,
            is_error=False,
            metadata={
                "action": WebSearchActionType.OPEN_PAGE.value,
                "query": page.url,
                "url": page.url,
                "title": page.title,
                "results": [
                    {
                        "title": page.title or page.url,
                        "url": page.url,
                        "snippet": snippet,
                    }
                ],
            },
        )

    async def _execute_find_in_page(self, arguments: dict[str, Any]) -> ToolResult:
        raw_url = arguments.get("url")
        raw_pattern = arguments.get("pattern")
        if not isinstance(raw_url, str) or not raw_url.strip():
            return ToolResult(
                output="Invalid argument 'url': expected a non-empty http(s) URL.",
                is_error=True,
                metadata={
                    "action": WebSearchActionType.FIND_IN_PAGE.value,
                    "url": "",
                    "pattern": "",
                    "results": [],
                },
            )
        if not isinstance(raw_pattern, str) or not raw_pattern.strip():
            return ToolResult(
                output="Invalid argument 'pattern': expected a non-empty search pattern.",
                is_error=True,
                metadata={
                    "action": WebSearchActionType.FIND_IN_PAGE.value,
                    "url": raw_url.strip(),
                    "pattern": "",
                    "results": [],
                },
            )

        target_url = raw_url.strip()
        pattern = raw_pattern.strip()
        detail = format_web_search_detail(
            action=WebSearchActionType.FIND_IN_PAGE,
            url=target_url,
            pattern=pattern,
        )

        try:
            page = await self._get_or_fetch_page(target_url)
        except (WebSearchSecurityError, httpx.HTTPError, RuntimeError, OSError) as exc:
            return ToolResult(
                output=f"Failed to search '{target_url}': {exc}",
                is_error=True,
                metadata={
                    "action": WebSearchActionType.FIND_IN_PAGE.value,
                    "query": detail,
                    "url": target_url,
                    "pattern": pattern,
                    "results": [],
                },
            )

        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error:
            compiled = re.compile(re.escape(pattern), re.IGNORECASE)

        lines = page.text.splitlines()
        matches: list[dict[str, Any]] = []
        rendered_blocks: list[str] = []
        for idx, line in enumerate(lines):
            if compiled.search(line) is None:
                continue
            lo = max(0, idx - 1)
            hi = min(len(lines), idx + 2)
            context = "\n".join(lines[lo:hi]).strip()
            matches.append(
                {
                    "title": page.title or page.url,
                    "url": page.url,
                    "line": idx + 1,
                    "snippet": context,
                }
            )
            rendered_blocks.append(f"[Line {idx + 1}] {context}")
            if len(matches) >= _DEFAULT_FIND_MAX_MATCHES:
                break

        final_detail = format_web_search_detail(
            action=WebSearchActionType.FIND_IN_PAGE,
            url=page.url,
            pattern=pattern,
        )
        if not matches:
            output = f"No matches for '{pattern}' in {page.url}."
        else:
            output = (
                f"Found {len(matches)} match(es) for '{pattern}' in {page.url}:\n\n"
                + "\n---\n".join(rendered_blocks)
            )

        return ToolResult(
            output=output,
            is_error=False,
            metadata={
                "action": WebSearchActionType.FIND_IN_PAGE.value,
                "query": final_detail,
                "url": page.url,
                "pattern": pattern,
                "results": matches,
            },
        )
