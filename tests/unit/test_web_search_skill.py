"""Tests for the built-in ``web-search`` skill, ``WebSearchTool``, engine gating, and UI."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
import pytest

from codex_core import (
    BUILTIN_SKILLS,
    WEB_SEARCH_SKILL_NAME,
    WEB_SEARCH_TOOL_NAME,
    CodexEngine,
    JsonlRolloutStore,
    ModelChunk,
    ToolRegistry,
    WebSearchSecurityError,
    WebSearchTool,
    discover_skills,
    extract_readable_text,
    parse_duckduckgo_html,
    validate_public_web_url,
)
from codex_protocol import (
    CodexConfig,
    ItemCompletedEvent,
    ItemStatus,
    ProtocolEvent,
    ProviderCapabilities,
    TextInput,
    ToolExecutionStatus,
    WebSearchActionType,
    WebSearchItem,
    WorkMode,
)

_PY312_DOC_URL = "https://docs.python.org/3/whatsnew/3.12.html"
_PY312_DDG_HREF = f"//duckduckgo.com/l/?uddg={quote(_PY312_DOC_URL, safe='')}"

_SAMPLE_DDG_HTML = f"""
<html><body>
  <div class="result">
    <a class="result__a" href="{_PY312_DDG_HREF}">
      What&apos;s New In Python 3.12
    </a>
    <a class="result__snippet">Official Python 3.12 release notes and syntax highlights.</a>
  </div>
  <div class="result">
    <a class="result__a" href="https://example.org/blog/python-tips">Python Tips &amp; Tricks</a>
    <div class="result__snippet">Community guide to typing and asyncio patterns.</div>
  </div>
</body></html>
"""

_SAMPLE_DDG_LITE = """
<html><body>
  <table>
    <tr><td>
      <a class="result-link" href="https://peps.python.org/pep-0695/">
        PEP 695 Type Parameter Syntax
      </a>
    </td></tr>
    <tr><td class="result-snippet">
      Introduces type parameter syntax for generic classes and functions.
    </td></tr>
  </table>
</body></html>
"""

_SAMPLE_DOC_PAGE = """
<!doctype html>
<html>
  <head>
    <title>Python 3.12 Release Notes</title>
    <style>body { color: black; }</style>
    <script>console.log("secret script noise");</script>
  </head>
  <body>
    <h1>What is New in Python 3.12</h1>
    <p>Python 3.12 introduces PEP 695 type parameter syntax and improved f-strings.</p>
    <h2>Performance</h2>
    <p>Subinterpreters gain a per-interpreter GIL for parallel workloads.</p>
    <pre>type Point[T] = tuple[T, T]</pre>
  </body>
</html>
"""


class _ScriptedWebSearchProvider:
    name = "fake-web"
    capabilities = ProviderCapabilities(streaming_tools=True)

    def __init__(self, turns: list[list[ModelChunk]]) -> None:
        self._turns = list(turns)
        self.calls: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        self.calls.append(
            {
                "model": model,
                "messages": list(messages),
                "tools": list(tools or []),
                "reasoning_effort": reasoning_effort,
            }
        )
        chunks = self._turns.pop(0) if self._turns else [ModelChunk(text_delta="Done.")]
        for chunk in chunks:
            yield chunk


def test_parse_duckduckgo_html_and_lite_unwraps_urls() -> None:
    html_hits = parse_duckduckgo_html(_SAMPLE_DDG_HTML)
    assert len(html_hits) == 2
    assert html_hits[0].title == "What's New In Python 3.12"
    assert html_hits[0].url == "https://docs.python.org/3/whatsnew/3.12.html"
    assert "release notes" in html_hits[0].snippet
    assert html_hits[1].title == "Python Tips & Tricks"
    assert html_hits[1].url == "https://example.org/blog/python-tips"

    lite_hits = parse_duckduckgo_html(_SAMPLE_DDG_LITE)
    assert len(lite_hits) == 1
    assert lite_hits[0].title == "PEP 695 Type Parameter Syntax"
    assert lite_hits[0].url == "https://peps.python.org/pep-0695/"
    assert "type parameter syntax" in lite_hits[0].snippet


def test_validate_public_web_url_blocks_private_and_non_http() -> None:
    assert validate_public_web_url("https://docs.python.org/3/", resolve_dns=False) == (
        "https://docs.python.org/3/"
    )

    for bad_url in (
        "",
        "file:///etc/passwd",
        "ftp://example.com/file",
        "http://localhost:8080/admin",
        "http://127.0.0.1/secret",
        "http://[::1]/secret",
        "http://192.168.1.10/router",
        "http://169.254.169.254/latest/meta-data/",
        "https://service.internal/api",
        "https://printer.local/",
    ):
        with pytest.raises(WebSearchSecurityError):
            validate_public_web_url(bad_url, resolve_dns=False)


def test_extract_readable_text_strips_scripts_and_keeps_headings() -> None:
    title, text = extract_readable_text(_SAMPLE_DOC_PAGE, content_type="text/html; charset=utf-8")
    assert title == "Python 3.12 Release Notes"
    assert "secret script noise" not in text
    assert "color: black" not in text
    assert "# What is New in Python 3.12" in text
    assert "PEP 695 type parameter syntax" in text
    assert "type Point[T] = tuple[T, T]" in text


async def test_web_search_tool_search_fallback_open_page_and_find_in_page(tmp_path: Path) -> None:
    request_log: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        request_log.append(url_str)
        if url_str.startswith("https://html.duckduckgo.com/html/"):
            if "fallback" in url_str:
                return httpx.Response(503, text="temporarily unavailable")
            return httpx.Response(200, text=_SAMPLE_DDG_HTML)
        if url_str.startswith("https://lite.duckduckgo.com/lite/"):
            return httpx.Response(200, text=_SAMPLE_DDG_LITE)
        if url_str == "https://docs.python.org/3/whatsnew/3.12.html":
            return httpx.Response(
                200,
                text=_SAMPLE_DOC_PAGE,
                headers={"content-type": "text/html; charset=utf-8"},
            )
        if url_str == "https://redirect.example.com/bad":
            return httpx.Response(302, headers={"location": "http://127.0.0.1/internal"})
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        tool = WebSearchTool(http_client=client)

        # 1) Search with domain filter keeps only matching host
        res_search = await tool.execute(
            {"query": "python 3.12", "allowed_domains": ["docs.python.org"]},
            cwd=tmp_path,
        )
        assert not res_search.is_error
        assert res_search.metadata["action"] == WebSearchActionType.SEARCH.value
        assert len(res_search.metadata["results"]) == 1
        assert res_search.metadata["results"][0]["url"] == (
            "https://docs.python.org/3/whatsnew/3.12.html"
        )
        assert "[What's New In Python 3.12](https://docs.python.org/3/whatsnew/3.12.html)" in (
            res_search.output
        )

        # 2) Fallback to DuckDuckGo Lite when HTML endpoint returns 503
        res_fallback = await tool.execute(
            {"queries": ["pep 695 fallback"]},
            cwd=tmp_path,
        )
        assert not res_fallback.is_error
        assert "PEP 695 Type Parameter Syntax" in res_fallback.output

        # 3) Open page + LRU cache reuse on find_in_page
        before_open = len(request_log)
        res_open = await tool.execute(
            {"action": "open_page", "url": "https://docs.python.org/3/whatsnew/3.12.html"},
            cwd=tmp_path,
        )
        assert not res_open.is_error
        assert res_open.metadata["action"] == WebSearchActionType.OPEN_PAGE.value
        assert "Python 3.12 Release Notes" in res_open.output
        assert "per-interpreter GIL" in res_open.output
        assert len(request_log) == before_open + 1

        # find_in_page reuses cached page without making another HTTP request
        res_find = await tool.execute(
            {
                "action": "find_in_page",
                "url": "https://docs.python.org/3/whatsnew/3.12.html",
                "pattern": "per-interpreter GIL",
            },
            cwd=tmp_path,
        )
        assert not res_find.is_error
        assert res_find.metadata["action"] == WebSearchActionType.FIND_IN_PAGE.value
        assert len(res_find.metadata["results"]) == 1
        assert len(request_log) == before_open + 1

        # 4) Redirect to loopback/private IP is blocked
        res_ssrf = await tool.execute(
            {"action": "open_page", "url": "https://redirect.example.com/bad"},
            cwd=tmp_path,
        )
        assert res_ssrf.is_error
        assert "blocked" in res_ssrf.output.lower()


async def test_web_search_tool_handles_202_fallback_and_configured_apis(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        url_str = str(request.url)
        if url_str.startswith("https://api.tavily.com/search"):
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "title": "Tavily Result",
                            "url": "https://docs.python.org/3/",
                            "content": "Official Python docs via Tavily.",
                        }
                    ]
                },
            )
        if url_str.startswith("https://html.duckduckgo.com/html/"):
            return httpx.Response(202, text="<html>challenge</html>")
        if url_str.startswith("https://lite.duckduckgo.com/lite/"):
            return httpx.Response(202, text="<html>challenge</html>")
        if url_str.startswith("https://api.duckduckgo.com/"):
            return httpx.Response(200, json={"AbstractText": "", "RelatedTopics": []})
        if url_str.startswith("https://ru.wikipedia.org/w/api.php"):
            return httpx.Response(
                200,
                json={
                    "query": {
                        "search": [
                            {
                                "title": "Python",
                                "snippet": "<span class=\"searchmatch\">Python</span> — язык.",
                            }
                        ]
                    }
                },
            )
        return httpx.Response(404, text="not found")

    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("BRAVE_API_KEY", raising=False)
    monkeypatch.delenv("SEARXNG_URL", raising=False)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        tool = WebSearchTool(http_client=client)

        # 1) HTTP 202 from DDG HTML/Lite falls back cleanly to RU Wikipedia JSON API for Cyrillic
        res_ru = await tool.execute({"query": "язык Python"}, cwd=tmp_path)
        assert not res_ru.is_error
        assert len(res_ru.metadata["results"]) == 1
        assert res_ru.metadata["results"][0]["url"] == "https://ru.wikipedia.org/wiki/Python"
        assert "<span" not in res_ru.metadata["results"][0]["snippet"]

        # 2) Configured TAVILY_API_KEY takes priority
        monkeypatch.setenv("TAVILY_API_KEY", "tvly-test-key")
        res_tavily = await tool.execute({"query": "Python docs"}, cwd=tmp_path)
        assert not res_tavily.is_error
        assert res_tavily.metadata["results"][0]["title"] == "Tavily Result"


async def test_engine_gates_web_search_tool_on_web_search_skill(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    assert WEB_SEARCH_SKILL_NAME in BUILTIN_SKILLS
    discovered = discover_skills(cwd=workspace, home=tmp_path / "home", include_builtins=True)
    assert any(s.name == WEB_SEARCH_SKILL_NAME for s in discovered)

    # Mocked WebSearchTool so engine turn executes end-to-end offline.
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=_SAMPLE_DDG_HTML)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        # --- Case A: Enabled by default (even in read-only Plan mode!) ---
        enabled_cfg = CodexConfig()
        provider_enabled = _ScriptedWebSearchProvider(
            [
                [
                    ModelChunk(
                        tool_calls=[
                            {
                                "id": "call_ws_1",
                                "name": WEB_SEARCH_TOOL_NAME,
                                "arguments": {"query": "Python 3.12"},
                            }
                        ],
                        finish_reason="tool_calls",
                    )
                ],
                [
                    ModelChunk(
                        text_delta=(
                            "See [Python 3.12](https://docs.python.org/3/whatsnew/3.12.html)."
                        ),
                        finish_reason="stop",
                    )
                ],
            ]
        )
        tools_enabled = ToolRegistry.default(config=enabled_cfg)
        tools_enabled.register(WebSearchTool(http_client=client))
        engine_enabled = CodexEngine(
            provider=provider_enabled,
            store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_on"),
            tools=tools_enabled,
            config=enabled_cfg,
        )

        emitted: list[ProtocolEvent] = []

        async def _capture(ev: ProtocolEvent) -> None:
            emitted.append(ev)

        t1 = await engine_enabled.start_thread(cwd=str(workspace), provider="fake-web")
        turn = await engine_enabled.run_turn(
            thread_id=t1.id,
            inputs=[TextInput(text="Look up Python 3.12 release notes")],
            mode=WorkMode.PLAN,
            on_event=_capture,
        )
        assert turn.status.value == "completed"

        sent_tool_names = {str(s["name"]) for s in provider_enabled.calls[0]["tools"]}
        assert WEB_SEARCH_TOOL_NAME in sent_tool_names
        sys_prompt = "\n".join(
            str(m.get("content", ""))
            for m in provider_enabled.calls[0]["messages"]
            if m.get("role") == "system"
        )
        assert '<active_skill name="web-search">' in sys_prompt

        completed_ws = [
            ev.item
            for ev in emitted
            if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, WebSearchItem)
        ]
        assert len(completed_ws) == 1
        assert completed_ws[0].status == ItemStatus.COMPLETED
        assert completed_ws[0].execution_status == ToolExecutionStatus.COMPLETED
        assert completed_ws[0].action == WebSearchActionType.SEARCH
        assert completed_ws[0].query == "Python 3.12"
        assert len(completed_ws[0].results) == 2

        # Fork preserves completed WebSearchItem and resume replays it cleanly
        forked = await engine_enabled.fork_thread(t1.id)
        forked_events = await engine_enabled.store.read_events(forked.id, after_seq=0)
        assert any(
            isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, WebSearchItem)
            for ev in forked_events
        )

        # --- Case B: Disabled via disabled_skills=["web-search"] ---
        disabled_cfg = CodexConfig(disabled_skills=["auto-commit", WEB_SEARCH_SKILL_NAME])
        provider_disabled = _ScriptedWebSearchProvider(
            [
                # Even if a model hallucinates a web_search call, engine declines it cleanly.
                [
                    ModelChunk(
                        tool_calls=[
                            {
                                "id": "call_ws_blocked",
                                "name": WEB_SEARCH_TOOL_NAME,
                                "arguments": {"query": "Python 3.12"},
                            }
                        ],
                        finish_reason="tool_calls",
                    )
                ],
                [ModelChunk(text_delta="Web search is disabled.", finish_reason="stop")],
            ]
        )
        tools_disabled = ToolRegistry.default(config=disabled_cfg)
        tools_disabled.register(WebSearchTool(http_client=client))
        engine_disabled = CodexEngine(
            provider=provider_disabled,
            store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_off"),
            tools=tools_disabled,
            config=disabled_cfg,
        )
        disabled_events: list[ProtocolEvent] = []

        async def _capture_disabled(ev: ProtocolEvent) -> None:
            disabled_events.append(ev)

        t2 = await engine_disabled.start_thread(cwd=str(workspace), provider="fake-web")
        await engine_disabled.run_turn(
            thread_id=t2.id,
            inputs=[TextInput(text="Search the web")],
            on_event=_capture_disabled,
        )

        disabled_tool_names = {str(s["name"]) for s in provider_disabled.calls[0]["tools"]}
        assert WEB_SEARCH_TOOL_NAME not in disabled_tool_names
        disabled_sys = "\n".join(
            str(m.get("content", ""))
            for m in provider_disabled.calls[0]["messages"]
            if m.get("role") == "system"
        )
        assert '<active_skill name="web-search">' not in disabled_sys

        declined_ws = [
            ev.item
            for ev in disabled_events
            if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, WebSearchItem)
        ]
        assert len(declined_ws) == 1
        assert declined_ws[0].status == ItemStatus.DECLINED
        assert declined_ws[0].execution_status == ToolExecutionStatus.DECLINED
        assert "disabled" in declined_ws[0].output.lower()


def test_desktop_settings_and_chat_panel_render_web_search_skill(tmp_path: Path) -> None:
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from codex_desktop.i18n import get_language, set_language
    from codex_desktop.widgets.chat_panel import _describe_work_group, _summarize_step
    from codex_desktop.widgets.settings_dialog import SettingsDialog

    app = QApplication.instance()
    if app is None:
        app = QApplication([])

    prev_lang = get_language()
    try:
        # SettingsDialog lists web-search enabled by default and toggles cleanly.
        dialog = SettingsDialog(
            CodexConfig(),
            cwd=tmp_path,
            skills_home=tmp_path / "home",
        )
        assert dialog.select_skill(WEB_SEARCH_SKILL_NAME)
        assert WEB_SEARCH_SKILL_NAME not in dialog.result_config().disabled_skills
        assert dialog.set_skill_enabled(WEB_SEARCH_SKILL_NAME, False)
        assert WEB_SEARCH_SKILL_NAME in dialog.result_config().disabled_skills
        assert dialog.set_skill_enabled(WEB_SEARCH_SKILL_NAME, True)
        assert WEB_SEARCH_SKILL_NAME not in dialog.result_config().disabled_skills
        dialog.close()

        # ChatPanel step formatting & work-group summary in both EN and RU.
        search_item = WebSearchItem(
            action=WebSearchActionType.SEARCH,
            query="Python 3.12",
            results=[{"title": "Docs", "url": "https://docs.python.org", "snippet": "Notes"}],
            status=ItemStatus.COMPLETED,
        )
        open_item = WebSearchItem(
            action=WebSearchActionType.OPEN_PAGE,
            url="https://docs.python.org/3/",
            output="# Docs\nHello",
            status=ItemStatus.COMPLETED,
        )
        find_item = WebSearchItem(
            action=WebSearchActionType.FIND_IN_PAGE,
            url="https://docs.python.org/3/",
            pattern="PEP 695",
            output="Found 1 match",
            status=ItemStatus.COMPLETED,
        )

        set_language("en")
        title_s, body_s, _ = _summarize_step(search_item)
        assert "Python 3.12" in title_s
        assert "https://docs.python.org" in body_s
        assert "Open page:" in _summarize_step(open_item)[0]
        assert "PEP 695" in _summarize_step(find_item)[0]
        assert "2 web searches" in _describe_work_group([search_item, open_item])

        set_language("ru")
        assert _summarize_step(search_item)[0] == "Поиск: Python 3.12"
        assert "Открыта страница:" in _summarize_step(open_item)[0]
        assert "Поиск «PEP 695»" in _summarize_step(find_item)[0]
        assert "1 веб-поиск" in _describe_work_group([search_item])
    finally:
        set_language(prev_lang)
