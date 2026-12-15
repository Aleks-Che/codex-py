"""Stage 6 Block C tests: optional isolated WebEngine components and native triage panel."""

from __future__ import annotations

import json
import os
import re
import sys
from typing import Any

# Force offscreen QPA plugin BEFORE importing PySide6 so tests run reliably headless.
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QUrl
from PySide6.QtWidgets import QApplication

import codex_desktop.widgets.triage_panel as triage_panel_mod
import codex_desktop.widgets.web_components as web_components_mod
import codex_desktop.widgets.web_preview as web_preview_mod
import codex_desktop.window as window_mod
from codex_desktop.widgets.triage_panel import AutomationsTriageWidget
from codex_desktop.widgets.web_components import (
    MonacoDiffConfig,
    XtermTerminalConfig,
    build_monaco_diff_html,
    build_xterm_html,
)
from codex_desktop.widgets.web_preview import (
    IsolatedPreviewBrowserWidget,
    PreviewUrlError,
    validate_preview_url,
)


def _ensure_qapp() -> QApplication:
    """Return the singleton QApplication instance in offscreen mode."""
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-desktop-stage6-test"])


def test_zero_webengine_import_at_module_level() -> None:
    """Default window and optional web widget modules must NOT import QtWebEngine at import time."""
    assert window_mod is not None
    assert web_preview_mod is not None
    assert web_components_mod is not None
    assert triage_panel_mod is not None
    assert "PySide6.QtWebEngineWidgets" not in sys.modules
    assert "PySide6.QtWebEngineCore" not in sys.modules


@pytest.mark.parametrize(
    "valid_url",
    [
        "http://127.0.0.1:3000",
        "https://example.com/app",
        "http://localhost:8080/dashboard?tab=1#top",
        "  https://sub.example.org:8443/preview  ",
    ],
)
def test_validate_preview_url_allows_http_and_https(valid_url: str) -> None:
    """validate_preview_url accepts valid http/https URLs with non-empty hosts."""
    assert validate_preview_url(valid_url) == valid_url.strip()


@pytest.mark.parametrize(
    "blocked_url",
    [
        "file:///etc/passwd",
        "file:///C:/Windows",
        "FILE:///C:/Windows/System32",
        "javascript:alert(1)",
        "JAVASCRIPT:alert(document.cookie)",
        "data:text/html,<h1>x</h1>",
        "qrc:/foo",
        "chrome://settings",
        "about:blank",
        "about:srcdoc",
        "ftp://example.com/file.txt",
        "",
        "   ",
        "http://",
        "https:///missing-host",
        "http://:3000/path",
        "http://127.0.0.1:notaport/test",
        "http://127.0.0.1:3000/\r\nX-Injected: 1",
    ],
)
def test_validate_preview_url_rejects_disallowed_urls(blocked_url: str) -> None:
    """validate_preview_url strictly rejects non-http(s) schemes, empty hosts, and control chars."""
    with pytest.raises(PreviewUrlError):
        validate_preview_url(blocked_url)


def test_validate_preview_url_optional_about_blank() -> None:
    """Explicit about:blank is allowed only when allow_blank=True; other about:* remain blocked."""
    assert validate_preview_url("about:blank", allow_blank=True) == "about:blank"
    with pytest.raises(PreviewUrlError):
        validate_preview_url("about:srcdoc", allow_blank=True)


def test_monaco_and_xterm_html_escaping_and_csp() -> None:
    """HTML builders enforce strict CSP and escape XSS payloads including </script> breakouts."""
    xss_payload = '</script><script>alert("xss")</script><!-- & "quoted"'

    monaco_html = build_monaco_diff_html(
        MonacoDiffConfig(
            file_path=f"src/{xss_payload}.py",
            original_text=f"old = {xss_payload!r}\n",
            modified_text=f"new = {xss_payload!r}\n",
            theme="dark",
        )
    )
    assert 'http-equiv="Content-Security-Policy"' in monaco_html
    assert "default-src 'self' 'unsafe-inline'" in monaco_html
    assert "connect-src 'none'" in monaco_html
    assert "object-src 'none'" in monaco_html
    assert '</script><script>alert("xss")</script>' not in monaco_html
    assert "codexDiffBridge" in monaco_html

    # Verify embedded JSON config decodes back to the exact original strings.
    monaco_match = re.search(r"var CONFIG = (\{.*?\});", monaco_html)
    assert monaco_match is not None
    monaco_cfg = json.loads(monaco_match.group(1))
    assert monaco_cfg["filePath"] == f"src/{xss_payload}.py"
    assert monaco_cfg["originalText"] == f"old = {xss_payload!r}\n"
    assert monaco_cfg["modifiedText"] == f"new = {xss_payload!r}\n"
    assert monaco_cfg["theme"] == "vs-dark"

    light_html = build_monaco_diff_html(
        MonacoDiffConfig(
            file_path="app.py",
            original_text="a",
            modified_text="b",
            theme="light",
        )
    )
    assert '"theme": "vs"' in light_html

    xterm_html = build_xterm_html(
        XtermTerminalConfig(
            session_id=f"pty-{xss_payload}",
            font_family=f"Consolas, </style>{xss_payload}, monospace",
            font_size=14,
        )
    )
    assert 'http-equiv="Content-Security-Policy"' in xterm_html
    assert "default-src 'self' 'unsafe-inline'" in xterm_html
    assert "connect-src 'none'" in xterm_html
    assert '</script><script>alert("xss")</script>' not in xterm_html
    assert "</style></script>" not in xterm_html
    assert "codexTerminalBridge" in xterm_html

    xterm_match = re.search(r"var CONFIG = (\{.*?\});", xterm_html)
    assert xterm_match is not None
    xterm_cfg = json.loads(xterm_match.group(1))
    assert xterm_cfg["sessionId"] == f"pty-{xss_payload}"
    assert xterm_cfg["fontFamily"] == f"Consolas, </style>{xss_payload}, monospace"
    assert xterm_cfg["fontSize"] == 14


def test_automations_triage_widget_rendering_and_signals() -> None:
    """AutomationsTriageWidget renders tasks & triage items, tracks unread count, emits signals."""
    app = _ensure_qapp()
    widget = AutomationsTriageWidget()
    try:
        tasks: list[dict[str, Any]] = [
            {"id": "task_lint", "name": "Nightly Lint", "schedule": "0 2 * * *", "enabled": True},
            {"id": "task_deps", "name": "Dependency Audit", "schedule": "0 6 * * 1"},
        ]
        triage_items: list[dict[str, Any]] = [
            {
                "id": "tri_1",
                "title": "Flaky test in codex-core",
                "severity": "warning",
                "acknowledged": False,
            },
            {
                "id": "tri_2",
                "title": "Security advisory resolved",
                "severity": "info",
                "acknowledged": True,
            },
            {
                "id": "tri_3",
                "title": "Build failure on main",
                "severity": "error",
                "acknowledged": False,
            },
        ]

        widget.set_tasks(tasks)
        widget.set_triage_items(triage_items)
        app.processEvents()

        assert widget.tasks_list.count() == 2
        assert widget.triage_list.count() == 3
        assert widget.unacknowledged_count() == 2
        assert "2" in widget.unread_badge_label.text()

        run_events: list[str] = []
        ack_events: list[str] = []
        widget.run_task_requested.connect(run_events.append)
        widget.acknowledge_requested.connect(ack_events.append)

        # Select second task and trigger Run Now.
        widget.tasks_list.setCurrentRow(1)
        app.processEvents()
        assert widget.run_now_button.isEnabled()
        widget.run_now_button.click()
        app.processEvents()
        assert run_events == ["task_deps"]

        # Select third triage item (unacknowledged) and trigger Acknowledge.
        widget.triage_list.setCurrentRow(2)
        app.processEvents()
        assert widget.acknowledge_button.isEnabled()
        widget.acknowledge_button.click()
        app.processEvents()
        assert ack_events == ["tri_3"]

        # Selecting an already-acknowledged item disables Acknowledge.
        widget.triage_list.setCurrentRow(1)
        app.processEvents()
        assert not widget.acknowledge_button.isEnabled()

        # Refreshing with tri_3 acknowledged updates unread count & badge.
        updated_items = [
            {**item, "acknowledged": True} if item["id"] == "tri_3" else item
            for item in triage_items
        ]
        widget.set_triage_items(updated_items)
        app.processEvents()
        assert widget.unacknowledged_count() == 1
        assert "1" in widget.unread_badge_label.text()
    finally:
        widget.close()
        app.processEvents()


def test_isolated_preview_browser_widget_isolation_invariants() -> None:
    """IsolatedPreviewBrowserWidget enforces off-the-record profile, zero WebChannel, URL guard."""
    app = _ensure_qapp()
    try:
        widget = IsolatedPreviewBrowserWidget()
    except Exception as exc:
        pytest.skip(f"Chromium WebEngine unavailable under headless offscreen mode: {exc}")

    try:
        assert widget.is_off_the_record() is True
        assert widget.has_web_channel() is False
        assert widget.web_page.webChannel() is None

        # Verify dangerous WebEngine settings are explicitly disabled.
        from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineSettings

        wa = QWebEngineSettings.WebAttribute
        settings = widget.web_page.settings()
        assert settings.testAttribute(wa.LocalContentCanAccessRemoteUrls) is False
        assert settings.testAttribute(wa.LocalContentCanAccessFileUrls) is False
        assert settings.testAttribute(wa.JavascriptCanAccessClipboard) is False

        # Direct navigate() strictly rejects file:// and javascript: URLs.
        with pytest.raises(PreviewUrlError):
            widget.navigate("file:///etc/passwd")
        with pytest.raises(PreviewUrlError):
            widget.navigate("javascript:alert(1)")

        # Page acceptNavigationRequest also blocks redirects to disallowed schemes.
        nav_type = QWebEnginePage.NavigationType.NavigationTypeLinkClicked
        page = widget.web_page
        assert page.acceptNavigationRequest(QUrl("file:///etc/passwd"), nav_type, True) is False
        assert page.acceptNavigationRequest(QUrl("javascript:alert(1)"), nav_type, True) is False
        assert (
            page.acceptNavigationRequest(QUrl("data:text/html,<h1>x</h1>"), nav_type, True) is False
        )
        assert page.acceptNavigationRequest(QUrl("https://example.com/app"), nav_type, True) is True

        # Valid http URL succeeds and updates URL bar.
        assert widget.navigate("http://127.0.0.1:3000") == "http://127.0.0.1:3000"
        assert widget.url_edit.text() == "http://127.0.0.1:3000"

        # Screenshot capture emits PNG bytes.
        captured: list[bytes] = []
        widget.screenshot_captured.connect(captured.append)
        widget.screenshot_button.click()
        app.processEvents()
        assert len(captured) == 1
        assert captured[0].startswith(b"\x89PNG\r\n\x1a\n")
    finally:
        widget.close()
        app.processEvents()
