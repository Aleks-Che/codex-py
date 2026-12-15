"""Optional isolated QtWebEngine preview browser widget.

IMPORTANT: This module MUST NOT import ``PySide6.QtWebEngineCore`` or
``PySide6.QtWebEngineWidgets`` at module top-level so default desktop startup
keeps zero Chromium/WebEngine memory overhead until a user explicitly opens
the preview browser.
"""

from __future__ import annotations

from typing import Any, cast
from urllib.parse import urlparse

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QUrl, Signal
from PySide6.QtWidgets import (
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})


class PreviewUrlError(ValueError):
    """Raised when a preview browser URL fails strict origin/scheme validation."""


def validate_preview_url(url: str, *, allow_blank: bool = False) -> str:
    """Validate and return a preview URL restricted strictly to http(s) origins.

    Allows ONLY ``http`` and ``https`` schemes with a non-empty network host
    (and optional explicit ``about:blank`` ONLY when ``allow_blank=True``).
    Rejects ``file://``, ``javascript:``, ``data:``, ``qrc:``, ``chrome:``,
    ``about:``, control characters, invalid ports, and empty hosts.
    """
    if not isinstance(url, str):
        raise PreviewUrlError("Preview URL must be a string.")

    cleaned = url.strip()
    if not cleaned:
        raise PreviewUrlError("Preview URL must not be empty.")

    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise PreviewUrlError("Preview URL must not contain control characters.")

    if allow_blank and cleaned.lower() == "about:blank":
        return "about:blank"

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise PreviewUrlError(
            f"Disallowed preview URL scheme {parsed.scheme!r}; only http and https are allowed."
        )

    if not parsed.netloc or not parsed.hostname:
        raise PreviewUrlError(f"Preview URL must include a non-empty host: {cleaned!r}")

    try:
        _ = parsed.port
    except ValueError as exc:
        raise PreviewUrlError(f"Invalid port in preview URL: {cleaned!r}") from exc

    return cleaned


class IsolatedPreviewBrowserWidget(QWidget):
    """Sandboxed local/web preview browser using an off-the-record QWebEngineProfile.

    Security invariants:
    - Lazy-imports QtWebEngine inside ``__init__`` (never at module import time).
    - Uses a dedicated ephemeral off-the-record ``QWebEngineProfile()`` (no parent).
    - Strictly enforces zero ``QWebChannel`` injection (``page.webChannel() is None``).
    - Disables local-file/remote-URL cross-access and JavaScript clipboard access.
    - Intercepts every navigation request via ``acceptNavigationRequest`` +
      ``validate_preview_url``.
    """

    screenshot_captured = Signal(bytes)
    navigation_blocked = Signal(str, str)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("isolatedPreviewBrowser")

        # Lazy-import Chromium WebEngine strictly at widget construction time.
        from PySide6.QtWebEngineCore import (
            QWebEnginePage,
            QWebEngineProfile,
            QWebEngineSettings,
        )
        from PySide6.QtWebEngineWidgets import QWebEngineView

        # Dedicated off-the-record ephemeral profile (no parent, isolated from default).
        profile = QWebEngineProfile()
        profile.setHttpCacheType(QWebEngineProfile.HttpCacheType.MemoryHttpCache)
        profile.setPersistentCookiesPolicy(
            QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies
        )
        self._profile: Any = profile

        owner = self

        class _RestrictedPreviewPage(QWebEnginePage):
            def acceptNavigationRequest(
                self,
                url: QUrl | str,
                nav_type: QWebEnginePage.NavigationType,
                is_main_frame: bool,
            ) -> bool:
                url_str = url.toString() if isinstance(url, QUrl) else str(url)
                try:
                    validate_preview_url(url_str, allow_blank=True)
                except PreviewUrlError as exc:
                    owner.navigation_blocked.emit(url_str, str(exc))
                    return False
                return super().acceptNavigationRequest(url, nav_type, is_main_frame)

            def createWindow(
                self,
                _window_type: QWebEnginePage.WebWindowType,
            ) -> QWebEnginePage:
                # Prevent popups from spawning unisolated pages.
                return cast(QWebEnginePage, None)

        self._view: Any = QWebEngineView(self)
        self._page: Any = _RestrictedPreviewPage(self._profile, self._view)

        # Enforce zero QWebChannel bridge exposure to untrusted preview content.
        assert self._page.webChannel() is None

        # Harden WebEngine settings on both profile and page.
        web_attr = QWebEngineSettings.WebAttribute
        for settings_obj in (self._profile.settings(), self._page.settings()):
            settings_obj.setAttribute(web_attr.LocalContentCanAccessRemoteUrls, False)
            settings_obj.setAttribute(web_attr.LocalContentCanAccessFileUrls, False)
            settings_obj.setAttribute(web_attr.JavascriptCanAccessClipboard, False)
            settings_obj.setAttribute(web_attr.JavascriptCanOpenWindows, False)
            settings_obj.setAttribute(web_attr.LocalStorageEnabled, False)

        self._view.setPage(self._page)

        # Build navigation & capture toolbar.
        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(8, 8, 8, 8)
        root_layout.setSpacing(6)

        toolbar = QHBoxLayout()
        toolbar.setContentsMargins(0, 0, 0, 0)
        toolbar.setSpacing(6)

        self._url_edit = QLineEdit(self)
        self._url_edit.setObjectName("previewUrlInput")
        self._url_edit.setPlaceholderText("http://127.0.0.1:3000")
        self._url_edit.returnPressed.connect(self._on_go_clicked)
        toolbar.addWidget(self._url_edit, stretch=1)

        self._go_button = QPushButton("Go", self)
        self._go_button.setObjectName("previewGoButton")
        self._go_button.clicked.connect(self._on_go_clicked)
        toolbar.addWidget(self._go_button)

        self._reload_button = QPushButton("Reload", self)
        self._reload_button.setObjectName("previewReloadButton")
        self._reload_button.clicked.connect(self._on_reload_clicked)
        toolbar.addWidget(self._reload_button)

        self._screenshot_button = QPushButton("Attach Screenshot -> Chat", self)
        self._screenshot_button.setObjectName("previewScreenshotButton")
        self._screenshot_button.setToolTip(
            "Capture a PNG screenshot of the preview viewport and attach it to chat"
        )
        self._screenshot_button.clicked.connect(self._on_screenshot_clicked)
        toolbar.addWidget(self._screenshot_button)

        root_layout.addLayout(toolbar)

        self._status_label = QLabel("", self)
        self._status_label.setProperty("muted", True)
        self._status_label.setVisible(False)
        root_layout.addWidget(self._status_label)

        root_layout.addWidget(self._view, stretch=1)

        self._page.urlChanged.connect(self._on_url_changed)
        self.navigation_blocked.connect(self._on_navigation_blocked)

    @property
    def url_edit(self) -> QLineEdit:
        return self._url_edit

    @property
    def go_button(self) -> QPushButton:
        return self._go_button

    @property
    def reload_button(self) -> QPushButton:
        return self._reload_button

    @property
    def screenshot_button(self) -> QPushButton:
        return self._screenshot_button

    @property
    def web_view(self) -> Any:
        return self._view

    @property
    def web_page(self) -> Any:
        return self._page

    @property
    def web_profile(self) -> Any:
        return self._profile

    def navigate(self, url: str) -> str:
        """Validate ``url`` and load it in the isolated preview browser."""
        validated = validate_preview_url(url)
        self._status_label.setVisible(False)
        self._status_label.setText("")
        self._url_edit.setText(validated)
        self._view.setUrl(QUrl(validated))
        return validated

    def has_web_channel(self) -> bool:
        """Return whether a QWebChannel is attached to the preview page (always False)."""
        return self._page.webChannel() is not None

    def is_off_the_record(self) -> bool:
        """Return whether the preview profile is off-the-record (always True)."""
        return bool(self._profile.isOffTheRecord())

    def capture_screenshot(self) -> bytes:
        """Capture the current preview viewport as PNG bytes and emit ``screenshot_captured``."""
        pixmap = self._view.grab()
        byte_array = QByteArray()
        buffer = QBuffer(byte_array)
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        try:
            pixmap.save(buffer, "PNG")
        finally:
            buffer.close()
        png_bytes = bytes(byte_array.data())
        self.screenshot_captured.emit(png_bytes)
        return png_bytes

    def _on_go_clicked(self) -> None:
        raw_url = self._url_edit.text()
        try:
            self.navigate(raw_url)
        except PreviewUrlError as exc:
            self._status_label.setText(str(exc))
            self._status_label.setVisible(True)

    def _on_reload_clicked(self) -> None:
        self._view.reload()

    def _on_screenshot_clicked(self) -> None:
        self.capture_screenshot()

    def _on_url_changed(self, url: QUrl) -> None:
        url_str = url.toString()
        if url_str and url_str.lower() != "about:blank":
            self._url_edit.setText(url_str)

    def _on_navigation_blocked(self, _url: str, reason: str) -> None:
        self._status_label.setText(f"Blocked navigation: {reason}")
        self._status_label.setVisible(True)

    def closeEvent(self, event: Any) -> None:
        """Ensure QWebEnginePage is detached before the ephemeral profile is released."""
        from PySide6.QtWebEngineCore import QWebEnginePage

        # Swap to a temporary dummy page or detach before releasing our page/profile.
        try:
            self._view.setPage(QWebEnginePage(self._view))
            self._page.deleteLater()
            self._profile.deleteLater()
        except Exception:
            pass
        super().closeEvent(event)
