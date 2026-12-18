"""Native PySide6 + qasync desktop application entry point for codex-py."""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import sys
from collections.abc import Sequence
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import TYPE_CHECKING, Any, cast

from codex_core import get_codex_home
from codex_desktop.theme import ThemeName, apply_window_titlebar_theme

if TYPE_CHECKING:
    from PySide6.QtWidgets import QApplication

    from codex_desktop.window import CodexMainWindow

logger = logging.getLogger("codex_desktop")


_DESKTOP_LOG_HANDLER_ATTR = "_codex_desktop_log_handler"


def configure_desktop_logging(*, enabled: bool) -> Path | None:
    """Enable or disable debug file logging to ``<codex_home>/desktop.log``."""
    root_logger = logging.getLogger()

    if not enabled:
        for handler in list(root_logger.handlers):
            if getattr(handler, _DESKTOP_LOG_HANDLER_ATTR, False):
                root_logger.removeHandler(handler)
                handler.close()
        sys.excepthook = sys.__excepthook__
        return None

    log_dir = get_codex_home()
    log_dir.mkdir(parents=True, exist_ok=True)
    log_path = (log_dir / "desktop.log").resolve()

    # Remove stale desktop log handler if pointing to a different CODEX_PY_HOME
    already_attached = False
    for handler in list(root_logger.handlers):
        if getattr(handler, _DESKTOP_LOG_HANDLER_ATTR, False):
            if isinstance(handler, RotatingFileHandler) and Path(handler.baseFilename) == log_path:
                already_attached = True
            else:
                root_logger.removeHandler(handler)
                handler.close()

    if not already_attached:
        handler = RotatingFileHandler(
            log_path,
            maxBytes=2 * 1024 * 1024,
            backupCount=2,
            encoding="utf-8",
        )
        setattr(handler, _DESKTOP_LOG_HANDLER_ATTR, True)
        handler.setFormatter(
            logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
        )
        root_logger.addHandler(handler)
        if root_logger.level == logging.NOTSET or root_logger.level > logging.INFO:
            root_logger.setLevel(logging.INFO)
        logger.info("Desktop debug logging enabled: %s", log_path)

    def _excepthook(
        exc_type: type[BaseException],
        exc_value: BaseException,
        exc_tb: Any,
    ) -> None:
        logger.error("Uncaught exception in desktop app", exc_info=(exc_type, exc_value, exc_tb))
        sys.__excepthook__(exc_type, exc_value, exc_tb)

    sys.excepthook = _excepthook
    return log_path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="codex-py-desktop",
        description="Cross-platform native PySide6 desktop client for codex-py.",
    )
    parser.add_argument(
        "--smoke-exit",
        action="store_true",
        help="Initialize QApplication and CodexMainWindow, verify widgets load, and exit 0.",
    )
    parser.add_argument(
        "--provider",
        default=None,
        help="Optional default LLM provider override (defaults to user config.toml).",
    )
    parser.add_argument(
        "--model",
        default=None,
        help="Optional default model identifier.",
    )
    parser.add_argument(
        "--cwd",
        default=None,
        help="Initial project working directory (defaults to current working directory).",
    )
    parser.add_argument(
        "--theme",
        choices=("dark", "light"),
        default="dark",
        help="Initial desktop UI theme (dark or light).",
    )
    parser.add_argument(
        "--websocket",
        action="store_true",
        help="Run the embedded backend over a local authenticated WebSocket server.",
    )
    return parser


def _run_desktop_event_loop(
    app: QApplication,
    window: CodexMainWindow,
    loop: Any,
) -> None:
    """Run the Qt/qasync event loop and guarantee shutdown finishes before closing the loop."""
    app_close_event = asyncio.Event()

    def _signal_app_close() -> None:
        app_close_event.set()

    prev_quit_on_last = app.quitOnLastWindowClosed()
    app.setQuitOnLastWindowClosed(False)
    app.lastWindowClosed.connect(_signal_app_close)
    app.aboutToQuit.connect(_signal_app_close)

    async def _run_app() -> None:
        try:
            window.showNormal()
            apply_window_titlebar_theme(window, window.current_theme)
            window.raise_()
            window.activateWindow()
            if sys.platform == "win32":
                import ctypes

                with contextlib.suppress(Exception):
                    ctypes.windll.user32.ShowWindow(int(window.winId()), 1)  # SW_SHOWNORMAL
                    ctypes.windll.user32.SetForegroundWindow(int(window.winId()))
            await window.start_backend()
            await app_close_event.wait()
        finally:
            await window.shutdown_backend()

    try:
        with loop:
            try:
                loop.run_until_complete(_run_app())
            except KeyboardInterrupt:
                pass
            except RuntimeError as exc:
                if (
                    "no running event loop" not in str(exc)
                    and "Event loop stopped before Future completed" not in str(exc)
                ):
                    raise
                logger.warning("Qt event loop stopped before shutdown finished: %s", exc)
            finally:
                if window.needs_shutdown() and not loop.is_closed():
                    try:
                        loop.run_until_complete(window.shutdown_backend())
                    except Exception:
                        logger.exception("Failed to complete desktop backend shutdown")
    finally:
        with contextlib.suppress(RuntimeError, TypeError):
            app.lastWindowClosed.disconnect(_signal_app_close)
        with contextlib.suppress(RuntimeError, TypeError):
            app.aboutToQuit.disconnect(_signal_app_close)
        app.setQuitOnLastWindowClosed(prev_quit_on_last)


def main(argv: Sequence[str] | None = None) -> int:
    """Launch the native PySide6 desktop client."""
    parser = _build_parser()
    args, qt_args = parser.parse_known_args(list(argv) if argv is not None else None)

    try:
        import qasync  # type: ignore[import-untyped]
        from PySide6.QtWidgets import QApplication
    except ImportError:
        print(
            "Desktop dependencies are not installed. Run: uv sync --extra desktop",
            file=sys.stderr,
        )
        return 1

    from codex_desktop.controller import DesktopBackendController
    from codex_desktop.window import CodexMainWindow

    theme = cast(ThemeName, args.theme)
    cwd = str(Path(args.cwd).expanduser().resolve()) if args.cwd else None

    existing_app = QApplication.instance()
    created_app = False
    if isinstance(existing_app, QApplication):
        app = existing_app
    else:
        app = QApplication([sys.argv[0], *qt_args])
        app.setStyle("Fusion")
        app.setApplicationName("Codex Desktop")
        app.setOrganizationName("codex-py")
        created_app = True

    controller = DesktopBackendController(
        use_websocket=bool(args.websocket),
        persist_state=not args.smoke_exit,
    )
    if not args.smoke_exit:
        configure_desktop_logging(enabled=controller.config.debug_logging)
    window = CodexMainWindow(
        controller=controller,
        provider=args.provider,
        model=args.model,
        cwd=cwd,
        theme=theme,
    )

    if args.smoke_exit:
        # Verify all 3 native panes initialized cleanly without requiring a display loop.
        assert window.sidebar is not None
        assert window.chat_panel is not None
        assert window.diff_viewer is not None
        window.close()
        app.processEvents()
        if created_app:
            app.quit()
        return 0

    loop = qasync.QEventLoop(app)
    asyncio.set_event_loop(loop)

    def _asyncio_exception_handler(
        _loop: asyncio.AbstractEventLoop,
        context: dict[str, Any],
    ) -> None:
        exc = context.get("exception")
        msg = context.get("message", "Unhandled asyncio exception")
        if exc is not None:
            logger.error("Asyncio error: %s", msg, exc_info=exc)
        else:
            logger.error("Asyncio error: %s", msg)

    loop.set_exception_handler(_asyncio_exception_handler)

    _run_desktop_event_loop(app, window, loop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
