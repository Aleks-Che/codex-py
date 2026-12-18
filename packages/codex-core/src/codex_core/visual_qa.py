"""Cross-platform Visual / E2E QA runner and read-only evidence capture tool."""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from codex_core.interfaces import ToolResult
from codex_core.paths import get_codex_home
from codex_core.sandbox import SandboxUnavailableError, execute_sandboxed_command
from codex_core.security import build_sanitized_env
from codex_protocol import CodexConfig, ShellEnvironmentPolicy

CODEX_QA_ARTIFACTS_DIR_ENV = "CODEX_QA_ARTIFACTS_DIR"

_ARTIFACTS_SUBDIR = "ARTIFACTS"
_REFERENCES_SUBDIR = "REFERENCES"
_IMAGE_EXTENSIONS: frozenset[str] = frozenset({".png", ".jpg", ".jpeg", ".webp"})
_COMMAND_ARTIFACT_EXTENSIONS: frozenset[str] = frozenset(
    {".png", ".jpg", ".jpeg", ".webp", ".txt"}
)
_ALLOWED_URL_SCHEMES: frozenset[str] = frozenset({"http", "https", "file"})
_SAFE_LABEL_RE = re.compile(r"[^a-zA-Z0-9_-]+")
_DEFAULT_VIEWPORT_WIDTH = 1280
_DEFAULT_VIEWPORT_HEIGHT = 800
_DEFAULT_WAIT_MS = 500
_DEFAULT_COMMAND_TIMEOUT_SECONDS = 60.0
_PLAYWRIGHT_MISSING_SUMMARY = (
    "Playwright is not installed (`uv pip install playwright && playwright install chromium`). "
    "Use command mode or install Playwright for browser visual QA."
)

__all__ = [
    "CODEX_QA_ARTIFACTS_DIR_ENV",
    "CaptureVisualQATool",
    "VisualQAResult",
    "VisualQARunner",
]


class VisualQAResult(BaseModel):
    """Structured outcome from browser, command, or artifact-inspection visual QA."""

    ok: bool
    mode: Literal["playwright", "command", "inspect_artifacts"]
    screenshot_paths: list[str] = Field(default_factory=list)
    console_errors: list[str] = Field(default_factory=list)
    page_errors: list[str] = Field(default_factory=list)
    command_exit_code: int | None = None
    command_output: str = ""
    reference_paths: list[str] = Field(default_factory=list)
    summary: str = ""


def _utc_timestamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S_%fZ")


def _sanitize_label(label: str, *, fallback: str = "qa") -> str:
    cleaned = _SAFE_LABEL_RE.sub("_", label.strip()).strip("_-")
    if not cleaned:
        return fallback
    return cleaned[:64]


def _validate_thread_id(thread_id: str) -> str:
    cleaned = thread_id.strip()
    if (
        not cleaned
        or "\x00" in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in {".", ".."}
        or ".." in cleaned
    ):
        raise ValueError(f"Invalid thread_id for workflow QA artifacts: {thread_id!r}")
    return cleaned


def _snapshot_dir_files(directory: Path) -> dict[Path, tuple[int, int]]:
    if not directory.exists() or not directory.is_dir():
        return {}
    snapshot: dict[Path, tuple[int, int]] = {}
    for entry in directory.rglob("*"):
        if not entry.is_file():
            continue
        try:
            st = entry.stat()
        except OSError:
            continue
        snapshot[entry.resolve()] = (st.st_mtime_ns, st.st_size)
    return snapshot


def _list_files_sorted(
    directory: Path,
    *,
    extensions: frozenset[str] | None = None,
) -> list[str]:
    if not directory.exists() or not directory.is_dir():
        return []
    paths: list[str] = []
    for entry in directory.rglob("*"):
        if not entry.is_file():
            continue
        if extensions is not None and entry.suffix.lower() not in extensions:
            continue
        paths.append(str(entry.resolve()))
    paths.sort()
    return paths


def _write_text_sync(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


class VisualQARunner:
    """Runs Playwright or command-based visual QA and manages workflow artifact directories."""

    def __init__(
        self,
        artifacts_root: Path | None = None,
        *,
        shell_environment_policy: ShellEnvironmentPolicy | None = None,
        config: CodexConfig | None = None,
        config_provider: Callable[[], CodexConfig] | None = None,
    ) -> None:
        base = artifacts_root if artifacts_root is not None else (get_codex_home() / "workflows")
        self._artifacts_root = Path(base).expanduser().resolve()
        self._explicit_shell_env_policy = shell_environment_policy
        self._shell_env_policy = (
            shell_environment_policy
            if shell_environment_policy is not None
            else (
                config.shell_environment_policy
                if config is not None
                else ShellEnvironmentPolicy()
            )
        )
        self._config = config
        self._config_provider = config_provider

    def update_config(self, config: CodexConfig | None) -> None:
        """Update the fallback ``CodexConfig`` used for sandbox and environment policy."""
        self._config = config
        if config is not None:
            self._shell_env_policy = config.shell_environment_policy
            self._explicit_shell_env_policy = None

    def _get_config(self) -> CodexConfig:
        if self._config_provider is not None:
            return self._config_provider()
        if self._config is not None:
            return self._config
        return CodexConfig(shell_environment_policy=self._shell_env_policy)

    @property
    def artifacts_root(self) -> Path:
        """Return the resolved root directory holding per-thread workflow folders."""
        return self._artifacts_root

    def _workflow_dir(self, thread_id: str) -> Path:
        safe_id = _validate_thread_id(thread_id)
        target = (self._artifacts_root / safe_id).resolve()
        root_norm = os.path.normcase(os.path.normpath(str(self._artifacts_root)))
        target_norm = os.path.normcase(os.path.normpath(str(target)))
        try:
            common = os.path.commonpath([root_norm, target_norm])
        except ValueError as exc:
            raise ValueError(f"Thread QA directory escapes root: {thread_id!r}") from exc
        if common != root_norm:
            raise ValueError(f"Thread QA directory escapes root: {thread_id!r}")
        return target

    def artifacts_dir(self, thread_id: str) -> Path:
        """Return the ``ARTIFACTS/`` directory path for ``thread_id``."""
        return self._workflow_dir(thread_id) / _ARTIFACTS_SUBDIR

    def references_dir(self, thread_id: str) -> Path:
        """Return the ``REFERENCES/`` directory path for ``thread_id``."""
        return self._workflow_dir(thread_id) / _REFERENCES_SUBDIR

    @staticmethod
    def playwright_available() -> bool:
        """Return True when the ``playwright`` package is importable."""
        return importlib.util.find_spec("playwright") is not None

    async def capture_url(
        self,
        *,
        thread_id: str,
        url: str,
        label: str = "page",
        viewport_width: int = _DEFAULT_VIEWPORT_WIDTH,
        viewport_height: int = _DEFAULT_VIEWPORT_HEIGHT,
        wait_ms: int = _DEFAULT_WAIT_MS,
        actions: list[dict[str, Any]] | None = None,
    ) -> VisualQAResult:
        """Capture a headless Chromium screenshot and console/page errors for ``url``."""
        artifacts_dir = self.artifacts_dir(thread_id)
        reference_paths = _list_files_sorted(self.references_dir(thread_id))

        cleaned_url = url.strip()
        parsed = urlparse(cleaned_url)
        if not cleaned_url or parsed.scheme.lower() not in _ALLOWED_URL_SCHEMES:
            return VisualQAResult(
                ok=False,
                mode="playwright",
                reference_paths=reference_paths,
                summary=(
                    f"Invalid URL '{url}': expected an http://, https://, or file:// URL."
                ),
            )

        if not self.playwright_available():
            return VisualQAResult(
                ok=False,
                mode="playwright",
                reference_paths=reference_paths,
                summary=_PLAYWRIGHT_MISSING_SUMMARY,
            )

        safe_label = _sanitize_label(label, fallback="page")
        timestamp = _utc_timestamp()
        artifacts_dir.mkdir(parents=True, exist_ok=True)
        screenshot_path = artifacts_dir / f"{timestamp}_{safe_label}.png"
        console_log_path = artifacts_dir / f"{timestamp}_{safe_label}-console.txt"

        console_errors: list[str] = []
        page_errors: list[str] = []
        console_lines: list[str] = []

        try:
            pw_async_api: Any = importlib.import_module("playwright.async_api")
            async_playwright = pw_async_api.async_playwright
        except Exception as exc:  # pragma: no cover - defensive fallback when spec exists
            return VisualQAResult(
                ok=False,
                mode="playwright",
                reference_paths=reference_paths,
                summary=f"Failed to import playwright.async_api: {exc}",
            )

        try:
            async with async_playwright() as playwright:
                browser = await playwright.chromium.launch(headless=True)
                try:
                    context = await browser.new_context(
                        viewport={"width": viewport_width, "height": viewport_height}
                    )
                    page = await context.new_page()

                    def _on_console(msg: Any) -> None:
                        msg_type = str(getattr(msg, "type", "log"))
                        msg_text = str(getattr(msg, "text", ""))
                        console_lines.append(f"[{msg_type}] {msg_text}")
                        if msg_type.lower() == "error":
                            console_errors.append(msg_text)

                    def _on_pageerror(exc_obj: Any) -> None:
                        err_text = str(exc_obj)
                        page_errors.append(err_text)
                        console_lines.append(f"[pageerror] {err_text}")

                    page.on("console", _on_console)
                    page.on("pageerror", _on_pageerror)

                    await page.goto(cleaned_url, wait_until="load")

                    if actions:
                        for action in actions:
                            await self._execute_playwright_action(page, action)

                    if wait_ms > 0:
                        await page.wait_for_timeout(wait_ms)

                    await page.screenshot(path=str(screenshot_path), full_page=True)
                finally:
                    await browser.close()
        except Exception as exc:
            page_errors.append(str(exc))
            console_lines.append(f"[capture_error] {exc}")
            await asyncio.to_thread(
                _write_text_sync,
                console_log_path,
                "\n".join(console_lines) if console_lines else "(no console output)",
            )
            screenshot_paths = [str(screenshot_path.resolve())] if screenshot_path.exists() else []
            return VisualQAResult(
                ok=False,
                mode="playwright",
                screenshot_paths=screenshot_paths,
                console_errors=console_errors,
                page_errors=page_errors,
                reference_paths=reference_paths,
                summary=f"Playwright visual QA failed for {cleaned_url}: {exc}",
            )

        console_text = "\n".join(console_lines) if console_lines else "(no console output)"
        await asyncio.to_thread(_write_text_sync, console_log_path, console_text)

        ok = not console_errors and not page_errors
        summary = (
            f"Captured {cleaned_url} -> {screenshot_path.name} "
            f"(console_errors={len(console_errors)}, page_errors={len(page_errors)}, "
            f"console_log={console_log_path.name})."
        )
        return VisualQAResult(
            ok=ok,
            mode="playwright",
            screenshot_paths=[str(screenshot_path.resolve())],
            console_errors=console_errors,
            page_errors=page_errors,
            reference_paths=reference_paths,
            summary=summary,
        )

    @staticmethod
    async def _execute_playwright_action(page: Any, action: dict[str, Any]) -> None:
        raw_kind = action.get("type") or action.get("action") or ""
        kind = str(raw_kind).strip().lower()
        if kind == "click":
            selector = action.get("selector")
            if not isinstance(selector, str) or not selector.strip():
                raise ValueError("Playwright 'click' action requires a non-empty 'selector'.")
            await page.click(selector)
            return
        if kind == "fill":
            selector = action.get("selector")
            if not isinstance(selector, str) or not selector.strip():
                raise ValueError("Playwright 'fill' action requires a non-empty 'selector'.")
            value = str(action.get("value", ""))
            await page.fill(selector, value)
            return
        if kind == "wait":
            raw_ms = action.get("ms", action.get("wait_ms", _DEFAULT_WAIT_MS))
            if isinstance(raw_ms, bool) or not isinstance(raw_ms, int | float) or raw_ms < 0:
                raise ValueError("Playwright 'wait' action requires a non-negative 'ms'.")
            await page.wait_for_timeout(int(raw_ms))
            return
        raise ValueError(
            f"Unsupported Playwright action type {raw_kind!r}; expected 'click', 'fill', or 'wait'."
        )

    async def run_visual_command(
        self,
        *,
        thread_id: str,
        command: str,
        cwd: Path,
        label: str = "app_qa",
        timeout_seconds: float = _DEFAULT_COMMAND_TIMEOUT_SECONDS,
        config: CodexConfig | None = None,
    ) -> VisualQAResult:
        """Run a visual/E2E verification command with ``CODEX_QA_ARTIFACTS_DIR`` configured."""
        artifacts_dir = self.artifacts_dir(thread_id)
        reference_paths = _list_files_sorted(self.references_dir(thread_id))

        if not command.strip():
            return VisualQAResult(
                ok=False,
                mode="command",
                reference_paths=reference_paths,
                summary="Invalid command: expected a non-empty command string.",
            )
        if timeout_seconds <= 0:
            return VisualQAResult(
                ok=False,
                mode="command",
                reference_paths=reference_paths,
                summary="Invalid timeout_seconds: expected a positive number.",
            )

        effective_config = config if config is not None else self._get_config()
        env_policy = (
            effective_config.shell_environment_policy
            if (config is not None or self._explicit_shell_env_policy is None)
            else self._explicit_shell_env_policy
        )
        env = build_sanitized_env(env_policy)
        env[CODEX_QA_ARTIFACTS_DIR_ENV] = str(artifacts_dir)

        artifacts_dir.mkdir(parents=True, exist_ok=True)
        before_snapshot = await asyncio.to_thread(_snapshot_dir_files, artifacts_dir)

        try:
            cmd_result = await execute_sandboxed_command(
                command,
                cwd=cwd,
                config=effective_config,
                workspace_root=cwd,
                env=env,
                timeout_seconds=float(timeout_seconds),
                max_output_bytes=effective_config.max_command_output_bytes,
            )
        except (SandboxUnavailableError, ValueError) as exc:
            return VisualQAResult(
                ok=False,
                mode="command",
                reference_paths=reference_paths,
                summary=f"Visual QA command blocked (sandbox fail-closed): {exc}",
            )

        after_snapshot = await asyncio.to_thread(_snapshot_dir_files, artifacts_dir)
        new_artifacts = sorted(
            str(path)
            for path, meta in after_snapshot.items()
            if path.suffix.lower() in _COMMAND_ARTIFACT_EXTENSIONS
            and before_snapshot.get(path) != meta
        )

        output_parts: list[str] = []
        if cmd_result.timed_out:
            output_parts.append(f"[timed out after {timeout_seconds:g}s]")
        if cmd_result.stdout:
            output_parts.append(cmd_result.stdout.rstrip("\r\n"))
        if cmd_result.stderr:
            if cmd_result.stdout:
                output_parts.append("--- stderr ---")
            output_parts.append(cmd_result.stderr.rstrip("\r\n"))
        command_output = "\n".join(output_parts)

        safe_label = _sanitize_label(label, fallback="app_qa")
        timestamp = _utc_timestamp()
        output_log_path = artifacts_dir / f"{timestamp}_{safe_label}-output.txt"
        log_lines = [
            f"command: {command}",
            f"cwd: {cwd}",
            f"exit_code: {cmd_result.exit_code}",
            f"timed_out: {cmd_result.timed_out}",
            f"artifacts_dir: {artifacts_dir}",
            "",
            command_output or "(no output)",
        ]
        await asyncio.to_thread(_write_text_sync, output_log_path, "\n".join(log_lines))

        ok = (not cmd_result.timed_out) and (cmd_result.exit_code == 0)
        status_label = (
            "timed out"
            if cmd_result.timed_out
            else f"exit_code={cmd_result.exit_code}"
        )
        summary = (
            f"Visual QA command ({safe_label}) finished ({status_label}); "
            f"detected {len(new_artifacts)} new artifact(s); "
            f"output log saved to {output_log_path.name}."
        )
        return VisualQAResult(
            ok=ok,
            mode="command",
            screenshot_paths=new_artifacts,
            command_exit_code=cmd_result.exit_code,
            command_output=command_output,
            reference_paths=reference_paths,
            summary=summary,
        )

    def list_qa_context(self, thread_id: str) -> VisualQAResult:
        """List existing visual screenshots in ``ARTIFACTS/`` and files in ``REFERENCES/``."""
        screenshots = _list_files_sorted(
            self.artifacts_dir(thread_id),
            extensions=_IMAGE_EXTENSIONS,
        )
        references = _list_files_sorted(self.references_dir(thread_id))
        summary = (
            f"Found {len(screenshots)} screenshot(s) in ARTIFACTS/ "
            f"and {len(references)} reference file(s) in REFERENCES/."
        )
        return VisualQAResult(
            ok=True,
            mode="inspect_artifacts",
            screenshot_paths=screenshots,
            reference_paths=references,
            summary=summary,
        )


class CaptureVisualQATool:
    """Read-only agent tool for browser/command visual QA capture and artifact inspection."""

    name: str = "capture_visual_qa"
    description: str = (
        "Capture visual or E2E QA evidence for the active workflow thread. "
        "Supports 'url' (headless Playwright screenshot + console/page error capture), "
        "'command' (runs a verification script with CODEX_QA_ARTIFACTS_DIR set), "
        "and 'list' (lists existing ARTIFACTS/ screenshots and REFERENCES/)."
    )
    is_mutating: bool = False

    def __init__(
        self,
        runner: VisualQARunner | None = None,
        thread_id_getter: Callable[[], str | None] | None = None,
    ) -> None:
        self._runner = runner if runner is not None else VisualQARunner()
        self._thread_id_getter = thread_id_getter

    def update_config(self, config: CodexConfig | None) -> None:
        """Forward dynamic config updates to the underlying ``VisualQARunner``."""
        self._runner.update_config(config)

    def json_schema(self) -> dict[str, Any]:
        return {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["url", "command", "list"],
                    "description": (
                        "QA capture mode: 'url' for Playwright browser capture, "
                        "'command' for verification command execution, or 'list' to inspect "
                        "existing ARTIFACTS/ and REFERENCES/."
                    ),
                },
                "url": {
                    "type": "string",
                    "description": "Target URL to capture when mode is 'url'.",
                },
                "command": {
                    "type": "string",
                    "description": (
                        "Verification command to run with CODEX_QA_ARTIFACTS_DIR set "
                        "when mode is 'command'."
                    ),
                },
                "label": {
                    "type": "string",
                    "description": "Short filename-safe label for saved QA artifacts.",
                },
                "viewport_width": {
                    "type": "integer",
                    "description": "Browser viewport width in pixels (mode='url').",
                    "default": _DEFAULT_VIEWPORT_WIDTH,
                    "minimum": 1,
                },
                "viewport_height": {
                    "type": "integer",
                    "description": "Browser viewport height in pixels (mode='url').",
                    "default": _DEFAULT_VIEWPORT_HEIGHT,
                    "minimum": 1,
                },
                "wait_ms": {
                    "type": "integer",
                    "description": "Milliseconds to wait before taking screenshot (mode='url').",
                    "default": _DEFAULT_WAIT_MS,
                    "minimum": 0,
                },
                "timeout_seconds": {
                    "type": "number",
                    "description": "Maximum execution time in seconds (mode='command').",
                    "default": _DEFAULT_COMMAND_TIMEOUT_SECONDS,
                    "exclusiveMinimum": 0,
                },
                "actions": {
                    "type": "array",
                    "description": (
                        "Optional Playwright UI actions ('click', 'fill', 'wait') "
                        "executed before screenshot (mode='url')."
                    ),
                    "items": {"type": "object"},
                },
            },
            "required": ["mode"],
            "additionalProperties": False,
        }

    async def execute(self, arguments: dict[str, Any], *, cwd: Path) -> ToolResult:
        thread_id = self._thread_id_getter() if self._thread_id_getter is not None else None
        if not isinstance(thread_id, str) or not thread_id.strip():
            return ToolResult(
                output="No active workflow thread ID available for visual QA capture.",
                is_error=True,
            )
        thread_id = thread_id.strip()

        mode = arguments.get("mode")
        if mode not in {"url", "command", "list"}:
            return ToolResult(
                output="Invalid argument 'mode': expected 'url', 'command', or 'list'.",
                is_error=True,
            )

        if mode == "list":
            try:
                result = self._runner.list_qa_context(thread_id)
            except ValueError as exc:
                return ToolResult(output=str(exc), is_error=True)
            payload = result.model_dump(mode="json")
            return ToolResult(
                output=json.dumps(payload, indent=2),
                is_error=not result.ok,
                metadata=payload,
            )

        if mode == "url":
            url = arguments.get("url")
            if not isinstance(url, str) or not url.strip():
                return ToolResult(
                    output="Invalid argument 'url': expected a non-empty string for mode='url'.",
                    is_error=True,
                )

            raw_label = arguments.get("label", "page")
            if not isinstance(raw_label, str) or not raw_label.strip():
                return ToolResult(
                    output="Invalid argument 'label': expected a non-empty string.",
                    is_error=True,
                )

            viewport_width = arguments.get("viewport_width", _DEFAULT_VIEWPORT_WIDTH)
            if (
                isinstance(viewport_width, bool)
                or not isinstance(viewport_width, int)
                or viewport_width <= 0
            ):
                return ToolResult(
                    output="Invalid argument 'viewport_width': expected a positive integer.",
                    is_error=True,
                )

            viewport_height = arguments.get("viewport_height", _DEFAULT_VIEWPORT_HEIGHT)
            if (
                isinstance(viewport_height, bool)
                or not isinstance(viewport_height, int)
                or viewport_height <= 0
            ):
                return ToolResult(
                    output="Invalid argument 'viewport_height': expected a positive integer.",
                    is_error=True,
                )

            wait_ms = arguments.get("wait_ms", _DEFAULT_WAIT_MS)
            if isinstance(wait_ms, bool) or not isinstance(wait_ms, int) or wait_ms < 0:
                return ToolResult(
                    output="Invalid argument 'wait_ms': expected a non-negative integer.",
                    is_error=True,
                )

            raw_actions = arguments.get("actions")
            actions: list[dict[str, Any]] | None = None
            if raw_actions is not None:
                if not isinstance(raw_actions, list) or not all(
                    isinstance(item, dict) for item in raw_actions
                ):
                    return ToolResult(
                        output="Invalid argument 'actions': expected a list of action objects.",
                        is_error=True,
                    )
                actions = raw_actions

            try:
                result = await self._runner.capture_url(
                    thread_id=thread_id,
                    url=url.strip(),
                    label=raw_label,
                    viewport_width=viewport_width,
                    viewport_height=viewport_height,
                    wait_ms=wait_ms,
                    actions=actions,
                )
            except ValueError as exc:
                return ToolResult(output=str(exc), is_error=True)

            payload = result.model_dump(mode="json")
            return ToolResult(
                output=json.dumps(payload, indent=2),
                is_error=not result.ok,
                metadata=payload,
            )

        # mode == "command"
        command = arguments.get("command")
        if not isinstance(command, str) or not command.strip():
            return ToolResult(
                output=(
                    "Invalid argument 'command': expected a non-empty string for mode='command'."
                ),
                is_error=True,
            )

        raw_label = arguments.get("label", "app_qa")
        if not isinstance(raw_label, str) or not raw_label.strip():
            return ToolResult(
                output="Invalid argument 'label': expected a non-empty string.",
                is_error=True,
            )

        raw_timeout = arguments.get("timeout_seconds", _DEFAULT_COMMAND_TIMEOUT_SECONDS)
        if (
            isinstance(raw_timeout, bool)
            or not isinstance(raw_timeout, int | float)
            or raw_timeout <= 0
        ):
            return ToolResult(
                output="Invalid argument 'timeout_seconds': expected a positive number.",
                is_error=True,
            )

        try:
            result = await self._runner.run_visual_command(
                thread_id=thread_id,
                command=command,
                cwd=cwd,
                label=raw_label,
                timeout_seconds=float(raw_timeout),
            )
        except ValueError as exc:
            return ToolResult(output=str(exc), is_error=True)

        payload = result.model_dump(mode="json")
        return ToolResult(
            output=json.dumps(payload, indent=2),
            is_error=not result.ok,
            metadata=payload,
        )
