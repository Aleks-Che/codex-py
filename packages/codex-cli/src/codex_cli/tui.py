"""Interactive Textual TUI for codex-py."""

from __future__ import annotations

import asyncio
import contextlib
import re
import shlex
from pathlib import Path
from typing import Any, ClassVar, Literal

from rich.markdown import Markdown
from rich.markup import escape as rich_escape
from textual import events
from textual.app import App, ComposeResult
from textual.binding import Binding, BindingType
from textual.widgets import Footer, Header, Input, RichLog, Static

from codex_cli._helpers import build_review_prompt, collect_git_diff
from codex_core import load_config
from codex_protocol import (
    AgentMessageItem,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    CommandExecutionItem,
    ContextCompactionItem,
    FileChangeItem,
    FunctionCallOutputItem,
    InputItem,
    ItemCompletedEvent,
    ItemDeltaEvent,
    ItemStartedEvent,
    McpToolCallItem,
    MentionInput,
    ReasoningItem,
    TextInput,
    Thread,
    ThreadMetadataUpdatedEvent,
    TurnCompletedEvent,
    TurnFailedEvent,
    WorkMode,
)
from codex_sdk import (
    AsyncCodex,
    InProcessTransport,
    RpcCallError,
    Transport,
    TurnHandle,
    WebSocketTransport,
)
from codex_server import CodexAppServer

_AT_MENTION_RE = re.compile(r"(?:^|(?<=\s))@([A-Za-z0-9_./\\-]+)")
_TRAILING_PUNCT = ".,:;!?)]"

DEFAULT_AGENTS_MD = """# AGENTS.md

Project guidance for coding agents working in this repository.

## Development Workflow
- Run tests before committing changes.
- Keep diffs focused, minimal, and well-typed.
- Preserve cross-platform compatibility (Windows, macOS, Linux).

## Commands
- Lint: `ruff check .`
- Type-check: `mypy .`
- Test: `pytest`
"""

SLASH_COMMANDS_HELP: list[tuple[str, str]] = [
    ("/help", "List available slash commands"),
    ("/model [name]", "View or switch the active model"),
    ("/permissions [on-request|never]", "View or switch approval policy"),
    ("/permissions grant <path> [ro|rw]", "Grant a disk path to the sandbox"),
    ("/permissions revoke <path> [ro|rw|all]", "Revoke a granted sandbox disk path"),
    ("/permissions paths", "List granted sandbox disk paths"),
    ("/plan", "Toggle between plan mode and default mode"),
    ("/diff", "Show `git diff --stat` for the workspace"),
    ("/review", "Run a read-only P1/P2 review on the current uncommitted diff"),
    ("/compact", "Compact the current thread conversation context"),
    ("/fork", "Fork the current thread and switch to the fork"),
    ("/resume <thread_id>", "Resume an existing saved thread"),
    ("/status", "Display current thread, model, provider, mode, and token usage"),
    ("/init", "Create a starter AGENTS.md in the workspace if missing"),
    ("/quit", "Exit the TUI cleanly"),
]


def _split_slash_args(raw: str) -> list[str]:
    """Split slash-command args preserving Windows backslashes and stripping outer quotes."""
    tokens = shlex.split(raw, posix=False)
    cleaned: list[str] = []
    for token in tokens:
        if len(token) >= 2 and token[0] == token[-1] and token[0] in ('"', "'"):
            cleaned.append(token[1:-1])
        else:
            cleaned.append(token)
    return cleaned


def expand_at_mentions(text: str, cwd: Path) -> list[InputItem]:
    """Expand ``@path/to/file`` mentions into ``MentionInput`` items alongside ``TextInput``."""
    if not text or not text.strip():
        return []

    items: list[InputItem] = [TextInput(text=text)]
    seen: set[str] = set()

    for match in _AT_MENTION_RE.finditer(text):
        raw_target = match.group(1)
        cleaned = raw_target.rstrip(_TRAILING_PUNCT) if len(raw_target) > 1 else raw_target
        if not cleaned or cleaned in seen:
            continue
        seen.add(cleaned)

        kind: Literal["file", "folder"] = "file"
        try:
            candidate = cwd / cleaned
            if candidate.exists() and candidate.is_dir():
                kind = "folder"
        except OSError:
            kind = "file"

        items.append(MentionInput(kind=kind, target=cleaned))

    return items


class CodexTuiApp(App[None]):
    """Interactive Textual TUI backed by AsyncCodex (in-process or WebSocket)."""

    TITLE = "codex-py"
    SUB_TITLE = "Interactive Coding Agent"

    CSS = """
    Screen {
        layout: vertical;
    }

    #chat-log {
        height: 1fr;
        border: solid $primary;
        padding: 0 1;
    }

    #approval-banner {
        display: none;
        height: auto;
        background: $warning-darken-2;
        color: $text;
        border: tall $warning;
        padding: 0 1;
    }

    #approval-banner.visible {
        display: block;
    }

    #prompt-input {
        height: auto;
    }

    #status-bar {
        height: 1;
        background: $panel;
        color: $text-muted;
        padding: 0 1;
    }
    """

    BINDINGS: ClassVar[list[BindingType]] = [
        Binding("ctrl+q", "quit", "Quit"),
        Binding("escape", "interrupt_turn", "Interrupt", show=True),
        Binding("a", "approve_accept", "Accept", show=False),
        Binding("s", "approve_session", "Allow for session", show=False),
        Binding("d", "approve_decline", "Decline", show=False),
    ]

    def __init__(
        self,
        cwd: Path,
        provider: str = "ollama",
        model: str | None = None,
        transport_url: str | None = None,
        ws_token: str | None = None,
        engine: Any | None = None,
        approval_policy: ApprovalPolicy = ApprovalPolicy.ON_REQUEST,
    ) -> None:
        super().__init__()
        self.cwd = cwd.resolve()
        self.provider = provider
        self.model = model
        self.transport_url = transport_url
        self.ws_token = ws_token
        self._engine = engine

        self.work_mode: WorkMode = WorkMode.DEFAULT
        self.approval_policy: ApprovalPolicy = approval_policy
        self._client: AsyncCodex | None = None
        self._thread: Thread | None = None
        self._active_turn: TurnHandle | None = None
        self._turn_task: asyncio.Task[None] | None = None
        self._pending_approval: (
            tuple[ApprovalRequestedEvent, asyncio.Future[ApprovalDecision]] | None
        ) = None

        self.total_input_tokens: int = 0
        self.total_output_tokens: int = 0
        self.status_text: str = ""
        self.log_history: list[str] = []

    @property
    def thread_id(self) -> str | None:
        return self._thread.id if self._thread is not None else None

    @property
    def active_model(self) -> str:
        if self.model:
            return self.model
        if self._thread is not None:
            return self._thread.model
        return "default"

    @property
    def total_tokens(self) -> int:
        return self.total_input_tokens + self.total_output_tokens

    def compose(self) -> ComposeResult:
        yield Header()
        yield RichLog(id="chat-log", highlight=True, markup=True, wrap=True)
        yield Static("", id="approval-banner")
        yield Input(id="prompt-input", placeholder="Type a prompt, @file, or /help...")
        yield Static("", id="status-bar")
        yield Footer()

    async def on_mount(self) -> None:
        self._update_status_bar()
        await self._connect_and_start_thread()
        self._update_status_bar()
        self._log_notice(
            f"Connected ({self.provider} / {self.active_model}). Type /help for commands."
        )
        with contextlib.suppress(Exception):
            self.query_one("#prompt-input", Input).focus()

    async def on_unmount(self) -> None:
        if self._pending_approval is not None:
            _, future = self._pending_approval
            self._pending_approval = None
            if not future.done():
                future.set_result(ApprovalDecision.CANCEL)

        if self._turn_task is not None and not self._turn_task.done():
            self._turn_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._turn_task
        self._turn_task = None
        self._active_turn = None

        client = self._client
        self._client = None
        if client is not None:
            with contextlib.suppress(Exception):
                await client.close()

    def _build_transport(self) -> Transport:
        if self._engine is not None:
            return InProcessTransport(CodexAppServer(engine=self._engine))
        if self.transport_url is None:
            loaded = load_config(cwd=self.cwd)
            return InProcessTransport(CodexAppServer(config=loaded.config))
        return WebSocketTransport(self.transport_url, token=self.ws_token or "")

    async def _connect_and_start_thread(self) -> None:
        transport = self._build_transport()
        client = AsyncCodex(transport, client_name="codex-py-tui")
        client.set_approval_handler(self._handle_approval)
        await client.connect()
        self._client = client

        thread = await client.thread_start(
            cwd=str(self.cwd),
            model=self.model,
            provider=self.provider,
            approval_policy=self.approval_policy,
        )
        self._thread = thread
        if self.model is None:
            self.model = thread.model
        self.provider = thread.provider

    def _chat_log(self) -> RichLog:
        return self.query_one("#chat-log", RichLog)

    def _log_markup(self, markup_text: str, plain_text: str) -> None:
        self.log_history.append(plain_text)
        with contextlib.suppress(Exception):
            self._chat_log().write(markup_text)

    def _log_notice(self, message: str) -> None:
        self._log_markup(f"[cyan]{rich_escape(message)}[/cyan]", message)

    def _log_error(self, message: str) -> None:
        self._log_markup(f"[bold red]Error:[/bold red] {rich_escape(message)}", f"Error: {message}")

    def _log_markdown(self, content: str) -> None:
        self.log_history.append(content)
        with contextlib.suppress(Exception):
            self._chat_log().write(Markdown(content))

    def _update_status_bar(self) -> None:
        thread_label = self._thread.id if self._thread is not None else "disconnected"
        self.status_text = (
            f"{self.provider} | {self.active_model} | {self.work_mode.value} "
            f"| {self.approval_policy.value} | {thread_label} | tokens: {self.total_tokens}"
        )
        with contextlib.suppress(Exception):
            self.query_one("#status-bar", Static).update(self.status_text)

    def _show_approval_banner(self, event: ApprovalRequestedEvent) -> None:
        banner_text = (
            f"Approval required [{event.kind}]: {event.summary}\n"
            "[a] Accept  [s] Allow for session  [d] Decline"
        )
        with contextlib.suppress(Exception):
            banner = self.query_one("#approval-banner", Static)
            banner.update(banner_text)
            banner.add_class("visible")
            self.set_focus(None)

    def _hide_approval_banner(self) -> None:
        with contextlib.suppress(Exception):
            banner = self.query_one("#approval-banner", Static)
            banner.update("")
            banner.remove_class("visible")
            self.query_one("#prompt-input", Input).focus()

    def resolve_approval(self, decision: ApprovalDecision) -> bool:
        """Resolve an active approval request, hiding the approval banner."""
        pending = self._pending_approval
        if pending is None:
            return False
        _, future = pending
        self._pending_approval = None
        self._hide_approval_banner()
        if not future.done():
            future.set_result(decision)
            return True
        return False

    async def _handle_approval(self, event: ApprovalRequestedEvent) -> ApprovalDecision:
        if self.approval_policy == ApprovalPolicy.NEVER:
            self._log_notice(f"Auto-approved (permissions=never): {event.summary}")
            return ApprovalDecision.ACCEPT

        loop = asyncio.get_running_loop()
        future: asyncio.Future[ApprovalDecision] = loop.create_future()
        self._pending_approval = (event, future)
        self._show_approval_banner(event)
        self._log_markup(
            f"[bold yellow]Approval requested ({rich_escape(event.kind)}):[/bold yellow] "
            f"{rich_escape(event.summary)}",
            f"Approval requested ({event.kind}): {event.summary}",
        )

        decision = await future
        self._pending_approval = None
        self._hide_approval_banner()
        self._log_notice(f"Approval decision: {decision.value}")
        return decision

    def _approval_shortcut_active(self) -> bool:
        if self._pending_approval is None:
            return False
        try:
            prompt_input = self.query_one("#prompt-input", Input)
            if prompt_input.has_focus and prompt_input.value:
                return False
        except Exception:
            pass
        return True

    def check_action(self, action: str, parameters: tuple[object, ...]) -> bool | None:
        if action in {"approve_accept", "approve_session", "approve_decline"}:
            return self._approval_shortcut_active()
        return True

    def action_approve_accept(self) -> None:
        self.resolve_approval(ApprovalDecision.ACCEPT)

    def action_approve_session(self) -> None:
        self.resolve_approval(ApprovalDecision.ACCEPT_FOR_SESSION)

    def action_approve_decline(self) -> None:
        self.resolve_approval(ApprovalDecision.DECLINE)

    def on_key(self, event: events.Key) -> None:
        if not self._approval_shortcut_active():
            return
        key = event.key.lower()
        mapping = {
            "a": ApprovalDecision.ACCEPT,
            "s": ApprovalDecision.ACCEPT_FOR_SESSION,
            "d": ApprovalDecision.DECLINE,
        }
        decision = mapping.get(key)
        if decision is not None and self.resolve_approval(decision):
            event.prevent_default()
            event.stop()

    async def action_interrupt_turn(self) -> None:
        if self._active_turn is not None:
            with contextlib.suppress(Exception):
                await self._active_turn.interrupt()
            self._log_notice("Interrupt requested for active turn.")

    async def wait_for_idle(self) -> None:
        """Wait until any active turn streaming task completes."""
        task = self._turn_task
        if task is not None and not task.done():
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        raw_text = event.value.strip()
        event.input.value = ""
        if not raw_text:
            return

        if self._pending_approval is not None:
            lowered = raw_text.lower()
            if lowered in {"a", "accept", "y", "yes"}:
                self.resolve_approval(ApprovalDecision.ACCEPT)
                return
            if lowered in {"s", "session", "allow"}:
                self.resolve_approval(ApprovalDecision.ACCEPT_FOR_SESSION)
                return
            if lowered in {"d", "decline", "n", "no"}:
                self.resolve_approval(ApprovalDecision.DECLINE)
                return

        if raw_text.startswith("/"):
            await self.handle_slash_command(raw_text)
            return

        if self._turn_task is not None and not self._turn_task.done():
            self._log_notice("A turn is already running. Wait or press Escape to interrupt.")
            return

        self._turn_task = asyncio.create_task(
            self._run_prompt_turn(raw_text, mode=self.work_mode)
        )

    async def _run_prompt_turn(
        self,
        prompt_text: str,
        *,
        mode: WorkMode,
        display_user_text: str | None = None,
    ) -> None:
        client = self._client
        thread = self._thread
        if client is None or thread is None:
            self._log_error("Not connected to codex-server.")
            return

        user_label = display_user_text if display_user_text is not None else prompt_text
        self._log_markup(
            f"[bold cyan]You:[/bold cyan] {rich_escape(user_label)}",
            f"You: {user_label}",
        )

        inputs = expand_at_mentions(prompt_text, self.cwd)
        if not inputs:
            return

        effective_model = self.model if self.model is not None else thread.model
        effective_provider = self.provider
        effective_policy = self.approval_policy

        try:
            handle = await client.turn_start(
                thread.id,
                inputs,
                mode=mode,
                provider=effective_provider,
                model=effective_model,
                approval_policy=effective_policy,
            )
        except (RpcCallError, Exception) as exc:
            self._log_error(str(exc))
            return

        self._active_turn = handle
        delta_buffers: dict[str, str] = {}
        rendered_agent_message = False

        try:
            async for event in handle.stream():
                if isinstance(event, ItemStartedEvent):
                    item = event.item
                    if isinstance(item, CommandExecutionItem):
                        self._log_markup(
                            f"[yellow]Tool (cmd):[/yellow] {rich_escape(item.command)}",
                            f"Tool (cmd): {item.command}",
                        )
                    elif isinstance(item, FileChangeItem):
                        paths = ", ".join(c.path for c in item.changes) or "file"
                        self._log_markup(
                            f"[yellow]Tool (file):[/yellow] {rich_escape(paths)}",
                            f"Tool (file): {paths}",
                        )
                    elif isinstance(item, McpToolCallItem):
                        self._log_markup(
                            f"[yellow]Tool (mcp):[/yellow] "
                            f"{rich_escape(item.server)}.{rich_escape(item.tool)}",
                            f"Tool (mcp): {item.server}.{item.tool}",
                        )
                    elif isinstance(item, FunctionCallOutputItem):
                        self._log_markup(
                            f"[yellow]Tool:[/yellow] {rich_escape(item.tool_name)}",
                            f"Tool: {item.tool_name}",
                        )
                elif isinstance(event, ItemDeltaEvent):
                    delta_buffers[event.item_id] = delta_buffers.get(event.item_id, "") + (
                        event.delta
                    )
                elif isinstance(event, ItemCompletedEvent):
                    item = event.item
                    delta_buffers.pop(item.id, None)
                    if isinstance(item, AgentMessageItem) and item.text.strip():
                        self._log_markup("[bold green]Assistant:[/bold green]", "Assistant:")
                        self._log_markdown(item.text)
                        rendered_agent_message = True
                    elif isinstance(item, ReasoningItem) and item.summary.strip():
                        self._log_markup(
                            f"[dim italic]Reasoning: {rich_escape(item.summary)}[/dim italic]",
                            f"Reasoning: {item.summary}",
                        )
                    elif isinstance(item, CommandExecutionItem):
                        snippet = (item.stdout or item.stderr).strip().splitlines()
                        preview = snippet[0][:120] if snippet else ""
                        summary = f"Command finished (exit={item.exit_code})"
                        if preview:
                            summary = f"{summary}: {preview}"
                        self._log_markup(f"[dim]{rich_escape(summary)}[/dim]", summary)
                    elif isinstance(item, FileChangeItem):
                        changed = ", ".join(f"{c.kind}:{c.path}" for c in item.changes)
                        if changed:
                            self._log_markup(
                                f"[dim]File changes: {rich_escape(changed)}[/dim]",
                                f"File changes: {changed}",
                            )
                    elif isinstance(item, FunctionCallOutputItem):
                        out_preview = item.output.strip().splitlines()
                        first = out_preview[0][:120] if out_preview else ""
                        summary = f"Tool {item.tool_name} completed"
                        if first:
                            summary = f"{summary}: {first}"
                        self._log_markup(f"[dim]{rich_escape(summary)}[/dim]", summary)
                    elif isinstance(item, ContextCompactionItem):
                        summary = (
                            f"Compacted context ({item.tokens_before} -> {item.tokens_after} tok)"
                        )
                        self._log_notice(summary)
                elif isinstance(event, ThreadMetadataUpdatedEvent):
                    self._thread = event.thread
                    self.model = event.thread.model
                    self.provider = event.thread.provider
                    self._update_status_bar()
                elif isinstance(event, TurnCompletedEvent):
                    self.total_input_tokens += event.usage.input_tokens
                    self.total_output_tokens += event.usage.output_tokens
                    if not rendered_agent_message and event.final_response.strip():
                        self._log_markup("[bold green]Assistant:[/bold green]", "Assistant:")
                        self._log_markdown(event.final_response)
                    self._update_status_bar()
                elif isinstance(event, TurnFailedEvent):
                    self._log_error(f"Turn failed: {event.error}")
                    self._update_status_bar()
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._log_error(str(exc))
        finally:
            self._active_turn = None
            self._update_status_bar()

    async def handle_slash_command(self, cmd_line: str) -> None:
        """Dispatch TUI slash commands."""
        stripped = cmd_line.strip()
        if not stripped.startswith("/"):
            return

        parts = stripped.split(maxsplit=1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "/help":
            lines = ["Available commands:"]
            for usage, desc in SLASH_COMMANDS_HELP:
                lines.append(f"  {usage:<32} {desc}")
            self._log_notice("\n".join(lines))
            return

        if cmd == "/model":
            if not arg:
                self._log_notice(f"Active model: {self.active_model} (provider: {self.provider})")
            else:
                model_parts = arg.split()
                if len(model_parts) == 1:
                    self.model = model_parts[0]
                    if self._thread is not None:
                        self._thread.model = self.model
                    self._update_status_bar()
                    self._log_notice(f"Switched model to: {self.model} (provider: {self.provider})")
                elif len(model_parts) == 2:
                    self.provider, self.model = model_parts
                    if self._thread is not None:
                        self._thread.provider = self.provider
                        self._thread.model = self.model
                    self._update_status_bar()
                    self._log_notice(f"Switched model to: {self.model} (provider: {self.provider})")
                else:
                    self._log_error("Usage: /model [provider] <model_name>")
            return

        if cmd == "/permissions":
            if not arg:
                self._log_notice(f"Current approval policy: {self.approval_policy.value}")
                return
            try:
                perm_tokens = _split_slash_args(arg)
            except ValueError as exc:
                self._log_error(f"Invalid /permissions arguments: {exc}")
                return

            subcmd = perm_tokens[0].lower() if perm_tokens else ""
            if subcmd in {"grant", "revoke", "paths"}:
                if self._client is None:
                    self._log_error("Not connected to codex-server.")
                    return

                if subcmd == "paths":
                    if len(perm_tokens) != 1:
                        self._log_error("Usage: /permissions paths")
                        return
                    try:
                        listed = await self._client.permissions_list_paths()
                    except (RpcCallError, Exception) as exc:
                        self._log_error(f"Failed to list permission paths: {exc}")
                        return
                    lines = ["Granted sandbox permission paths:"]
                    if listed.readable_roots:
                        lines.append("  Read-only (ro):")
                        for root in listed.readable_roots:
                            lines.append(f"    - {root}")
                    else:
                        lines.append("  Read-only (ro): (none)")
                    if listed.writable_roots:
                        lines.append("  Read-write (rw):")
                        for root in listed.writable_roots:
                            lines.append(f"    - {root}")
                    else:
                        lines.append("  Read-write (rw): (none)")
                    self._log_notice("\n".join(lines))
                    return

                if subcmd == "grant":
                    if len(perm_tokens) not in {2, 3} or not perm_tokens[1].strip():
                        self._log_error(
                            "Usage: /permissions grant <path> [ro|rw] "
                            "(quote paths containing spaces)"
                        )
                        return
                    target_path = perm_tokens[1]
                    mode_raw = perm_tokens[2].lower() if len(perm_tokens) == 3 else "ro"
                    grant_access: Literal["ro", "rw"]
                    if mode_raw == "ro":
                        grant_access = "ro"
                    elif mode_raw == "rw":
                        grant_access = "rw"
                    else:
                        self._log_error(
                            f"Invalid access mode '{perm_tokens[2]}'. Expected 'ro' or 'rw'."
                        )
                        return
                    try:
                        granted = await self._client.permissions_grant_path(
                            target_path,
                            access=grant_access,
                        )
                    except (RpcCallError, Exception) as exc:
                        self._log_error(f"Failed to grant path permission: {exc}")
                        return
                    self._log_notice(
                        f"Granted {granted.access} access to {granted.path} "
                        f"(ro={len(granted.readable_roots)}, rw={len(granted.writable_roots)})"
                    )
                    return

                # subcmd == "revoke"
                if len(perm_tokens) not in {2, 3} or not perm_tokens[1].strip():
                    self._log_error(
                        "Usage: /permissions revoke <path> [ro|rw|all] "
                        "(quote paths containing spaces)"
                    )
                    return
                target_path = perm_tokens[1]
                mode_raw = perm_tokens[2].lower() if len(perm_tokens) == 3 else "all"
                revoke_access: Literal["ro", "rw", "all"]
                if mode_raw == "ro":
                    revoke_access = "ro"
                elif mode_raw == "rw":
                    revoke_access = "rw"
                elif mode_raw == "all":
                    revoke_access = "all"
                else:
                    self._log_error(
                        f"Invalid access mode '{perm_tokens[2]}'. Expected 'ro', 'rw', or 'all'."
                    )
                    return
                try:
                    revoked = await self._client.permissions_revoke_path(
                        target_path,
                        access=revoke_access,
                    )
                except (RpcCallError, Exception) as exc:
                    self._log_error(f"Failed to revoke path permission: {exc}")
                    return
                if revoked.removed:
                    self._log_notice(
                        f"Revoked {revoke_access} access for {revoked.path} "
                        f"(ro={len(revoked.readable_roots)}, rw={len(revoked.writable_roots)})"
                    )
                else:
                    self._log_notice(
                        f"Path was not present in granted permissions: {revoked.path}"
                    )
                return

            try:
                new_policy = ApprovalPolicy(arg.lower())
            except ValueError:
                valid = ", ".join(p.value for p in ApprovalPolicy)
                self._log_error(
                    f"Invalid permissions policy '{arg}'. Choose one of: {valid} "
                    "(or subcommands: grant <path> [ro|rw], revoke <path> [ro|rw|all], paths)"
                )
                return
            self.approval_policy = new_policy
            self._update_status_bar()
            self._log_notice(f"Approval policy set to: {self.approval_policy.value}")
            return

        if cmd == "/plan":
            self.work_mode = (
                WorkMode.DEFAULT if self.work_mode == WorkMode.PLAN else WorkMode.PLAN
            )
            self._update_status_bar()
            self._log_notice(f"Work mode switched to: {self.work_mode.value}")
            return

        if cmd == "/diff":
            ok, diff_stat = await asyncio.to_thread(collect_git_diff, self.cwd, stat_only=True)
            if not ok:
                self._log_error(f"git diff failed: {diff_stat}")
            elif not diff_stat.strip():
                self._log_notice("No uncommitted changes in workspace.")
            else:
                self._log_markup(
                    f"[bold]Workspace diff (--stat):[/bold]\n{rich_escape(diff_stat)}",
                    f"Workspace diff (--stat):\n{diff_stat}",
                )
            return

        if cmd == "/review":
            ok, diff_text = await asyncio.to_thread(collect_git_diff, self.cwd, stat_only=False)
            if not ok:
                self._log_error(f"git diff failed: {diff_text}")
                return
            review_prompt = build_review_prompt(diff_text)
            if self._turn_task is not None and not self._turn_task.done():
                self._log_notice("A turn is already running. Wait or press Escape to interrupt.")
                return
            self._turn_task = asyncio.create_task(
                self._run_prompt_turn(
                    review_prompt,
                    mode=WorkMode.REVIEW,
                    display_user_text="/review (read-only P1/P2 review of uncommitted diff)",
                )
            )
            return

        if cmd == "/compact":
            if self._client is None or self._thread is None:
                self._log_error("No active thread to compact.")
                return
            try:
                compacted = await self._client.thread_compact(self._thread.id)
            except (RpcCallError, Exception) as exc:
                self._log_error(f"Compact failed: {exc}")
                return
            summary_msg = (
                f"Compacted thread {self._thread.id}: "
                f"{compacted.tokens_before} -> {compacted.tokens_after} tokens"
            )
            if compacted.summary:
                summary_msg = f"{summary_msg}\n{compacted.summary}"
            self._log_notice(summary_msg)
            self._update_status_bar()
            return

        if cmd == "/fork":
            if self._client is None or self._thread is None:
                self._log_error("No active thread to fork.")
                return
            try:
                forked = await self._client.thread_fork(self._thread.id)
            except (RpcCallError, Exception) as exc:
                self._log_error(f"Fork failed: {exc}")
                return
            old_id = self._thread.id
            self._thread = forked
            self.model = forked.model
            self.provider = forked.provider
            self._update_status_bar()
            self._log_notice(f"Forked thread {old_id} -> {forked.id}")
            return

        if cmd == "/resume":
            if not arg:
                self._log_error("Usage: /resume <thread_id>")
                return
            if self._client is None:
                self._log_error("Not connected to codex-server.")
                return
            try:
                resumed = await self._client.thread_resume(arg, include_events=True)
            except (RpcCallError, Exception) as exc:
                self._log_error(f"Resume failed: {exc}")
                return
            self._thread = resumed.thread
            self.model = resumed.thread.model
            self.provider = resumed.thread.provider
            self._update_status_bar()
            msg = f"Resumed thread {resumed.thread.id} ({resumed.thread.title})"
            if resumed.unknown_tool_calls:
                msg += f" [warning: {len(resumed.unknown_tool_calls)} interrupted tool call(s)]"
            self._log_notice(msg)
            return

        if cmd == "/status":
            status_summary = (
                f"Thread: {self.thread_id or 'none'} | "
                f"Provider: {self.provider} | "
                f"Model: {self.active_model} | "
                f"Mode: {self.work_mode.value} | "
                f"Permissions: {self.approval_policy.value} | "
                f"Tokens: {self.total_tokens} "
                f"(in={self.total_input_tokens}, out={self.total_output_tokens})"
            )
            self._log_notice(status_summary)
            return

        if cmd == "/init":
            agents_path = self.cwd / "AGENTS.md"
            if agents_path.exists():
                self._log_notice(f"AGENTS.md already exists at {agents_path}; leaving untouched.")
                return
            try:
                agents_path.write_text(DEFAULT_AGENTS_MD, encoding="utf-8")
            except OSError as exc:
                self._log_error(f"Failed to create AGENTS.md: {exc}")
                return
            self._log_notice(f"Created starter AGENTS.md at {agents_path}")
            return

        if cmd in {"/quit", "/exit"}:
            self.exit()
            return

        self._log_error(f"Unknown command: {cmd}. Type /help for available commands.")
