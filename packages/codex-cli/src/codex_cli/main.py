"""Standalone CLI entry point for codex-py."""

from __future__ import annotations

import asyncio
import contextlib
import json
import platform
import sys
from pathlib import Path
from typing import Annotated, Any, Literal

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.table import Table

from codex_cli._helpers import (
    build_review_prompt,
    collect_git_diff,
    parse_ws_address,
)
from codex_cli.tui import CodexTuiApp
from codex_core import (
    get_codex_home,
    grant_permission_path,
    list_permission_paths,
    load_config,
    parse_toml_override,
    revoke_permission_path,
)
from codex_protocol import (
    PROTOCOL_VERSION,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    ErrorEvent,
    PermissionPathGrantResult,
    PermissionPathListResult,
    PermissionPathRevokeResult,
    ProtocolEvent,
    Thread,
    ThreadListResult,
    ThreadPruneResult,
    ThreadResumeResult,
    ThreadStartedEvent,
    TurnCompletedEvent,
    TurnFailedEvent,
    WorkMode,
)
from codex_sdk import AsyncCodex, InProcessTransport, RpcCallError, StdioTransport
from codex_server import CodexAppServer, WebSocketAppServer, run_stdio_server

app = typer.Typer(
    name="codex-py",
    help="Cross-platform Python clone of OpenAI Codex (CLI / SDK / App Server).",
    no_args_is_help=True,
)
permissions_app = typer.Typer(
    help="Manage explicit sandbox disk path permissions.",
    no_args_is_help=True,
)
threads_app = typer.Typer(
    help="List and manage saved conversation threads.",
    invoke_without_command=True,
)
app.add_typer(permissions_app, name="permissions")
app.add_typer(threads_app, name="threads")
console = Console()
err_console = Console(stderr=True)

SUPPORTED_TRANSPORTS: frozenset[str] = frozenset({"stdio", "inprocess"})


def _write_jsonl_event(event: ProtocolEvent) -> None:
    """Write a single strict JSONL ProtocolEvent line directly to stdout."""
    sys.stdout.write(event.model_dump_json() + "\n")
    sys.stdout.flush()


def _emit_cli_error(
    exc: BaseException,
    *,
    json_output: bool = False,
    thread_id: str | None = None,
    turn_id: str | None = None,
    seq: int = 0,
) -> None:
    """Emit a structured JSONL ErrorEvent in --json mode or a clear message to stderr."""
    if isinstance(exc, RpcCallError):
        code = f"rpc_error_{exc.code}"
        message = f"RPC error ({exc.code}): {exc.message}"
    elif isinstance(exc, TimeoutError):
        code = "timeout_error"
        detail = str(exc) or "operation timed out"
        message = f"Timeout error: {detail}"
    elif isinstance(exc, ConnectionError):
        code = "connection_error"
        detail = str(exc) or "transport connection lost"
        message = f"Connection error: {detail}"
    elif isinstance(exc, OSError):
        code = "transport_error"
        detail = str(exc) or exc.__class__.__name__
        message = f"Transport error: {detail}"
    elif isinstance(exc, (ValueError, ValidationError)):
        code = "invalid_argument"
        message = str(exc) or exc.__class__.__name__
    else:
        code = "internal_error"
        message = str(exc) or exc.__class__.__name__

    if json_output:
        _write_jsonl_event(
            ErrorEvent(
                seq=seq,
                code=code,
                message=message,
                thread_id=thread_id,
                turn_id=turn_id,
                recoverable=False,
            )
        )
    else:
        err_console.print(message)


@app.command()
def version() -> None:
    """Print codex-py and protocol versions."""
    console.print(f"codex-py 0.1.0 (protocol {PROTOCOL_VERSION})")


@app.command()
def doctor() -> None:
    """Verify local runtime environment and SDK <-> App Server handshake."""

    async def _check_handshake() -> tuple[str, str]:
        server = CodexAppServer()
        transport = InProcessTransport(server)
        async with AsyncCodex(transport, client_name="codex-py-cli") as client:
            assert client.server_info is not None
            return (
                client.server_info.server_info.name,
                client.server_info.protocol_version,
            )

    try:
        server_name, proto_ver = asyncio.run(_check_handshake())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc)
        raise typer.Exit(code=1) from exc

    table = Table(title="codex-py Doctor")
    table.add_column("Check", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Python", sys.version.split()[0])
    table.add_row("Platform", f"{platform.system()} {platform.release()} ({platform.machine()})")
    table.add_row("CODEX_PY_HOME", str(get_codex_home()))
    table.add_row("App Server Handshake", f"OK ({server_name}, protocol {proto_ver})")
    console.print(table)


@app.command("app-server")
def app_server(
    stdio: Annotated[
        bool,
        typer.Option(
            "--stdio/--no-stdio",
            help="Serve the JSON-RPC 2.0 app-server protocol over stdin/stdout.",
        ),
    ] = True,
    ws: Annotated[
        str | None,
        typer.Option(
            "--ws",
            help="Serve the JSON-RPC 2.0 app-server over WebSocket (e.g. 127.0.0.1:8765).",
        ),
    ] = None,
    ws_token: Annotated[
        str | None,
        typer.Option(
            "--ws-token",
            help="Optional bearer token for WebSocket authentication (auto-generated if omitted).",
        ),
    ] = None,
) -> None:
    """Run the headless JSON-RPC 2.0 app-server (stdio or WebSocket)."""
    if ws is not None:
        try:
            host, port = parse_ws_address(ws)
        except ValueError as exc:
            err_console.print(f"Invalid --ws address: {exc}")
            raise typer.Exit(code=2) from None

        ws_server = WebSocketAppServer(
            CodexAppServer(),
            host=host,
            port=port,
            token=ws_token,
        )

        async def _serve_ws() -> None:
            await ws_server.start()
            err_console.print(f"WebSocket app-server listening on {ws_server.url}")
            err_console.print(f"WebSocket bearer token: {ws_server.token}")
            try:
                await ws_server.serve_forever()
            finally:
                await ws_server.close()

        with contextlib.suppress(KeyboardInterrupt):
            asyncio.run(_serve_ws())
        return

    if not stdio:
        err_console.print("Only --stdio or --ws transport is supported.")
        raise typer.Exit(code=2)

    asyncio.run(run_stdio_server(CodexAppServer()))


@app.command("chat")
def chat_command(
    cwd: Annotated[
        Path | None,
        typer.Option(
            "--cwd",
            help="Workspace directory for the interactive session (defaults to current directory).",
        ),
    ] = None,
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help="Model provider to use (e.g. 'ollama', 'lmstudio', 'openai', 'fake').",
        ),
    ] = "ollama",
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Model identifier to use for the interactive session.",
        ),
    ] = None,
    remote: Annotated[
        str | None,
        typer.Option(
            "--remote",
            help="Connect to a remote WebSocket app-server (e.g. ws://127.0.0.1:8765).",
        ),
    ] = None,
    token: Annotated[
        str | None,
        typer.Option(
            "--token",
            help="Bearer token for authenticating with --remote WebSocket app-server.",
        ),
    ] = None,
) -> None:
    """Launch the interactive Textual TUI chat session."""
    working_dir = (cwd or Path.cwd()).resolve()
    if not working_dir.exists() or not working_dir.is_dir():
        err_console.print(f"Working directory does not exist or is not a directory: {working_dir}")
        raise typer.Exit(code=2)

    tui = CodexTuiApp(
        cwd=working_dir,
        provider=provider,
        model=model,
        transport_url=remote,
        ws_token=token,
    )
    tui.run()


def _format_bytes(num_bytes: int) -> str:
    """Format a byte count into a concise human-readable string."""
    if num_bytes < 1024:
        return f"{num_bytes} B"
    value = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        value /= 1024.0
        if value < 1024.0 or unit == "TB":
            return f"{value:.1f} {unit}"
    return f"{num_bytes} B"


def _print_permission_roots(
    readable_roots: list[str],
    writable_roots: list[str],
    *,
    profile: str | None = None,
) -> None:
    """Render readable and writable permission roots in a concise Rich table."""
    title = (
        f"Sandbox Permission Paths (profile: {rich_escape(profile)})"
        if profile
        else "Sandbox Permission Paths"
    )
    if not readable_roots and not writable_roots:
        scope = f" for profile '{profile}'" if profile else ""
        console.print(f"No extra permission paths configured{scope}.")
        return

    table = Table(title=title)
    table.add_column("Mode", style="cyan", no_wrap=True)
    table.add_column("Path", style="green", overflow="fold")
    for root in readable_roots:
        table.add_row("ro", rich_escape(root))
    for root in writable_roots:
        table.add_row("rw", rich_escape(root))
    console.print(table)


@permissions_app.command("grant-path")
def permissions_grant_path(
    path: Annotated[str, typer.Argument(help="Directory path to grant to the sandbox.")],
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            help="Access mode: 'ro' (read-only) or 'rw' (read-write).",
        ),
    ] = "ro",
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            help="Optional custom permission profile name to update instead of global extra roots.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON output to stdout.",
        ),
    ] = False,
) -> None:
    """Grant explicit read-only or read-write sandbox access to a directory."""
    normalized_mode = mode.strip().lower()
    access: Literal["ro", "rw"]
    if normalized_mode == "ro":
        access = "ro"
    elif normalized_mode == "rw":
        access = "rw"
    else:
        _emit_cli_error(
            ValueError(f"Invalid --mode '{mode}'. Expected 'ro' or 'rw'."),
            json_output=json_output,
        )
        raise typer.Exit(code=1)

    try:
        updated_cfg, canonical = grant_permission_path(
            path,
            access=access,
            profile=profile,
        )
        ro_roots, rw_roots = list_permission_paths(profile=profile, config=updated_cfg)
    except (ValueError, ValidationError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from None

    result = PermissionPathGrantResult(
        path=str(canonical),
        access=access,
        profile=profile,
        readable_roots=ro_roots,
        writable_roots=rw_roots,
    )
    if json_output:
        sys.stdout.write(result.model_dump_json() + "\n")
        sys.stdout.flush()
        return

    scope = f" (profile: {rich_escape(profile)})" if profile else ""
    console.print(
        f"Granted [cyan]{access}[/cyan] access to "
        f"[green]{rich_escape(result.path)}[/green]{scope}.",
        soft_wrap=True,
    )
    _print_permission_roots(result.readable_roots, result.writable_roots, profile=profile)


@permissions_app.command("revoke-path")
def permissions_revoke_path(
    path: Annotated[str, typer.Argument(help="Directory path to revoke from the sandbox.")],
    mode: Annotated[
        str,
        typer.Option(
            "--mode",
            help="Access mode to revoke: 'ro', 'rw', or 'all'.",
        ),
    ] = "all",
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            help="Optional custom permission profile name to update instead of global extra roots.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON output to stdout.",
        ),
    ] = False,
) -> None:
    """Revoke previously granted sandbox access to a directory."""
    normalized_mode = mode.strip().lower()
    access: Literal["ro", "rw", "all"]
    if normalized_mode == "ro":
        access = "ro"
    elif normalized_mode == "rw":
        access = "rw"
    elif normalized_mode == "all":
        access = "all"
    else:
        _emit_cli_error(
            ValueError(f"Invalid --mode '{mode}'. Expected 'ro', 'rw', or 'all'."),
            json_output=json_output,
        )
        raise typer.Exit(code=1)

    try:
        updated_cfg, removed, canonical = revoke_permission_path(
            path,
            access=access,
            profile=profile,
        )
    except (ValueError, ValidationError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from None

    try:
        ro_roots, rw_roots = list_permission_paths(profile=profile, config=updated_cfg)
    except ValueError:
        ro_roots, rw_roots = [], []

    result = PermissionPathRevokeResult(
        path=str(canonical),
        removed=removed,
        profile=profile,
        readable_roots=ro_roots,
        writable_roots=rw_roots,
    )
    if json_output:
        sys.stdout.write(result.model_dump_json() + "\n")
        sys.stdout.flush()
        return

    scope = f" (profile: {rich_escape(profile)})" if profile else ""
    if removed:
        console.print(
            f"Revoked [cyan]{access}[/cyan] access for "
            f"[green]{rich_escape(result.path)}[/green]{scope}.",
            soft_wrap=True,
        )
    else:
        console.print(
            f"Path [yellow]{rich_escape(result.path)}[/yellow] was not present in "
            f"granted permissions{scope}.",
            soft_wrap=True,
        )
    _print_permission_roots(result.readable_roots, result.writable_roots, profile=profile)


@permissions_app.command("list-paths")
def permissions_list_paths(
    profile: Annotated[
        str | None,
        typer.Option(
            "--profile",
            help="Optional permission profile name to inspect instead of global extra roots.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON output to stdout.",
        ),
    ] = False,
) -> None:
    """List configured explicit sandbox readable and writable roots."""
    try:
        ro_roots, rw_roots = list_permission_paths(profile=profile)
    except (ValueError, ValidationError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from None

    result = PermissionPathListResult(
        profile=profile,
        readable_roots=ro_roots,
        writable_roots=rw_roots,
    )
    if json_output:
        sys.stdout.write(result.model_dump_json() + "\n")
        sys.stdout.flush()
        return

    _print_permission_roots(result.readable_roots, result.writable_roots, profile=profile)


@threads_app.callback(invoke_without_command=True)
def threads_command(
    ctx: typer.Context,
    include_all: Annotated[
        bool,
        typer.Option(
            "--all",
            "--archived",
            help="Include archived threads in the listing.",
        ),
    ] = False,
    query: Annotated[
        str | None,
        typer.Option(
            "--query",
            help="Filter threads by substring match on title, ID, or cwd.",
        ),
    ] = None,
    limit: Annotated[
        int,
        typer.Option(
            "--limit",
            min=1,
            help="Maximum number of threads to return.",
        ),
    ] = 50,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON output to stdout.",
        ),
    ] = False,
) -> None:
    """List saved conversation threads."""
    if ctx.invoked_subcommand is not None:
        return

    async def _list() -> list[Thread]:
        transport = InProcessTransport(CodexAppServer())
        async with AsyncCodex(transport, client_name="codex-py-cli") as client:
            return await client.thread_list(
                include_archived=include_all,
                query=query,
                limit=limit,
            )

    try:
        threads = asyncio.run(_list())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from exc

    if json_output:
        sys.stdout.write(ThreadListResult(threads=threads).model_dump_json() + "\n")
        sys.stdout.flush()
        return

    table = Table(title="Saved Threads")
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Title", style="white")
    table.add_column("Model", style="green")
    table.add_column("Updated At", style="dim")
    table.add_column("Archived", style="yellow")

    for thread in threads:
        updated = thread.updated_at.strftime("%Y-%m-%d %H:%M:%S")
        table.add_row(
            thread.id,
            rich_escape(thread.title),
            rich_escape(thread.model),
            updated,
            "yes" if thread.archived else "no",
        )

    console.print(table)


@threads_app.command("prune")
def threads_prune(
    days: Annotated[
        int | None,
        typer.Option(
            "--days",
            min=1,
            help="Prune sessions older than this many days.",
        ),
    ] = None,
    max_sessions: Annotated[
        int | None,
        typer.Option(
            "--max-sessions",
            min=1,
            help="Keep at most this many most-recent sessions.",
        ),
    ] = None,
    archived_only: Annotated[
        bool,
        typer.Option(
            "--archived-only",
            help="Only prune archived sessions.",
        ),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run",
            help="Preview which sessions would be pruned without deleting anything.",
        ),
    ] = False,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON output to stdout.",
        ),
    ] = False,
) -> None:
    """Prune old or excess saved conversation threads."""
    try:
        loaded = load_config()
    except (ValueError, ValidationError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from None

    if days is None and max_sessions is None:
        effective_days = loaded.config.session_retention_days
        effective_max = loaded.config.max_retained_sessions
    else:
        effective_days = days
        effective_max = max_sessions

    effective_archived_only = (
        True if archived_only else loaded.config.retention_archived_only
    )

    if effective_days is None and effective_max is None:
        empty_result = ThreadPruneResult(dry_run=dry_run)
        if json_output:
            sys.stdout.write(empty_result.model_dump_json() + "\n")
            sys.stdout.flush()
            return
        console.print(
            "Session retention is disabled by default (neither --days nor --max-sessions "
            "was specified and no retention limits are configured). "
            "Pass --days <N> and/or --max-sessions <N>, or configure "
            "session_retention_days / max_retained_sessions in settings."
        )
        return

    # Suppress startup auto-retention on initialize so --dry-run never deletes before pruning.
    server_config = loaded.config.model_copy(
        update={
            "session_retention_days": None,
            "max_retained_sessions": None,
        },
        deep=True,
    )

    async def _prune() -> ThreadPruneResult:
        transport = InProcessTransport(CodexAppServer(config=server_config))
        async with AsyncCodex(transport, client_name="codex-py-cli") as client:
            return await client.thread_prune(
                retention_days=effective_days,
                max_sessions=effective_max,
                archived_only=effective_archived_only,
                dry_run=dry_run,
            )

    try:
        result = asyncio.run(_prune())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from exc

    if json_output:
        sys.stdout.write(result.model_dump_json() + "\n")
        sys.stdout.flush()
        return

    count = len(result.pruned_thread_ids)
    freed = _format_bytes(result.freed_bytes)
    if result.dry_run:
        console.print(f"Dry run: {count} session(s) would be pruned (~{freed} freed).")
        if result.pruned_thread_ids:
            console.print(f"Would prune: {', '.join(result.pruned_thread_ids)}")
    else:
        console.print(f"Pruned {count} session(s) ({freed} freed).")
        if result.pruned_thread_ids:
            console.print(f"Pruned IDs: {', '.join(result.pruned_thread_ids)}")
    if result.skipped_active_ids:
        console.print(
            f"Skipped active session(s) ({len(result.skipped_active_ids)}): "
            f"{', '.join(result.skipped_active_ids)}"
        )


@app.command("review")
def review_command(
    cwd: Annotated[
        Path | None,
        typer.Option(
            "--cwd",
            help="Workspace directory to review (defaults to current working directory).",
        ),
    ] = None,
    base: Annotated[
        str | None,
        typer.Option(
            "--base",
            help="Base git ref to diff against (defaults to uncommitted workspace changes).",
        ),
    ] = None,
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help="Model provider to use ('fake', 'ollama', 'lmstudio', 'openai', ...).",
        ),
    ] = "ollama",
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Model identifier to use for the review.",
        ),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit one ProtocolEvent JSON object per line (JSONL) to stdout.",
        ),
    ] = False,
) -> None:
    """Run a read-only P1/P2 code review on current or base-ref git diff."""
    working_dir = (cwd or Path.cwd()).resolve()
    if not working_dir.exists() or not working_dir.is_dir():
        err_console.print(f"Working directory does not exist or is not a directory: {working_dir}")
        raise typer.Exit(code=2)

    try:
        loaded = load_config(cwd=working_dir)
    except (ValueError, ValidationError) as exc:
        err_console.print(f"Configuration error: {exc}")
        raise typer.Exit(code=2) from None

    allowed_providers = frozenset({"fake", *loaded.config.model_providers.keys()})
    if provider not in allowed_providers:
        supported = ", ".join(sorted(allowed_providers))
        err_console.print(
            f"Unsupported provider '{provider}'. Supported providers: {supported}."
        )
        raise typer.Exit(code=2)

    ok, diff_output = collect_git_diff(working_dir, base=base, stat_only=False)
    if not ok:
        if base is not None:
            err_console.print(f"Failed to collect git diff against '{base}': {diff_output}")
            raise typer.Exit(code=2)
        err_console.print(f"Warning: could not collect git diff ({diff_output}).")
        diff_output = ""

    review_prompt = build_review_prompt(diff_output, base=base)

    async def _decline_all(_event: ApprovalRequestedEvent) -> ApprovalDecision:
        return ApprovalDecision.DECLINE

    async def _run_review() -> tuple[int, str | None, str | None]:
        transport = InProcessTransport(CodexAppServer(config=loaded.config))
        final_response: str | None = None
        failed_error: str | None = None
        current_thread: Thread | None = None
        emitted_thread_started = False
        last_emitted_seq = 0

        def _emit_json_if_needed(event: ProtocolEvent) -> None:
            nonlocal emitted_thread_started, last_emitted_seq
            if not json_output:
                return
            if isinstance(event, ThreadStartedEvent):
                if not emitted_thread_started and event.seq > last_emitted_seq:
                    _write_jsonl_event(event)
                    emitted_thread_started = True
                    last_emitted_seq = event.seq
                return
            if not emitted_thread_started and current_thread is not None:
                ts_seq = 1 if event.seq > 1 else max(0, event.seq - 1)
                if ts_seq > last_emitted_seq:
                    _write_jsonl_event(ThreadStartedEvent(seq=ts_seq, thread=current_thread))
                    last_emitted_seq = ts_seq
                emitted_thread_started = True
            if event.seq > last_emitted_seq:
                _write_jsonl_event(event)
                last_emitted_seq = event.seq

        async def _on_event(event: ProtocolEvent) -> None:
            _emit_json_if_needed(event)

        active_turn_id: str | None = None
        try:
            async with AsyncCodex(
                transport,
                client_name="codex-py-cli",
                on_event=_on_event if json_output else None,
                approval_handler=_decline_all,
            ) as client:
                current_thread = await client.thread_start(
                    cwd=str(working_dir),
                    model=model,
                    provider=provider,
                    title="Code Review",
                    ephemeral=True,
                    approval_policy=ApprovalPolicy.NEVER,
                )
                handle = await client.turn_start(
                    current_thread.id,
                    review_prompt,
                    mode=WorkMode.REVIEW,
                )
                active_turn_id = handle.turn_id
                saw_terminal = False
                async for event in handle.stream():
                    _emit_json_if_needed(event)
                    if isinstance(event, TurnCompletedEvent):
                        final_response = event.final_response
                        saw_terminal = True
                    elif isinstance(event, TurnFailedEvent):
                        failed_error = event.error
                        saw_terminal = True

                if json_output and not emitted_thread_started:
                    _write_jsonl_event(ThreadStartedEvent(seq=1, thread=current_thread))
                    emitted_thread_started = True
                    last_emitted_seq = max(last_emitted_seq, 1)

                if not saw_terminal:
                    raise ConnectionError("Turn stream closed before completion.")
        except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
            _emit_cli_error(
                exc,
                json_output=json_output,
                thread_id=current_thread.id if current_thread is not None else None,
                turn_id=active_turn_id,
                seq=last_emitted_seq + 1 if json_output else 0,
            )
            return (1, final_response, None)

        if failed_error is not None:
            return (1, final_response, failed_error)
        return (0, final_response, None)

    try:
        exit_code, final_response, failed_error = asyncio.run(_run_review())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from exc

    if exit_code != 0:
        if not json_output and failed_error:
            err_console.print(f"Review failed: {failed_error}")
        raise typer.Exit(code=exit_code)

    if not json_output and final_response is not None:
        sys.stdout.write(final_response + "\n")
        sys.stdout.flush()


@app.command("resume")
def resume_command(
    thread_id: Annotated[str, typer.Argument(help="ID of the saved thread to resume.")],
    prompt: Annotated[
        str | None,
        typer.Argument(help="Optional follow-up prompt to execute on the resumed thread."),
    ] = None,
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit JSON/JSONL output to stdout.",
        ),
    ] = False,
) -> None:
    """Resume a saved thread and optionally run a follow-up prompt."""

    async def _decline_all(_event: ApprovalRequestedEvent) -> ApprovalDecision:
        return ApprovalDecision.DECLINE

    async def _run_resume() -> tuple[int, ThreadResumeResult | None, str | None, str | None]:
        transport = InProcessTransport(CodexAppServer())
        final_response: str | None = None
        failed_error: str | None = None
        last_emitted_seq = 0

        def _emit_json_if_needed(event: ProtocolEvent) -> None:
            nonlocal last_emitted_seq
            if not json_output:
                return
            if event.seq > last_emitted_seq:
                _write_jsonl_event(event)
                last_emitted_seq = event.seq

        async def _on_event(event: ProtocolEvent) -> None:
            _emit_json_if_needed(event)

        resumed: ThreadResumeResult | None = None
        active_turn_id: str | None = None
        try:
            async with AsyncCodex(
                transport,
                client_name="codex-py-cli",
                on_event=_on_event if (json_output and prompt is not None) else None,
                approval_handler=_decline_all,
            ) as client:
                resumed = await client.thread_resume(thread_id, include_events=True)
                if prompt is None:
                    return (0, resumed, None, None)

                handle = await client.turn_start(resumed.thread.id, prompt)
                active_turn_id = handle.turn_id
                saw_terminal = False
                async for event in handle.stream():
                    _emit_json_if_needed(event)
                    if isinstance(event, TurnCompletedEvent):
                        final_response = event.final_response
                        saw_terminal = True
                    elif isinstance(event, TurnFailedEvent):
                        failed_error = event.error
                        saw_terminal = True

                if not saw_terminal:
                    raise ConnectionError("Turn stream closed before completion.")
        except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
            _emit_cli_error(
                exc,
                json_output=json_output,
                thread_id=resumed.thread.id if resumed is not None else thread_id,
                turn_id=active_turn_id,
                seq=last_emitted_seq + 1 if json_output else 0,
            )
            return (1, resumed, final_response, None)

        if failed_error is not None:
            return (1, resumed, final_response, failed_error)
        return (0, resumed, final_response, None)

    try:
        exit_code, resumed, final_response, failed_error = asyncio.run(_run_resume())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output, thread_id=thread_id)
        raise typer.Exit(code=1) from exc

    if exit_code != 0:
        if not json_output and failed_error:
            err_console.print(f"Turn failed: {failed_error}")
        raise typer.Exit(code=exit_code)

    if prompt is None and resumed is not None:
        if json_output:
            sys.stdout.write(resumed.model_dump_json() + "\n")
            sys.stdout.flush()
        else:
            t = resumed.thread
            console.print(
                f"Resumed thread [cyan]{t.id}[/cyan] ({t.title}) | "
                f"model={t.model} | provider={t.provider} | cwd={t.cwd}"
            )
            if resumed.unknown_tool_calls:
                err_console.print(
                    f"Warning: {len(resumed.unknown_tool_calls)} interrupted tool call(s) "
                    "marked unknown."
                )
        return

    if not json_output and final_response is not None:
        sys.stdout.write(final_response + "\n")
        sys.stdout.flush()


@app.command("fork")
def fork_command(
    thread_id: Annotated[str, typer.Argument(help="ID of the source thread to fork.")],
    up_to_seq: Annotated[
        int | None,
        typer.Option(
            "--up-to-seq",
            help="Copy thread history up to and including this event sequence number.",
        ),
    ] = None,
    title: Annotated[
        str | None,
        typer.Option(
            "--title",
            help="Optional title for the forked thread.",
        ),
    ] = None,
) -> None:
    """Fork a saved thread's history into a new independent thread."""

    async def _run_fork() -> Thread:
        transport = InProcessTransport(CodexAppServer())
        async with AsyncCodex(transport, client_name="codex-py-cli") as client:
            return await client.thread_fork(
                thread_id,
                up_to_seq=up_to_seq,
                title=title,
            )

    try:
        forked = asyncio.run(_run_fork())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc)
        raise typer.Exit(code=1) from exc

    console.print(
        f"Forked thread [cyan]{thread_id}[/cyan] -> [green]{forked.id}[/green] ({forked.title})"
    )


@app.command("exec")
def exec_command(
    prompt: Annotated[str, typer.Argument(help="Prompt to execute.")],
    json_output: Annotated[
        bool,
        typer.Option(
            "--json",
            help="Emit one ProtocolEvent JSON object per line (JSONL) to stdout.",
        ),
    ] = False,
    cwd: Annotated[
        Path | None,
        typer.Option(
            "--cwd",
            help="Workspace directory for the thread (defaults to current working directory).",
        ),
    ] = None,
    provider: Annotated[
        str,
        typer.Option(
            "--provider",
            help=(
                "Model provider to use ('fake', or any provider configured in "
                "CodexConfig.model_providers such as 'ollama', 'lmstudio', 'openai')."
            ),
        ),
    ] = "fake",
    model: Annotated[
        str | None,
        typer.Option(
            "--model",
            help="Model identifier to use for this execution (defaults to config.model).",
        ),
    ] = None,
    approval_policy: Annotated[
        str,
        typer.Option(
            "--approval-policy",
            help="Approval policy for mutating tools ('on-request' or 'never').",
        ),
    ] = ApprovalPolicy.ON_REQUEST.value,
    approve_all: Annotated[
        bool,
        typer.Option(
            "--approve-all",
            help="Explicitly approve all tool approval requests in non-interactive runs.",
        ),
    ] = False,
    config_overrides: Annotated[
        list[str] | None,
        typer.Option(
            "-c",
            "--config",
            help=(
                "Repeatable TOML config override "
                '(e.g. -c model_providers.ollama.base_url="http://127.0.0.1:11434/v1").'
            ),
        ),
    ] = None,
    transport: Annotated[
        str,
        typer.Option(
            "--transport",
            help="Transport to codex-server ('stdio' or 'inprocess').",
        ),
    ] = "stdio",
    ephemeral: Annotated[
        bool,
        typer.Option(
            "--ephemeral",
            help="Run without persisting rollout files to disk.",
        ),
    ] = False,
    output_last_message: Annotated[
        Path | None,
        typer.Option(
            "-o",
            "--output-last-message",
            help="Write the final assistant message to the given file path.",
        ),
    ] = None,
) -> None:
    """Execute a single prompt non-interactively through codex-sdk and codex-server."""
    if transport not in SUPPORTED_TRANSPORTS:
        supported = ", ".join(sorted(SUPPORTED_TRANSPORTS))
        err_console.print(
            f"Unsupported transport '{transport}'. Supported transports: {supported}."
        )
        raise typer.Exit(code=2)

    try:
        parsed_approval_policy = ApprovalPolicy(approval_policy)
    except ValueError:
        supported_policies = ", ".join(p.value for p in ApprovalPolicy)
        err_console.print(
            f"Unsupported approval policy '{approval_policy}'. "
            f"Supported policies: {supported_policies}."
        )
        raise typer.Exit(code=2) from None

    working_dir = (cwd or Path.cwd()).resolve()
    if not working_dir.exists() or not working_dir.is_dir():
        err_console.print(f"Working directory does not exist or is not a directory: {working_dir}")
        raise typer.Exit(code=2)

    cli_overrides: dict[str, Any] = {}
    for expr in config_overrides or []:
        try:
            key, value = parse_toml_override(expr)
        except ValueError as exc:
            err_console.print(f"Invalid --config override '{expr}': {exc}")
            raise typer.Exit(code=2) from None
        cli_overrides[key] = value

    try:
        serialized_overrides = json.dumps(cli_overrides)
    except TypeError as exc:
        err_console.print(f"Invalid --config override value (not JSON serializable): {exc}")
        raise typer.Exit(code=2) from None

    try:
        loaded = load_config(cwd=working_dir, cli_overrides=cli_overrides or None)
    except (ValueError, ValidationError) as exc:
        err_console.print(f"Configuration error: {exc}")
        raise typer.Exit(code=2) from None

    allowed_providers = frozenset({"fake", *loaded.config.model_providers.keys()})
    if provider not in allowed_providers:
        supported = ", ".join(sorted(allowed_providers))
        err_console.print(
            f"Unsupported provider '{provider}'. Supported providers: {supported}."
        )
        raise typer.Exit(code=2)

    async def _handle_approval(_event: ApprovalRequestedEvent) -> ApprovalDecision:
        return ApprovalDecision.ACCEPT if approve_all else ApprovalDecision.DECLINE

    async def _run_exec() -> tuple[int, str | None, str | None]:
        sdk_transport: StdioTransport | InProcessTransport
        if transport == "stdio":
            subprocess_env: dict[str, str] = {
                "CODEX_PY_CWD": str(working_dir),
                "CODEX_PY_CONFIG_OVERRIDES": serialized_overrides,
            }
            sdk_transport = StdioTransport(env=subprocess_env)
        else:
            sdk_transport = InProcessTransport(CodexAppServer(config=loaded.config))

        final_response: str | None = None
        failed_error: str | None = None
        current_thread: Thread | None = None
        emitted_thread_started = False
        last_emitted_seq = 0

        def _emit_json_if_needed(event: ProtocolEvent) -> None:
            nonlocal emitted_thread_started, last_emitted_seq
            if not json_output:
                return
            if isinstance(event, ThreadStartedEvent):
                if not emitted_thread_started and event.seq > last_emitted_seq:
                    _write_jsonl_event(event)
                    emitted_thread_started = True
                    last_emitted_seq = event.seq
                return
            if not emitted_thread_started and current_thread is not None:
                ts_seq = 1 if event.seq > 1 else max(0, event.seq - 1)
                if ts_seq > last_emitted_seq:
                    _write_jsonl_event(ThreadStartedEvent(seq=ts_seq, thread=current_thread))
                    last_emitted_seq = ts_seq
                emitted_thread_started = True
            if event.seq > last_emitted_seq:
                _write_jsonl_event(event)
                last_emitted_seq = event.seq

        async def _on_event(event: ProtocolEvent) -> None:
            _emit_json_if_needed(event)

        active_turn_id: str | None = None
        try:
            async with AsyncCodex(
                sdk_transport,
                client_name="codex-py-cli",
                on_event=_on_event if json_output else None,
                approval_handler=_handle_approval,
            ) as client:
                current_thread = await client.thread_start(
                    cwd=str(working_dir),
                    model=model,
                    provider=provider,
                    ephemeral=ephemeral,
                    approval_policy=parsed_approval_policy,
                )
                handle = await client.turn_start(current_thread.id, prompt)
                active_turn_id = handle.turn_id
                saw_terminal = False

                async for event in handle.stream():
                    _emit_json_if_needed(event)

                    if isinstance(event, TurnCompletedEvent):
                        final_response = event.final_response
                        saw_terminal = True
                    elif isinstance(event, TurnFailedEvent):
                        failed_error = event.error
                        saw_terminal = True

                if json_output and not emitted_thread_started:
                    _write_jsonl_event(ThreadStartedEvent(seq=1, thread=current_thread))
                    emitted_thread_started = True
                    last_emitted_seq = max(last_emitted_seq, 1)

                if not saw_terminal:
                    raise ConnectionError("Turn stream closed before completion.")
        except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
            _emit_cli_error(
                exc,
                json_output=json_output,
                thread_id=current_thread.id if current_thread is not None else None,
                turn_id=active_turn_id,
                seq=last_emitted_seq + 1 if json_output else 0,
            )
            return (1, final_response, None)

        if failed_error is not None:
            return (1, final_response, failed_error)
        return (0, final_response, None)

    try:
        exit_code, final_response, failed_error = asyncio.run(_run_exec())
    except (RpcCallError, ConnectionError, TimeoutError, OSError) as exc:
        _emit_cli_error(exc, json_output=json_output)
        raise typer.Exit(code=1) from exc

    if exit_code != 0:
        if not json_output and failed_error:
            err_console.print(f"Turn failed: {failed_error}")
        raise typer.Exit(code=exit_code)

    if output_last_message is not None:
        output_last_message.parent.mkdir(parents=True, exist_ok=True)
        output_last_message.write_text(final_response or "", encoding="utf-8")

    if not json_output and final_response is not None:
        sys.stdout.write(final_response + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    app()
