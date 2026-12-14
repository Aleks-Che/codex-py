"""Standalone CLI entry point for codex-py."""

from __future__ import annotations

import asyncio
import json
import platform
import sys
from pathlib import Path
from typing import Annotated, Any

import typer
from pydantic import ValidationError
from rich.console import Console
from rich.table import Table

from codex_core import get_codex_home, load_config, parse_toml_override
from codex_protocol import (
    PROTOCOL_VERSION,
    ApprovalDecision,
    ApprovalPolicy,
    ApprovalRequestedEvent,
    ProtocolEvent,
    Thread,
    ThreadStartedEvent,
    TurnCompletedEvent,
    TurnFailedEvent,
)
from codex_sdk import AsyncCodex, InProcessTransport, RpcCallError, StdioTransport
from codex_server import CodexAppServer, run_stdio_server

app = typer.Typer(
    name="codex-py",
    help="Cross-platform Python clone of OpenAI Codex (CLI / SDK / App Server).",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)

SUPPORTED_TRANSPORTS: frozenset[str] = frozenset({"stdio", "inprocess"})


def _write_jsonl_event(event: ProtocolEvent) -> None:
    """Write a single strict JSONL ProtocolEvent line directly to stdout."""
    sys.stdout.write(event.model_dump_json() + "\n")
    sys.stdout.flush()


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

    server_name, proto_ver = asyncio.run(_check_handshake())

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
) -> None:
    """Run the headless JSON-RPC 2.0 app-server."""
    if not stdio:
        err_console.print("Only --stdio transport is supported.")
        raise typer.Exit(code=2)

    asyncio.run(run_stdio_server(CodexAppServer()))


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

            async for event in handle.stream():
                _emit_json_if_needed(event)

                if isinstance(event, TurnCompletedEvent):
                    final_response = event.final_response
                elif isinstance(event, TurnFailedEvent):
                    failed_error = event.error

            if json_output and not emitted_thread_started:
                _write_jsonl_event(ThreadStartedEvent(seq=1, thread=current_thread))

        if failed_error is not None:
            return (1, final_response, failed_error)
        return (0, final_response, None)

    try:
        exit_code, final_response, failed_error = asyncio.run(_run_exec())
    except RpcCallError as exc:
        err_console.print(f"RPC error ({exc.code}): {exc.message}")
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
