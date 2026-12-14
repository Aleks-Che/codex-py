"""Standalone CLI entry point for codex-py."""

from __future__ import annotations

import asyncio
import platform
import sys
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from codex_core import get_codex_home
from codex_protocol import (
    PROTOCOL_VERSION,
    ProtocolEvent,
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

SUPPORTED_PROVIDERS: frozenset[str] = frozenset({"fake"})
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
        err_console.print("Only --stdio transport is supported in Stage 0.5.")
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
            help="Model provider to use (Stage 0.5 supports: fake).",
        ),
    ] = "fake",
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
    if provider not in SUPPORTED_PROVIDERS:
        supported = ", ".join(sorted(SUPPORTED_PROVIDERS))
        err_console.print(
            f"Unsupported provider '{provider}'. Supported providers: {supported}."
        )
        raise typer.Exit(code=2)

    if transport not in SUPPORTED_TRANSPORTS:
        supported = ", ".join(sorted(SUPPORTED_TRANSPORTS))
        err_console.print(
            f"Unsupported transport '{transport}'. Supported transports: {supported}."
        )
        raise typer.Exit(code=2)

    working_dir = (cwd or Path.cwd()).resolve()
    if not working_dir.exists() or not working_dir.is_dir():
        err_console.print(f"Working directory does not exist or is not a directory: {working_dir}")
        raise typer.Exit(code=2)

    async def _run_exec() -> tuple[int, str | None, str | None]:
        sdk_transport: StdioTransport | InProcessTransport
        if transport == "stdio":
            sdk_transport = StdioTransport()
        else:
            sdk_transport = InProcessTransport(CodexAppServer())

        final_response: str | None = None
        failed_error: str | None = None

        async with AsyncCodex(sdk_transport, client_name="codex-py-cli") as client:
            thread = await client.thread_start(
                cwd=str(working_dir),
                provider=provider,
                ephemeral=ephemeral,
            )
            handle = await client.turn_start(thread.id, prompt)

            emitted_thread_started = False
            async for event in handle.stream():
                if json_output:
                    if not emitted_thread_started:
                        if not isinstance(event, ThreadStartedEvent):
                            ts_seq = 1 if event.seq > 1 else max(0, event.seq - 1)
                            _write_jsonl_event(ThreadStartedEvent(seq=ts_seq, thread=thread))
                        emitted_thread_started = True
                    _write_jsonl_event(event)

                if isinstance(event, TurnCompletedEvent):
                    final_response = event.final_response
                elif isinstance(event, TurnFailedEvent):
                    failed_error = event.error

            if json_output and not emitted_thread_started:
                _write_jsonl_event(ThreadStartedEvent(seq=1, thread=thread))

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
