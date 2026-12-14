"""Smoke tests for SDK <-> App Server handshake and CLI commands."""

from __future__ import annotations

import pytest
from typer.testing import CliRunner

from codex_cli.main import app
from codex_protocol import PROTOCOL_VERSION
from codex_sdk import AsyncCodex, InProcessTransport, RpcCallError
from codex_server import CodexAppServer


async def test_inprocess_sdk_server_handshake() -> None:
    server = CodexAppServer()
    assert not server.initialized

    transport = InProcessTransport(server)
    async with AsyncCodex(transport, client_name="pytest") as client:
        assert server.initialized
        assert client.server_info is not None
        assert client.server_info.protocol_version == PROTOCOL_VERSION

        with pytest.raises(RpcCallError) as exc_info:
            await client.request("nonexistent/method")
        assert exc_info.value.code == -32601


def test_cli_version_and_doctor() -> None:
    runner = CliRunner()

    ver_res = runner.invoke(app, ["version"])
    assert ver_res.exit_code == 0
    assert PROTOCOL_VERSION in ver_res.stdout

    doc_res = runner.invoke(app, ["doctor"])
    assert doc_res.exit_code == 0
    assert "App Server Handshake" in doc_res.stdout
    assert "OK" in doc_res.stdout
