"""Unit tests for user config persistence, keyring API keys, provider probes, and live reload."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

import httpx
import pytest
from keyring.errors import KeyringError, PasswordDeleteError

from codex_core import (
    CodexEngine,
    FakeModelProvider,
    JsonlRolloutStore,
    ModelChunk,
    ProviderProbeResult,
    delete_api_key,
    has_api_key,
    load_config,
    save_api_key,
    save_project_trust,
    save_user_config,
    test_provider_connection,
)
from codex_protocol import (
    ApprovalPolicy,
    ApprovalsReviewer,
    CodexConfig,
    ModelProviderConfig,
    ProjectTrustLevel,
    ProviderCapabilities,
    ReasoningEffort,
    SandboxMode,
    TextInput,
    TurnStatus,
    WireApi,
)


def test_save_user_config_roundtrip_custom_providers_and_preserves_trust_toml(
    tmp_path: Path,
) -> None:
    home = tmp_path / "codex_home"
    repo = tmp_path / "workspace"
    (repo / ".git").mkdir(parents=True)

    trust_path = save_project_trust(repo, ProjectTrustLevel.TRUSTED, home=home)
    original_trust_bytes = trust_path.read_bytes()

    cfg = CodexConfig(
        model="anthropic/claude-3.7-sonnet",
        model_provider="openrouter",
        model_reasoning_effort=ReasoningEffort.HIGH,
        model_context_window=200_000,
        compact_threshold_ratio=0.75,
        approval_policy=ApprovalPolicy.NEVER,
        approvals_reviewer=ApprovalsReviewer.AUTO_REVIEW,
        sandbox_mode=SandboxMode.READ_ONLY,
        max_command_output_bytes=2_097_152,
        project_doc_max_bytes=65_536,
    )
    cfg.model_providers["openrouter"] = ModelProviderConfig(
        name="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="OPENROUTER_API_KEY",
        require_api_key=True,
        timeout_seconds=90.5,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=True,
            structured_outputs=True,
            reasoning=True,
            usage=True,
            cache_usage=True,
            cancellation=True,
        ),
        default_headers={
            "HTTP-Referer": "https://codex-py.local",
            "X-Title": "codex-py",
        },
    )
    cfg.model_providers["llama-cpp"] = ModelProviderConfig(
        name="llama.cpp (local)",
        base_url="http://127.0.0.1:8080/v1",
        wire_api=WireApi.CHAT_COMPLETIONS,
        api_key_env="LLAMA_CPP_API_KEY",
        require_api_key=False,
        timeout_seconds=180.0,
        capabilities=ProviderCapabilities(
            streaming_tools=True,
            images=False,
            structured_outputs=False,
            reasoning=True,
            usage=True,
            cache_usage=False,
            cancellation=True,
        ),
        default_headers={"X-Custom Header": "val-1"},
    )
    cfg.model_providers["my.custom"] = ModelProviderConfig(
        name="Dotted Provider",
        base_url="http://127.0.0.1:9999/v1",
        wire_api=WireApi.RESPONSES,
        api_key_env="DOTTED_API_KEY",
        require_api_key=True,
    )

    saved_path = save_user_config(cfg, home=home)
    assert saved_path == (home / "config.toml").resolve()
    assert saved_path.is_file()

    # trust.toml must remain untouched byte-for-byte.
    assert trust_path.read_bytes() == original_trust_bytes

    # Generated file must be valid TOML and never contain projects or raw api_key fields.
    raw_text = saved_path.read_text(encoding="utf-8")
    parsed = tomllib.loads(raw_text)
    assert "projects" not in parsed
    assert "api_key" not in parsed
    for prov_table in parsed["model_providers"].values():
        assert "api_key" not in prov_table
        assert "api_key_env" in prov_table
        assert "require_api_key" in prov_table

    # Full load_config round-trip preserves user config AND trust decision.
    loaded = load_config(cwd=repo, home=home)
    assert loaded.trusted is True
    rcfg = loaded.config

    assert rcfg.model == "anthropic/claude-3.7-sonnet"
    assert rcfg.model_provider == "openrouter"
    assert rcfg.model_reasoning_effort == ReasoningEffort.HIGH
    assert rcfg.model_context_window == 200_000
    assert rcfg.compact_threshold_ratio == pytest.approx(0.75)
    assert rcfg.approval_policy == ApprovalPolicy.NEVER
    assert rcfg.approvals_reviewer == ApprovalsReviewer.AUTO_REVIEW
    assert rcfg.sandbox_mode == SandboxMode.READ_ONLY
    assert rcfg.max_command_output_bytes == 2_097_152
    assert rcfg.project_doc_max_bytes == 65_536

    or_cfg = rcfg.model_providers["openrouter"]
    assert or_cfg == cfg.model_providers["openrouter"]

    llama_cfg = rcfg.model_providers["llama-cpp"]
    assert llama_cfg == cfg.model_providers["llama-cpp"]

    dotted_cfg = rcfg.model_providers["my.custom"]
    assert dotted_cfg == cfg.model_providers["my.custom"]


def test_keyring_api_key_management_and_env_precedence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    store: dict[tuple[str, str], str] = {}

    def _set_password(service: str, username: str, password: str) -> None:
        store[(service, username)] = password

    def _get_password(service: str, username: str) -> str | None:
        return store.get((service, username))

    def _delete_password(service: str, username: str) -> None:
        if (service, username) not in store:
            raise PasswordDeleteError("not found")
        del store[(service, username)]

    monkeypatch.setattr("codex_core.providers.keyring.set_password", _set_password)
    monkeypatch.setattr("codex_core.providers.keyring.get_password", _get_password)
    monkeypatch.setattr("codex_core.providers.keyring.delete_password", _delete_password)

    provider_cfg = ModelProviderConfig(
        name="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        api_key_env="OPENROUTER_API_KEY",
        require_api_key=True,
    )
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)

    assert has_api_key(provider_cfg) == (False, "missing")
    assert delete_api_key(provider_cfg) is False

    save_api_key(provider_cfg, "sk-or-keyring-secret")
    assert store[("codex-py", "OpenRouter")] == "sk-or-keyring-secret"
    assert has_api_key(provider_cfg) == (True, "keyring")

    # Environment variable takes precedence over keyring.
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-env-secret")
    assert has_api_key(provider_cfg) == (True, "env")

    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert has_api_key(provider_cfg) == (True, "keyring")

    assert delete_api_key(provider_cfg) is True
    assert has_api_key(provider_cfg) == (False, "missing")
    assert delete_api_key(provider_cfg) is False

    # Graceful handling when keyring backend raises KeyringError.
    def _broken_get(service: str, username: str) -> str | None:
        raise KeyringError("backend locked")

    def _broken_delete(service: str, username: str) -> None:
        raise KeyringError("backend locked")

    monkeypatch.setattr("codex_core.providers.keyring.get_password", _broken_get)
    monkeypatch.setattr("codex_core.providers.keyring.delete_password", _broken_delete)
    assert has_api_key(provider_cfg) == (False, "missing")
    assert delete_api_key(provider_cfg) is False


@pytest.mark.asyncio
async def test_provider_connection_openai_models_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cfg = ModelProviderConfig(
        name="OpenAI",
        base_url="https://api.openai.com/v1/",
        wire_api=WireApi.RESPONSES,
        api_key_env="OPENAI_API_KEY",
        require_api_key=True,
        default_headers={"X-Client": "codex-py"},
    )
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    captured: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["method"] = request.method
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        return httpx.Response(
            200,
            json={
                "object": "list",
                "data": [
                    {"id": "gpt-4o"},
                    {"id": "gpt-5-codex"},
                    {"id": "gpt-4o"},
                    {"id": "o3-mini"},
                ],
            },
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await test_provider_connection(
            cfg,
            api_key="sk-probe-123",
            http_client=client,
        )

    assert isinstance(result, ProviderProbeResult)
    assert result.ok is True
    assert result.error is None
    assert result.models == ["gpt-4o", "gpt-5-codex", "o3-mini"]
    assert result.endpoint == "https://api.openai.com/v1/models"
    assert result.latency_ms >= 0.0
    assert captured["method"] == "GET"
    assert captured["headers"]["authorization"] == "Bearer sk-probe-123"
    assert captured["headers"]["x-client"] == "codex-py"


@pytest.mark.asyncio
@pytest.mark.parametrize("models_status", [404, 200])
async def test_provider_connection_ollama_tags_fallback(
    monkeypatch: pytest.MonkeyPatch,
    models_status: int,
) -> None:
    cfg = CodexConfig().model_providers["ollama"]
    monkeypatch.delenv(cfg.api_key_env, raising=False)
    monkeypatch.setattr("codex_core.providers.keyring.get_password", lambda s, u: None)

    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        requested_urls.append(url)
        if url.endswith("/v1/models"):
            if models_status == 404:
                return httpx.Response(404, text="not found", request=request)
            return httpx.Response(200, json={"object": "list", "data": []}, request=request)
        if url == "http://127.0.0.1:11434/api/tags":
            return httpx.Response(
                200,
                json={
                    "models": [
                        {"name": "qwen2.5-coder:14b"},
                        {"name": "llama3.2:latest"},
                        {"name": "qwen2.5-coder:14b"},
                    ]
                },
                request=request,
            )
        return httpx.Response(500, text="unexpected url", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await test_provider_connection(cfg, http_client=client)

    assert requested_urls == [
        "http://127.0.0.1:11434/v1/models",
        "http://127.0.0.1:11434/api/tags",
    ]
    assert result.ok is True
    assert result.error is None
    assert result.models == ["llama3.2:latest", "qwen2.5-coder:14b"]
    assert result.endpoint == "http://127.0.0.1:11434/api/tags"


@pytest.mark.asyncio
async def test_provider_connection_http_401_unauthorized() -> None:
    cfg = CodexConfig().model_providers["openai"]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"error": {"message": "Incorrect API key provided"}},
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await test_provider_connection(cfg, api_key="sk-bad", http_client=client)

    assert result.ok is False
    assert result.models == []
    assert result.error is not None
    assert "401" in result.error
    assert "Incorrect API key provided" in result.error
    assert result.endpoint == "https://api.openai.com/v1/models"


@pytest.mark.asyncio
async def test_provider_connection_offline_connect_error() -> None:
    cfg = CodexConfig().model_providers["ollama"]

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Connection refused", request=request)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await test_provider_connection(cfg, http_client=client)

    assert result.ok is False
    assert result.models == []
    assert result.error is not None
    assert "Connection refused" in result.error
    assert result.endpoint == "http://127.0.0.1:11434/v1/models"


@pytest.mark.asyncio
async def test_engine_update_config_live_reloads_providers_without_recreating_engine(
    tmp_path: Path,
) -> None:
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    factory_calls: list[tuple[str, str, WireApi]] = []

    def provider_factory(provider_name: str, cfg: CodexConfig) -> FakeModelProvider:
        prov_cfg = cfg.model_providers[provider_name]
        factory_calls.append((provider_name, prov_cfg.base_url, prov_cfg.wire_api))
        return FakeModelProvider(
            scripted_responses=[
                [
                    ModelChunk(
                        text_delta=f"ok:{provider_name}:{prov_cfg.base_url}",
                        finish_reason="stop",
                    )
                ]
            ]
        )

    initial_cfg = CodexConfig()
    engine = CodexEngine(
        store=store,
        config=initial_cfg,
        provider_factory=provider_factory,
    )
    assert engine.config.model_providers["ollama"].base_url == "http://127.0.0.1:11434/v1"

    thread = await engine.start_thread(cwd=str(tmp_path), provider="ollama", model="qwen2.5-coder")
    turn1 = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="first turn")],
    )
    assert turn1.status == TurnStatus.COMPLETED
    assert factory_calls == [("ollama", "http://127.0.0.1:11434/v1", WireApi.CHAT_COMPLETIONS)]

    # Live-update existing provider URL + add brand new custom provider without recreating engine.
    updated_cfg = engine.config.model_copy(deep=True)
    updated_cfg.model_providers["ollama"].base_url = "http://127.0.0.1:11435/v1"
    updated_cfg.model_providers["openrouter"] = ModelProviderConfig(
        name="OpenRouter",
        base_url="https://openrouter.ai/api/v1",
        wire_api=WireApi.RESPONSES,
        api_key_env="OPENROUTER_API_KEY",
        require_api_key=True,
    )
    updated_cfg.model_provider = "openrouter"
    updated_cfg.model = "openai/gpt-4o"

    engine.update_config(updated_cfg)
    # Mutating caller's copy afterwards must not affect engine.config.
    updated_cfg.model_providers["ollama"].base_url = "http://mutated.invalid/v1"

    assert engine.config.model_providers["ollama"].base_url == "http://127.0.0.1:11435/v1"
    assert "openrouter" in engine.config.model_providers

    # Subsequent turn on the SAME thread re-instantiates provider with updated base_url.
    turn2 = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="second turn")],
    )
    assert turn2.status == TurnStatus.COMPLETED
    assert factory_calls[-1] == ("ollama", "http://127.0.0.1:11435/v1", WireApi.CHAT_COMPLETIONS)

    # New thread picks up newly configured default custom provider + model.
    thread2 = await engine.start_thread(cwd=str(tmp_path))
    assert thread2.provider == "openrouter"
    assert thread2.model == "openai/gpt-4o"
    turn3 = await engine.run_turn(
        thread_id=thread2.id,
        inputs=[TextInput(text="third turn")],
    )
    assert turn3.status == TurnStatus.COMPLETED
    assert factory_calls[-1] == ("openrouter", "https://openrouter.ai/api/v1", WireApi.RESPONSES)


def test_engine_config_property_falls_back_to_load_config(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "home"
    cfg = CodexConfig(model="custom-disk-model", model_provider="lmstudio")
    save_user_config(cfg, home=home)
    monkeypatch.setenv("CODEX_PY_HOME", str(home))

    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(store=store)
    assert engine.config.model == "custom-disk-model"
    assert engine.config.model_provider == "lmstudio"


def test_resolve_api_key_checks_keyring_even_when_require_api_key_false(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from codex_core import resolve_api_key

    cfg = ModelProviderConfig(
        name="MiniMax",
        base_url="https://api.minimax.io/v1",
        wire_api=WireApi.RESPONSES,
        api_key_env="MINIMAX_API_KEY",
        require_api_key=False,
    )
    monkeypatch.delenv("MINIMAX_API_KEY", raising=False)
    monkeypatch.setattr(
        "codex_core.providers.keyring.get_password",
        lambda service, user: "sk-minimax-keyring" if user == "MiniMax" else None,
    )
    assert resolve_api_key(cfg) == "sk-minimax-keyring"


@pytest.mark.asyncio
async def test_turn_start_overrides_provider_and_model_on_existing_thread(
    tmp_path: Path,
) -> None:
    seen_calls: list[tuple[str, str]] = []

    class _TrackingProvider(FakeModelProvider):
        def __init__(self, provider_name: str) -> None:
            super().__init__()
            self.name = provider_name

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, object]],
            tools: list[dict[str, object]] | None = None,
            reasoning_effort: str | None = None,
        ) -> Any:
            seen_calls.append((self.name, model))
            async for chunk in super().stream(
                model=model,
                messages=messages,
                tools=tools,
                reasoning_effort=reasoning_effort,
            ):
                yield chunk

    cfg = CodexConfig()
    cfg.model_providers["MiniMax"] = ModelProviderConfig(
        name="MiniMax",
        base_url="https://api.minimax.io/v1",
        wire_api=WireApi.RESPONSES,
        require_api_key=False,
    )
    store = JsonlRolloutStore(sessions_dir=tmp_path / "sessions")
    engine = CodexEngine(
        store=store,
        config=cfg,
        provider_factory=lambda provider_name, _c: _TrackingProvider(provider_name),
    )

    # Thread originally created on old ollama provider
    thread = await engine.start_thread(
        cwd=str(tmp_path),
        provider="ollama",
        model="qwen3-coder:30b",
    )

    # User switches to MiniMax and sends a prompt on the SAME thread
    turn = await engine.run_turn(
        thread_id=thread.id,
        inputs=[TextInput(text="hello minimax")],
        provider="MiniMax",
        model="MiniMax-M3.1-Flash",
    )
    assert turn.status == TurnStatus.COMPLETED
    assert seen_calls == [("MiniMax", "MiniMax-M3.1-Flash")]
    updated = await engine.get_thread(thread.id)
    assert updated is not None
    assert updated.provider == "MiniMax"
    assert updated.model == "MiniMax-M3.1-Flash"
