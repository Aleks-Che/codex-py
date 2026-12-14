"""LLM provider implementations (OpenAI-compatible Chat Completions and OpenAI Responses API)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import keyring
from keyring.errors import KeyringError

from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelChunk, ModelProvider
from codex_protocol import (
    CodexConfig,
    ModelProviderConfig,
    ProviderCapabilities,
    TokenUsage,
    WireApi,
)

_KEYRING_SERVICE = "codex-py"
_RETRYABLE_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})


class ProviderError(RuntimeError):
    """Error raised when an LLM provider request or stream fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable


def resolve_api_key(provider_cfg: ModelProviderConfig) -> str | None:
    """Resolve an API key from environment or OS keyring according to provider configuration."""
    env_key = os.environ.get(provider_cfg.api_key_env) if provider_cfg.api_key_env else None
    if env_key:
        return env_key

    if not provider_cfg.require_api_key:
        return None

    try:
        stored_key = keyring.get_password(_KEYRING_SERVICE, provider_cfg.name)
    except KeyringError:
        stored_key = None

    if stored_key:
        return stored_key

    raise ProviderError(
        f"Missing API key for provider '{provider_cfg.name}' (env: {provider_cfg.api_key_env})"
    )


async def _iter_sse_events(response: httpx.Response) -> AsyncIterator[tuple[str | None, str]]:
    """Parse an HTTP Server-Sent Events stream into ``(event_name, data)`` tuples."""
    event_name: str | None = None
    data_lines: list[str] = []

    async for line in response.aiter_lines():
        if line == "":
            if data_lines:
                yield (event_name, "\n".join(data_lines))
            event_name = None
            data_lines = []
            continue

        if line.startswith(":"):
            continue

        field, sep, value = line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]

        if field == "event":
            event_name = value
        elif field == "data":
            data_lines.append(value)

    if data_lines:
        yield (event_name, "\n".join(data_lines))


def _parse_json_arguments(raw_args: str) -> dict[str, Any]:
    """Safely parse a JSON object argument string, falling back to ``{'_raw': ...}``."""
    stripped = raw_args.strip()
    if not stripped:
        return {}
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError:
        return {"_raw": raw_args}
    if isinstance(parsed, dict):
        return parsed
    return {"_raw": raw_args}


def _extract_error_message(error_obj: Any, default: str) -> str:
    if isinstance(error_obj, dict):
        msg = error_obj.get("message")
        if isinstance(msg, str) and msg:
            return msg
        return json.dumps(error_obj)
    if isinstance(error_obj, str) and error_obj:
        return error_obj
    return default


def _build_headers(provider_cfg: ModelProviderConfig, api_key: str | None) -> dict[str, str]:
    headers = dict(provider_cfg.default_headers)
    headers.setdefault("Accept", "text/event-stream")
    headers.setdefault("Content-Type", "application/json")
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    return headers


def _format_chat_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    formatted: list[dict[str, Any]] = []
    for tool in tools:
        if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            formatted.append(tool)
        else:
            formatted.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool["name"],
                        "description": tool.get("description", ""),
                        "parameters": tool.get(
                            "parameters",
                            {"type": "object", "properties": {}},
                        ),
                    },
                }
            )
    return formatted


def _format_chat_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    formatted: list[dict[str, Any]] = []
    for msg in messages:
        if msg.get("role") == "assistant" and msg.get("tool_calls"):
            wire_calls: list[dict[str, Any]] = []
            for idx, tc in enumerate(msg["tool_calls"]):
                if tc.get("type") == "function" and isinstance(tc.get("function"), dict):
                    wire_calls.append(tc)
                else:
                    args = tc.get("arguments", {})
                    args_str = args if isinstance(args, str) else json.dumps(args)
                    wire_calls.append(
                        {
                            "id": str(tc.get("id") or f"call_{idx}"),
                            "type": "function",
                            "function": {
                                "name": str(tc.get("name", "")),
                                "arguments": args_str,
                            },
                        }
                    )
            formatted.append(
                {
                    "role": "assistant",
                    "content": msg.get("content") or "",
                    "tool_calls": wire_calls,
                }
            )
        else:
            formatted.append(dict(msg))
    return formatted


def _format_responses_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    formatted: list[dict[str, Any]] = []
    for tool in tools:
        if tool.get("type") == "function" and isinstance(tool.get("function"), dict):
            fn = tool["function"]
            formatted.append(
                {
                    "type": "function",
                    "name": fn["name"],
                    "description": fn.get("description", ""),
                    "parameters": fn.get("parameters", {"type": "object", "properties": {}}),
                }
            )
        else:
            formatted.append(
                {
                    "type": "function",
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
                }
            )
    return formatted


def _format_responses_input(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for msg in messages:
        if "type" in msg and "role" not in msg:
            items.append(dict(msg))
            continue

        role = str(msg.get("role", "user"))
        if role == "tool":
            items.append(
                {
                    "type": "function_call_output",
                    "call_id": str(msg.get("tool_call_id", "")),
                    "output": str(msg.get("content", "")),
                }
            )
            continue

        if role == "assistant":
            content = msg.get("content", "")
            tool_calls = msg.get("tool_calls") or []
            if content or not tool_calls:
                items.append({"role": "assistant", "content": content})
            for idx, tc in enumerate(tool_calls):
                if isinstance(tc.get("function"), dict):
                    fn = tc["function"]
                    name = str(fn.get("name", ""))
                    args = fn.get("arguments", "{}")
                else:
                    name = str(tc.get("name", ""))
                    args = tc.get("arguments", {})
                args_str = args if isinstance(args, str) else json.dumps(args)
                items.append(
                    {
                        "type": "function_call",
                        "call_id": str(tc.get("id") or f"call_{idx}"),
                        "name": name,
                        "arguments": args_str,
                    }
                )
            continue

        items.append({"role": role, "content": msg.get("content", "")})
    return items


@asynccontextmanager
async def _open_sse_stream_with_retry(
    *,
    http_client: httpx.AsyncClient | None,
    timeout_seconds: float,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    max_retries: int,
    base_delay: float,
) -> AsyncIterator[httpx.Response]:
    """Open an SSE POST stream, retrying ONLY pre-stream transport or retryable HTTP errors."""
    owned_client: httpx.AsyncClient | None = None
    client = http_client
    if client is None:
        owned_client = httpx.AsyncClient(timeout=timeout_seconds)
        client = owned_client

    attempts = max(0, max_retries) + 1
    try:
        for attempt in range(attempts):
            stream_cm = client.stream("POST", url, headers=headers, json=payload)
            try:
                response = await stream_cm.__aenter__()
            except httpx.TransportError as exc:
                if attempt < attempts - 1:
                    await asyncio.sleep(base_delay * (2**attempt))
                    continue
                raise ProviderError(
                    f"Connection error calling '{url}': {exc}",
                    retryable=True,
                ) from exc
            except httpx.HTTPError as exc:
                raise ProviderError(
                    f"HTTP request error calling '{url}': {exc}",
                    retryable=False,
                ) from exc

            if response.status_code >= 400:
                try:
                    raw_body = await response.aread()
                finally:
                    await stream_cm.__aexit__(None, None, None)

                body_text = raw_body.decode("utf-8", errors="replace").strip()
                is_retryable = response.status_code in _RETRYABLE_STATUS_CODES
                if is_retryable and attempt < attempts - 1:
                    await asyncio.sleep(base_delay * (2**attempt))
                    continue

                detail = f": {body_text[:500]}" if body_text else ""
                raise ProviderError(
                    f"Provider HTTP {response.status_code} from '{url}'{detail}",
                    status_code=response.status_code,
                    retryable=is_retryable,
                )

            try:
                yield response
            except BaseException:
                await stream_cm.__aexit__(*sys.exc_info())
                raise
            else:
                await stream_cm.__aexit__(None, None, None)
            return
    finally:
        if owned_client is not None:
            await owned_client.aclose()


class OpenAICompatibleProvider:
    """OpenAI Chat Completions streaming provider (Ollama, LM Studio, vLLM, OpenRouter, etc.)."""

    def __init__(
        self,
        provider_cfg: ModelProviderConfig,
        *,
        api_key: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = 2,
        retry_base_delay: float = 0.25,
    ) -> None:
        self._config = provider_cfg
        self.name: str = provider_cfg.name
        self.capabilities: ProviderCapabilities = provider_cfg.capabilities
        self._api_key = api_key
        self._http_client = http_client
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        api_key = self._api_key if self._api_key is not None else resolve_api_key(self._config)
        headers = _build_headers(self._config, api_key)

        payload: dict[str, Any] = {
            "model": model,
            "messages": _format_chat_messages(messages),
            "stream": True,
        }
        if tools:
            payload["tools"] = _format_chat_tools(tools)
        if self.capabilities.usage:
            payload["stream_options"] = {"include_usage": True}
        if self.capabilities.reasoning and reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort

        url = f"{self._config.base_url.rstrip('/')}/chat/completions"

        tool_call_accum: dict[int, dict[str, Any]] = {}
        final_usage: TokenUsage | None = None
        finish_reason: str | None = None

        async with _open_sse_stream_with_retry(
            http_client=self._http_client,
            timeout_seconds=self._config.timeout_seconds,
            url=url,
            headers=headers,
            payload=payload,
            max_retries=self._max_retries,
            base_delay=self._retry_base_delay,
        ) as response:
            try:
                async for _event_name, raw_data in _iter_sse_events(response):
                    stripped = raw_data.strip()
                    if not stripped:
                        continue
                    if stripped == "[DONE]":
                        break

                    try:
                        chunk_data = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        raise ProviderError(
                            f"Invalid JSON in SSE stream from '{self.name}': {exc}",
                            retryable=False,
                        ) from exc

                    if not isinstance(chunk_data, dict):
                        continue

                    if chunk_data.get("error"):
                        msg = _extract_error_message(
                            chunk_data["error"],
                            f"Stream error from '{self.name}'",
                        )
                        raise ProviderError(msg, retryable=False)

                    usage_data = chunk_data.get("usage")
                    if isinstance(usage_data, dict):
                        prompt_details = usage_data.get("prompt_tokens_details")
                        cached_tokens = 0
                        if isinstance(prompt_details, dict):
                            cached_tokens = int(prompt_details.get("cached_tokens") or 0)

                        completion_details = usage_data.get("completion_tokens_details")
                        reasoning_tokens = 0
                        if isinstance(completion_details, dict):
                            reasoning_tokens = int(completion_details.get("reasoning_tokens") or 0)

                        final_usage = TokenUsage(
                            input_tokens=int(usage_data.get("prompt_tokens") or 0),
                            cached_input_tokens=cached_tokens,
                            output_tokens=int(usage_data.get("completion_tokens") or 0),
                            reasoning_tokens=reasoning_tokens,
                        )

                    choices = chunk_data.get("choices")
                    if not isinstance(choices, list) or not choices:
                        continue

                    choice = choices[0]
                    if not isinstance(choice, dict):
                        continue

                    delta = choice.get("delta")
                    if isinstance(delta, dict):
                        text_delta = delta.get("content")
                        reasoning_delta = delta.get("reasoning_content")
                        if text_delta or reasoning_delta:
                            yield ModelChunk(
                                text_delta=str(text_delta) if text_delta else "",
                                reasoning_delta=str(reasoning_delta) if reasoning_delta else "",
                            )

                        delta_tool_calls = delta.get("tool_calls")
                        if isinstance(delta_tool_calls, list):
                            for tc_delta in delta_tool_calls:
                                if not isinstance(tc_delta, dict):
                                    continue
                                idx = int(tc_delta.get("index", 0))
                                entry = tool_call_accum.setdefault(
                                    idx,
                                    {"id": "", "name": "", "arguments_parts": []},
                                )
                                if tc_delta.get("id"):
                                    entry["id"] = str(tc_delta["id"])
                                fn_delta = tc_delta.get("function")
                                if isinstance(fn_delta, dict):
                                    if fn_delta.get("name"):
                                        entry["name"] += str(fn_delta["name"])
                                    if fn_delta.get("arguments"):
                                        entry["arguments_parts"].append(str(fn_delta["arguments"]))

                    if choice.get("finish_reason") is not None:
                        finish_reason = str(choice["finish_reason"])
            except httpx.HTTPError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=False,
                ) from exc

        finalized_tool_calls: list[dict[str, Any]] = []
        for idx in sorted(tool_call_accum):
            acc = tool_call_accum[idx]
            raw_args = "".join(acc["arguments_parts"])
            finalized_tool_calls.append(
                {
                    "id": acc["id"] or f"call_{idx}",
                    "name": acc["name"],
                    "arguments": _parse_json_arguments(raw_args),
                }
            )

        effective_finish = finish_reason or ("tool_calls" if finalized_tool_calls else "stop")
        if finalized_tool_calls or final_usage is not None or finish_reason is not None:
            yield ModelChunk(
                tool_calls=finalized_tool_calls,
                usage=final_usage,
                finish_reason=effective_finish,
            )


class OpenAIResponsesProvider:
    """OpenAI Responses API streaming provider."""

    def __init__(
        self,
        provider_cfg: ModelProviderConfig,
        *,
        api_key: str | None = None,
        http_client: httpx.AsyncClient | None = None,
        max_retries: int = 2,
        retry_base_delay: float = 0.25,
    ) -> None:
        self._config = provider_cfg
        self.name: str = provider_cfg.name
        self.capabilities: ProviderCapabilities = provider_cfg.capabilities
        self._api_key = api_key
        self._http_client = http_client
        self._max_retries = max_retries
        self._retry_base_delay = retry_base_delay

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        api_key = self._api_key if self._api_key is not None else resolve_api_key(self._config)
        headers = _build_headers(self._config, api_key)

        payload: dict[str, Any] = {
            "model": model,
            "input": _format_responses_input(messages),
            "stream": True,
        }
        if tools:
            payload["tools"] = _format_responses_tools(tools)
        if self.capabilities.reasoning and reasoning_effort:
            payload["reasoning"] = {"effort": reasoning_effort}

        url = f"{self._config.base_url.rstrip('/')}/responses"

        tool_calls: list[dict[str, Any]] = []
        completed_emitted = False

        async with _open_sse_stream_with_retry(
            http_client=self._http_client,
            timeout_seconds=self._config.timeout_seconds,
            url=url,
            headers=headers,
            payload=payload,
            max_retries=self._max_retries,
            base_delay=self._retry_base_delay,
        ) as response:
            try:
                async for event_name, raw_data in _iter_sse_events(response):
                    stripped = raw_data.strip()
                    if not stripped or stripped == "[DONE]":
                        continue

                    try:
                        event_data = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        raise ProviderError(
                            f"Invalid JSON in SSE stream from '{self.name}': {exc}",
                            retryable=False,
                        ) from exc

                    if not isinstance(event_data, dict):
                        continue

                    event_type = str(event_name or event_data.get("type") or "")

                    if event_type == "response.output_text.delta":
                        delta = event_data.get("delta")
                        if delta:
                            yield ModelChunk(text_delta=str(delta))

                    elif event_type == "response.reasoning_summary_text.delta":
                        delta = event_data.get("delta")
                        if delta:
                            yield ModelChunk(reasoning_delta=str(delta))

                    elif event_type == "response.output_item.done":
                        item = event_data.get("item")
                        if isinstance(item, dict) and item.get("type") == "function_call":
                            raw_args = item.get("arguments", "")
                            parsed_args = (
                                raw_args
                                if isinstance(raw_args, dict)
                                else _parse_json_arguments(str(raw_args))
                            )
                            tool_calls.append(
                                {
                                    "id": str(
                                        item.get("call_id")
                                        or item.get("id")
                                        or f"call_{len(tool_calls)}"
                                    ),
                                    "name": str(item.get("name", "")),
                                    "arguments": parsed_args,
                                }
                            )

                    elif event_type == "response.completed":
                        resp_obj = event_data.get("response")
                        usage: TokenUsage | None = None
                        if isinstance(resp_obj, dict):
                            usage_data = resp_obj.get("usage")
                            if isinstance(usage_data, dict):
                                input_details = usage_data.get("input_tokens_details")
                                cached_tokens = 0
                                if isinstance(input_details, dict):
                                    cached_tokens = int(input_details.get("cached_tokens") or 0)

                                output_details = usage_data.get("output_tokens_details")
                                reasoning_tokens = 0
                                if isinstance(output_details, dict):
                                    reasoning_tokens = int(
                                        output_details.get("reasoning_tokens") or 0
                                    )

                                usage = TokenUsage(
                                    input_tokens=int(usage_data.get("input_tokens") or 0),
                                    cached_input_tokens=cached_tokens,
                                    output_tokens=int(usage_data.get("output_tokens") or 0),
                                    reasoning_tokens=reasoning_tokens,
                                )

                        yield ModelChunk(
                            tool_calls=list(tool_calls),
                            usage=usage,
                            finish_reason="tool_calls" if tool_calls else "stop",
                        )
                        completed_emitted = True

                    elif event_type in {"response.failed", "error"}:
                        err_obj = event_data.get("error")
                        if err_obj is None and isinstance(event_data.get("response"), dict):
                            err_obj = event_data["response"].get("error")
                        msg = _extract_error_message(
                            err_obj,
                            f"Responses API error event '{event_type}' from '{self.name}'",
                        )
                        raise ProviderError(msg, retryable=False)
            except httpx.HTTPError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=False,
                ) from exc

        if not completed_emitted and tool_calls:
            yield ModelChunk(
                tool_calls=list(tool_calls),
                finish_reason="tool_calls",
            )


def create_provider(
    provider_name: str,
    config: CodexConfig,
    *,
    http_client: httpx.AsyncClient | None = None,
) -> ModelProvider:
    """Instantiate a configured ``ModelProvider`` by name."""
    if provider_name == "fake":
        return FakeModelProvider()

    provider_cfg = config.model_providers.get(provider_name)
    if provider_cfg is None:
        raise ValueError(f"Unknown model provider: '{provider_name}'")

    if provider_cfg.wire_api is WireApi.RESPONSES:
        return OpenAIResponsesProvider(provider_cfg, http_client=http_client)
    if provider_cfg.wire_api is WireApi.CHAT_COMPLETIONS:
        return OpenAICompatibleProvider(provider_cfg, http_client=http_client)

    raise ValueError(f"Unsupported wire API '{provider_cfg.wire_api}' for '{provider_name}'")
