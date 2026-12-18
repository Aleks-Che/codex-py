"""LLM provider implementations (OpenAI-compatible Chat Completions and OpenAI Responses API)."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, cast
from urllib.parse import urlparse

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
        retry_after_seconds: float | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.retryable = retryable
        self.retry_after_seconds = retry_after_seconds


class StreamIdleTimeoutError(ProviderError):
    """Raised when a model response stream produces no chunks within the idle timeout."""

    def __init__(self, timeout_seconds: float, provider_name: str = "") -> None:
        who = f" from '{provider_name}'" if provider_name else ""
        super().__init__(
            f"Stream idle timeout after {timeout_seconds:.1f}s waiting for model output{who}",
            retryable=True,
        )
        self.timeout_seconds = timeout_seconds


class ProviderStreamIncompleteError(ProviderError):
    """Raised when a model stream terminates without a valid completion signal."""

    def __init__(
        self,
        message: str,
        *,
        provider_name: str = "",
        partial_text: str = "",
        reason: str | None = None,
        retryable: bool = True,
    ) -> None:
        super().__init__(message, retryable=retryable)
        self.provider_name = provider_name
        self.partial_text = partial_text
        self.reason = reason


def is_retryable_stream_error(exc: BaseException) -> bool:
    """Return True if ``exc`` is a transient stream/connection/timeout error safe to retry."""
    if isinstance(exc, StreamIdleTimeoutError):
        return True
    if isinstance(exc, ProviderError):
        return exc.retryable or (exc.status_code in _RETRYABLE_STATUS_CODES)
    return isinstance(exc, (httpx.TimeoutException, httpx.TransportError))


def _parse_retry_after(headers: httpx.Headers) -> float | None:
    raw = headers.get("retry-after")
    if not raw:
        return None
    try:
        parsed = float(raw.strip())
    except ValueError:
        return None
    if parsed <= 0.0:
        return None
    return min(parsed, 60.0)


@dataclass(slots=True)
class ProviderProbeResult:
    """Result of probing a provider endpoint and discovering available models."""

    ok: bool
    models: list[str] = field(default_factory=list)
    error: str | None = None
    latency_ms: float = 0.0
    endpoint: str = ""


def resolve_api_key(provider_cfg: ModelProviderConfig) -> str | None:
    """Resolve an API key from environment or OS keyring according to provider configuration."""
    env_key = os.environ.get(provider_cfg.api_key_env) if provider_cfg.api_key_env else None
    if env_key:
        return env_key

    try:
        stored_key = keyring.get_password(_KEYRING_SERVICE, provider_cfg.name)
    except KeyringError:
        stored_key = None

    if stored_key:
        return stored_key

    if not provider_cfg.require_api_key:
        return None

    raise ProviderError(
        f"Missing API key for provider '{provider_cfg.name}' (env: {provider_cfg.api_key_env})"
    )


def save_api_key(provider_cfg: ModelProviderConfig, api_key: str) -> None:
    """Store a provider's API key in the OS keyring under the ``codex-py`` service."""
    keyring.set_password(_KEYRING_SERVICE, provider_cfg.name, api_key)


def delete_api_key(provider_cfg: ModelProviderConfig) -> bool:
    """Delete a provider's API key from the OS keyring.

    Returns ``True`` when a key was deleted, or ``False`` if not found or keyring is unavailable.
    """
    try:
        keyring.delete_password(_KEYRING_SERVICE, provider_cfg.name)
    except KeyringError:
        return False
    return True


def has_api_key(provider_cfg: ModelProviderConfig) -> tuple[bool, str]:
    """Check whether an API key is available for ``provider_cfg``.

    Returns ``(True, "env")`` when set in the environment, ``(True, "keyring")`` when found
    in the OS keyring, or ``(False, "missing")`` otherwise.
    """
    env_key = os.environ.get(provider_cfg.api_key_env) if provider_cfg.api_key_env else None
    if env_key:
        return True, "env"

    try:
        stored_key = keyring.get_password(_KEYRING_SERVICE, provider_cfg.name)
    except KeyringError:
        stored_key = None

    if stored_key:
        return True, "keyring"

    return False, "missing"


def _resolve_probe_api_key(
    provider_cfg: ModelProviderConfig,
    api_key: str | None,
) -> str | None:
    if api_key is not None:
        return api_key if api_key else None

    env_key = os.environ.get(provider_cfg.api_key_env) if provider_cfg.api_key_env else None
    if env_key:
        return env_key

    try:
        stored_key = keyring.get_password(_KEYRING_SERVICE, provider_cfg.name)
    except KeyringError:
        stored_key = None

    return stored_key or None


def _extract_openai_models(payload: Any) -> list[str] | None:
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    if not isinstance(data, list):
        return None
    models = {
        item["id"].strip()
        for item in data
        if isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"].strip()
    }
    return sorted(models)


def _extract_ollama_tags(payload: Any) -> list[str] | None:
    if not isinstance(payload, dict):
        return None
    raw_models = payload.get("models")
    if not isinstance(raw_models, list):
        return None
    models = {
        item["name"].strip()
        for item in raw_models
        if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip()
    }
    return sorted(models)


def _format_probe_http_error(response: httpx.Response) -> str:
    try:
        body = response.json()
    except ValueError:
        body = None
    if isinstance(body, dict) and "error" in body:
        detail = _extract_error_message(body["error"], "")
        if detail:
            return f"HTTP {response.status_code}: {detail}"
    text = response.text.strip()
    if text:
        return f"HTTP {response.status_code}: {text[:300]}"
    return f"HTTP {response.status_code}"


async def test_provider_connection(
    provider_cfg: ModelProviderConfig,
    *,
    api_key: str | None = None,
    http_client: httpx.AsyncClient | None = None,
    timeout_seconds: float = 10.0,
) -> ProviderProbeResult:
    """Probe a provider's models endpoint and discover available model IDs.

    First queries ``GET {base_url}/models`` (OpenAI-compatible). If that returns HTTP 404 or an
    empty list, attempts ``GET {scheme}://{netloc}/api/tags`` (Ollama format). Never raises
    uncaught exceptions.
    """
    start = time.perf_counter()

    def _elapsed_ms() -> float:
        return round((time.perf_counter() - start) * 1000.0, 2)

    base_url = provider_cfg.base_url.strip()
    if not base_url:
        return ProviderProbeResult(
            ok=False,
            models=[],
            error="Provider base_url is empty",
            latency_ms=_elapsed_ms(),
            endpoint="",
        )

    models_url = f"{base_url.rstrip('/')}/models"
    resolved_key = _resolve_probe_api_key(provider_cfg, api_key)
    headers = dict(provider_cfg.default_headers)
    headers.setdefault("Accept", "application/json")
    if resolved_key:
        headers["Authorization"] = f"Bearer {resolved_key}"

    parsed_url = urlparse(base_url)
    tags_url = (
        f"{parsed_url.scheme}://{parsed_url.netloc}/api/tags"
        if parsed_url.scheme and parsed_url.netloc
        else ""
    )

    owned_client: httpx.AsyncClient | None = None
    client = http_client
    if client is None:
        owned_client = httpx.AsyncClient(timeout=timeout_seconds)
        client = owned_client

    try:
        try:
            response = await client.get(models_url, headers=headers, timeout=timeout_seconds)
        except Exception as exc:
            return ProviderProbeResult(
                ok=False,
                models=[],
                error=f"Connection error: {exc}",
                latency_ms=_elapsed_ms(),
                endpoint=models_url,
            )

        models_ok_empty = False
        primary_error: str | None = None

        if 200 <= response.status_code < 300:
            try:
                body = response.json()
            except ValueError as exc:
                return ProviderProbeResult(
                    ok=False,
                    models=[],
                    error=f"Invalid JSON response from '{models_url}': {exc}",
                    latency_ms=_elapsed_ms(),
                    endpoint=models_url,
                )

            discovered = _extract_openai_models(body)
            if discovered:
                return ProviderProbeResult(
                    ok=True,
                    models=discovered,
                    error=None,
                    latency_ms=_elapsed_ms(),
                    endpoint=models_url,
                )
            if discovered is not None:
                models_ok_empty = True
            else:
                ollama_inline = _extract_ollama_tags(body)
                if ollama_inline is not None:
                    return ProviderProbeResult(
                        ok=True,
                        models=ollama_inline,
                        error=None,
                        latency_ms=_elapsed_ms(),
                        endpoint=models_url,
                    )
                primary_error = f"Unexpected model list format from '{models_url}'"
        elif response.status_code == 404:
            primary_error = _format_probe_http_error(response)
        else:
            return ProviderProbeResult(
                ok=False,
                models=[],
                error=_format_probe_http_error(response),
                latency_ms=_elapsed_ms(),
                endpoint=models_url,
            )

        if tags_url and tags_url != models_url:
            try:
                tags_resp = await client.get(tags_url, headers=headers, timeout=timeout_seconds)
                if 200 <= tags_resp.status_code < 300:
                    tags_body = tags_resp.json()
                    tag_models = _extract_ollama_tags(tags_body)
                    if tag_models is not None:
                        return ProviderProbeResult(
                            ok=True,
                            models=tag_models,
                            error=None,
                            latency_ms=_elapsed_ms(),
                            endpoint=tags_url,
                        )
            except Exception:
                pass

        if models_ok_empty:
            return ProviderProbeResult(
                ok=True,
                models=[],
                error=None,
                latency_ms=_elapsed_ms(),
                endpoint=models_url,
            )

        return ProviderProbeResult(
            ok=False,
            models=[],
            error=primary_error or f"Failed to probe '{models_url}'",
            latency_ms=_elapsed_ms(),
            endpoint=models_url,
        )
    except Exception as exc:
        return ProviderProbeResult(
            ok=False,
            models=[],
            error=str(exc),
            latency_ms=_elapsed_ms(),
            endpoint=models_url,
        )
    finally:
        if owned_client is not None:
            await owned_client.aclose()


# Prevent pytest from misidentifying this public helper as a test function when imported.
cast(Any, test_provider_connection).__test__ = False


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


def _sanitize_tool_call_pairs(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ensure every ``role: tool`` has a matching preceding ``assistant.tool_calls`` and vice versa.

    Protects strict APIs (OpenAI, MiniMax, Anthropic-compatible) against HTTP 400 errors after
    interrupts, restarts, JSONL replay, or context compaction.
    """
    sanitized: list[dict[str, Any]] = []
    pending_calls: dict[str, str] = {}  # tool_call_id -> function_name

    def _flush_unanswered() -> None:
        if not pending_calls:
            return
        for tc_id, fn_name in list(pending_calls.items()):
            sanitized.append(
                {
                    "role": "tool",
                    "tool_call_id": tc_id,
                    "name": fn_name,
                    "content": "[Tool execution was interrupted before completion.]",
                }
            )
        pending_calls.clear()

    for idx, msg in enumerate(messages):
        role = str(msg.get("role", "user"))
        if role == "tool":
            tc_id = str(msg.get("tool_call_id") or "")
            fn_name = str(msg.get("name") or "tool")
            if tc_id and tc_id in pending_calls:
                pending_calls.pop(tc_id)
                sanitized.append(dict(msg))
            else:
                _flush_unanswered()
                effective_id = tc_id or f"call_replayed_{idx}"
                sanitized.append(
                    {
                        "role": "assistant",
                        "content": "",
                        "tool_calls": [
                            {
                                "id": effective_id,
                                "type": "function",
                                "function": {"name": fn_name, "arguments": "{}"},
                            }
                        ],
                    }
                )
                repaired = dict(msg)
                repaired["tool_call_id"] = effective_id
                sanitized.append(repaired)
            continue

        _flush_unanswered()

        if role == "assistant" and msg.get("tool_calls"):
            wire_calls: list[dict[str, Any]] = []
            for tc_idx, tc in enumerate(msg["tool_calls"]):
                if tc.get("type") == "function" and isinstance(tc.get("function"), dict):
                    call_id = str(tc.get("id") or f"call_{idx}_{tc_idx}")
                    fn_name = str(tc["function"].get("name") or "tool")
                    wire_calls.append(
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {
                                "name": fn_name,
                                "arguments": str(tc["function"].get("arguments", "{}")),
                            },
                        }
                    )
                else:
                    call_id = str(tc.get("id") or f"call_{idx}_{tc_idx}")
                    fn_name = str(tc.get("name") or "tool")
                    args = tc.get("arguments", {})
                    args_str = args if isinstance(args, str) else json.dumps(args)
                    wire_calls.append(
                        {
                            "id": call_id,
                            "type": "function",
                            "function": {"name": fn_name, "arguments": args_str},
                        }
                    )
                pending_calls[call_id] = fn_name
            sanitized.append(
                {
                    "role": "assistant",
                    "content": msg.get("content") or "",
                    "tool_calls": wire_calls,
                }
            )
        else:
            sanitized.append(dict(msg))

    _flush_unanswered()
    return sanitized


def _format_chat_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return _sanitize_tool_call_pairs(messages)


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
    normalized = _sanitize_tool_call_pairs(messages)
    items: list[dict[str, Any]] = []
    for msg in normalized:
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
    stream_idle_timeout_seconds: float | None = None,
    url: str,
    headers: dict[str, str],
    payload: dict[str, Any],
    max_retries: int,
    base_delay: float,
) -> AsyncIterator[httpx.Response]:
    """Open an SSE POST stream, retrying ONLY pre-stream transport or retryable HTTP errors."""
    owned_client: httpx.AsyncClient | None = None
    client = http_client
    read_timeout = (
        stream_idle_timeout_seconds
        if stream_idle_timeout_seconds is not None and stream_idle_timeout_seconds > 0.0
        else timeout_seconds
    )
    if client is None:
        owned_client = httpx.AsyncClient(
            timeout=httpx.Timeout(
                connect=timeout_seconds,
                read=read_timeout,
                write=timeout_seconds,
                pool=timeout_seconds,
            )
        )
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
                retry_after = _parse_retry_after(response.headers)
                try:
                    raw_body = await response.aread()
                finally:
                    await stream_cm.__aexit__(None, None, None)

                body_text = raw_body.decode("utf-8", errors="replace").strip()
                is_retryable = response.status_code in _RETRYABLE_STATUS_CODES
                if is_retryable and attempt < attempts - 1:
                    delay = (
                        retry_after
                        if retry_after is not None
                        else base_delay * (2**attempt)
                    )
                    await asyncio.sleep(delay)
                    continue

                detail = f": {body_text[:500]}" if body_text else ""
                raise ProviderError(
                    f"Provider HTTP {response.status_code} from '{url}'{detail}",
                    status_code=response.status_code,
                    retryable=is_retryable,
                    retry_after_seconds=retry_after,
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
        model_cfg = self._config.find_model(model)
        allow_reasoning = (
            model_cfg.reasoning_supported if model_cfg is not None else self.capabilities.reasoning
        )
        if allow_reasoning and reasoning_effort:
            payload["reasoning_effort"] = reasoning_effort

        url = f"{self._config.base_url.rstrip('/')}/chat/completions"

        tool_call_accum: dict[int, dict[str, Any]] = {}
        final_usage: TokenUsage | None = None
        finish_reason: str | None = None
        emitted_output = False
        partial_text_parts: list[str] = []
        saw_done = False

        async with _open_sse_stream_with_retry(
            http_client=self._http_client,
            timeout_seconds=self._config.timeout_seconds,
            stream_idle_timeout_seconds=self._config.stream_idle_timeout_seconds,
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
                        saw_done = True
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
                            emitted_output = True
                            if text_delta:
                                partial_text_parts.append(str(text_delta))
                            yield ModelChunk(
                                text_delta=str(text_delta) if text_delta else "",
                                reasoning_delta=str(reasoning_delta) if reasoning_delta else "",
                            )

                        delta_tool_calls = delta.get("tool_calls")
                        if isinstance(delta_tool_calls, list) and delta_tool_calls:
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
                            # Emit a lightweight heartbeat chunk so streaming large tool-call
                            # payloads resets the per-chunk idle watchdog without marking output.
                            if not (text_delta or reasoning_delta):
                                yield ModelChunk(is_heartbeat=True)

                    if choice.get("finish_reason") is not None:
                        finish_reason = str(choice["finish_reason"])
            except httpx.TimeoutException as exc:
                raise StreamIdleTimeoutError(
                    self._config.stream_idle_timeout_seconds,
                    self.name,
                ) from exc
            except httpx.TransportError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=not emitted_output,
                ) from exc
            except httpx.HTTPError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=False,
                ) from exc

        partial_text = "".join(partial_text_parts)
        if not saw_done and finish_reason is None:
            raise ProviderStreamIncompleteError(
                f"Stream from '{self.name}' closed prematurely without finish_reason or [DONE]",
                provider_name=self.name,
                partial_text=partial_text,
                reason="premature_eof",
                retryable=True,
            )

        if tool_call_accum and finish_reason is None:
            raise ProviderStreamIncompleteError(
                f"Stream from '{self.name}' ended with incomplete tool call(s) and no "
                "finish_reason",
                provider_name=self.name,
                partial_text=partial_text,
                reason="incomplete_tool_calls",
                retryable=True,
            )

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
        if finalized_tool_calls or final_usage is not None or finish_reason is not None or saw_done:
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
        model_cfg = self._config.find_model(model)
        allow_reasoning = (
            model_cfg.reasoning_supported if model_cfg is not None else self.capabilities.reasoning
        )
        if allow_reasoning and reasoning_effort:
            payload["reasoning"] = {"effort": reasoning_effort}

        url = f"{self._config.base_url.rstrip('/')}/responses"

        tool_calls: list[dict[str, Any]] = []
        partial_text_parts: list[str] = []
        completed_emitted = False
        emitted_output = False

        async with _open_sse_stream_with_retry(
            http_client=self._http_client,
            timeout_seconds=self._config.timeout_seconds,
            stream_idle_timeout_seconds=self._config.stream_idle_timeout_seconds,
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
                            delta_str = str(delta)
                            emitted_output = True
                            partial_text_parts.append(delta_str)
                            yield ModelChunk(text_delta=delta_str)

                    elif event_type == "response.reasoning_summary_text.delta":
                        delta = event_data.get("delta")
                        if delta:
                            emitted_output = True
                            yield ModelChunk(reasoning_delta=str(delta))

                    elif event_type == "response.function_call_arguments.delta":
                        # Keep the idle watchdog alive while streaming large tool arguments
                        # without marking semantic output for failover.
                        yield ModelChunk(is_heartbeat=True)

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

                    elif event_type == "response.incomplete":
                        resp_obj = event_data.get("response")
                        incomplete_details = (
                            resp_obj.get("incomplete_details")
                            if isinstance(resp_obj, dict)
                            else None
                        )
                        if incomplete_details is None:
                            incomplete_details = event_data.get("incomplete_details")
                        reason: str | None = None
                        if isinstance(incomplete_details, dict):
                            raw_reason = incomplete_details.get("reason")
                            if isinstance(raw_reason, str) and raw_reason.strip():
                                reason = raw_reason.strip()
                        elif isinstance(incomplete_details, str) and incomplete_details.strip():
                            reason = incomplete_details.strip()
                        detail = f" ({reason})" if reason else ""
                        raise ProviderStreamIncompleteError(
                            f"Responses API stream from '{self.name}' ended incomplete{detail}",
                            provider_name=self.name,
                            partial_text="".join(partial_text_parts),
                            reason=reason or "incomplete",
                            retryable=False,
                        )

                    elif event_type == "response.completed":
                        resp_obj = event_data.get("response")
                        if isinstance(resp_obj, dict) and resp_obj.get("status") == "incomplete":
                            incomplete_details = resp_obj.get("incomplete_details")
                            reason = None
                            if isinstance(incomplete_details, dict):
                                raw_reason = incomplete_details.get("reason")
                                if isinstance(raw_reason, str) and raw_reason.strip():
                                    reason = raw_reason.strip()
                            detail = f" ({reason})" if reason else ""
                            raise ProviderStreamIncompleteError(
                                f"Responses API stream from '{self.name}' ended incomplete{detail}",
                                provider_name=self.name,
                                partial_text="".join(partial_text_parts),
                                reason=reason or "incomplete",
                                retryable=False,
                            )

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
            except httpx.TimeoutException as exc:
                raise StreamIdleTimeoutError(
                    self._config.stream_idle_timeout_seconds,
                    self.name,
                ) from exc
            except httpx.TransportError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=not emitted_output,
                ) from exc
            except httpx.HTTPError as exc:
                raise ProviderError(
                    f"Mid-stream error from '{self.name}': {exc}",
                    retryable=False,
                ) from exc

        if not completed_emitted:
            raise ProviderStreamIncompleteError(
                f"Stream from '{self.name}' closed prematurely before response.completed",
                provider_name=self.name,
                partial_text="".join(partial_text_parts),
                reason="premature_eof",
                retryable=True,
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
