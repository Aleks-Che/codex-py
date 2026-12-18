"""Unit tests for Wave 1 protocol fixes (strict JSON-RPC 2.0, R9, R10, F1)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from codex_protocol import (
    JSONRPC_INTERNAL_ERROR,
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_METHOD_NOT_FOUND,
    JSONRPC_PARSE_ERROR,
    JSONRPC_VERSION,
    ApprovalPolicy,
    ContextCompactionItem,
    ProtocolEvent,
    ReasoningEffort,
    RpcEnvelopeError,
    RpcError,
    RpcNotification,
    RpcRequest,
    RpcResponse,
    TextInput,
    Thread,
    ThreadItem,
    ThreadMetadataUpdatedEvent,
    TurnStartParams,
    parse_rpc_envelope,
    parse_rpc_notification,
    parse_rpc_request,
    parse_rpc_response,
)


def test_jsonrpc_standard_error_constants() -> None:
    assert JSONRPC_VERSION == "2.0"
    assert JSONRPC_PARSE_ERROR == -32700
    assert JSONRPC_INVALID_REQUEST == -32600
    assert JSONRPC_METHOD_NOT_FOUND == -32601
    assert JSONRPC_INVALID_PARAMS == -32602
    assert JSONRPC_INTERNAL_ERROR == -32603


def test_rpc_models_emit_jsonrpc_2_0_and_strict_response_shapes() -> None:
    req = RpcRequest(id="c_1", method="initialize", params={"x": 1})
    assert req.jsonrpc == "2.0"
    assert json.loads(req.model_dump_json()) == {
        "jsonrpc": "2.0",
        "id": "c_1",
        "method": "initialize",
        "params": {"x": 1},
    }

    notif = RpcNotification(method="initialized")
    assert notif.jsonrpc == "2.0"
    assert json.loads(notif.model_dump_json()) == {
        "jsonrpc": "2.0",
        "method": "initialized",
        "params": {},
    }

    # Success response with dict result: omits "error"
    resp_ok = RpcResponse(id="c_1", result={"status": "ok"})
    assert resp_ok.jsonrpc == "2.0"
    assert not resp_ok.is_error
    assert resp_ok.model_dump() == {
        "jsonrpc": "2.0",
        "id": "c_1",
        "result": {"status": "ok"},
    }
    assert json.loads(resp_ok.model_dump_json(exclude_none=True)) == {
        "jsonrpc": "2.0",
        "id": "c_1",
        "result": {"status": "ok"},
    }

    # Success response with result=None: MUST retain "result": null even with exclude_none=True
    resp_null = RpcResponse(id=42, result=None)
    assert not resp_null.is_error
    for serialized in (
        resp_null.model_dump(),
        resp_null.model_dump(exclude_none=True),
        json.loads(resp_null.model_dump_json()),
        json.loads(resp_null.model_dump_json(exclude_none=True)),
        resp_null.model_dump_rpc(),
        json.loads(resp_null.model_dump_rpc_json()),
    ):
        assert serialized == {"jsonrpc": "2.0", "id": 42, "result": None}
        assert "result" in serialized
        assert "error" not in serialized

    # Error response: omits "result", includes "error"
    resp_err = RpcResponse(
        id="c_2",
        error=RpcError(code=JSONRPC_METHOD_NOT_FOUND, message="Method not found"),
    )
    assert resp_err.is_error
    assert "result" not in resp_err.model_dump()
    assert json.loads(resp_err.model_dump_json(exclude_none=True)) == {
        "jsonrpc": "2.0",
        "id": "c_2",
        "error": {"code": -32601, "message": "Method not found"},
    }
    assert resp_err.model_dump_rpc() == {
        "jsonrpc": "2.0",
        "id": "c_2",
        "error": {"code": -32601, "message": "Method not found"},
    }

    # Error response with data preserves data
    resp_err_data = RpcResponse(
        id="c_3",
        error=RpcError(code=JSONRPC_INVALID_PARAMS, message="Bad params", data={"field": "cwd"}),
    )
    assert resp_err_data.model_dump_rpc() == {
        "jsonrpc": "2.0",
        "id": "c_3",
        "error": {"code": -32602, "message": "Bad params", "data": {"field": "cwd"}},
    }


def test_rpc_response_rejects_both_result_and_error() -> None:
    err = RpcError(code=JSONRPC_INTERNAL_ERROR, message="boom")
    with pytest.raises(ValidationError):
        RpcResponse(id="c_1", result={"ok": True}, error=err)

    with pytest.raises(ValidationError):
        RpcResponse(id="c_1", result=None, error=err)

    with pytest.raises(ValidationError):
        RpcResponse.model_validate(
            {
                "jsonrpc": "2.0",
                "id": "c_1",
                "result": {"ok": True},
                "error": {"code": -32603, "message": "boom"},
            }
        )


def test_rpc_models_reject_bool_ids_and_codes() -> None:
    with pytest.raises(ValidationError):
        RpcRequest(id=True, method="ping")
    with pytest.raises(ValidationError):
        RpcResponse(id=False, result=None)
    with pytest.raises(ValidationError):
        RpcError(code=True, message="bad")


def test_parse_rpc_envelope_valid_round_trips() -> None:
    req = RpcRequest(id="c_1", method="thread/list", params={"limit": 10})
    parsed_req = parse_rpc_envelope(req.model_dump_json())
    assert isinstance(parsed_req, RpcRequest)
    assert parsed_req == req

    # Omitted params defaults to {}
    parsed_req_no_params = parse_rpc_envelope('{"jsonrpc":"2.0","id":7,"method":"ping"}')
    assert isinstance(parsed_req_no_params, RpcRequest)
    assert parsed_req_no_params.id == 7
    assert parsed_req_no_params.params == {}

    notif = RpcNotification(method="initialized")
    parsed_notif = parse_rpc_envelope(notif.model_dump_json().encode("utf-8"))
    assert isinstance(parsed_notif, RpcNotification)
    assert parsed_notif == notif

    # Valid response with result: null
    resp_null = RpcResponse(id="c_2", result=None)
    parsed_resp_null = parse_rpc_envelope(resp_null.model_dump_json(exclude_none=True))
    assert isinstance(parsed_resp_null, RpcResponse)
    assert parsed_resp_null.id == "c_2"
    assert parsed_resp_null.result is None
    assert parsed_resp_null.error is None

    # Valid error response
    resp_err = RpcResponse(
        id="c_3",
        error=RpcError(code=JSONRPC_INVALID_PARAMS, message="invalid", data={"k": "v"}),
    )
    parsed_resp_err = parse_rpc_envelope(resp_err.model_dump_json(exclude_none=True))
    assert isinstance(parsed_resp_err, RpcResponse)
    assert parsed_resp_err.is_error
    assert parsed_resp_err.error is not None
    assert parsed_resp_err.error.code == JSONRPC_INVALID_PARAMS
    assert parsed_resp_err.error.data == {"k": "v"}


@pytest.mark.parametrize(
    "raw",
    [
        "{not valid json",
        b"\xff\xfe\xfd",
        "",
    ],
)
def test_parse_rpc_envelope_parse_errors(raw: str | bytes) -> None:
    with pytest.raises(RpcEnvelopeError) as exc_info:
        parse_rpc_envelope(raw)
    err = exc_info.value
    assert err.code == JSONRPC_PARSE_ERROR
    assert err.request_id is None
    wire = json.loads(err.to_error_json())
    assert wire["jsonrpc"] == "2.0"
    assert wire["id"] is None
    assert wire["error"]["code"] == -32700


@pytest.mark.parametrize(
    ("payload", "expected_id"),
    [
        # Non-object JSON values
        ("[]", None),
        ("123", None),
        ('"hello"', None),
        ("null", None),
        # Missing jsonrpc
        ({"id": "c_1", "method": "ping", "params": {}}, "c_1"),
        ({"id": "c_1", "result": {}}, "c_1"),
        ({"method": "initialized"}, None),
        # Wrong jsonrpc version
        ({"jsonrpc": "1.0", "id": "c_1", "method": "ping"}, "c_1"),
        ({"jsonrpc": 2.0, "id": "c_1", "method": "ping"}, "c_1"),
        ({"jsonrpc": None, "id": "c_1", "method": "ping"}, "c_1"),
        # Request/notification errors
        ({"jsonrpc": "2.0", "id": "c_1", "method": ""}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "method": 123}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "method": "ping", "params": [1, 2]}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "method": "ping", "params": None}, "c_1"),
        ({"jsonrpc": "2.0", "id": None, "method": "ping"}, None),
        ({"jsonrpc": "2.0", "id": True, "method": "ping"}, None),
        ({"jsonrpc": "2.0", "id": "c_1", "method": "ping", "result": {}}, "c_1"),
        ({"jsonrpc": "2.0", "method": "notify", "params": "bad"}, None),
        # Response errors: both result and error
        (
            {
                "jsonrpc": "2.0",
                "id": "c_1",
                "result": {"ok": True},
                "error": {"code": -32603, "message": "err"},
            },
            "c_1",
        ),
        (
            {
                "jsonrpc": "2.0",
                "id": "c_1",
                "result": None,
                "error": {"code": -32603, "message": "err"},
            },
            "c_1",
        ),
        (
            {
                "jsonrpc": "2.0",
                "id": "c_1",
                "result": {"ok": True},
                "error": None,
            },
            "c_1",
        ),
        # Response errors: neither result nor error
        ({"jsonrpc": "2.0", "id": "c_1"}, "c_1"),
        # Response errors: bad error object / bad id
        ({"jsonrpc": "2.0", "id": "c_1", "error": None}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "error": {"code": "-32600", "message": "bad"}}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "error": {"code": True, "message": "bad"}}, "c_1"),
        ({"jsonrpc": "2.0", "id": "c_1", "error": {"code": -32600, "message": 123}}, "c_1"),
        ({"jsonrpc": "2.0", "id": None, "result": {}}, None),
        ({"jsonrpc": "2.0", "id": False, "result": {}}, None),
        ({"jsonrpc": "2.0"}, None),
    ],
)
def test_parse_rpc_envelope_invalid_requests(
    payload: str | dict[str, Any],
    expected_id: int | str | None,
) -> None:
    with pytest.raises(RpcEnvelopeError) as exc_info:
        parse_rpc_envelope(payload)
    assert exc_info.value.code == JSONRPC_INVALID_REQUEST
    assert exc_info.value.request_id == expected_id


def test_specific_rpc_parsers() -> None:
    req_json = '{"jsonrpc":"2.0","id":"c_1","method":"ping"}'
    notif_json = '{"jsonrpc":"2.0","method":"initialized"}'
    resp_json = '{"jsonrpc":"2.0","id":"c_1","result":null}'

    assert isinstance(parse_rpc_request(req_json), RpcRequest)
    assert isinstance(parse_rpc_notification(notif_json), RpcNotification)
    assert isinstance(parse_rpc_response(resp_json), RpcResponse)

    with pytest.raises(RpcEnvelopeError) as exc1:
        parse_rpc_request(notif_json)
    assert exc1.value.code == JSONRPC_INVALID_REQUEST

    with pytest.raises(RpcEnvelopeError) as exc2:
        parse_rpc_notification(req_json)
    assert exc2.value.code == JSONRPC_INVALID_REQUEST

    with pytest.raises(RpcEnvelopeError) as exc3:
        parse_rpc_response(req_json)
    assert exc3.value.code == JSONRPC_INVALID_REQUEST


def test_thread_metadata_updated_event_round_trip() -> None:
    thread = Thread(
        id="thr_abc123",
        title="Renamed thread",
        cwd="/workspace",
        model="gpt-5",
        provider="openai",
        reasoning_effort=ReasoningEffort.HIGH,
        archived=True,
    )
    event = ThreadMetadataUpdatedEvent(seq=5, thread=thread)
    assert event.type == "thread.metadataUpdated"

    raw_json = event.model_dump_json()
    adapter: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)
    restored = adapter.validate_json(raw_json)
    assert isinstance(restored, ThreadMetadataUpdatedEvent)
    assert restored.seq == 5
    assert restored.thread.id == "thr_abc123"
    assert restored.thread.title == "Renamed thread"
    assert restored.thread.model == "gpt-5"
    assert restored.thread.provider == "openai"
    assert restored.thread.reasoning_effort is ReasoningEffort.HIGH
    assert restored.thread.archived is True


def test_context_compaction_item_snapshot_messages() -> None:
    # Default None for backward compatibility with legacy rollouts
    legacy = ContextCompactionItem(summary="compact", tokens_before=1000, tokens_after=200)
    assert legacy.snapshot_messages is None

    snapshot = [
        {"role": "user", "content": "Original goal"},
        {"role": "user", "content": "Compaction summary: completed step 1"},
    ]
    item = ContextCompactionItem(
        summary="completed step 1",
        tokens_before=4000,
        tokens_after=350,
        snapshot_messages=snapshot,
    )
    adapter: TypeAdapter[ThreadItem] = TypeAdapter(ThreadItem)
    restored = adapter.validate_json(item.model_dump_json())
    assert isinstance(restored, ContextCompactionItem)
    assert restored.snapshot_messages == snapshot


def test_turn_start_params_supports_model_provider_and_approval_policy() -> None:
    default_params = TurnStartParams(
        thread_id="thr_1",
        input=[TextInput(text="hello")],
    )
    assert default_params.model is None
    assert default_params.provider is None
    assert default_params.approval_policy is None

    explicit_params = TurnStartParams(
        thread_id="thr_1",
        input=[TextInput(text="hello")],
        model="gpt-5",
        provider="openai",
        approval_policy=ApprovalPolicy.ON_REQUEST,
    )
    assert explicit_params.model == "gpt-5"
    assert explicit_params.provider == "openai"
    assert explicit_params.approval_policy is ApprovalPolicy.ON_REQUEST
