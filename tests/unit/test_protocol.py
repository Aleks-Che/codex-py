"""Unit tests for codex-protocol models, reliability semantics, and capabilities."""

from __future__ import annotations

from pydantic import TypeAdapter

from codex_protocol import (
    PROTECTED_PROJECT_CONFIG_KEYS,
    ROLLOUT_SCHEMA_VERSION,
    AgentMessageItem,
    ApprovalDecision,
    ApprovalRequestedEvent,
    ClientDisconnectPolicy,
    CodexConfig,
    CommandExecutionItem,
    ExecutionTrustMode,
    ExternalMessage,
    InputItem,
    ItemDeltaEvent,
    ItemStatus,
    ItemStatusChangedEvent,
    ProtocolEvent,
    TextInput,
    Thread,
    ThreadItem,
    ToolExecutionStatus,
    Turn,
    TurnStatus,
    WireApi,
    make_client_request_id,
    make_server_request_id,
)


def test_thread_item_discriminated_union_roundtrip() -> None:
    adapter: TypeAdapter[ThreadItem] = TypeAdapter(ThreadItem)
    cmd = CommandExecutionItem(command="pytest -q", cwd="/repo")
    assert cmd.execution_status == ToolExecutionStatus.PLANNED
    assert cmd.tool_call_id.startswith("call_")

    parsed = adapter.validate_json(cmd.model_dump_json())
    assert isinstance(parsed, CommandExecutionItem)
    assert parsed.command == "pytest -q"
    assert parsed.tool_call_id == cmd.tool_call_id

    msg = AgentMessageItem(text="All tests pass", phase="final_answer")
    parsed_msg = adapter.validate_json(msg.model_dump_json())
    assert isinstance(parsed_msg, AgentMessageItem)
    assert parsed_msg.phase == "final_answer"


def test_input_item_and_external_message() -> None:
    adapter: TypeAdapter[InputItem] = TypeAdapter(InputItem)
    ext = ExternalMessage(tool_name="webhook", content="untrusted payload")
    parsed = adapter.validate_json(ext.model_dump_json())
    assert isinstance(parsed, ExternalMessage)
    assert parsed.tool_name == "webhook"

    txt = TextInput(text="Fix tests")
    assert adapter.validate_json(txt.model_dump_json()) == txt


def test_protocol_event_ordering_and_tool_recovery_status() -> None:
    adapter: TypeAdapter[ProtocolEvent] = TypeAdapter(ProtocolEvent)
    delta = ItemDeltaEvent(
        seq=5,
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_1",
        delta="hello ",
    )
    parsed = adapter.validate_json(delta.model_dump_json())
    assert isinstance(parsed, ItemDeltaEvent)
    assert parsed.seq == 5
    assert parsed.schema_version == ROLLOUT_SCHEMA_VERSION

    status_ev = ItemStatusChangedEvent(
        seq=6,
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_2",
        tool_call_id="call_abc",
        execution_status=ToolExecutionStatus.UNKNOWN,
    )
    parsed_status = adapter.validate_json(status_ev.model_dump_json())
    assert isinstance(parsed_status, ItemStatusChangedEvent)
    assert parsed_status.execution_status == ToolExecutionStatus.UNKNOWN

    approval = ApprovalRequestedEvent(
        seq=7,
        request_id=make_server_request_id(1),
        thread_id="thr_1",
        turn_id="turn_1",
        item_id="item_2",
        tool_call_id="call_abc",
        kind="commandExecution",
        summary="Run git commit",
    )
    parsed_app = adapter.validate_json(approval.model_dump_json())
    assert isinstance(parsed_app, ApprovalRequestedEvent)
    assert parsed_app.request_id == "s_1"
    assert make_client_request_id(1) == "c_1"
    assert ApprovalDecision.ACCEPT.value == "accept"


def test_terminal_states_and_config_capabilities() -> None:
    assert not TurnStatus.RUNNING.is_terminal
    assert TurnStatus.COMPLETED.is_terminal
    assert TurnStatus.INTERRUPTED.is_terminal
    assert not ItemStatus.IN_PROGRESS.is_terminal
    assert ItemStatus.UNKNOWN.is_terminal

    cfg = CodexConfig()
    assert cfg.execution_trust_mode == ExecutionTrustMode.TRUSTED_LOCAL_DEV
    assert cfg.client_disconnect_policy == ClientDisconnectPolicy.CANCEL
    assert cfg.model_provider == "ollama"
    assert cfg.model_providers["openai"].wire_api == WireApi.RESPONSES
    assert cfg.model_providers["openai"].capabilities.cache_usage is True
    assert cfg.model_providers["ollama"].wire_api == WireApi.CHAT_COMPLETIONS
    assert cfg.model_providers["ollama"].require_api_key is False
    assert "model_provider" in PROTECTED_PROJECT_CONFIG_KEYS
    assert "openai_base_url" in PROTECTED_PROJECT_CONFIG_KEYS

    thread = Thread(cwd="/repo", model=cfg.model)
    turn = Turn(thread_id=thread.id, idempotency_key="idem_1")
    assert turn.thread_id == thread.id
    assert turn.idempotency_key == "idem_1"
