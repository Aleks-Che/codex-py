"""Integration tests for Codex-style automatic subagent orchestration & session limits."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import (
    SUBAGENT_TOOL_NAMES,
    CodexEngine,
    JsonlRolloutStore,
    ModelChunk,
    ToolRegistry,
    load_config,
    save_user_config,
)
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    CollabToolCallItem,
    ItemCompletedEvent,
    ModelProviderConfig,
    SandboxMode,
    TextInput,
    TurnStatus,
)


class _RoutingScriptedProvider:
    """Scripted provider that routes responses separately for parent vs subagent turns."""

    name: str = "routing"

    def __init__(
        self,
        *,
        parent_responses: list[list[ModelChunk]],
        child_responses: list[list[ModelChunk]] | None = None,
    ) -> None:
        self._parent_responses = [list(r) for r in parent_responses]
        self._child_responses = [list(r) for r in (child_responses or [])]
        self.parent_calls: list[dict[str, Any]] = []
        self.child_calls: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        is_child = any(
            m.get("role") == "system" and "Subagent Role (" in str(m.get("content", ""))
            for m in messages
        )
        record = {
            "model": model,
            "messages": [dict(m) for m in messages],
            "tools": list(tools) if tools is not None else [],
            "reasoning_effort": reasoning_effort,
        }
        if is_child:
            self.child_calls.append(record)
            queue = self._child_responses
        else:
            self.parent_calls.append(record)
            queue = self._parent_responses

        if queue:
            for chunk in queue.pop(0):
                yield chunk
            return
        yield ModelChunk(text_delta="fallback done", finish_reason="stop")


class _GatedProvider:
    """Provider that blocks subagent turns on an Event while returning scripted parent turns."""

    name: str = "gated"

    def __init__(self, gate: asyncio.Event) -> None:
        self._gate = gate

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        yield ModelChunk(text_delta="working")
        await self._gate.wait()
        yield ModelChunk(text_delta=" complete", finish_reason="stop")


def test_provider_max_concurrent_sessions_roundtrip_toml(tmp_path: Path) -> None:
    codex_home = tmp_path / "codex_home"
    cfg = CodexConfig(
        model_provider="minimax",
        model="MiniMax-M2.5",
        model_providers={
            "openai": CodexConfig().model_providers["openai"],
            "minimax": ModelProviderConfig(
                name="MiniMax",
                base_url="https://api.minimax.io/v1",
                api_key_env="MINIMAX_API_KEY",
                require_api_key=True,
                max_concurrent_sessions=5,
            ),
        },
    )
    save_user_config(cfg, home=codex_home)
    loaded = load_config(cwd=tmp_path, home=codex_home).config

    assert loaded.model_providers["minimax"].max_concurrent_sessions == 5
    assert loaded.effective_max_concurrent_sessions("minimax") == 5
    assert loaded.effective_max_subagents("minimax") == 4
    assert loaded.model_providers["openai"].max_concurrent_sessions == 6
    assert loaded.effective_max_subagents("openai") == 5


async def test_single_session_provider_hides_subagent_tools_and_notifies_prompt(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    cfg = CodexConfig(
        model_provider="solo",
        model_providers={
            "solo": ModelProviderConfig(
                name="Solo Local",
                base_url="http://127.0.0.1:11434/v1",
                max_concurrent_sessions=1,
            ),
        },
    )
    provider = _RoutingScriptedProvider(
        parent_responses=[[ModelChunk(text_delta="Handled directly.", finish_reason="stop")]]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    thread = await engine.start_thread(cwd=str(workspace), provider="solo")
    turn = await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Say hello")])

    assert turn.status == TurnStatus.COMPLETED
    assert len(provider.parent_calls) == 1
    sent_tools = {str(t["name"]) for t in provider.parent_calls[0]["tools"]}
    assert "read_file" in sent_tools
    assert SUBAGENT_TOOL_NAMES.isdisjoint(sent_tools)

    system_text = "\n".join(
        str(m.get("content", ""))
        for m in provider.parent_calls[0]["messages"]
        if m.get("role") == "system"
    )
    assert "<multi_agent_role>" in system_text
    assert "0 concurrent subagents available" in system_text


async def test_agent_autonomously_spawns_waits_sends_input_and_closes_subagent(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "hello.py").write_text("VALUE = 42\n", encoding="utf-8")

    cfg = CodexConfig(
        model_provider="multi",
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
        model_providers={
            "multi": ModelProviderConfig(
                name="Multi Provider",
                base_url="https://api.example.test/v1",
                max_concurrent_sessions=4,
            ),
        },
    )

    spawned_child_id_box: dict[str, str] = {}

    class _DynamicOrchestrationProvider:
        name = "multi"

        def __init__(self) -> None:
            self.parent_calls: list[dict[str, Any]] = []
            self.child_calls: list[dict[str, Any]] = []

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            is_child = any(
                m.get("role") == "system" and "Subagent Role (" in str(m.get("content", ""))
                for m in messages
            )
            record = {
                "model": model,
                "messages": [dict(m) for m in messages],
                "tools": list(tools) if tools is not None else [],
                "reasoning_effort": reasoning_effort,
            }
            if is_child:
                self.child_calls.append(record)
                if len(self.child_calls) == 1:
                    yield ModelChunk(
                        text_delta="Found VALUE = 42 in hello.py",
                        finish_reason="stop",
                    )
                else:
                    yield ModelChunk(text_delta="Follow-up confirmed: 42", finish_reason="stop")
                return

            self.parent_calls.append(record)
            step = len(self.parent_calls)
            if step == 1:
                # Step 1: Parent autonomously spawns an explorer subagent.
                yield ModelChunk(
                    text_delta="Spawning an explorer subagent to inspect hello.py.",
                    tool_calls=[
                        {
                            "id": "call_spawn_1",
                            "name": "spawn_agent",
                            "arguments": {
                                "role": "explorer",
                                "prompt": "Read hello.py and report VALUE.",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return

            # Inspect the spawn_agent tool result to get the real child_thread_id.
            if step == 2:
                tool_msgs = [m for m in messages if m.get("role") == "tool"]
                spawn_out = json.loads(str(tool_msgs[-1]["content"]))
                child_id = spawn_out["child_thread_id"]
                spawned_child_id_box["id"] = child_id
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_wait_1",
                            "name": "wait_agent",
                            "arguments": {"targets": [child_id], "timeout_seconds": 10.0},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return

            if step == 3:
                child_id = spawned_child_id_box["id"]
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_send_1",
                            "name": "send_input",
                            "arguments": {
                                "child_thread_id": child_id,
                                "message": "Double check the value.",
                            },
                        },
                        {
                            "id": "call_list_1",
                            "name": "list_agents",
                            "arguments": {},
                        },
                    ],
                    finish_reason="tool_calls",
                )
                return

            if step == 4:
                child_id = spawned_child_id_box["id"]
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_wait_2",
                            "name": "wait_agent",
                            "arguments": {"child_thread_id": child_id, "timeout_seconds": 10.0},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return

            if step == 5:
                child_id = spawned_child_id_box["id"]
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_close_1",
                            "name": "close_agent",
                            "arguments": {"child_thread_id": child_id},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return

            yield ModelChunk(
                text_delta="Verified via explorer subagent: VALUE is 42.",
                finish_reason="stop",
            )

    provider = _DynamicOrchestrationProvider()
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(cwd=str(workspace), provider="multi")
    turn = await engine.run_turn(
        thread_id=parent.id,
        inputs=[TextInput(text="Inspect hello.py using a subagent")],
    )

    assert turn.status == TurnStatus.COMPLETED
    assert len(provider.parent_calls) == 6
    assert len(provider.child_calls) == 2

    # Parent received all 5 subagent tools and accurate slot budget in system prompt.
    parent_tools = {str(t["name"]) for t in provider.parent_calls[0]["tools"]}
    assert SUBAGENT_TOOL_NAMES.issubset(parent_tools)
    parent_sys = "\n".join(
        str(m.get("content", ""))
        for m in provider.parent_calls[0]["messages"]
        if m.get("role") == "system"
    )
    assert "4 available concurrency slots" in parent_sys
    assert "up to 3 concurrent subagents" in parent_sys
    assert "`explorer`" in parent_sys
    assert "`worker`" in parent_sys

    # Child at depth=1 must NOT receive subagent orchestration tools (depth guard).
    child_tools = {str(t["name"]) for t in provider.child_calls[0]["tools"]}
    assert "read_file" in child_tools
    assert SUBAGENT_TOOL_NAMES.isdisjoint(child_tools)
    child_sys = "\n".join(
        str(m.get("content", ""))
        for m in provider.child_calls[0]["messages"]
        if m.get("role") == "system"
    )
    assert "Do not attempt to spawn further subagents" in child_sys

    # Parent rollout recorded CollabToolCallItem entries cleanly for Desktop UI.
    parent_events = await engine.read_events(parent.id)
    collab_items = [
        ev.item
        for ev in parent_events
        if isinstance(ev, ItemCompletedEvent) and isinstance(ev.item, CollabToolCallItem)
    ]
    assert len(collab_items) >= 4
    spawn_item = next(item for item in collab_items if item.tool_call_id == "call_spawn_1")
    assert spawn_item.agent_role == "explorer"
    assert spawn_item.child_thread_id == spawned_child_id_box["id"]


async def test_dynamic_provider_session_limit_and_depth_guard(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    cfg = CodexConfig(
        model_provider="capped",
        model_providers={
            "capped": ModelProviderConfig(
                name="Capped 3",
                base_url="https://api.example.test/v1",
                max_concurrent_sessions=3,  # 1 main + 2 concurrent subagents
            ),
        },
    )
    gate = asyncio.Event()
    engine = CodexEngine(
        provider=_GatedProvider(gate),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    assert engine.subagents is not None

    parent = await engine.start_thread(cwd=str(workspace), provider="capped")
    child1 = await engine.subagents.spawn_agent(parent.id, role="explorer", prompt="Task 1")
    child2 = await engine.subagents.spawn_agent(parent.id, role="explorer", prompt="Task 2")

    # 3rd active subagent exceeds max_concurrent_sessions - 1 (2).
    try:
        await engine.subagents.spawn_agent(parent.id, role="explorer", prompt="Task 3")
        raise AssertionError("Expected RuntimeError when exceeding provider session cap")
    except RuntimeError as exc:
        assert "Maximum concurrent subagents (2)" in str(exc)

    # Depth guard prevents child1 (depth=1) from spawning a grandchild.
    try:
        await engine.subagents.spawn_agent(child1, role="explorer", prompt="Grandchild")
        raise AssertionError("Expected RuntimeError when exceeding depth limit")
    except RuntimeError as exc:
        assert "depth limit" in str(exc).lower()

    # Closing child1 frees a slot so child3 can spawn.
    assert await engine.subagents.close_agent(child1) is True
    child3 = await engine.subagents.spawn_agent(parent.id, role="explorer", prompt="Task 3")

    gate.set()
    results = await engine.subagents.wait_agents([child2, child3], timeout_seconds=10.0)
    assert len(results) == 2
    assert all(r.status == TurnStatus.COMPLETED for r in results)
