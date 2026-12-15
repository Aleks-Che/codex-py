"""Unit tests verifying official codex-main agent parity in codex-core."""

from __future__ import annotations

from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk
from codex_core.compaction import (
    ContextCompactor,
    is_context_overflow_error,
    truncate_middle_out,
)
from codex_core.interfaces import ModelProvider
from codex_core.tools import ApplyPatchTool, ReadFileTool
from codex_protocol import (
    AgentMessageItem,
    CodexConfig,
    ContextCompactionItem,
    FunctionCallOutputItem,
    ProviderCapabilities,
    TextInput,
    TokenUsage,
)


def test_truncate_middle_out_preserves_head_and_tail_on_utf8() -> None:
    head_marker = "START_HEADER_ПРИВЕТ\n"
    tail_marker = "\nEND_FOOTER_ФИНИШ"
    middle = "средняя строка данных " * 600
    full = head_marker + middle + tail_marker

    truncated, did_truncate = truncate_middle_out(full, max_tokens=100)
    assert did_truncate is True
    assert "Warning: truncated output" in truncated
    assert "tokens truncated" in truncated
    assert "START_HEADER_ПРИВЕТ" in truncated
    assert "END_FOOTER_ФИНИШ" in truncated

    short, did_short = truncate_middle_out("short text", max_tokens=100)
    assert did_short is False
    assert short == "short text"


async def test_read_file_line_ranges_and_middle_out_truncation(tmp_path: Path) -> None:
    src = tmp_path / "demo.py"
    lines = [f"line_{i} = {i}" for i in range(1, 51)]
    src.write_text("\n".join(lines) + "\n", encoding="utf-8")

    tool = ReadFileTool()
    res = await tool.execute({"path": "demo.py", "start_line": 10, "end_line": 12}, cwd=tmp_path)
    assert res.is_error is False
    assert "[Lines 10-12 of 50]" in res.output
    assert "10: line_10 = 10" in res.output
    assert "12: line_12 = 12" in res.output
    assert "13: line_13" not in res.output

    # Large file without line range truncates middle-out (preserving both start & end)
    huge = tmp_path / "huge.txt"
    huge.write_text("TOP_MARKER\n" + ("x" * 8000) + "\nBOTTOM_MARKER\n", encoding="utf-8")
    res_huge = await tool.execute({"path": "huge.txt", "max_bytes": 400}, cwd=tmp_path)
    assert res_huge.is_error is False
    assert res_huge.metadata["truncated"] is True
    assert "TOP_MARKER" in res_huge.output
    assert "BOTTOM_MARKER" in res_huge.output


async def test_apply_patch_four_tier_fuzzy_matching(tmp_path: Path) -> None:
    tool = ApplyPatchTool()
    target = tmp_path / "app.py"
    # File has trailing spaces and Unicode curly quotes/em-dash in a comment
    target.write_text(
        'def greet():   \n    # say \u201chello\u201d \u2014 world\n    return "hi"\n',
        encoding="utf-8",
    )

    # Model supplies ASCII quotes/hyphen without trailing spaces -> Tier 4 matches cleanly!
    res = await tool.execute(
        {
            "path": "app.py",
            "old_text": 'def greet():\n    # say "hello" - world\n    return "hi"',
            "new_text": 'def greet():\n    # updated\n    return "hello"',
        },
        cwd=tmp_path,
    )
    assert res.is_error is False
    assert 'return "hello"' in target.read_text(encoding="utf-8")


async def test_compactor_preserves_tool_pairs_and_runs_llm_handoff() -> None:
    compactor = ContextCompactor()

    # 1. Deterministic compaction must NEVER start `recent` on an orphaned `tool` message
    msgs: list[dict[str, Any]] = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "u1"},
        {"role": "assistant", "content": "a1"},
        {"role": "user", "content": "u2"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "c1", "name": "read_file", "arguments": {"path": "a.py"}}],
        },
        {"role": "tool", "tool_call_id": "c1", "name": "read_file", "content": "a"},
        {"role": "tool", "tool_call_id": "c2", "name": "read_file", "content": "b"},
        {"role": "assistant", "content": "done"},
    ]
    compacted, _item = await compactor.compact(msgs, keep_recent=2)
    # No message in compacted starts with role=="tool" without a preceding assistant.tool_calls
    for idx, msg in enumerate(compacted):
        if msg.get("role") == "tool":
            assert idx > 0
            assert compacted[idx - 1].get("role") in {"assistant", "tool"}

    # 2. Hybrid token accounting honors authoritative server input_tokens
    cfg = CodexConfig(model_context_window=10_000, compact_threshold_ratio=0.70)
    assert (
        compactor.should_compact(
            msgs,
            cfg,
            last_reported_input_tokens=7_500,
            messages_since_report=[],
        )
        is True
    )
    assert (
        compactor.should_compact(
            msgs,
            cfg,
            last_reported_input_tokens=1_000,
            messages_since_report=[],
        )
        is False
    )

    # 3. LLM handoff compaction calls provider and retains real user messages + summary
    class _SummaryProvider(ModelProvider):
        name = "summary-mock"
        capabilities = ProviderCapabilities()

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            yield ModelChunk(
                text_delta="1. Built core game loop.\n2. Next: add enemies.",
                finish_reason="stop",
            )

    llm_compacted, llm_item = await compactor.compact(
        msgs,
        provider=_SummaryProvider(),
        model="test-model",
    )
    assert "Built core game loop" in llm_item.summary
    assert llm_compacted[0]["role"] == "system"
    user_contents = [m["content"] for m in llm_compacted if m["role"] == "user"]
    assert "u1" in user_contents
    assert "u2" in user_contents
    assert any("Built core game loop" in c for c in user_contents)


async def test_engine_caps_tool_output_in_history_and_recovers_from_context_overflow(
    tmp_path: Path,
) -> None:
    # Create a large file (~120 KB) so full read exceeds 10k-token in-memory cap (~40 KB)
    big = tmp_path / "big.txt"
    big.write_text("HEADER_START\n" + ("abcde " * 20_000) + "\nFOOTER_END\n", encoding="utf-8")

    seen_requests: list[list[dict[str, Any]]] = []
    overflow_raised = False

    class _OverflowRecoverProvider(ModelProvider):
        name = "overflow-mock"
        capabilities = ProviderCapabilities()

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            nonlocal overflow_raised
            seen_requests.append([dict(m) for m in messages])
            # Compaction handoff request (tools == [])
            if tools == []:
                yield ModelChunk(text_delta="Handoff: read big.txt, ready to finish.")
                return
            if len(seen_requests) == 1:
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_big_read",
                            "name": "read_file",
                            "arguments": {"path": "big.txt", "max_bytes": 200_000},
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            if not overflow_raised:
                overflow_raised = True
                raise RuntimeError("Provider HTTP 400: maximum context length exceeded")
            yield ModelChunk(text_delta="Recovered cleanly after auto-compaction!")

    assert is_context_overflow_error(RuntimeError("maximum context length exceeded")) is True

    engine = CodexEngine(
        provider=_OverflowRecoverProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(model_context_window=128_000),
    )
    thread = await engine.start_thread(cwd=str(tmp_path), provider="custom", model="m1")
    turn = await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Inspect big.txt")])

    # 1. System prompt includes OS/shell awareness + engineering & progress guidance
    sys_msg = seen_requests[0][0]["content"]
    assert "Environment:" in sys_msg
    assert "Engineering & execution discipline:" in sys_msg
    assert "Communication & progress updates:" in sys_msg

    # 2. Full output stays in persisted FunctionCallOutputItem; in-memory history is truncated
    tool_items = [it for it in turn.items if isinstance(it, FunctionCallOutputItem)]
    assert len(tool_items) == 1
    assert len(tool_items[0].output) > 100_000

    # Request #2 (before overflow) received the 10k-token middle-out truncated tool message
    tool_msgs = [m for m in seen_requests[1] if m.get("role") == "tool"]
    assert len(tool_msgs) == 1
    assert len(tool_msgs[0]["content"]) < 50_000
    assert "HEADER_START" in tool_msgs[0]["content"]
    assert "FOOTER_END" in tool_msgs[0]["content"]

    # 3. Overflow triggered automatic compaction + one-shot retry -> succeeded!
    compactions = [it for it in turn.items if isinstance(it, ContextCompactionItem)]
    assert len(compactions) == 1
    final_msgs = [it for it in turn.items if isinstance(it, AgentMessageItem)]
    assert final_msgs[-1].text == "Recovered cleanly after auto-compaction!"


async def test_context_tokens_tracks_latest_request_not_cumulative_sum(tmp_path: Path) -> None:
    """Multi-step turn tracks cumulative billed usage separately from current context occupancy."""
    step = 0

    class _MultiStepUsageProvider(ModelProvider):
        name = "usage-mock"
        capabilities = ProviderCapabilities()

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            nonlocal step
            step += 1
            if step <= 2:
                yield ModelChunk(
                    tool_calls=[
                        {"id": f"call_u_{step}", "name": "list_dir", "arguments": {"path": "."}}
                    ],
                    usage=TokenUsage(input_tokens=10_000 * step, output_tokens=200),
                    finish_reason="tool_calls",
                )
            else:
                yield ModelChunk(
                    text_delta="Done!",
                    usage=TokenUsage(input_tokens=25_000, output_tokens=500),
                    finish_reason="stop",
                )

    engine = CodexEngine(
        provider=_MultiStepUsageProvider(),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        config=CodexConfig(model_context_window=128_000),
    )
    thread = await engine.start_thread(cwd=str(tmp_path), provider="custom", model="m1")
    turn = await engine.run_turn(thread_id=thread.id, inputs=[TextInput(text="Multi-step")])

    # Cumulative billed input tokens = 10k + 20k + 25k = 55k
    assert turn.usage.input_tokens == 55_000
    # Actual context window occupancy = latest call's 25k + 500 = 25,500 (NOT 55,900!)
    assert turn.usage.context_tokens == 25_500
