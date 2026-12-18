"""Unit tests for Stage 2B-1: Compaction MOIM anchoring & Subagent worktree/roles extensions."""

from __future__ import annotations

import asyncio
import json
import tempfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_core.compaction import ContextCompactor
from codex_core.subagents import (
    BUILTIN_SUBAGENT_ROLES,
    SpawnAgentTool,
    SubagentManager,
    SubagentSecurityError,
    WaitAgentTool,
)
from codex_core.worktrees import WorktreeManager
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    ReasoningEffort,
    SandboxMode,
    TurnStatus,
)


class _CapturingProvider:
    """Minimal scripted provider that records model, messages, and reasoning_effort."""

    name: str = "capturing"

    def __init__(self, reply: str = "OK") -> None:
        self._reply = reply
        self.calls: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        self.calls.append(
            {
                "model": model,
                "messages": [dict(m) for m in messages],
                "tools": list(tools) if tools is not None else [],
                "reasoning_effort": reasoning_effort,
            }
        )
        yield ModelChunk(text_delta=self._reply, finish_reason="stop")


async def _run_git(cwd: Path, *args: str) -> None:
    proc = await asyncio.create_subprocess_exec(
        "git",
        *args,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    if proc.returncode != 0:
        detail = (
            stderr.decode("utf-8", errors="replace")
            or stdout.decode("utf-8", errors="replace")
        )
        raise RuntimeError(f"git {' '.join(args)} failed ({proc.returncode}): {detail}")


async def test_compactor_preserves_workflow_context_in_fallback_and_llm_handoff() -> None:
    compactor = ContextCompactor()
    workflow_ctx = "<workflow-context>M1 pending</workflow-context>"
    messages: list[dict[str, Any]] = [
        {"role": "system", "content": "Base system prompt."},
        {"role": "user", "content": "Start milestone M1."},
        {"role": "assistant", "content": "Reading files for M1."},
        {"role": "user", "content": "Check edge cases too."},
        {"role": "assistant", "content": "Checked edge cases."},
        {"role": "user", "content": "Continue with tests."},
        {"role": "assistant", "content": "Running tests now."},
    ]

    # 1. Deterministic fallback preserves <active-workflow-state> in summary & system handoff msg.
    det_msgs, det_item = await compactor.compact(
        messages,
        keep_recent=2,
        workflow_context=workflow_ctx,
    )
    assert "<active-workflow-state>" in det_item.summary
    assert workflow_ctx in det_item.summary
    system_contents = [
        str(m.get("content", "")) for m in det_msgs if m.get("role") == "system"
    ]
    assert any(
        "<active-workflow-state>" in text and workflow_ctx in text for text in system_contents
    )

    # 2. LLM handoff embeds MOIM workflow context in the prompt and anchors it in the summary
    # even when the LLM returns a terse summary without repeating the block verbatim.
    provider = _CapturingProvider(reply="Implemented core logic; tests remain.")
    llm_msgs, llm_item = await compactor.compact(
        messages,
        keep_recent=2,
        provider=provider,
        model="compactor-test-model",
        workflow_context=workflow_ctx,
    )
    assert len(provider.calls) == 1
    sent_prompt = str(provider.calls[0]["messages"][-1]["content"])
    assert workflow_ctx in sent_prompt
    assert "<active-workflow-state>" in sent_prompt
    assert "verbatim" in sent_prompt.lower()

    assert "Implemented core logic; tests remain." in llm_item.summary
    assert "<active-workflow-state>" in llm_item.summary
    assert workflow_ctx in llm_item.summary
    assert any(
        workflow_ctx in str(m.get("content", ""))
        and "<active-workflow-state>" in str(m.get("content", ""))
        for m in llm_msgs
    )


async def test_builtin_planner_and_evaluator_roles_enforce_readonly_sandbox(
    tmp_path: Path,
) -> None:
    assert "planner" in BUILTIN_SUBAGENT_ROLES
    assert "evaluator" in BUILTIN_SUBAGENT_ROLES

    planner = BUILTIN_SUBAGENT_ROLES["planner"]
    evaluator = BUILTIN_SUBAGENT_ROLES["evaluator"]
    assert planner.read_only is True
    assert evaluator.read_only is True
    assert "SPEC.md" in planner.developer_instructions
    assert "PLAN.json" in planner.developer_instructions
    assert "PASS" in evaluator.developer_instructions
    assert "NEEDS_WORK" in evaluator.developer_instructions
    assert "BLOCKED" in evaluator.developer_instructions

    # Spawning either role under a WORKSPACE_WRITE parent enforces SandboxMode.READ_ONLY.
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _CapturingProvider(reply='{"verdict": "PASS"}')
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(workspace),
        provider="capturing",
        approval_policy=ApprovalPolicy.NEVER,
    )
    manager = SubagentManager(engine)

    for role_name in ("planner", "evaluator"):
        child_id = await manager.spawn_agent(
            parent.id,
            role=role_name,
            prompt=f"Run {role_name} audit",
        )
        result = await manager.wait_agent(child_id, timeout_seconds=10.0)
        assert result.status == TurnStatus.COMPLETED
        assert result.role == role_name
        child_thread = await engine.get_thread(child_id)
        assert child_thread is not None
        assert engine._resolve_thread_config(child_thread).sandbox_mode == SandboxMode.READ_ONLY


async def test_spawn_agent_pins_provider_model_and_reasoning_effort(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    cfg = CodexConfig(
        model_provider="openai",
        model="gpt-parent",
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _CapturingProvider(reply="Worker completed.")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(workspace),
        provider="openai",
        model="gpt-parent",
        approval_policy=ApprovalPolicy.NEVER,
    )
    manager = SubagentManager(engine)

    child_id = await manager.spawn_agent(
        parent.id,
        role="worker",
        prompt="Implement helper module",
        provider="openai",
        model="worker-fast",
        reasoning_effort=ReasoningEffort.HIGH,
        worktree=False,
    )
    result = await manager.wait_agent(child_id, timeout_seconds=120.0)
    assert result.status == TurnStatus.COMPLETED
    assert result.worktree_path is None

    child_thread = await engine.get_thread(child_id)
    assert child_thread is not None
    assert child_thread.provider == "openai"
    assert child_thread.model == "worker-fast"
    assert child_thread.reasoning_effort == ReasoningEffort.HIGH
    assert provider.calls[0]["model"] == "worker-fast"
    assert provider.calls[0]["reasoning_effort"] == "high"

    # Cross-provider switching from parent ("openai") to a different provider ("fake") is forbidden.
    with pytest.raises(SubagentSecurityError):
        await manager.spawn_agent(
            parent.id,
            role="worker",
            prompt="Attempt cross-provider switch",
            provider="fake",
            model="worker-fast",
            worktree=False,
        )

    # Verify SpawnAgentTool & WaitAgentTool support the new parameters and 600s max timeout.
    spawn_tool = SpawnAgentTool(manager, lambda: parent.id)
    wait_tool = WaitAgentTool(manager)
    spawn_props = spawn_tool.json_schema()["properties"]
    assert {"worktree", "provider", "model", "reasoning_effort"}.issubset(spawn_props)
    wait_timeout_schema = wait_tool.json_schema()["properties"]["timeout_seconds"]
    assert wait_timeout_schema["default"] == 60.0
    assert wait_timeout_schema["maximum"] == 600.0

    spawn_res = await spawn_tool.execute(
        {
            "role": "evaluator",
            "prompt": "Verify changes",
            "provider": "openai",
            "model": "eval-strict",
            "reasoning_effort": "medium",
            "worktree": False,
        },
        cwd=workspace,
    )
    assert spawn_res.is_error is False
    spawn_data = json.loads(spawn_res.output)
    eval_child_id = spawn_data["child_thread_id"]
    eval_thread = await engine.get_thread(eval_child_id)
    assert eval_thread is not None
    assert eval_thread.provider == "openai"
    assert eval_thread.model == "eval-strict"

    bad_wait = await wait_tool.execute(
        {"child_thread_id": eval_child_id, "timeout_seconds": 601.0},
        cwd=workspace,
    )
    assert bad_wait.is_error is True

    ok_wait = await wait_tool.execute(
        {"child_thread_id": eval_child_id, "timeout_seconds": 600.0},
        cwd=workspace,
    )
    assert ok_wait.is_error is False
    wait_data = json.loads(ok_wait.output)
    assert wait_data["status"] == TurnStatus.COMPLETED.value
    assert wait_data["worktree_path"] is None


async def test_spawn_agent_worktree_creates_isolated_git_worktree_and_falls_back_gracefully(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("CODEX_PY_HOME", str(tmp_path / "codex_home"))

    # Part 1: Real temporary Git repo -> creates detached worktree & sets result.worktree_path.
    repo = tmp_path / "repo"
    repo.mkdir()
    await _run_git(repo, "init")
    await _run_git(repo, "config", "user.email", "tester@example.com")
    await _run_git(repo, "config", "user.name", "Test User")
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    await _run_git(repo, "add", "app.py")
    await _run_git(repo, "commit", "-m", "Initial commit")

    cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _CapturingProvider(reply="Isolated worktree turn done.")
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_git"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(repo),
        provider="capturing",
        approval_policy=ApprovalPolicy.NEVER,
    )
    wt_manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    manager = SubagentManager(engine, worktree_manager=wt_manager)

    child_id = await manager.spawn_agent(
        parent.id,
        role="worker",
        prompt="Work inside isolated worktree",
        worktree=True,
    )
    result = await manager.wait_agent(child_id, timeout_seconds=30.0)
    assert result.status == TurnStatus.COMPLETED
    assert result.worktree_path is not None

    wt_path = Path(result.worktree_path)
    assert wt_path.is_dir()
    assert wt_path.resolve() != repo.resolve()
    assert (wt_path / "app.py").is_file()

    child_thread = await engine.get_thread(child_id)
    assert child_thread is not None
    assert child_thread.worktree_path == result.worktree_path
    assert Path(child_thread.cwd).resolve() == wt_path.resolve()

    # Clean up created git worktree cleanly.
    await wt_manager.remove_worktree(repo, wt_path, force=True)

    # Part 2: Non-Git directory with worktree=True falls back gracefully without crashing.
    with tempfile.TemporaryDirectory(prefix="codex-non-git-") as tmp_plain:
        plain_dir = Path(tmp_plain)
        monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(plain_dir.parent))
        non_git_parent = await engine.start_thread(
            cwd=str(plain_dir),
            provider="capturing",
            approval_policy=ApprovalPolicy.NEVER,
        )
        fallback_child_id = await manager.spawn_agent(
            non_git_parent.id,
            role="worker",
            prompt="Graceful fallback outside git",
            worktree=True,
        )
        fallback_result = await manager.wait_agent(fallback_child_id, timeout_seconds=10.0)
        assert fallback_result.status == TurnStatus.COMPLETED
        assert fallback_result.worktree_path is None
        fallback_thread = await engine.get_thread(fallback_child_id)
        assert fallback_thread is not None
        assert Path(fallback_thread.cwd).resolve() == plain_dir.resolve()
