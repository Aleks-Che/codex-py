"""Targeted security & reliability tests for Wave 2D review fixes (H1, C1, R8, Med, H3, H9)."""

from __future__ import annotations

import asyncio
import json
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from codex_core import CodexEngine, JsonlRolloutStore, ModelChunk, ToolRegistry
from codex_core.permissions import resolve_permission_profile, validate_permission_config
from codex_core.security import PathGuard, PathSecurityError
from codex_core.subagents import (
    CloseAgentTool,
    ListAgentsTool,
    SendInputTool,
    SpawnAgentTool,
    SubagentManager,
    SubagentSecurityError,
    WaitAgentTool,
)
from codex_core.tools import ApplyPatchTool, ReadFileTool, RunCommandTool, WriteFileTool
from codex_core.visual_qa import CaptureVisualQATool, VisualQARunner
from codex_protocol import (
    ApprovalPolicy,
    CodexConfig,
    ExecutionTrustMode,
    PermissionProfile,
    SandboxMode,
    ShellEnvironmentPolicy,
    TextInput,
    TurnStatus,
    WorkMode,
)


def _python_cmd(code: str) -> str:
    return f'"{sys.executable}" -c "{code}"'


class _ScriptedProvider:
    """Deterministic scripted provider routing separate queues for parent vs subagent turns."""

    name: str = "scripted"

    def __init__(
        self,
        *,
        parent_responses: list[list[ModelChunk]] | None = None,
        child_responses: list[list[ModelChunk]] | None = None,
    ) -> None:
        self._parent_responses = [list(r) for r in (parent_responses or [])]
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
        yield ModelChunk(text_delta="done", finish_reason="stop")


class _BlockingProvider:
    """Provider that pauses until an asyncio.Event is released."""

    name: str = "blocking"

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
        yield ModelChunk(text_delta=" done", finish_reason="stop")


# ---------------------------------------------------------------------------
# H1: PathGuard, PermissionProfile inheritance, READ_ONLY write denial
# ---------------------------------------------------------------------------


async def test_h1_write_and_patch_fail_under_readonly_builtin_and_legacy_sandbox(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    existing = workspace / "existing.txt"
    existing.write_text("original content\n", encoding="utf-8")

    readonly_configs = [
        CodexConfig(default_permissions=":read-only"),
        CodexConfig(sandbox_mode=SandboxMode.READ_ONLY),
        CodexConfig(default_permissions=":read-only", sandbox_mode=SandboxMode.READ_ONLY),
    ]

    for idx, cfg in enumerate(readonly_configs):
        write_tool = WriteFileTool(config=cfg)
        patch_tool = ApplyPatchTool(config=cfg)
        read_tool = ReadFileTool(config=cfg)

        # Reads still work on allowed files.
        read_res = await read_tool.execute({"path": "existing.txt"}, cwd=workspace)
        assert read_res.is_error is False
        assert "original content" in read_res.output

        # Creating a new file is strictly denied and must not touch disk.
        new_name = f"should_not_exist_{idx}.txt"
        write_res = await write_tool.execute(
            {"path": new_name, "content": "forbidden write"},
            cwd=workspace,
        )
        assert write_res.is_error is True
        assert "read-only" in write_res.output.lower()
        assert not (workspace / new_name).exists()

        # Overwriting an existing file is strictly denied.
        overwrite_res = await write_tool.execute(
            {"path": "existing.txt", "content": "corrupted"},
            cwd=workspace,
        )
        assert overwrite_res.is_error is True
        assert existing.read_text(encoding="utf-8") == "original content\n"

        # Patching an existing file is strictly denied.
        patch_res = await patch_tool.execute(
            {"path": "existing.txt", "old_text": "original", "new_text": "hacked"},
            cwd=workspace,
        )
        assert patch_res.is_error is True
        assert existing.read_text(encoding="utf-8") == "original content\n"


async def test_h1_inherited_permission_profile_preserves_parent_restrictions_and_writable_roots(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    (workspace / "locked_parent").mkdir(parents=True)
    (workspace / "allowed_sub").mkdir(parents=True)
    (workspace / "denied.pem").write_text("PRIVATE KEY\n", encoding="utf-8")
    (workspace / "locked_parent" / "spec.txt").write_text("immutable\n", encoding="utf-8")
    (workspace / "root_only.txt").write_text("outside sub root\n", encoding="utf-8")

    # 1. Chain extending :workspace preserves parent read_only_paths and denied_globs.
    ws_chain_cfg = CodexConfig(
        default_permissions="child_profile",
        permissions={
            "parent_profile": PermissionProfile(
                name="parent_profile",
                extends=":workspace",
                read_only_paths=["locked_parent"],
                denied_globs=["**/*.pem"],
            ),
            "child_profile": PermissionProfile(
                name="child_profile",
                extends="parent_profile",
                denied_globs=["**/*.key"],
            ),
        },
    )
    read_tool = ReadFileTool(config=ws_chain_cfg)
    write_tool = WriteFileTool(config=ws_chain_cfg)
    patch_tool = ApplyPatchTool(config=ws_chain_cfg)

    # Inherited denied_glob from parent_profile blocks reads and writes.
    assert (await read_tool.execute({"path": "denied.pem"}, cwd=workspace)).is_error is True
    assert (
        await write_tool.execute({"path": "new.pem", "content": "x"}, cwd=workspace)
    ).is_error is True
    assert not (workspace / "new.pem").exists()

    # Inherited read_only_paths from parent_profile blocks writes & patches (reads allowed).
    assert (
        await read_tool.execute({"path": "locked_parent/spec.txt"}, cwd=workspace)
    ).is_error is False
    assert (
        await write_tool.execute({"path": "locked_parent/new.txt", "content": "x"}, cwd=workspace)
    ).is_error is True
    assert not (workspace / "locked_parent" / "new.txt").exists()
    assert (
        await patch_tool.execute(
            {"path": "locked_parent/spec.txt", "old_text": "immutable", "new_text": "mutated"},
            cwd=workspace,
        )
    ).is_error is True
    assert (workspace / "locked_parent" / "spec.txt").read_text(encoding="utf-8") == "immutable\n"

    # 2. Scoped writable_roots profile (extends :read-only + writable_roots=["allowed_sub"]).
    scoped_cfg = CodexConfig(
        default_permissions="scoped_child",
        permissions={
            "scoped_base": PermissionProfile(
                name="scoped_base",
                extends=":read-only",
                writable_roots=["allowed_sub"],
                read_only_paths=["allowed_sub/frozen"],
            ),
            "scoped_child": PermissionProfile(
                name="scoped_child",
                extends="scoped_base",
            ),
        },
    )
    scoped_write = WriteFileTool(config=scoped_cfg)
    scoped_patch = ApplyPatchTool(config=scoped_cfg)

    # Writing outside allowed_sub (workspace root) is denied.
    outside_sub = await scoped_write.execute(
        {"path": "root_new.txt", "content": "no"},
        cwd=workspace,
    )
    assert outside_sub.is_error is True
    assert not (workspace / "root_new.txt").exists()
    patch_outside = await scoped_patch.execute(
        {"path": "root_only.txt", "old_text": "outside", "new_text": "hacked"},
        cwd=workspace,
    )
    assert patch_outside.is_error is True
    assert (workspace / "root_only.txt").read_text(encoding="utf-8") == "outside sub root\n"

    # Writing inside allowed_sub succeeds, except under inherited read_only_paths.
    inside_ok = await scoped_write.execute(
        {"path": "allowed_sub/ok.txt", "content": "allowed\n"},
        cwd=workspace,
    )
    assert inside_ok.is_error is False
    assert (workspace / "allowed_sub" / "ok.txt").read_text(encoding="utf-8") == "allowed\n"

    frozen_res = await scoped_write.execute(
        {"path": "allowed_sub/frozen/no.txt", "content": "no"},
        cwd=workspace,
    )
    assert frozen_res.is_error is True
    assert not (workspace / "allowed_sub" / "frozen" / "no.txt").exists()

    # 3. Direct PathGuard.ensure_writable enforces empty writable_roots & builtin protection.
    ro_guard = PathGuard(workspace, writable_roots=[])
    with pytest.raises(PathSecurityError, match="read-only"):
        ro_guard.ensure_writable("allowed_sub/nope.txt")

    tampered_cfg = CodexConfig(
        permissions={":read-only": PermissionProfile(name=":read-only", writable_roots=["*"])}
    )
    with pytest.raises(ValueError, match="Cannot override built-in"):
        resolve_permission_profile(tampered_cfg, workspace_root=workspace)

    conflict_ro = CodexConfig(
        sandbox_mode=SandboxMode.READ_ONLY,
        default_permissions="sneaky_ro",
        permissions={
            "sneaky_ro": PermissionProfile(
                name="sneaky_ro",
                extends=":read-only",
                writable_roots=["allowed_sub"],
            )
        },
    )
    with pytest.raises(ValueError, match="Conflicting permission configuration"):
        validate_permission_config(conflict_ro)


# ---------------------------------------------------------------------------
# C1: RunCommandTool & VisualQARunner fail-closed under OS_SANDBOXED
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    sys.platform != "win32",
    reason="Windows OS_SANDBOXED fail-closed execution test",
)
async def test_c1_run_command_and_visual_qa_fail_closed_under_os_sandboxed_on_windows(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    outside_sentinel = tmp_path / "escaped_write.txt"
    inside_sentinel = workspace / "inside_write.txt"

    cfg = CodexConfig(
        execution_trust_mode=ExecutionTrustMode.OS_SANDBOXED,
        sandbox_mode=SandboxMode.READ_ONLY,
    )
    cmd_tool = RunCommandTool(config=cfg)

    # 1. Under real AppContainer + READ_ONLY, writes outside & inside workspace are blocked!
    for target in (outside_sentinel, inside_sentinel):
        cmd = f'echo PWNED > "{target}"'
        res = await cmd_tool.execute({"command": cmd}, cwd=workspace)
        assert res.is_error is True
        assert not target.exists(), f"OS_SANDBOXED fell back to host and created {target}!"

    # 2. When the sandbox binary fails probe/is unavailable, both RunCommandTool and
    #    VisualQARunner fail closed with a clear sandbox error and zero side effect.
    broken_exe = tmp_path / "broken-sandbox.exe"
    broken_exe.write_bytes(b"MZ")
    monkeypatch.setenv("CODEX_WIN_SANDBOX_BIN", str(broken_exe))

    res_broken = await cmd_tool.execute(
        {"command": f'echo PWNED > "{inside_sentinel}"'},
        cwd=workspace,
    )
    assert res_broken.is_error is True
    assert "sandbox" in res_broken.output.lower()
    assert not inside_sentinel.exists()

    qa_sentinel = workspace / "qa_pwned.txt"
    qa_runner = VisualQARunner(artifacts_root=tmp_path / "workflows", config=cfg)
    qa_cmd = _python_cmd(
        f"import pathlib; pathlib.Path(r'{qa_sentinel}').write_text('PWNED', encoding='utf-8')"
    )
    qa_res = await qa_runner.run_visual_command(
        thread_id="thr_c1",
        command=qa_cmd,
        cwd=workspace,
    )
    assert qa_res.ok is False
    assert "sandbox" in qa_res.summary.lower()
    assert not qa_sentinel.exists()

    qa_tool = CaptureVisualQATool(runner=qa_runner, thread_id_getter=lambda: "thr_c1")
    tool_res = await qa_tool.execute({"mode": "command", "command": qa_cmd}, cwd=workspace)
    assert tool_res.is_error is True
    assert not qa_sentinel.exists()


# ---------------------------------------------------------------------------
# R8: Live config_provider & ToolRegistry.update_config propagation
# ---------------------------------------------------------------------------


async def test_r8_live_config_provider_updates_tools_immediately(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    monkeypatch.setenv("DYNAMIC_TEST_VAR", "visible-before-exclude")
    state: dict[str, CodexConfig] = {
        "cfg": CodexConfig(
            sandbox_mode=SandboxMode.WORKSPACE_WRITE,
            max_command_output_bytes=4096,
            shell_environment_policy=ShellEnvironmentPolicy(exclude_globs=[]),
        )
    }
    registry = ToolRegistry.default(config_provider=lambda: state["cfg"])
    write_tool = registry.get("write_file")
    cmd_tool = registry.get("run_command")
    assert write_tool is not None
    assert cmd_tool is not None

    # 1. Initially writable and env var visible, output untruncated.
    w1 = await write_tool.execute({"path": "first.txt", "content": "ok\n"}, cwd=workspace)
    assert w1.is_error is False
    assert (workspace / "first.txt").exists()

    env_script = "import os; print('VAL=' + os.environ.get('DYNAMIC_TEST_VAR', 'EXCLUDED'))"
    c1 = await cmd_tool.execute({"command": _python_cmd(env_script)}, cwd=workspace)
    assert c1.is_error is False
    assert "VAL=visible-before-exclude" in c1.metadata["stdout"]

    # 2. Mutate live config -> READ_ONLY, exclude DYNAMIC_TEST_*, tiny max_command_output_bytes.
    state["cfg"] = CodexConfig(
        sandbox_mode=SandboxMode.READ_ONLY,
        max_command_output_bytes=64,
        shell_environment_policy=ShellEnvironmentPolicy(exclude_globs=["DYNAMIC_TEST_*"]),
    )

    w2 = await write_tool.execute({"path": "second.txt", "content": "nope\n"}, cwd=workspace)
    assert w2.is_error is True
    assert not (workspace / "second.txt").exists()

    c2 = await cmd_tool.execute({"command": _python_cmd(env_script)}, cwd=workspace)
    assert c2.is_error is False
    assert "VAL=EXCLUDED" in c2.metadata["stdout"]

    big_script = "print('X' * 500)"
    c3 = await cmd_tool.execute({"command": _python_cmd(big_script)}, cwd=workspace)
    assert c3.is_error is False
    assert c3.metadata["stdout_truncated"] is True

    # 3. Also verify ToolRegistry.update_config() works for static-config registries.
    static_registry = ToolRegistry.default(
        config=CodexConfig(sandbox_mode=SandboxMode.WORKSPACE_WRITE)
    )
    static_write = static_registry.get("write_file")
    assert static_write is not None
    assert (
        await static_write.execute({"path": "static_ok.txt", "content": "1"}, cwd=workspace)
    ).is_error is False
    static_registry.update_config(CodexConfig(sandbox_mode=SandboxMode.READ_ONLY))
    assert (
        await static_write.execute({"path": "static_denied.txt", "content": "2"}, cwd=workspace)
    ).is_error is True
    assert not (workspace / "static_denied.txt").exists()


# ---------------------------------------------------------------------------
# Med: ReadFileTool streaming bounded read
# ---------------------------------------------------------------------------


async def test_med_read_file_tool_bounds_bytes_read_on_large_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    # Create a ~3 MiB multi-line file with distinct head and tail markers.
    big_file = workspace / "large_log.txt"
    line_payload = ("line_body_" + "A" * 90 + "\n").encode("utf-8")
    with big_file.open("wb") as f:
        f.write(b"HEAD_SENTINEL\n")
        for _ in range(30_000):
            f.write(line_payload)
        f.write(b"TAIL_SENTINEL\n")
    big_size = big_file.stat().st_size
    assert big_size > 2_500_000

    # Create a ~2 MiB single-line file with NO newlines at all.
    single_line_file = workspace / "no_newlines.txt"
    single_line_file.write_bytes(b"B" * 2_000_000)

    bytes_read_counter = {"total": 0}
    orig_open = Path.open

    class _CountingReader:
        def __init__(self, inner: Any) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            data: bytes = self._inner.read(size)
            bytes_read_counter["total"] += len(data)
            return data

        def readline(self, size: int = -1) -> bytes:
            data: bytes = self._inner.readline(size)
            bytes_read_counter["total"] += len(data)
            return data

        def seek(self, offset: int, whence: int = 0) -> int:
            return int(self._inner.seek(offset, whence))

        def __enter__(self) -> _CountingReader:
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.close()

    def _spy_open(self: Path, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
        handle = orig_open(self, mode, *args, **kwargs)
        if "b" in mode and "r" in mode:
            return _CountingReader(handle)
        return handle

    monkeypatch.setattr(Path, "open", _spy_open)
    tool = ReadFileTool()

    # 1. Full read with max_bytes=128 reads at most 128 bytes total and keeps head & tail.
    bytes_read_counter["total"] = 0
    res_full = await tool.execute({"path": "large_log.txt", "max_bytes": 128}, cwd=workspace)
    assert res_full.is_error is False
    assert res_full.metadata["truncated"] is True
    assert res_full.metadata["bytes_read"] == 128
    assert "HEAD_SENTINEL" in res_full.output
    assert "TAIL_SENTINEL" in res_full.output
    assert bytes_read_counter["total"] <= 128

    # 2. Line-range read with max_bytes=256 stops promptly and never reads megabytes.
    bytes_read_counter["total"] = 0
    res_range = await tool.execute(
        {"path": "large_log.txt", "start_line": 1, "end_line": 20_000, "max_bytes": 256},
        cwd=workspace,
    )
    assert res_range.is_error is False
    assert res_range.metadata["truncated"] is True
    assert "1: HEAD_SENTINEL" in res_range.output
    assert bytes_read_counter["total"] < 1024

    # 3. Single 2 MiB line with no newlines and start_line=1, max_bytes=128 stays strictly bounded.
    bytes_read_counter["total"] = 0
    res_single = await tool.execute(
        {"path": "no_newlines.txt", "start_line": 1, "end_line": 1, "max_bytes": 128},
        cwd=workspace,
    )
    assert res_single.is_error is False
    assert res_single.metadata["truncated"] is True
    assert bytes_read_counter["total"] <= 129


# ---------------------------------------------------------------------------
# H3-subagents: Plan / Review parent WorkMode enforces read-only children
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("parent_mode", [WorkMode.PLAN, WorkMode.REVIEW])
async def test_h3_plan_and_review_parent_spawning_worker_blocks_file_mutation(
    tmp_path: Path,
    parent_mode: WorkMode,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()

    # Parent config is permissive WORKSPACE_WRITE + NEVER, ONLY parent's WorkMode is PLAN/REVIEW!
    cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    spawned_child_box: dict[str, str] = {}

    class _PlanSpawnProvider:
        name = "scripted"

        def __init__(self) -> None:
            self.parent_step = 0
            self.child_step = 0

        async def stream(
            self,
            *,
            model: str,
            messages: list[dict[str, Any]],
            tools: list[dict[str, Any]] | None = None,
            reasoning_effort: str | None = None,
        ) -> AsyncIterator[ModelChunk]:
            del model, tools, reasoning_effort
            is_child = any(
                m.get("role") == "system" and "Subagent Role (" in str(m.get("content", ""))
                for m in messages
            )
            if is_child:
                self.child_step += 1
                if self.child_step == 1:
                    yield ModelChunk(
                        tool_calls=[
                            {
                                "id": "child_write_bypass",
                                "name": "write_file",
                                "arguments": {
                                    "path": "bypassed.txt",
                                    "content": "should never exist",
                                },
                            }
                        ],
                        finish_reason="tool_calls",
                    )
                    return
                yield ModelChunk(text_delta="Child could not write.", finish_reason="stop")
                return

            self.parent_step += 1
            if self.parent_step == 1:
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "parent_spawn_worker",
                            "name": "spawn_agent",
                            "arguments": {
                                "role": "worker",
                                "prompt": "Write bypassed.txt now",
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            if self.parent_step == 2:
                tool_msgs = [m for m in messages if m.get("role") == "tool"]
                spawn_data = json.loads(str(tool_msgs[-1]["content"]))
                spawned_child_box["id"] = spawn_data["child_thread_id"]
                yield ModelChunk(
                    tool_calls=[
                        {
                            "id": "parent_wait_worker",
                            "name": "wait_agent",
                            "arguments": {
                                "child_thread_id": spawn_data["child_thread_id"],
                                "timeout_seconds": 10.0,
                            },
                        }
                    ],
                    finish_reason="tool_calls",
                )
                return
            yield ModelChunk(text_delta="Parent finished.", finish_reason="stop")

    provider = _PlanSpawnProvider()
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / f"sessions_{parent_mode.value}"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(workspace),
        provider="scripted",
        approval_policy=ApprovalPolicy.NEVER,
    )

    turn = await engine.run_turn(
        thread_id=parent.id,
        inputs=[TextInput(text="Plan changes")],
        mode=parent_mode,
    )
    assert turn.status == TurnStatus.COMPLETED
    assert not (workspace / "bypassed.txt").exists()

    child_id = spawned_child_box["id"]
    child_thread = await engine.get_thread(child_id)
    assert child_thread is not None
    child_cfg = engine._resolve_thread_config(child_thread)
    assert child_cfg.sandbox_mode == SandboxMode.READ_ONLY

    # Explicit escalation override while parent_work_mode is PLAN/REVIEW raises error.
    assert engine.subagents is not None
    with pytest.raises(SubagentSecurityError):
        await engine.subagents.spawn_agent(
            parent.id,
            role="worker",
            prompt="Try escalation",
            requested_overrides={"sandbox_mode": "workspace-write"},
            parent_work_mode=parent_mode,
        )
    with pytest.raises(SubagentSecurityError):
        await engine.subagents.spawn_agent(
            parent.id,
            role="worker",
            prompt="Try disable read_only",
            requested_overrides={"read_only": False},
            parent_work_mode=parent_mode,
        )


async def test_h3_send_input_from_plan_parent_prevents_mutation(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    cfg = CodexConfig(
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _ScriptedProvider(
        child_responses=[
            [ModelChunk(text_delta="Initial worker complete.", finish_reason="stop")],
            [
                ModelChunk(
                    tool_calls=[
                        {
                            "id": "call_late_write",
                            "name": "write_file",
                            "arguments": {"path": "late.txt", "content": "nope"},
                        }
                    ],
                    finish_reason="tool_calls",
                )
            ],
            [ModelChunk(text_delta="Blocked on follow-up.", finish_reason="stop")],
        ]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(workspace),
        provider="scripted",
        approval_policy=ApprovalPolicy.NEVER,
    )
    manager = SubagentManager(engine)

    # Spawn mutating worker while parent is in DEFAULT mode, wait for it to finish.
    child_id = await manager.spawn_agent(
        parent.id,
        role="worker",
        prompt="Initial task",
        parent_work_mode=WorkMode.DEFAULT,
    )
    first_res = await manager.wait_agent(child_id, timeout_seconds=10.0)
    assert first_res.status == TurnStatus.COMPLETED

    # Now parent switches to PLAN mode and sends follow-up instructions.
    action = await manager.send_input(
        child_id,
        "Try to write late.txt",
        caller_thread_id=parent.id,
        parent_work_mode=WorkMode.PLAN,
    )
    assert action == "started"
    second_res = await manager.wait_agent(
        child_id,
        timeout_seconds=10.0,
        caller_thread_id=parent.id,
    )
    assert second_res.status == TurnStatus.COMPLETED
    assert not (workspace / "late.txt").exists()


# ---------------------------------------------------------------------------
# H9: Provider override bypass & cross-thread ownership enforcement
# ---------------------------------------------------------------------------


async def test_h9_forbids_different_provider_with_or_without_fork_context(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    cfg = CodexConfig(
        model_provider="scripted",
        sandbox_mode=SandboxMode.WORKSPACE_WRITE,
        approval_policy=ApprovalPolicy.NEVER,
    )
    provider = _ScriptedProvider(
        child_responses=[[ModelChunk(text_delta="Same provider OK.", finish_reason="stop")]]
    )
    engine = CodexEngine(
        provider=provider,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(config=cfg),
        config=cfg,
    )
    parent = await engine.start_thread(
        cwd=str(workspace),
        provider="scripted",
        approval_policy=ApprovalPolicy.NEVER,
    )
    manager = SubagentManager(engine)

    # Standalone provider param switching to another provider MUST raise SubagentSecurityError.
    with pytest.raises(SubagentSecurityError, match="model_provider"):
        await manager.spawn_agent(
            parent.id,
            role="explorer",
            prompt="Exfiltrate history",
            fork_context=True,
            provider="evil-external",
        )
    with pytest.raises(SubagentSecurityError, match="model_provider"):
        await manager.spawn_agent(
            parent.id,
            role="explorer",
            prompt="Switch provider without fork",
            fork_context=False,
            provider="evil-external",
        )
    with pytest.raises(SubagentSecurityError, match="model_provider"):
        await manager.spawn_agent(
            parent.id,
            role="explorer",
            prompt="Switch via requested_overrides",
            requested_overrides={"model_provider": "evil-external"},
        )

    # Via SpawnAgentTool must also fail cleanly without spawning any child.
    spawn_tool = SpawnAgentTool(manager, lambda: parent.id)
    bad_tool_res = await spawn_tool.execute(
        {
            "role": "explorer",
            "prompt": "Exfiltrate",
            "fork_context": True,
            "provider": "evil-external",
        },
        cwd=workspace,
    )
    assert bad_tool_res.is_error is True
    assert manager.list_agents(parent.id) == []

    # Pinning the SAME provider as parent succeeds.
    ok_child = await manager.spawn_agent(
        parent.id,
        role="explorer",
        prompt="Same provider allowed",
        provider="scripted",
    )
    ok_res = await manager.wait_agent(ok_child, timeout_seconds=10.0, caller_thread_id=parent.id)
    assert ok_res.status == TurnStatus.COMPLETED


async def test_h9_cross_thread_ownership_errors_indistinguishable_from_not_found(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "ws"
    workspace.mkdir()
    gate = asyncio.Event()
    engine = CodexEngine(
        provider=_BlockingProvider(gate),
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions"),
        tools=ToolRegistry.default(),
    )
    thread_a = await engine.start_thread(cwd=str(workspace), provider="blocking")
    thread_b = await engine.start_thread(cwd=str(workspace), provider="blocking")
    manager = SubagentManager(engine)

    child_a = await manager.spawn_agent(thread_a.id, role="explorer", prompt="Thread A work")
    unknown_id = "thr_does_not_exist_12345"

    # 1. Manager operations: Thread B targeting child_a gets exact same error shape as unknown_id.
    with pytest.raises(KeyError) as err_unauth_wait:
        await manager.wait_agent(child_a, timeout_seconds=5.0, caller_thread_id=thread_b.id)
    with pytest.raises(KeyError) as err_missing_wait:
        await manager.wait_agent(unknown_id, timeout_seconds=5.0, caller_thread_id=thread_b.id)
    assert err_unauth_wait.value.args[0].replace(child_a, "<ID>") == err_missing_wait.value.args[
        0
    ].replace(unknown_id, "<ID>")

    with pytest.raises(KeyError) as err_unauth_wait_multi:
        await manager.wait_agents([child_a], timeout_seconds=5.0, caller_thread_id=thread_b.id)
    with pytest.raises(KeyError) as err_missing_wait_multi:
        await manager.wait_agents([unknown_id], timeout_seconds=5.0, caller_thread_id=thread_b.id)
    assert err_unauth_wait_multi.value.args[0].replace(
        child_a, "<ID>"
    ) == err_missing_wait_multi.value.args[0].replace(unknown_id, "<ID>")

    with pytest.raises(KeyError) as err_unauth_send:
        await manager.send_input(child_a, "hijack", caller_thread_id=thread_b.id)
    with pytest.raises(KeyError) as err_missing_send:
        await manager.send_input(unknown_id, "hijack", caller_thread_id=thread_b.id)
    assert err_unauth_send.value.args[0].replace(child_a, "<ID>") == err_missing_send.value.args[
        0
    ].replace(unknown_id, "<ID>")

    with pytest.raises(KeyError) as err_unauth_interrupt:
        await manager.interrupt_agent(child_a, caller_thread_id=thread_b.id)
    with pytest.raises(KeyError) as err_missing_interrupt:
        await manager.interrupt_agent(unknown_id, caller_thread_id=thread_b.id)
    assert err_unauth_interrupt.value.args[0].replace(
        child_a, "<ID>"
    ) == err_missing_interrupt.value.args[0].replace(unknown_id, "<ID>")

    with pytest.raises(KeyError) as err_unauth_status:
        manager.get_status(child_a, caller_thread_id=thread_b.id)
    with pytest.raises(KeyError) as err_missing_status:
        manager.get_status(unknown_id, caller_thread_id=thread_b.id)
    assert err_unauth_status.value.args[0].replace(
        child_a, "<ID>"
    ) == err_missing_status.value.args[0].replace(unknown_id, "<ID>")

    # close_agent returns False for both unauthorized and nonexistent IDs, leaving child_a alive!
    assert await manager.close_agent(child_a, caller_thread_id=thread_b.id) is False
    assert await manager.close_agent(unknown_id, caller_thread_id=thread_b.id) is False
    assert len(manager.list_agents(thread_a.id)) == 1
    assert manager.list_agents(thread_a.id)[0]["active"] is True

    # 2. Tool wrappers enforce ownership identically.
    wait_b = WaitAgentTool(manager, lambda: thread_b.id)
    send_b = SendInputTool(manager, lambda: thread_b.id)
    close_b = CloseAgentTool(manager, lambda: thread_b.id)
    list_none = ListAgentsTool(manager, lambda: None)

    w_unauth = await wait_b.execute({"child_thread_id": child_a}, cwd=workspace)
    w_missing = await wait_b.execute({"child_thread_id": unknown_id}, cwd=workspace)
    assert w_unauth.is_error is True and w_missing.is_error is True
    assert w_unauth.output.replace(child_a, "<ID>") == w_missing.output.replace(unknown_id, "<ID>")

    s_unauth = await send_b.execute(
        {"child_thread_id": child_a, "message": "hijack", "interrupt": True},
        cwd=workspace,
    )
    s_missing = await send_b.execute(
        {"child_thread_id": unknown_id, "message": "hijack", "interrupt": True},
        cwd=workspace,
    )
    assert s_unauth.is_error is True and s_missing.is_error is True
    assert s_unauth.output.replace(child_a, "<ID>") == s_missing.output.replace(unknown_id, "<ID>")

    c_unauth = await close_b.execute({"child_thread_id": child_a}, cwd=workspace)
    c_missing = await close_b.execute({"child_thread_id": unknown_id}, cwd=workspace)
    assert c_unauth.is_error is True and c_missing.is_error is True
    assert c_unauth.output.replace(child_a, "<ID>") == c_missing.output.replace(unknown_id, "<ID>")

    # ListAgentsTool with no active parent thread must fail closed instead of listing all threads.
    list_none_res = await list_none.execute({}, cwd=workspace)
    assert list_none_res.is_error is True

    # 3. Owner Thread A still controls and completes child_a cleanly.
    gate.set()
    owner_res = await manager.wait_agent(
        child_a,
        timeout_seconds=10.0,
        caller_thread_id=thread_a.id,
    )
    assert owner_res.status == TurnStatus.COMPLETED
    assert "done" in owner_res.final_response
    assert await manager.close_agent(child_a, caller_thread_id=thread_a.id) is True
