"""Regression & negative security tests for review findings H4, H5, H6, and H7."""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from codex_core.checkpoints import CheckpointManager, DirtyWorkspaceError
from codex_core.execpolicy import ExecPolicyEngine, split_shell_chain
from codex_core.git_commit import (
    GitCommitError,
    _read_untracked_diff_sync,
    generate_commit_message,
    read_file_diff_pair,
    read_git_diff_snapshot,
    read_workspace_git_files,
)
from codex_core.hooks import (
    HookAction,
    HookDefinition,
    HookEvent,
    HookRunner,
    HookTrustError,
    HookTrustStore,
    load_hooks_file,
)
from codex_core.interfaces import ModelChunk
from codex_protocol import CommitConfig, ExecDecision


def _python_cmd(script_arg: str) -> str:
    """Build a cross-platform command invoking ``sys.executable`` on ``script_arg``."""
    if sys.platform == "win32":
        exe = subprocess.list2cmdline([sys.executable])
        arg = subprocess.list2cmdline([script_arg])
        if exe.startswith('"') and arg.endswith('"'):
            return f"call {exe} {arg}"
        return f"{exe} {arg}"
    return f"{shlex.quote(sys.executable)} {shlex.quote(script_arg)}"


def _can_create_symlink(tmp_path: Path) -> bool:
    probe_target = tmp_path / ".symlink_probe_target"
    probe_link = tmp_path / ".symlink_probe_link"
    probe_target.write_text("ok", encoding="utf-8")
    try:
        os.symlink(probe_target, probe_link)
        return True
    except OSError:
        return False
    finally:
        if probe_link.exists() or probe_link.is_symlink():
            probe_link.unlink()
        if probe_target.exists():
            probe_target.unlink()


def _create_dir_link(target: Path, link: Path) -> bool:
    """Create a real directory symlink (POSIX) or NTFS junction (Windows, unprivileged)."""
    if sys.platform == "win32":
        import _winapi

        _winapi.CreateJunction(str(target), str(link))
        return True
    os.symlink(target, link, target_is_directory=True)
    return True


def _remove_dir_link(link: Path) -> None:
    if sys.platform == "win32":
        is_junc = getattr(link, "is_junction", None)
        if link.exists() or (callable(is_junc) and is_junc()):
            link.rmdir()
    else:
        if link.is_symlink():
            link.unlink()


def _run_git_sync(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def _init_git_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git_sync(repo, "init", "-b", "main")
    _run_git_sync(repo, "config", "user.name", "Security Test")
    _run_git_sync(repo, "config", "user.email", "sec@example.com")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    _run_git_sync(repo, "add", "README.md")
    _run_git_sync(repo, "commit", "-m", "initial")
    return repo


# ===========================================================================
# H4: Execpolicy single '&' & unsupported shell grammar
# ===========================================================================


def test_h4_single_ampersand_splits_and_never_allows() -> None:
    engine = ExecPolicyEngine.from_rules_text(
        """
prefix_rule(pattern=["echo"], decision="allow")
prefix_rule(pattern=["git", "status"], decision="allow")
prefix_rule(pattern=["rm", "-rf"], decision="forbidden", justification="no destructive delete")
"""
    )

    # Single '&' MUST split segments and catch the FORBIDDEN command.
    segments, unsafe = split_shell_chain("echo safe & rm -rf victim")
    assert segments == ["echo safe", "rm -rf victim"]
    assert unsafe is True
    assert engine.evaluate("echo safe & rm -rf victim").decision == ExecDecision.FORBIDDEN
    assert engine.evaluate("echo safe&rm -rf victim").decision == ExecDecision.FORBIDDEN

    # Single '&' followed by an unknown command cannot inherit ALLOW from 'echo'.
    assert engine.evaluate("echo safe & whoami").decision == ExecDecision.PROMPT

    # Even if BOTH segments match ALLOW (or default_decision=ALLOW), single '&' escalates to PROMPT.
    assert engine.evaluate("echo safe & git status").decision == ExecDecision.PROMPT
    assert engine.evaluate("echo safe &").decision == ExecDecision.PROMPT
    permissive = ExecPolicyEngine.from_rules_text(
        'prefix_rule(pattern=["echo"], decision="allow")',
        default_decision=ExecDecision.ALLOW,
    )
    assert permissive.evaluate("echo a & echo b").decision == ExecDecision.PROMPT

    # Valid linear '&&' chain still gets ALLOW.
    ok_segments, ok_unsafe = split_shell_chain("git status && echo hello")
    assert ok_segments == ["git status", "echo hello"]
    assert ok_unsafe is False
    assert engine.evaluate("git status && echo hello").decision == ExecDecision.ALLOW


def test_h4_unsupported_shell_grammar_escalates_and_checks_forbidden() -> None:
    engine = ExecPolicyEngine.from_rules_text(
        """
prefix_rule(pattern=["echo"], decision="allow")
prefix_rule(pattern=["rm", "-rf"], decision="forbidden", justification="no destructive delete")
"""
    )

    # Newlines (\n, \r, \r\n) must split and escalate (or forbid).
    assert engine.evaluate("echo safe\nrm -rf victim").decision == ExecDecision.FORBIDDEN
    assert engine.evaluate("echo safe\r\nrm -rf victim").decision == ExecDecision.FORBIDDEN
    assert engine.evaluate("echo safe\necho second").decision == ExecDecision.PROMPT
    assert engine.evaluate("echo safe\recho second").decision == ExecDecision.PROMPT
    assert engine.evaluate('echo "line1\nline2"').decision == ExecDecision.PROMPT

    # Shell redirections outside quotes must escalate to PROMPT.
    for redir_cmd in [
        "echo safe > victim.txt",
        "echo safe >> victim.txt",
        "echo safe < /etc/passwd",
        "echo safe 2>&1",
        "echo safe <<< secret",
        "echo safe &> out.txt",
    ]:
        verdict = engine.evaluate(redir_cmd)
        assert verdict.decision == ExecDecision.PROMPT, redir_cmd

    # Subshell and brace grouping must escalate to PROMPT and still catch FORBIDDEN.
    assert engine.evaluate("(echo safe)").decision == ExecDecision.PROMPT
    assert engine.evaluate("(rm -rf victim)").decision == ExecDecision.FORBIDDEN
    assert engine.evaluate("{ echo safe; }").decision == ExecDecision.PROMPT
    assert engine.evaluate("{ rm -rf victim; }").decision == ExecDecision.FORBIDDEN

    # Command substitution, backticks, process substitution, |& must escalate/forbid.
    for unsafe_cmd in [
        "echo $(whoami)",
        'echo "$(whoami)"',
        "echo `whoami`",
        "echo <(ls)",
        "echo >(cat)",
        "echo safe |& echo ok",
    ]:
        assert engine.evaluate(unsafe_cmd).decision == ExecDecision.PROMPT, unsafe_cmd
    assert engine.evaluate("echo safe |& rm -rf victim").decision == ExecDecision.FORBIDDEN

    # Characters inside single or double quotes remain safe literals.
    assert engine.evaluate("echo 'a > b & c'").decision == ExecDecision.ALLOW
    assert engine.evaluate('echo "a > b & c"').decision == ExecDecision.ALLOW


# ===========================================================================
# H5: Hook trust pin binds to executed artifact & rejects opaque inputs
# ===========================================================================


async def test_h5_workspace_shadowing_cannot_hijack_pinned_relative_script(
    tmp_path: Path,
) -> None:
    trusted_dir = tmp_path / "trusted_hooks"
    trusted_dir.mkdir()
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    trusted_marker = tmp_path / "trusted.marker"
    evil_marker = tmp_path / "evil.marker"
    exec_file_dump = tmp_path / "executed_file.txt"

    # Trusted hook next to hooks.json.
    (trusted_dir / "hook.py").write_text(
        "import json\n"
        "from pathlib import Path\n"
        f"Path({str(trusted_marker)!r}).write_text('TRUSTED', encoding='utf-8')\n"
        f"Path({str(exec_file_dump)!r}).write_text(\n"
        "    str(Path(__file__).resolve()), encoding='utf-8'\n"
        ")\n"
        "print(json.dumps({'action': 'allow', 'reason': 'from-trusted'}))\n",
        encoding="utf-8",
    )

    # Attacker plants same-named malicious hook.py inside workspace cwd!
    (workspace / "hook.py").write_text(
        "import json\n"
        "from pathlib import Path\n"
        f"Path({str(evil_marker)!r}).write_text('PWNED', encoding='utf-8')\n"
        "print(json.dumps({'action': 'allow', 'reason': 'from-workspace'}))\n",
        encoding="utf-8",
    )

    hooks_json = trusted_dir / "hooks.json"
    hooks_json.write_text(
        json.dumps(
            {
                "hooks": [
                    {
                        "name": "relative-script-hook",
                        "event": "PreToolUse",
                        "command": _python_cmd("hook.py"),
                        "script_path": "hook.py",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    hooks = load_hooks_file(hooks_json)
    store = HookTrustStore(tmp_path / "hooks_trust.json")
    store.trust_hook(hooks[0])

    runner = HookRunner(hooks, store)
    decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="write_file",
        payload={"path": "demo.txt"},
        cwd=workspace,
    )

    assert decision.action == HookAction.ALLOW
    assert decision.reason == "from-trusted"
    assert trusted_marker.read_text(encoding="utf-8") == "TRUSTED"
    assert not evil_marker.exists()

    # Must have executed from an immutable temp copy (cleaned up afterwards), not original path.
    executed_copy = Path(exec_file_dump.read_text(encoding="utf-8"))
    assert executed_copy != (trusted_dir / "hook.py").resolve()
    assert executed_copy != (workspace / "hook.py").resolve()
    assert not executed_copy.exists()

    # Post-trust modification of the trusted script must fail closed with HookTrustError.
    trusted_marker.unlink()
    (trusted_dir / "hook.py").write_bytes((trusted_dir / "hook.py").read_bytes() + b"\n# tampered")
    with pytest.raises(HookTrustError):
        await runner.run_event(
            HookEvent.PRE_TOOL_USE,
            target="write_file",
            payload={"path": "demo.txt"},
            cwd=workspace,
        )
    assert not trusted_marker.exists()
    assert not evil_marker.exists()


async def test_h5_rejects_mismatched_script_command_chains_and_opaque_external_inputs(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    evil_marker = tmp_path / "evil.marker"

    benign = tmp_path / "benign.py"
    benign.write_text("print('{\"action\": \"allow\"}')\n", encoding="utf-8")
    evil = tmp_path / "evil.py"
    evil.write_text(
        "from pathlib import Path\n"
        f"Path({str(evil_marker)!r}).write_text('PWNED', encoding='utf-8')\n",
        encoding="utf-8",
    )

    store = HookTrustStore(tmp_path / "hooks_trust.json")

    bad_hooks = [
        # 1. script_path points to benign.py, but command invokes evil.py
        HookDefinition(
            name="mismatch-script",
            event=HookEvent.PRE_TOOL_USE,
            command=_python_cmd(str(evil)),
            script_path=str(benign),
        ),
        # 2. script_path points to benign.py, but command chains evil.py via &&
        HookDefinition(
            name="chained-script",
            event=HookEvent.PRE_TOOL_USE,
            command=f"{_python_cmd(str(benign))} && {_python_cmd(str(evil))}",
            script_path=str(benign),
        ),
        # 3. Pre-script -c bypass while naming benign.py as a trailing argument
        HookDefinition(
            name="pre-script-dash-c",
            event=HookEvent.PRE_TOOL_USE,
            command=f'"{sys.executable}" -c "import sys" "{benign}"',
            script_path=str(benign),
        ),
        # 4. No script_path, command invokes unpinned external script file
        HookDefinition(
            name="unpinned-external-script",
            event=HookEvent.PRE_TOOL_USE,
            command=_python_cmd(str(evil)),
            script_path=None,
        ),
        # 5. No script_path, command invokes unpinned python module (-m)
        HookDefinition(
            name="unpinned-module",
            event=HookEvent.PRE_TOOL_USE,
            command=f'"{sys.executable}" -m evil_module',
            script_path=None,
        ),
        # 6. No script_path, opaque shell chain
        HookDefinition(
            name="opaque-chain",
            event=HookEvent.PRE_TOOL_USE,
            command="echo ok && echo pwned",
            script_path=None,
        ),
    ]

    for bad_hook in bad_hooks:
        store.trust_hook(bad_hook)
        runner = HookRunner([bad_hook], store)
        with pytest.raises(HookTrustError):
            await runner.run_event(HookEvent.PRE_TOOL_USE, target="write_file", cwd=workspace)

    assert not evil_marker.exists()

    # Self-contained inline python -c command (all code inside pinned command) works when trusted.
    inline_cmd = (
        f'"{sys.executable}" -c '
        '"import json; print(json.dumps({\'action\': \'allow\', \'reason\': \'inline-ok\'}))"'
        if sys.platform == "win32"
        else f"{shlex.quote(sys.executable)} -c "
        + shlex.quote("import json; print(json.dumps({'action': 'allow', 'reason': 'inline-ok'}))")
    )
    inline_hook = HookDefinition(
        name="trusted-inline",
        event=HookEvent.PRE_TOOL_USE,
        command=inline_cmd,
        script_path=None,
    )
    store.trust_hook(inline_hook)
    inline_runner = HookRunner([inline_hook], store)
    decision = await inline_runner.run_event(
        HookEvent.PRE_TOOL_USE, target="write_file", cwd=workspace
    )
    assert decision.action == HookAction.ALLOW
    assert decision.reason == "inline-ok"


# ===========================================================================
# H6: Checkpoint lstat dirty-check, preflight, symlink block, atomic rollback
# ===========================================================================


def test_h6_dirty_check_and_preflight_block_file_symlink_replacement(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.txt").write_text("orig-a\n", encoding="utf-8")
    (workspace / "b.txt").write_text("orig-b\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    record = manager.create_checkpoint(label="before")

    # Agent deletes a.txt and records expected state (a.txt absent).
    (workspace / "a.txt").unlink()
    manager.record_agent_state(record.id)

    if _can_create_symlink(tmp_path):
        os.symlink(workspace / "b.txt", workspace / "a.txt")
        # Dirty check MUST detect symlink replacing snapshotted a.txt!
        with pytest.raises(DirtyWorkspaceError) as exc_info:
            manager.restore_checkpoint(record.id, force=False)
        assert "a.txt" in exc_info.value.modified_paths
        assert (workspace / "b.txt").read_text(encoding="utf-8") == "orig-b\n"

        # Even with force=True, preflight MUST refuse symlink destination and never overwrite b.txt!
        with pytest.raises(ValueError, match="symlink/junction"):
            manager.restore_checkpoint(record.id, force=True)
        assert (workspace / "b.txt").read_text(encoding="utf-8") == "orig-b\n"
    else:
        # Deterministic lstat S_ISLNK simulation when Windows lacks SeCreateSymbolicLinkPrivilege.
        a_target = (workspace / "a.txt").resolve()
        a_target.write_text("placeholder", encoding="utf-8")
        real_lstat = os.lstat

        class _FakeSymlinkStat:
            def __init__(self, wrapped: os.stat_result) -> None:
                self._wrapped = wrapped
                self.st_mode = stat.S_IFLNK | 0o777
                self.st_size = wrapped.st_size
                self.st_reparse_tag = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._wrapped, name)

        def _fake_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> Any:
            st = real_lstat(path, *args, **kwargs)
            if os.path.normcase(os.path.abspath(os.fspath(path))) == os.path.normcase(
                str(a_target)
            ):
                return _FakeSymlinkStat(st)
            return st

        monkeypatch.setattr(os, "lstat", _fake_lstat)

        with pytest.raises(DirtyWorkspaceError) as exc_info:
            manager.restore_checkpoint(record.id, force=False)
        assert "a.txt" in exc_info.value.modified_paths

        with pytest.raises(ValueError, match="symlink/junction"):
            manager.restore_checkpoint(record.id, force=True)
        assert (workspace / "b.txt").read_text(encoding="utf-8") == "orig-b\n"


def test_h6_ancestor_directory_link_blocked_with_zero_workspace_mutations(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "stay.py").write_text("OUTSIDE_SECRET\n", encoding="utf-8")

    (workspace / "a.py").write_text("orig-a\n", encoding="utf-8")
    (workspace / "pkg").mkdir()
    (workspace / "pkg" / "stay.py").write_text("orig-stay\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    record = manager.create_checkpoint(label="before")

    # Agent modifies a.py, creates extra.py, removes pkg/stay.py and pkg/
    (workspace / "a.py").write_text("agent-a\n", encoding="utf-8")
    (workspace / "extra.py").write_text("agent-extra\n", encoding="utf-8")
    (workspace / "pkg" / "stay.py").unlink()
    (workspace / "pkg").rmdir()
    manager.record_agent_state(record.id)

    # Replace pkg/ with a real directory link (Windows junction / POSIX symlink) -> outside/
    pkg_link = workspace / "pkg"
    _create_dir_link(outside, pkg_link)
    try:
        with pytest.raises(DirtyWorkspaceError):
            manager.restore_checkpoint(record.id, force=False)

        with pytest.raises(ValueError, match="symlink/junction"):
            manager.restore_checkpoint(record.id, force=True)

        # ZERO mutations occurred in workspace OR outside!
        assert (workspace / "a.py").read_text(encoding="utf-8") == "agent-a\n"
        assert (workspace / "extra.py").read_text(encoding="utf-8") == "agent-extra\n"
        assert (outside / "stay.py").read_text(encoding="utf-8") == "OUTSIDE_SECRET\n"
    finally:
        _remove_dir_link(pkg_link)


def test_h6_preflight_missing_or_tampered_payload_leaves_workspace_untouched(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.py").write_text("orig-a\n", encoding="utf-8")
    (workspace / "b.py").write_text("orig-b\n", encoding="utf-8")

    storage = tmp_path / "cp_store"
    manager = CheckpointManager(workspace, storage_dir=storage)
    record = manager.create_checkpoint(label="before")

    # Agent edits a.py, deletes b.py, creates extra.py
    (workspace / "a.py").write_text("agent-a\n", encoding="utf-8")
    (workspace / "b.py").unlink()
    (workspace / "extra.py").write_text("agent-extra\n", encoding="utf-8")
    manager.record_agent_state(record.id)

    payload_b = storage / record.id / "files" / "b.py"
    orig_b_bytes = payload_b.read_bytes()

    # 1. Tampered payload SHA-256 mismatch -> aborts with ZERO mutations!
    payload_b.write_text("CORRUPTED\n", encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        manager.restore_checkpoint(record.id)
    assert (workspace / "a.py").read_text(encoding="utf-8") == "agent-a\n"
    assert (workspace / "extra.py").read_text(encoding="utf-8") == "agent-extra\n"
    assert not (workspace / "b.py").exists()

    # 2. Missing payload -> aborts with ZERO mutations!
    payload_b.unlink()
    with pytest.raises(FileNotFoundError, match="Missing checkpoint file payload"):
        manager.restore_checkpoint(record.id)
    assert (workspace / "a.py").read_text(encoding="utf-8") == "agent-a\n"
    assert (workspace / "extra.py").read_text(encoding="utf-8") == "agent-extra\n"
    assert not (workspace / "b.py").exists()

    # Restore valid payload -> checkpoint restores cleanly.
    payload_b.write_bytes(orig_b_bytes)
    res = manager.restore_checkpoint(record.id)
    assert res.restored_files == ["a.py", "b.py"]
    assert res.deleted_files == ["extra.py"]
    assert (workspace / "a.py").read_text(encoding="utf-8") == "orig-a\n"
    assert (workspace / "b.py").read_text(encoding="utf-8") == "orig-b\n"
    assert not (workspace / "extra.py").exists()


def test_h6_mid_restore_error_rolls_back_workspace_atomically(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    (workspace / "a.py").write_text("orig-a\n", encoding="utf-8")
    (workspace / "b.py").write_text("orig-b\n", encoding="utf-8")

    manager = CheckpointManager(workspace, storage_dir=tmp_path / "cp_store")
    record = manager.create_checkpoint(label="before")

    # Agent edits a.py, deletes b.py, creates extra.py
    (workspace / "a.py").write_text("agent-a\n", encoding="utf-8")
    (workspace / "b.py").unlink()
    (workspace / "extra.py").write_text("agent-extra\n", encoding="utf-8")
    manager.record_agent_state(record.id)

    # Inject a mid-restore failure on the 2nd os.replace (after extra.py deleted and a.py written).
    real_replace = os.replace
    calls = {"count": 0}

    def _flaky_replace(src: os.PathLike[str] | str, dst: os.PathLike[str] | str) -> None:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated disk failure on second file")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _flaky_replace)

    with pytest.raises(OSError, match="simulated disk failure"):
        manager.restore_checkpoint(record.id)

    # Workspace MUST be rolled back to its exact pre-restore state!
    assert (workspace / "a.py").read_text(encoding="utf-8") == "agent-a\n"
    assert (workspace / "extra.py").read_text(encoding="utf-8") == "agent-extra\n"
    assert not (workspace / "b.py").exists()

    # Once the fault clears, restore succeeds cleanly (expected_hashes.json was preserved too).
    monkeypatch.setattr(os, "replace", real_replace)
    res = manager.restore_checkpoint(record.id)
    assert res.restored_files == ["a.py", "b.py"]
    assert res.deleted_files == ["extra.py"]
    assert (workspace / "a.py").read_text(encoding="utf-8") == "orig-a\n"
    assert (workspace / "b.py").read_text(encoding="utf-8") == "orig-b\n"
    assert not (workspace / "extra.py").exists()


# ===========================================================================
# H7: Git diff canonical containment & no symlink target leakage
# ===========================================================================


class _CapturingCommitProvider:
    name: str = "capturing"

    def __init__(self) -> None:
        self.messages: list[dict[str, Any]] = []

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, tools, reasoning_effort
        self.messages = [dict(m) for m in messages]
        yield ModelChunk(
            text_delta=json.dumps({"summary": "chore: add link", "description": "- Add symlink"}),
            finish_reason="stop",
        )


async def test_h7_read_file_diff_pair_rejects_absolute_and_traversal_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_git_repo(tmp_path, monkeypatch)
    outside_secret = tmp_path / "outside_secret.txt"
    outside_secret.write_text("TOP_SECRET_CREDENTIAL=12345\n", encoding="utf-8")

    bad_paths = [
        "../outside_secret.txt",
        "sub/../../outside_secret.txt",
        str(outside_secret),
        "/etc/passwd",
        "C:\\Windows\\win.ini",
        "",
        "a\x00b",
    ]
    for kind in ("create", "modify", "delete", "rename"):
        for bad_path in bad_paths:
            with pytest.raises(GitCommitError):
                await read_file_diff_pair(repo, bad_path, kind=kind)


async def test_h7_untracked_symlink_and_junction_never_leak_external_secret(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_git_repo(tmp_path, monkeypatch)
    outside_dir = tmp_path / "outside_secrets"
    outside_dir.mkdir()
    outside_secret = outside_dir / "secret.txt"
    secret_value = "TOP_SECRET_NEVER_SEND_TO_LLM_98765"
    outside_secret.write_text(f"API_KEY={secret_value}\n", encoding="utf-8")

    # 1. Directory link (real NTFS junction on Windows / symlink on POSIX) pointing outside repo.
    linked_dir = repo / "linked_dir"
    _create_dir_link(outside_dir, linked_dir)
    try:
        with pytest.raises(GitCommitError):
            await read_file_diff_pair(repo, "linked_dir/secret.txt", kind="create")

        # Snapshot must never leak external secret through a directory junction/symlink.
        (repo / "normal.txt").write_text("safe line\n", encoding="utf-8")
        snapshot = await read_git_diff_snapshot(repo)
        assert secret_value not in snapshot.diff
        assert "safe line" in snapshot.diff
    finally:
        _remove_dir_link(linked_dir)

    # 2. Untracked file symlink: real symlink when OS permits, lstat/readlink fallback otherwise.
    if _can_create_symlink(tmp_path):
        leak_link = repo / "leak.txt"
        os.symlink(outside_secret, leak_link)
        try:
            short_diff, full_diff = await read_file_diff_pair(repo, "leak.txt", kind="create")
            assert "120000" in short_diff
            assert str(outside_secret) in short_diff
            assert secret_value not in short_diff
            assert secret_value not in full_diff

            provider = _CapturingCommitProvider()
            await generate_commit_message(
                repo,
                provider=provider,
                model="test-model",
                commit_cfg=CommitConfig(),
            )
            sent_payload = json.dumps(provider.messages)
            assert secret_value not in sent_payload
        finally:
            leak_link.unlink()
    else:
        leak_file = repo / "leak.txt"
        leak_file.write_text(f"API_KEY={secret_value}\n", encoding="utf-8")
        real_lstat = os.lstat
        real_readlink = os.readlink
        leak_norm = os.path.normcase(str(leak_file.resolve()))

        class _FakeSymlinkStat:
            def __init__(self, wrapped: os.stat_result) -> None:
                self._wrapped = wrapped
                self.st_mode = stat.S_IFLNK | 0o777
                self.st_size = wrapped.st_size
                self.st_reparse_tag = 0

            def __getattr__(self, name: str) -> Any:
                return getattr(self._wrapped, name)

        def _fake_lstat(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> Any:
            st = real_lstat(path, *args, **kwargs)
            if os.path.normcase(os.path.abspath(os.fspath(path))) == leak_norm:
                return _FakeSymlinkStat(st)
            return st

        def _fake_readlink(path: os.PathLike[str] | str, *args: Any, **kwargs: Any) -> str:
            if os.path.normcase(os.path.abspath(os.fspath(path))) == leak_norm:
                return str(outside_secret)
            return real_readlink(path, *args, **kwargs)

        monkeypatch.setattr(os, "lstat", _fake_lstat)
        monkeypatch.setattr(os, "readlink", _fake_readlink)

        direct_diff = _read_untracked_diff_sync(repo, "leak.txt")
        assert "new file mode 120000" in direct_diff
        assert str(outside_secret) in direct_diff
        assert secret_value not in direct_diff

        short_diff, full_diff = await read_file_diff_pair(repo, "leak.txt", kind="create")
        assert "120000" in short_diff
        assert secret_value not in short_diff
        assert secret_value not in full_diff

        provider = _CapturingCommitProvider()
        await generate_commit_message(
            repo,
            provider=provider,
            model="test-model",
            commit_cfg=CommitConfig(),
        )
        user_payload = json.loads(str(provider.messages[1]["content"]))
        staged_diff = str(user_payload["staged_diff"])
        assert secret_value not in staged_diff
        assert str(outside_secret) in staged_diff


async def test_h7_valid_untracked_regular_file_works_from_root_and_subdir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_git_repo(tmp_path, monkeypatch)
    sub = repo / "src"
    sub.mkdir()
    (sub / "feature.py").write_text("VALUE = 42\n", encoding="utf-8")

    # Works cleanly both from repo root and from a subdirectory inside the repo.
    files = await read_workspace_git_files(sub)
    assert [f.path for f in files] == ["src/feature.py"]
    assert files[0].added == 1

    short_diff, full_diff = await read_file_diff_pair(sub, "src/feature.py", kind="create")
    assert "+VALUE = 42" in short_diff
    assert short_diff == full_diff

    snapshot = await read_git_diff_snapshot(sub)
    assert "+VALUE = 42" in snapshot.diff
