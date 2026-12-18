"""Unit tests for Wave 1 Core Security B: H8, H10, H12 (memories), and AutoReview."""

from __future__ import annotations

import asyncio
import json
import shutil
import subprocess
from collections.abc import AsyncIterator, Awaitable, Callable
from pathlib import Path
from typing import Any

import pytest

from codex_core.auto_review import AutoReviewGate
from codex_core.fake_provider import FakeModelProvider
from codex_core.interfaces import ModelChunk
from codex_core.memories import (
    REDACTION_PLACEHOLDER,
    MemoryStore,
    redact_data,
    redact_secrets,
    redact_text,
)
from codex_core.plugins import PluginManager, PluginRegistryError
from codex_core.worktrees import WorktreeError, WorktreeManager
from codex_protocol import ApprovalDecision

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _create_plugin_bundle(
    bundle_dir: Path,
    *,
    name: str = "demo-plugin",
    version: str = "1.0.0",
    marker: str = "v1",
) -> Path:
    bundle_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir = bundle_dir / ".codex-plugin"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": name,
        "version": version,
        "description": f"Test plugin {version}",
        "skills_dir": "skills",
        "mcp_servers": {"demo-mcp": {"command": "python", "args": ["-V"]}},
        "hooks_file": "hooks.json",
        "agents_dir": "agents",
    }
    (manifest_dir / "plugin.json").write_text(json.dumps(manifest), encoding="utf-8")
    (bundle_dir / "skills").mkdir(exist_ok=True)
    (bundle_dir / "hooks.json").write_text(json.dumps({"PreToolUse": []}), encoding="utf-8")
    (bundle_dir / "agents").mkdir(exist_ok=True)
    (bundle_dir / "marker.txt").write_text(marker, encoding="utf-8")
    return bundle_dir


def _git(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.strip()


def _init_git_repo(repo: Path) -> Path:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.name", "Codex Test")
    _git(repo, "config", "user.email", "codex-test@example.com")
    (repo / "app.py").write_text("line1\nline2\nline3\n", encoding="utf-8")
    (repo / "other.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "app.py", "other.py")
    _git(repo, "commit", "-m", "initial commit")
    return repo


# ---------------------------------------------------------------------------
# H8: PluginManager fail-closed registry, default-disabled unregistered, transactional upgrade
# ---------------------------------------------------------------------------


def test_h8_corrupted_registry_fails_closed(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    manager = PluginManager(plugins_dir=plugins_dir)
    src = _create_plugin_bundle(tmp_path / "src_a", name="plugin-a")
    manager.install_local(src)
    manager.set_enabled("plugin-a", False)

    # Corrupt registry.json with invalid JSON -> must fail closed, never re-enable plugins.
    manager.registry_path.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(PluginRegistryError):
        manager.list_plugins()
    with pytest.raises(PluginRegistryError):
        manager.list_plugins(only_enabled=True)
    with pytest.raises(PluginRegistryError):
        manager.collect_skill_dirs()
    with pytest.raises(PluginRegistryError):
        manager.collect_mcp_servers()
    with pytest.raises(PluginRegistryError):
        manager.collect_hooks_files()
    with pytest.raises(PluginRegistryError):
        manager.collect_agents_dirs()
    with pytest.raises(PluginRegistryError):
        manager.set_enabled("plugin-a", True)
    with pytest.raises(PluginRegistryError):
        manager.remove("plugin-a")
    with pytest.raises(PluginRegistryError):
        manager.install_local(_create_plugin_bundle(tmp_path / "src_b", name="plugin-b"))

    # Invalid top-level schema -> also fails closed.
    manager.registry_path.write_text(json.dumps(["not", "an", "object"]), encoding="utf-8")
    with pytest.raises(PluginRegistryError):
        manager.list_plugins()

    # Missing/non-dict "plugins" key -> fails closed.
    manager.registry_path.write_text(json.dumps({"plugins": "bad"}), encoding="utf-8")
    with pytest.raises(PluginRegistryError):
        manager.list_plugins()

    # Non-bool "enabled" value -> fails closed.
    manager.registry_path.write_text(
        json.dumps({"plugins": {"plugin-a": {"enabled": "yes"}}}),
        encoding="utf-8",
    )
    with pytest.raises(PluginRegistryError):
        manager.list_plugins()


def test_h8_deleted_registry_and_unregistered_bundle_default_disabled(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    manager = PluginManager(plugins_dir=plugins_dir)
    src = _create_plugin_bundle(tmp_path / "src_a", name="plugin-a")
    manager.install_local(src)
    assert len(manager.list_plugins(only_enabled=True)) == 1

    # Deleting registry.json must NOT re-enable plugins; all become disabled.
    manager.registry_path.unlink()
    listed = manager.list_plugins()
    assert len(listed) == 1
    assert listed[0].manifest.name == "plugin-a"
    assert listed[0].enabled is False
    assert manager.list_plugins(only_enabled=True) == []
    assert manager.collect_skill_dirs() == []
    assert manager.collect_mcp_servers() == {}
    assert manager.collect_hooks_files() == []
    assert manager.collect_agents_dirs() == []

    # Manually copied bundle on disk without registry entry defaults to enabled=False.
    manual_dest = plugins_dir / "manual-bundle"
    _create_plugin_bundle(manual_dest, name="manual-bundle")
    manual_entries = {p.manifest.name: p for p in manager.list_plugins()}
    assert manual_entries["manual-bundle"].enabled is False
    assert manager.list_plugins(only_enabled=True) == []

    # Explicit set_enabled(True) registers and enables it.
    enabled = manager.set_enabled("manual-bundle", True)
    assert enabled.enabled is True
    assert [p.manifest.name for p in manager.list_plugins(only_enabled=True)] == ["manual-bundle"]


def test_h8_transactional_upgrade_restores_backup_on_move_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugins_dir = tmp_path / "plugins"
    manager = PluginManager(plugins_dir=plugins_dir)
    src_v1 = _create_plugin_bundle(
        tmp_path / "src_v1", name="demo-plugin", version="1.0.0", marker="v1"
    )
    installed_v1 = manager.install_local(src_v1)
    assert (installed_v1.root / "marker.txt").read_text(encoding="utf-8") == "v1"

    src_v2 = _create_plugin_bundle(
        tmp_path / "src_v2", name="demo-plugin", version="2.0.0", marker="v2"
    )

    real_move = shutil.move
    move_calls = 0

    def _flaky_move(src: str, dst: str, *args: Any, **kwargs: Any) -> Any:
        nonlocal move_calls
        move_calls += 1
        # 1st move: dest -> backup (succeeds); 2nd move: staged_copy -> dest (fails!)
        if move_calls == 2:
            raise OSError("simulated disk error moving new version into place")
        return real_move(src, dst, *args, **kwargs)

    monkeypatch.setattr(shutil, "move", _flaky_move)

    with pytest.raises(OSError, match="simulated disk error"):
        manager.install_local(src_v2)

    # Backup MUST have been restored with original v1 contents intact.
    assert installed_v1.root.is_dir()
    assert (installed_v1.root / "marker.txt").read_text(encoding="utf-8") == "v1"
    loaded = manager.list_plugins()
    assert len(loaded) == 1
    assert loaded[0].manifest.version == "1.0.0"
    assert loaded[0].enabled is True
    # No leftover staging directories.
    leftovers = [p for p in plugins_dir.iterdir() if p.name.startswith(".staging-")]
    assert leftovers == []


def test_h8_transactional_upgrade_succeeds_and_preserves_disabled_state(tmp_path: Path) -> None:
    plugins_dir = tmp_path / "plugins"
    manager = PluginManager(plugins_dir=plugins_dir)
    src_v1 = _create_plugin_bundle(
        tmp_path / "src_v1", name="demo-plugin", version="1.0.0", marker="v1"
    )
    manager.install_local(src_v1)
    manager.set_enabled("demo-plugin", False)

    src_v2 = _create_plugin_bundle(
        tmp_path / "src_v2", name="demo-plugin", version="2.0.0", marker="v2"
    )
    upgraded = manager.install_local(src_v2)

    assert upgraded.manifest.version == "2.0.0"
    assert upgraded.enabled is False
    assert (upgraded.root / "marker.txt").read_text(encoding="utf-8") == "v2"
    assert manager.list_plugins(only_enabled=True) == []
    leftovers = [p for p in plugins_dir.iterdir() if p.name.startswith(".staging-")]
    assert leftovers == []


# ---------------------------------------------------------------------------
# H10: Worktree handoff origin verification, atomic rollback, and per-repo lock
# ---------------------------------------------------------------------------


async def test_h10_handoff_rejects_mismatched_target_and_unmanaged_worktrees(
    tmp_path: Path,
) -> None:
    repo_a = _init_git_repo(tmp_path / "repo_a")
    repo_b = _init_git_repo(tmp_path / "repo_b")
    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")

    wt_a = await manager.create_worktree(repo_a, name="wt-a")
    (wt_a.path / "app.py").write_text("line1\nfrom_repo_a\nline3\n", encoding="utf-8")

    # 1. Cross-repo handoff (worktree of repo_a -> repo_b) MUST fail closed.
    with pytest.raises(WorktreeError, match="does not match worktree origin repository"):
        await manager.handoff_to_main(wt_a.path, repo_b)
    assert (repo_b / "app.py").read_text(encoding="utf-8") == "line1\nline2\nline3\n"

    # 2. Unmanaged repo outside worktrees_dir MUST fail closed.
    with pytest.raises(WorktreeError, match="unmanaged worktree"):
        await manager.handoff_to_main(repo_a, repo_a)

    # 3. Missing managed metadata MUST fail closed.
    meta_file = manager._meta_path(wt_a.id)
    original_meta = meta_file.read_text(encoding="utf-8")
    meta_file.unlink()
    with pytest.raises(WorktreeError, match="managed metadata"):
        await manager.handoff_to_main(wt_a.path, repo_a)

    # 4. Forged metadata pointing at repo_b MUST fail closed on git-common-dir check.
    forged = json.loads(original_meta)
    forged["repo_root"] = str(repo_b.resolve())
    meta_file.write_text(json.dumps(forged), encoding="utf-8")
    with pytest.raises(WorktreeError, match="does not belong to target repository"):
        await manager.handoff_to_main(wt_a.path, repo_b)
    assert (repo_b / "app.py").read_text(encoding="utf-8") == "line1\nline2\nline3\n"

    # Restore valid metadata -> handoff to repo_a succeeds.
    meta_file.write_text(original_meta, encoding="utf-8")
    res = await manager.handoff_to_main(wt_a.path, repo_a)
    assert res.applied is True
    assert (repo_a / "app.py").read_text(encoding="utf-8") == "line1\nfrom_repo_a\nline3\n"


async def test_h10_handoff_atomic_rollback_on_partial_apply_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    manager = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    wt = await manager.create_worktree(repo, name="wt-atomic")

    # Multi-file change: edit tracked app.py, delete other.py, create nested/new_file.py
    (wt.path / "app.py").write_text("line1\nmodified\nline3\n", encoding="utf-8")
    (wt.path / "other.py").unlink()
    (wt.path / "nested").mkdir()
    (wt.path / "nested" / "new_file.py").write_text("CREATED = True\n", encoding="utf-8")

    real_run_git = manager._run_git

    async def _partial_fail_apply(
        *args: str,
        cwd: Path,
        env: dict[str, str] | None = None,
    ) -> tuple[int, str, str]:
        if "apply" in args and "--check" not in args:
            # Simulate a partial filesystem write before git apply aborts with an error.
            (cwd / "app.py").write_text("CORRUPTED PARTIAL WRITE\n", encoding="utf-8")
            (cwd / "other.py").unlink()
            (cwd / "nested").mkdir(exist_ok=True)
            (cwd / "nested" / "new_file.py").write_text("PARTIAL\n", encoding="utf-8")
            return 1, "", "simulated I/O failure mid-apply"
        return await real_run_git(*args, cwd=cwd, env=env)

    monkeypatch.setattr(manager, "_run_git", _partial_fail_apply)

    res = await manager.handoff_to_main(wt.path, repo)
    assert res.applied is False
    assert res.conflict_error == "simulated I/O failure mid-apply"

    # Target repo MUST be rolled back to its exact pre-apply state!
    assert (repo / "app.py").read_text(encoding="utf-8") == "line1\nline2\nline3\n"
    assert (repo / "other.py").read_text(encoding="utf-8") == "x = 1\n"
    assert not (repo / "nested" / "new_file.py").exists()
    assert not (repo / "nested").exists()


async def test_h10_handoff_serializes_concurrent_writes_per_canonical_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_git_repo(tmp_path / "repo")
    manager_a = WorktreeManager(worktrees_dir=tmp_path / "worktrees")
    manager_b = WorktreeManager(worktrees_dir=tmp_path / "worktrees")

    wt1 = await manager_a.create_worktree(repo, name="wt-1")
    wt2 = await manager_b.create_worktree(repo, name="wt-2")

    (wt1.path / "file_one.py").write_text("ONE = 1\n", encoding="utf-8")
    (wt2.path / "file_two.py").write_text("TWO = 2\n", encoding="utf-8")

    active_apply_sections = 0
    max_concurrent_apply_sections = 0

    real_run_git_a = manager_a._run_git
    real_run_git_b = manager_b._run_git

    def _wrap_run_git(
        real_fn: Callable[..., Awaitable[tuple[int, str, str]]],
    ) -> Callable[..., Awaitable[tuple[int, str, str]]]:
        async def _wrapped(
            *args: str,
            cwd: Path,
            env: dict[str, str] | None = None,
        ) -> tuple[int, str, str]:
            nonlocal active_apply_sections, max_concurrent_apply_sections
            if "apply" in args and "--check" in args:
                active_apply_sections += 1
                max_concurrent_apply_sections = max(
                    max_concurrent_apply_sections, active_apply_sections
                )
                await asyncio.sleep(0.05)
                try:
                    return await real_fn(*args, cwd=cwd, env=env)
                finally:
                    active_apply_sections -= 1
            return await real_fn(*args, cwd=cwd, env=env)

        return _wrapped

    monkeypatch.setattr(manager_a, "_run_git", _wrap_run_git(real_run_git_a))
    monkeypatch.setattr(manager_b, "_run_git", _wrap_run_git(real_run_git_b))

    # Even across two distinct WorktreeManager instances targeting the same canonical repo,
    # the per-canonical-repo lock MUST serialize apply critical sections.
    res1, res2 = await asyncio.gather(
        manager_a.handoff_to_main(wt1.path, repo),
        manager_b.handoff_to_main(wt2.path, repo),
    )

    assert res1.applied is True
    assert res2.applied is True
    assert max_concurrent_apply_sections == 1
    assert (repo / "file_one.py").read_text(encoding="utf-8") == "ONE = 1\n"
    assert (repo / "file_two.py").read_text(encoding="utf-8") == "TWO = 2\n"


# ---------------------------------------------------------------------------
# H12: Secret redaction for quoted values with spaces/escaped quotes & redact_data
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "leaked_fragments"),
    [
        (
            'password = "Super Secret Pass99"',
            ["Super", "Secret", "Pass99"],
        ),
        (
            r"api_key = 'my \'escaped\' secret value'",
            ["my", "escaped", "secret", "value"],
        ),
        (
            r'secret: "foo \"bar\" baz"',
            ["foo", "bar", "baz"],
        ),
        (
            '{"password": "Super Secret \\"Quoted\\" 123"}',
            ["Super", "Secret", "Quoted", "123"],
        ),
        (
            'DB_PASSWORD="multi word db secret"',
            ["multi", "word", "secret"],
        ),
        (
            "Anthropic key: sk-ant-api03-abcdefghijklmnopqrstuv1234",
            ["sk-ant-api03", "abcdefghijklmnopqrstuv1234"],
        ),
        (
            "OpenAI key: sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ1234",
            ["sk-proj-", "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"],
        ),
        (
            "GitHub fine-grained: github_pat_11ABCDEFG0123456789_abcdefghijklmnop",
            ["github_pat_", "11ABCDEFG0123456789"],
        ),
        (
            "AWS temporary: ASIAIOSFODNN7EXAMPLE",
            ["ASIAIOSFODNN7EXAMPLE"],
        ),
        (
            "Header: Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.abc.def+/",
            ["eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"],
        ),
        (
            "Header: Authorization: Basic dXNlcjpwYXNzMTIzNDU=",
            ["dXNlcjpwYXNzMTIzNDU="],
        ),
        (
            "Connect to https://alice:s3cr3t_pass@db.example.com:5432/prod",
            ["alice:s3cr3t_pass", "s3cr3t_pass"],
        ),
        (
            "Redis: redis://:myredispass@127.0.0.1:6379/0",
            ["myredispass"],
        ),
        (
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "b3BlbnNzaC1rZXktdjE=\n"
            "-----END OPENSSH PRIVATE KEY-----",
            ["b3BlbnNzaC1rZXktdjE="],
        ),
    ],
)
def test_h12_redact_secrets_quoted_escaped_and_urls(
    raw: str,
    leaked_fragments: list[str],
) -> None:
    redacted, count = redact_secrets(raw)
    assert count == 1
    assert REDACTION_PLACEHOLDER in redacted
    for fragment in leaked_fragments:
        assert fragment not in redacted

    # redact_text matches redact_secrets()[0] and is idempotent.
    assert redact_text(raw) == redacted
    second, second_count = redact_secrets(redacted)
    assert second_count == 0
    assert second == redacted


def test_h12_redaction_preserves_trailing_text_and_non_secret_urls() -> None:
    # Escaped trailing backslash before closing quote must not eat following text.
    raw = r'secret = "ends with \\" and keep_this_visible'
    out = redact_text(raw)
    assert "ends with" not in out
    assert "keep_this_visible" in out

    # Non-secret URL with port next to an email address must NOT falsely trigger URL basic-auth.
    benign = 'Visit "https://example.com:8080","alice@example.com" for docs (total_tokens: 4096).'
    out_benign, count = redact_secrets(benign)
    assert count == 0
    assert out_benign == benign


def test_h12_redact_data_recursive_and_idempotent(tmp_path: Path) -> None:
    payload: dict[str, Any] = {
        "command": 'curl -H "Authorization: Bearer tok_1234567890abcdef1234" https://u:p@host/x',
        "env": {
            "password": "short",
            "API_KEY": "secret value with spaces",
            "safe_var": "hello world",
            "empty_password": "",
            "password_empty": "",
        },
        "nested_list": [
            'password = "Super Secret Pass99"',
            ("sk-ant-api03-abcdefghijklmnopqrstuv1234", 42, True, None),
        ],
        "usage": {"total_tokens": 12345, "prompt_tokens": 500},
    }

    redacted = redact_data(payload)
    assert "tok_1234567890abcdef1234" not in redacted["command"]
    assert "u:p@" not in redacted["command"]
    assert redacted["env"]["password"] == REDACTION_PLACEHOLDER
    assert redacted["env"]["API_KEY"] == REDACTION_PLACEHOLDER
    assert redacted["env"]["safe_var"] == "hello world"
    assert "Super" not in redacted["nested_list"][0]
    assert "Pass99" not in redacted["nested_list"][0]
    assert isinstance(redacted["nested_list"][1], tuple)
    assert redacted["nested_list"][1][0] == REDACTION_PLACEHOLDER
    assert redacted["nested_list"][1][1:] == (42, True, None)
    assert redacted["usage"] == {"total_tokens": 12345, "prompt_tokens": 500}

    # Idempotent
    assert redact_data(redacted) == redacted

    # MemoryStore persists fully redacted quoted passwords on disk.
    store = MemoryStore(tmp_path / "memories", enabled=True)
    entry = store.save_memory(
        title="DB note",
        content='Always configure password = "Super Secret Pass99" via vault.',
        memory_id="db-note",
    )
    assert entry is not None
    assert "Super" not in entry.content
    assert "Secret" not in entry.content
    assert "Pass99" not in entry.content
    disk = (tmp_path / "memories" / "db-note.md").read_text(encoding="utf-8")
    assert "Super" not in disk
    assert "Pass99" not in disk


# ---------------------------------------------------------------------------
# Medium: AutoReviewGate per-(thread_id, turn_id) denial streak, lock, reset, bound
# ---------------------------------------------------------------------------


async def _ask_gate(
    gate: AutoReviewGate,
    *,
    thread_id: str,
    turn_id: str,
    summary: str = "run cmd",
) -> ApprovalDecision:
    return await gate.request_approval(
        thread_id=thread_id,
        turn_id=turn_id,
        item_id="item_1",
        kind="command",
        summary=summary,
        details={"command": summary},
    )


async def test_auto_review_denial_streak_scoped_per_thread_and_turn() -> None:
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta='{"decision": "decline", "reason": "t1-turn1-d1"}')],
            [ModelChunk(text_delta='{"decision": "decline", "reason": "t1-turn1-d2"}')],
            # Different thread: must NOT inherit t1-turn1 streak and must NOT return CANCEL!
            [ModelChunk(text_delta='{"decision": "decline", "reason": "t2-turn1-d1"}')],
            # Different turn on same thread: must NOT inherit t1-turn1 streak!
            [ModelChunk(text_delta='{"decision": "decline", "reason": "t1-turn2-d1"}')],
            # 3rd denial on original (t1, turn1) -> CANCEL!
            [ModelChunk(text_delta='{"decision": "decline", "reason": "t1-turn1-d3"}')],
            # Accept on (t1, turn2) resets only (t1, turn2), leaving (t2, turn1) at 1.
            [ModelChunk(text_delta='{"decision": "accept", "reason": "safe now"}')],
        ]
    )
    gate = AutoReviewGate(provider, model="guardian-1", max_consecutive_denials=3)

    assert await _ask_gate(gate, thread_id="thr_1", turn_id="turn_1") == ApprovalDecision.DECLINE
    assert await _ask_gate(gate, thread_id="thr_1", turn_id="turn_1") == ApprovalDecision.DECLINE
    assert await _ask_gate(gate, thread_id="thr_2", turn_id="turn_1") == ApprovalDecision.DECLINE
    assert await _ask_gate(gate, thread_id="thr_1", turn_id="turn_2") == ApprovalDecision.DECLINE

    assert gate.get_consecutive_denials("thr_1", "turn_1") == 2
    assert gate.get_consecutive_denials("thr_2", "turn_1") == 1
    assert gate.get_consecutive_denials("thr_1", "turn_2") == 1

    assert await _ask_gate(gate, thread_id="thr_1", turn_id="turn_1") == ApprovalDecision.CANCEL
    assert gate.get_consecutive_denials("thr_1", "turn_1") == 3
    assert gate.get_consecutive_denials("thr_2", "turn_1") == 1

    assert await _ask_gate(gate, thread_id="thr_1", turn_id="turn_2") == ApprovalDecision.ACCEPT
    assert gate.get_consecutive_denials("thr_1", "turn_2") == 0
    assert gate.get_consecutive_denials("thr_2", "turn_1") == 1


async def test_auto_review_reset_granularity_and_bounded_storage() -> None:
    provider = FakeModelProvider(
        scripted_responses=[
            [ModelChunk(text_delta='{"decision": "decline", "reason": "d"}')]
            for _ in range(10)
        ]
    )
    gate = AutoReviewGate(
        provider,
        model="guardian-1",
        max_consecutive_denials=3,
        max_tracked_turns=3,
    )

    await _ask_gate(gate, thread_id="thr_1", turn_id="turn_1")
    await _ask_gate(gate, thread_id="thr_1", turn_id="turn_2")
    await _ask_gate(gate, thread_id="thr_2", turn_id="turn_1")
    assert gate.tracked_turn_count == 3

    # Adding a 4th key evicts the oldest key (thr_1, turn_1).
    await _ask_gate(gate, thread_id="thr_3", turn_id="turn_1")
    assert gate.tracked_turn_count == 3
    assert gate.get_consecutive_denials("thr_1", "turn_1") == 0
    assert gate.get_consecutive_denials("thr_3", "turn_1") == 1

    # Scoped reset by (thread_id, turn_id)
    gate.reset("thr_3", "turn_1")
    assert gate.get_consecutive_denials("thr_3", "turn_1") == 0
    assert gate.get_consecutive_denials("thr_2", "turn_1") == 1

    # Scoped reset by thread_id only
    gate.reset(thread_id="thr_1")
    assert gate.get_consecutive_denials("thr_1", "turn_2") == 0
    assert gate.get_consecutive_denials("thr_2", "turn_1") == 1

    # Global reset()
    gate.reset()
    assert gate.tracked_turn_count == 0
    assert gate.consecutive_denials == 0
    assert gate.last_reason == ""


class _ConcurrentDeclineProvider:
    name: str = "concurrent-decline"

    async def stream(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        reasoning_effort: str | None = None,
    ) -> AsyncIterator[ModelChunk]:
        del model, messages, tools, reasoning_effort
        await asyncio.sleep(0.01)
        yield ModelChunk(text_delta='{"decision": "decline", "reason": "concurrent deny"}')


async def test_auto_review_concurrent_threads_and_turns_do_not_interfere() -> None:
    gate = AutoReviewGate(
        _ConcurrentDeclineProvider(),
        model="guardian-1",
        max_consecutive_denials=3,
    )

    # 2 concurrent denials each across 4 distinct (thread_id, turn_id) pairs -> none should CANCEL.
    tasks = [
        _ask_gate(gate, thread_id=f"thr_{i}", turn_id=f"turn_{j}")
        for i in range(2)
        for j in range(2)
        for _ in range(2)
    ]
    decisions = await asyncio.gather(*tasks)
    assert all(d == ApprovalDecision.DECLINE for d in decisions)
    for i in range(2):
        for j in range(2):
            assert gate.get_consecutive_denials(f"thr_{i}", f"turn_{j}") == 2
