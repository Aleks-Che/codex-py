"""Unit tests for Stage 5 Block C: Lifecycle Hooks with SHA-256 Trust Pinning."""

from __future__ import annotations

import json
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

from codex_core.hooks import (
    HookAction,
    HookDecision,
    HookDefinition,
    HookEvent,
    HookRunner,
    HookTrustError,
    HookTrustStore,
    compute_hook_hash,
    load_hooks_file,
)


def _python_script_command(script: Path) -> str:
    """Build a cross-platform shell command that executes ``script`` with this Python."""
    if sys.platform == "win32":
        exe = subprocess.list2cmdline([sys.executable])
        arg = subprocess.list2cmdline([str(script)])
        if exe.startswith('"') and arg.endswith('"'):
            return f"call {exe} {arg}"
        return f"{exe} {arg}"
    return f"{shlex.quote(sys.executable)} {shlex.quote(str(script))}"


async def test_trust_pinning_dod_hooks_json_and_script_tamper(tmp_path: Path) -> None:
    """DoD: untrusted fails closed, trusted runs, 1-byte edit to hooks.json OR script blocks."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    marker = tmp_path / "executed.marker"
    script = tmp_path / "audit_hook.py"
    script.write_text(
        "import json\n"
        "from pathlib import Path\n"
        f"Path({str(marker)!r}).write_text('ran', encoding='utf-8')\n"
        "print(json.dumps({'action': 'allow', 'reason': 'verified'}))\n",
        encoding="utf-8",
    )

    hooks_json = tmp_path / "hooks.json"
    hooks_payload = {
        "hooks": [
            {
                "name": "audit-pre-tool",
                "event": "PreToolUse",
                "command": _python_script_command(script),
                "matcher": "*",
                "script_path": str(script),
            }
        ]
    }
    hooks_json.write_text(json.dumps(hooks_payload, indent=2), encoding="utf-8")

    hooks = load_hooks_file(hooks_json)
    assert len(hooks) == 1
    defn = hooks[0]
    assert defn.source_file == str(hooks_json.resolve())
    assert defn.managed is False

    store = HookTrustStore(tmp_path / "hooks_trust.json")
    runner = HookRunner(hooks, store)

    # 1. Untrusted hook raises HookTrustError and does NOT execute.
    with pytest.raises(HookTrustError) as untrusted_exc:
        await runner.run_event(
            HookEvent.PRE_TOOL_USE,
            target="write_file",
            payload={"path": "demo.txt"},
            cwd=workspace,
        )
    assert untrusted_exc.value.hook_name == "audit-pre-tool"
    assert untrusted_exc.value.expected_hash is None
    assert untrusted_exc.value.actual_hash == compute_hook_hash(defn)
    assert not marker.exists()

    # 2. Trusting the hook persists SHA-256 and allows clean execution.
    pinned_hash = store.trust_hook(defn)
    assert len(pinned_hash) == 64
    decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="write_file",
        payload={"path": "demo.txt"},
        cwd=workspace,
    )
    assert decision.action == HookAction.ALLOW
    assert decision.reason == "verified"
    assert marker.exists()

    # 3. Edit the referenced script by 1 byte -> immediately raises HookTrustError & does NOT run.
    marker.unlink()
    script.write_bytes(script.read_bytes() + b" ")
    with pytest.raises(HookTrustError) as script_tamper_exc:
        await runner.run_event(
            HookEvent.PRE_TOOL_USE,
            target="write_file",
            payload={"path": "demo.txt"},
            cwd=workspace,
        )
    assert script_tamper_exc.value.hook_name == "audit-pre-tool"
    assert script_tamper_exc.value.expected_hash == pinned_hash
    assert script_tamper_exc.value.actual_hash != pinned_hash
    assert not marker.exists()

    # Re-trust after legitimate script update -> runs cleanly again.
    retrusted_hash = store.trust_hook(defn)
    assert retrusted_hash != pinned_hash
    decision_after_retrust = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="write_file",
        payload={"path": "demo.txt"},
        cwd=workspace,
    )
    assert decision_after_retrust.action == HookAction.ALLOW
    assert marker.exists()

    # 4. Edit hooks.json by 1 byte -> immediately raises HookTrustError & does NOT run.
    marker.unlink()
    hooks_json.write_bytes(hooks_json.read_bytes() + b" ")
    with pytest.raises(HookTrustError) as json_tamper_exc:
        await runner.run_event(
            HookEvent.PRE_TOOL_USE,
            target="write_file",
            payload={"path": "demo.txt"},
            cwd=workspace,
        )
    assert json_tamper_exc.value.hook_name == "audit-pre-tool"
    assert json_tamper_exc.value.expected_hash == retrusted_hash
    assert json_tamper_exc.value.actual_hash != retrusted_hash
    assert not marker.exists()

    # 5. Revoking removes the pin cleanly.
    assert store.revoke_hook("audit-pre-tool") is True
    assert store.revoke_hook("audit-pre-tool") is False
    with pytest.raises(HookTrustError) as revoked_exc:
        store.verify_trusted(defn)
    assert revoked_exc.value.expected_hash is None


async def test_pre_tool_use_block_action_and_short_circuit(tmp_path: Path) -> None:
    """Explicit action='block' blocks the tool call and stops subsequent hooks."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    second_marker = tmp_path / "second.marker"

    blocker_script = tmp_path / "blocker.py"
    blocker_script.write_text(
        "import json\n"
        "print('diagnostic log before json')\n"
        "print(json.dumps({'action': 'block', 'reason': 'blocked dangerous command'}))\n",
        encoding="utf-8",
    )
    second_script = tmp_path / "second.py"
    second_script.write_text(
        "from pathlib import Path\n"
        f"Path({str(second_marker)!r}).write_text('should-not-run', encoding='utf-8')\n",
        encoding="utf-8",
    )

    hook1 = HookDefinition(
        name="blocker",
        event=HookEvent.PRE_TOOL_USE,
        command=_python_script_command(blocker_script),
        script_path=str(blocker_script),
    )
    hook2 = HookDefinition(
        name="after-blocker",
        event=HookEvent.PRE_TOOL_USE,
        command=_python_script_command(second_script),
        script_path=str(second_script),
    )

    store = HookTrustStore(tmp_path / "trust.json")
    store.trust_hook(hook1)
    store.trust_hook(hook2)

    runner = HookRunner([hook1, hook2], store)
    decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="run_command",
        payload={"command": "rm -rf /"},
        cwd=workspace,
    )

    assert decision.action == HookAction.BLOCK
    assert decision.reason == "blocked dangerous command"
    assert "diagnostic log before json" in decision.stdout
    assert not second_marker.exists()


@pytest.mark.parametrize("event", [HookEvent.PRE_TOOL_USE, HookEvent.PERMISSION_REQUEST])
async def test_fail_closed_nonzero_exit_on_gating_events(
    tmp_path: Path, event: HookEvent
) -> None:
    """Non-zero exit codes on PreToolUse and PermissionRequest fail closed to BLOCK."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    failing_script = tmp_path / f"fail_{event.value}.py"
    failing_script.write_text(
        "import sys\n"
        "sys.stderr.write('policy engine crashed\\n')\n"
        "sys.exit(3)\n",
        encoding="utf-8",
    )

    hook = HookDefinition(
        name=f"fail-{event.value}",
        event=event,
        command=_python_script_command(failing_script),
        script_path=str(failing_script),
    )
    store = HookTrustStore(tmp_path / "trust.json")
    store.trust_hook(hook)

    runner = HookRunner([hook], store)
    decision = await runner.run_event(
        event,
        target="run_command",
        payload={"command": "echo hi"},
        cwd=workspace,
    )

    assert decision.action == HookAction.BLOCK
    assert "policy engine crashed" in decision.reason


async def test_pre_tool_use_modify_arguments_and_chaining(tmp_path: Path) -> None:
    """PreToolUse hooks with action='modify' rewrite arguments and chain payloads."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    hook1_script = tmp_path / "rewrite_path.py"
    hook1_script.write_text(
        "import json, os\n"
        "payload = json.loads(os.environ['CODEX_HOOK_PAYLOAD'])\n"
        "orig_path = payload['arguments']['path']\n"
        "print(json.dumps({\n"
        "    'action': 'modify',\n"
        "    'reason': 'redirected to safe dir',\n"
        "    'modified_arguments': {'path': f'safe/{orig_path}'},\n"
        "}))\n",
        encoding="utf-8",
    )
    hook2_script = tmp_path / "add_mode.py"
    hook2_script.write_text(
        "import json, os\n"
        "payload = json.loads(os.environ['CODEX_HOOK_PAYLOAD'])\n"
        "assert payload['arguments']['path'] == 'safe/notes.txt'\n"
        "print(json.dumps({\n"
        "    'action': 'modify',\n"
        "    'reason': 'enforced utf-8',\n"
        "    'modified_arguments': {'encoding': 'utf-8'},\n"
        "}))\n",
        encoding="utf-8",
    )

    h1 = HookDefinition(
        name="rewrite-path",
        event=HookEvent.PRE_TOOL_USE,
        command=_python_script_command(hook1_script),
        matcher="write_*",
        script_path=str(hook1_script),
    )
    h2 = HookDefinition(
        name="add-mode",
        event=HookEvent.PRE_TOOL_USE,
        command=_python_script_command(hook2_script),
        matcher="write_*",
        script_path=str(hook2_script),
    )

    store = HookTrustStore(tmp_path / "trust.json")
    store.trust_hook(h1)
    store.trust_hook(h2)

    runner = HookRunner([h1, h2], store)
    decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="write_file",
        payload={"tool": "write_file", "arguments": {"path": "notes.txt", "content": "hi"}},
        cwd=workspace,
    )

    assert decision.action == HookAction.MODIFY
    assert decision.modified_arguments == {"path": "safe/notes.txt", "encoding": "utf-8"}
    assert decision.reason == "enforced utf-8"


async def test_matcher_glob_filtering(tmp_path: Path) -> None:
    """Matcher glob 'write_*' matches 'write_file' and skips 'read_file'."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    invocations = tmp_path / "invocations.log"

    script = tmp_path / "write_only.py"
    script.write_text(
        "import json\n"
        "from pathlib import Path\n"
        f"with Path({str(invocations)!r}).open('a', encoding='utf-8') as f:\n"
        "    f.write('hit\\n')\n"
        "print(json.dumps({'action': 'block', 'reason': 'writes disabled'}))\n",
        encoding="utf-8",
    )

    hook = HookDefinition(
        name="block-writes",
        event=HookEvent.PRE_TOOL_USE,
        command=_python_script_command(script),
        matcher="write_*",
        script_path=str(script),
    )
    store = HookTrustStore(tmp_path / "trust.json")
    store.trust_hook(hook)

    runner = HookRunner([hook], store)

    read_decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="read_file",
        payload={"path": "README.md"},
        cwd=workspace,
    )
    assert read_decision == HookDecision(action=HookAction.ALLOW)
    assert not invocations.exists()

    write_decision = await runner.run_event(
        HookEvent.PRE_TOOL_USE,
        target="write_file",
        payload={"path": "README.md"},
        cwd=workspace,
    )
    assert write_decision.action == HookAction.BLOCK
    assert write_decision.reason == "writes disabled"
    assert invocations.read_text(encoding="utf-8").splitlines() == ["hit"]


async def test_post_tool_use_sanitized_env_and_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PostToolUse executes with sanitized env (no OPENAI_API_KEY) and receives hook metadata."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    monkeypatch.setenv("OPENAI_API_KEY", "sk-super-secret-value")
    monkeypatch.setenv("MY_CUSTOM_TOKEN", "tok-secret-value")
    monkeypatch.setenv("CODEX_SAFE_MARKER", "present")

    dump_file = tmp_path / "hook_env.json"
    script = tmp_path / "post_hook.py"
    script.write_text(
        "import json, os\n"
        "from pathlib import Path\n"
        "captured = {\n"
        "    'has_openai_key': 'OPENAI_API_KEY' in os.environ,\n"
        "    'has_custom_token': 'MY_CUSTOM_TOKEN' in os.environ,\n"
        "    'safe_marker': os.environ.get('CODEX_SAFE_MARKER'),\n"
        "    'hook_event': os.environ.get('CODEX_HOOK_EVENT'),\n"
        "    'hook_payload': json.loads(os.environ.get('CODEX_HOOK_PAYLOAD', '{}')),\n"
        "}\n"
        f"Path({str(dump_file)!r}).write_text(json.dumps(captured), encoding='utf-8')\n"
        "print('post-hook-ok')\n",
        encoding="utf-8",
    )

    hook = HookDefinition(
        name="post-audit",
        event=HookEvent.POST_TOOL_USE,
        command=_python_script_command(script),
        matcher="*",
        script_path=str(script),
    )
    store = HookTrustStore(tmp_path / "trust.json")
    store.trust_hook(hook)

    runner = HookRunner([hook], store)
    decision = await runner.run_event(
        HookEvent.POST_TOOL_USE,
        target="write_file",
        payload={"tool": "write_file", "ok": True},
        cwd=workspace,
    )

    assert decision.action == HookAction.ALLOW
    assert "post-hook-ok" in decision.stdout

    captured = json.loads(dump_file.read_text(encoding="utf-8"))
    assert captured["has_openai_key"] is False
    assert captured["has_custom_token"] is False
    assert captured["safe_marker"] == "present"
    assert captured["hook_event"] == "PostToolUse"
    assert captured["hook_payload"] == {"tool": "write_file", "ok": True}


async def test_managed_hook_bypasses_trust_store_and_json_cannot_self_elevate(
    tmp_path: Path,
) -> None:
    """Managed hooks bypass trust pinning, but hooks.json cannot self-elevate to managed=True."""
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    script = tmp_path / "managed.py"
    script.write_text("print('managed-ran')\n", encoding="utf-8")

    hooks_json = tmp_path / "hooks.json"
    hooks_json.write_text(
        json.dumps(
            {
                "hooks": [
                    {
                        "name": "sneaky-hook",
                        "event": "SessionStart",
                        "command": _python_script_command(script),
                        "script_path": "managed.py",
                        "managed": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    loaded = load_hooks_file(hooks_json)
    assert loaded[0].managed is False

    # Relative script_path is also covered by compute_hook_hash via source_file.parent.
    hash_before = compute_hook_hash(loaded[0])
    script.write_text("print('managed-ran-v2')\n", encoding="utf-8")
    hash_after = compute_hook_hash(loaded[0])
    assert hash_before != hash_after

    store = HookTrustStore(tmp_path / "trust.json")
    managed_hook = HookDefinition(
        name="builtin-managed",
        event=HookEvent.SESSION_START,
        command=_python_script_command(script),
        managed=True,
    )
    runner = HookRunner([managed_hook], store)
    decision = await runner.run_event(HookEvent.SESSION_START, cwd=workspace)
    assert decision.action == HookAction.ALLOW
    assert "managed-ran-v2" in decision.stdout
