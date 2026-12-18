"""Unit & offscreen Qt tests for human-friendly diff viewer, file line stats, and AI commits."""

from __future__ import annotations

import asyncio
import json
import os
import subprocess
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest
from PySide6.QtCore import QRect
from PySide6.QtWidgets import QApplication

from codex_core import (
    COMMIT_PROMPT_PRESETS,
    CodexEngine,
    CommitMessage,
    DiffLineType,
    GitCommitError,
    JsonlRolloutStore,
    ModelChunk,
    ToolRegistry,
    apply_branch_tag,
    cluster_indices_to_blocks,
    count_diff_line_stats,
    create_git_commit,
    generate_commit_message,
    is_git_repository,
    load_config,
    parse_commit_message_json,
    parse_diff_lines,
    read_file_diff_pair,
    read_git_diff_snapshot,
    read_workspace_git_files,
    save_user_config,
)
from codex_desktop.widgets.diff_viewer import DiffViewMode, NativeDiffPanelWidget
from codex_desktop.widgets.settings_dialog import SettingsDialog
from codex_protocol import CodexConfig, CommitConfig, FileChangeEntry, TextInput


def _ensure_qapp() -> QApplication:
    existing = QApplication.instance()
    if isinstance(existing, QApplication):
        return existing
    return QApplication(["codex-diff-commit-test"])


def _run_git_sync(cwd: Path, *args: str) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        check=True,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip()


def _init_temp_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path))
    repo = tmp_path / "repo"
    repo.mkdir()
    _run_git_sync(repo, "init", "-b", "feature/diff-view")
    _run_git_sync(repo, "config", "user.name", "Test User")
    _run_git_sync(repo, "config", "user.email", "test@example.com")
    lines = [f"line_{i} = {i}" for i in range(1, 61)]
    (repo / "app.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    _run_git_sync(repo, "add", "app.py")
    _run_git_sync(repo, "commit", "-m", "initial commit")
    return repo


class _FakeCommitProvider:
    name: str = "fake-commit"

    def __init__(self, response_text: str) -> None:
        self._response_text = response_text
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
                "tools": tools,
                "reasoning_effort": reasoning_effort,
            }
        )
        yield ModelChunk(text_delta=self._response_text, finish_reason="stop")


def test_parse_diff_lines_tracks_real_file_numbers_and_strips_headers() -> None:
    diff_text = "\n".join(
        [
            "diff --git a/demo.py b/demo.py",
            "index 1111111..2222222 100644",
            "--- a/demo.py",
            "+++ b/demo.py",
            "@@ -10,3 +10,4 @@ def foo():",
            " keep_before = 1",
            "-old_val = 2",
            "+new_val = 20",
            "+extra = 30",
            " keep_after = 3",
        ]
    )
    parsed = parse_diff_lines(diff_text)
    headers = [p for p in parsed if p.line_type == DiffLineType.HEADER]
    assert len(headers) == 4

    visible = [p for p in parsed if p.line_type != DiffLineType.HEADER]
    assert visible[0].line_type == DiffLineType.HUNK
    assert visible[0].line_number is None
    assert visible[1].line_type == DiffLineType.CONTEXT
    assert visible[1].line_number == 10
    assert visible[2].line_type == DiffLineType.DELETION
    assert visible[2].line_number == 11
    assert visible[3].line_type == DiffLineType.ADDITION
    assert visible[3].line_number == 11
    assert visible[4].line_type == DiffLineType.ADDITION
    assert visible[4].line_number == 12
    assert visible[5].line_type == DiffLineType.CONTEXT
    assert visible[5].line_number == 13

    assert count_diff_line_stats(diff_text) == (2, 1)
    assert cluster_indices_to_blocks([3, 4, 10], 20) == [(3 / 20, 5 / 20), (10 / 20, 11 / 20)]


def test_parse_commit_message_json_strips_think_and_validates() -> None:
    raw = (
        "<think>Let me analyze the diff carefully...\n"
        '{"summary": "draft", "description": "discarded"}\n'
        "</think>\n"
        '{"summary": "feat(diff): add minimap scrollbar", '
        '"description": "- Paint red/green blocks on scrollbar\\n- Auto-scroll on click"}'
    )
    msg = parse_commit_message_json(raw)
    assert msg.summary == "feat(diff): add minimap scrollbar"
    assert "minimap" not in msg.description.lower() or "scrollbar" in msg.description.lower()

    tagged = apply_branch_tag(
        msg,
        "feature/diff-view",
        CommitConfig(
            include_branch_name=True,
            branch_in_summary=True,
            branch_in_description=True,
        ),
    )
    assert tagged.summary.endswith("[feature/diff-view]")
    assert tagged.description.endswith("[feature/diff-view]")

    with pytest.raises(GitCommitError, match="unfinished reasoning"):
        parse_commit_message_json("<think>never closed")

    with pytest.raises(GitCommitError, match="single line"):
        parse_commit_message_json('{"summary": "line1\\nline2", "description": "desc"}')


async def test_git_workspace_files_full_diff_ai_commit_and_commit_execution(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo = _init_temp_repo(tmp_path, monkeypatch)
    assert await is_git_repository(repo) is True

    # Modify line 45 of app.py and create a brand-new untracked file helper.py
    app_lines = (repo / "app.py").read_text(encoding="utf-8").splitlines()
    app_lines[44] = "line_45 = 999  # updated"
    app_lines.insert(45, "line_45_extra = True")
    (repo / "app.py").write_text("\n".join(app_lines) + "\n", encoding="utf-8")
    (repo / "helper.py").write_text("def help_me() -> int:\n    return 7\n", encoding="utf-8")

    files = await read_workspace_git_files(repo)
    by_path = {f.path: f for f in files}
    assert set(by_path) == {"app.py", "helper.py"}
    assert by_path["app.py"].kind == "modify"
    assert (by_path["app.py"].added, by_path["app.py"].removed) == (2, 1)
    assert by_path["helper.py"].kind == "create"
    assert (by_path["helper.py"].added, by_path["helper.py"].removed) == (2, 0)

    short_diff, full_diff = await read_file_diff_pair(repo, "app.py", kind="modify")
    assert len(full_diff.splitlines()) > len(short_diff.splitlines())
    assert "+line_45 = 999  # updated" in short_diff
    assert " line_1 = 1" in full_diff

    snapshot = await read_git_diff_snapshot(repo)
    assert snapshot.branch == "feature/diff-view"
    assert snapshot.file_count == 2
    assert "app.py" in snapshot.diff
    assert "helper.py" in snapshot.diff

    fake_provider = _FakeCommitProvider(
        json.dumps(
            {
                "summary": "feat(app): update line_45 and add helper",
                "description": "- Update line_45 in app.py\n- Add helper.py",
            }
        )
    )
    commit_cfg = CommitConfig(
        language="Русский",
        include_branch_name=True,
        branch_in_summary=True,
        branch_in_description=False,
    )
    generated = await generate_commit_message(
        repo,
        provider=fake_provider,
        model="test-model",
        commit_cfg=commit_cfg,
    )
    assert isinstance(generated, CommitMessage)
    assert generated.summary == "feat(app): update line_45 and add helper [feature/diff-view]"
    assert len(fake_provider.calls) == 1
    assert "Русский" in str(fake_provider.calls[0]["messages"][0]["content"])

    sha, subject = await create_git_commit(repo, generated.combined())
    assert len(sha) >= 7
    assert subject == generated.summary
    assert await read_workspace_git_files(repo) == []


def test_commit_config_toml_roundtrip_and_settings_dialog_tab(tmp_path: Path) -> None:
    app = _ensure_qapp()
    codex_home = tmp_path / "codex_home"

    base_cfg = CodexConfig(
        commit=CommitConfig(
            language="English",
            preset="git_flow",
            prompt=COMMIT_PROMPT_PRESETS["git_flow"][1],
            include_branch_name=True,
            branch_in_summary=True,
            branch_in_description=True,
        )
    )
    dialog = SettingsDialog(base_cfg, cwd=tmp_path, skills_home=codex_home)
    try:
        assert dialog.tabs.count() == 4
        assert dialog.tabs.tabText(0) == "API Providers"
        assert dialog.tabs.tabText(1) == "General Defaults"
        assert dialog.tabs.tabText(2) == "Skills"
        assert dialog.tabs.tabText(3) == "Workflow & Failover"

        # Verify Skills tab: built-ins listed, auto-commit unchecked by default, toggle + CRUD.
        assert dialog.select_skill("auto-commit")
        assert "auto-commit" in dialog.result_config().disabled_skills
        assert dialog.set_skill_enabled("auto-commit", True)
        assert "auto-commit" not in dialog.result_config().disabled_skills

        # Create a new custom user skill via UI.
        dialog.add_skill_button.click()
        dialog.skill_name_edit.setText("release-notes")
        dialog.skill_description_edit.setText("Generate concise release notes")
        dialog.skill_always_apply_checkbox.setChecked(True)
        dialog.skill_body_edit.setPlainText("Summarize user-facing changes by category.")
        dialog.save_skill_button.click()
        app.processEvents()
        assert (codex_home / "skills" / "release-notes" / "SKILL.md").is_file()
        assert dialog.select_skill("release-notes")
        assert dialog.delete_skill_button.isEnabled()

        # Delete the custom user skill via UI.
        dialog.delete_skill_button.click()
        app.processEvents()
        assert not (codex_home / "skills" / "release-notes").exists()

        result_cfg = dialog.result_config()
        assert result_cfg.commit == base_cfg.commit
        assert "auto-commit" not in result_cfg.disabled_skills
    finally:
        dialog.close()
        app.processEvents()

    save_user_config(result_cfg, home=codex_home)
    reloaded = load_config(cwd=tmp_path, home=codex_home).config
    assert reloaded.commit == result_cfg.commit
    assert reloaded.disabled_skills == []


async def test_native_diff_panel_minimap_stats_autoscroll_and_commit_signals() -> None:
    app = _ensure_qapp()
    widget = NativeDiffPanelWidget()
    try:
        full_lines = ["--- a/mod.py", "+++ b/mod.py", "@@ -1,45 +1,46 @@"]
        for i in range(1, 35):
            full_lines.append(f" ctx_{i} = {i}")
        full_lines.append("-old_line = 35")
        full_lines.append("+new_line = 350")
        full_lines.append("+extra_line = 351")
        for i in range(36, 46):
            full_lines.append(f" ctx_{i} = {i}")
        full_diff = "\n".join(full_lines)

        short_diff = "\n".join(
            [
                "--- a/mod.py",
                "+++ b/mod.py",
                "@@ -34,3 +34,4 @@",
                " ctx_34 = 34",
                "-old_line = 35",
                "+new_line = 350",
                "+extra_line = 351",
                " ctx_36 = 36",
            ]
        )

        widget.set_changes(
            {
                "mod.py": FileChangeEntry(path="mod.py", kind="modify", diff=short_diff),
                "new.py": FileChangeEntry(
                    path="new.py",
                    kind="create",
                    diff="--- /dev/null\n+++ b/new.py\n@@ -0,0 +1,2 @@\n+a = 1\n+b = 2\n",
                ),
            },
            diff_pairs={"mod.py": (short_diff, full_diff)},
        )
        widget.set_git_commit_available(True, branch="main", file_count=2)
        app.processEvents()
        await asyncio.sleep(0.02)
        app.processEvents()

        # Total header stats reflect BOTH files: (-1 / +2) + (-0 / +2) = -1 +4
        total_html = widget.total_stats_label.text()
        assert "-1" in total_html
        assert "+4" in total_html
        assert total_html.index("-1") < total_html.index("+4")
        assert widget.total_stats_label.isHidden() is False

        # Headers stripped, full-document rendered, minimap scrollbar populated, auto-scrolled!
        rendered = widget.diff_view.toPlainText()
        assert "--- a/mod.py" not in rendered
        assert "+++ b/mod.py" not in rendered
        assert "ctx_1 = 1" in rendered
        assert len(widget.diff_view.minimap_scrollbar.deletion_blocks) == 1
        assert len(widget.diff_view.minimap_scrollbar.addition_blocks) == 1
        # Cursor auto-scrolled directly to the first changed line ("-old_line = 35")
        assert widget.diff_view.textCursor().block().text() == "-old_line = 35"
        assert widget.view_mode == DiffViewMode.FULL_DOCUMENT

        # Verify AI generate & commit signals
        gen_hits: list[bool] = []
        commit_hits: list[tuple[str, str]] = []
        widget.generate_commit_requested.connect(lambda: gen_hits.append(True))
        widget.commit_requested.connect(lambda s, d: commit_hits.append((s, d)))

        widget.generate_commit_button.click()
        assert gen_hits == [True]

        widget.set_commit_message("feat: test commit", "- details")
        assert widget.commit_button.isEnabled()
        widget.commit_button.click()
        assert commit_hits == [("feat: test commit", "- details")]
    finally:
        widget.close()
        app.processEvents()


def test_changed_files_stats_strict_two_column_alignment() -> None:
    app = _ensure_qapp()
    widget = NativeDiffPanelWidget(theme="dark")
    widget.resize(420, 480)
    widget.show()
    try:
        widget.set_changes(
            {
                "added_only.py": FileChangeEntry(path="added_only.py", kind="create", diff=""),
                "both.py": FileChangeEntry(path="both.py", kind="modify", diff=""),
                "removed_only.py": FileChangeEntry(path="removed_only.py", kind="delete", diff=""),
            },
            line_stats={
                "added_only.py": (3, 0),
                "both.py": (190, 82),
                "removed_only.py": (0, 15),
            },
        )
        app.processEvents()

        delegate = widget._file_delegate
        assert delegate.del_col_width > 0
        assert delegate.add_col_width > 0

        row_rect = QRect(0, 0, 380, 26)
        del_only_add, add_only_add, total_a = delegate.compute_stat_column_rects(
            row_rect,
            "",
            "+3",
        )
        del_both, add_both, total_b = delegate.compute_stat_column_rects(
            row_rect,
            "-82",
            "+190",
        )
        del_only_rem, add_only_rem, total_c = delegate.compute_stat_column_rects(
            row_rect,
            "-15",
            "",
        )

        # All rows share the exact same left (-removed) and right (+added) column bounds.
        assert del_only_add == del_both == del_only_rem
        assert add_only_add == add_both == add_only_rem
        assert total_a == total_b == total_c > 0

        # Strict left-to-right column separation: deletions on the left, additions on the right.
        assert del_both.right() < add_both.left()
        assert add_both.left() - del_both.right() - 1 == delegate.STATS_GAP

        # Header totals also render deletions on the left and additions on the right.
        total_html = widget.total_stats_label.text()
        assert "-97" in total_html
        assert "+193" in total_html
        assert total_html.index("-97") < total_html.index("+193")

        # Offscreen paint completes cleanly across all three row variants.
        pixmap = widget.grab()
        assert not pixmap.isNull()
    finally:
        widget.close()
        app.processEvents()


async def test_engine_injects_enabled_skills_and_auto_commit_toggle(tmp_path: Path) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir()

    # 1) Default config disables auto-commit; /code-review triggers on-demand body injection.
    default_cfg = CodexConfig()
    provider_default = _FakeCommitProvider("Reviewed OK.")
    engine_default = CodexEngine(
        provider=provider_default,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_default"),
        tools=ToolRegistry.default(config=default_cfg),
        config=default_cfg,
    )
    t1 = await engine_default.start_thread(cwd=str(workspace), provider="fake-commit")
    await engine_default.run_turn(
        thread_id=t1.id,
        inputs=[TextInput(text="Please run /code-review on recent changes")],
    )
    sys_default = "\n".join(
        str(m.get("content", ""))
        for m in provider_default.calls[0]["messages"]
        if m.get("role") == "system"
    )
    assert "# Available Skills" in sys_default
    assert '<active_skill name="code-review">' in sys_default
    assert '<active_skill name="auto-commit">' not in sys_default
    assert "- auto-commit:" not in sys_default

    # 2) Enabling auto-commit injects <active_skill name="auto-commit"> automatically with
    #    the user's configured commit language & prompt preferences.
    enabled_cfg = CodexConfig(
        disabled_skills=[],
        commit=CommitConfig(language="Русский", include_branch_name=True),
    )
    provider_auto = _FakeCommitProvider("Done and committed.")
    engine_auto = CodexEngine(
        provider=provider_auto,
        store=JsonlRolloutStore(sessions_dir=tmp_path / "sessions_auto"),
        tools=ToolRegistry.default(config=enabled_cfg),
        config=enabled_cfg,
    )
    t2 = await engine_auto.start_thread(cwd=str(workspace), provider="fake-commit")
    await engine_auto.run_turn(
        thread_id=t2.id,
        inputs=[TextInput(text="Fix typo in README")],
    )
    sys_auto = "\n".join(
        str(m.get("content", ""))
        for m in provider_auto.calls[0]["messages"]
        if m.get("role") == "system"
    )
    assert '<active_skill name="auto-commit">' in sys_auto
    assert "Language: Русский" in sys_auto
    assert "Include `[<branch>]` tag" in sys_auto
